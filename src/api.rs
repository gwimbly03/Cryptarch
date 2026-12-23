//! HTTP calls to a Bitwarden-compatible server.

use crate::{crypto::Kdf, model::{get, text}};
use base64::{engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD}, Engine};
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

/// The API level this client was written against, sent as the protocol version.
const API_VERSION: &str = "2025.12.0";
#[cfg(windows)]
const DEVICE_TYPE: u8 = 23;
#[cfg(target_os = "macos")]
const DEVICE_TYPE: u8 = 24;
#[cfg(not(any(windows, target_os = "macos")))]
const DEVICE_TYPE: u8 = 25;

const UPLOAD_TIME: Duration = Duration::from_secs(1800);

#[derive(Clone, Debug, PartialEq)]
pub struct Urls {
    pub api: String,
    pub identity: String,
    pub notifications: String,
    /// What a shared link starts with.
    pub share: String,
    /// Where website icons come from.
    pub icons: String,
}

impl Urls {
    pub fn from_server(input: &str) -> std::result::Result<Urls, String> {
        let s = input.trim().trim_end_matches('/');
        let s = if s.is_empty() { "https://vault.bitwarden.com".into() }
            else if s.contains("://") { s.to_string() } else { format!("https://{s}") };
        let url = reqwest::Url::parse(&s).map_err(|_| "That server address isn't valid.".to_string())?;
        let host = url.host_str().unwrap_or("").to_owned();
        for region in ["bitwarden.com", "bitwarden.eu"] {
            if host == region || host == format!("vault.{region}") {
                return Ok(Urls {
                    api: format!("https://api.{region}"),
                    identity: format!("https://identity.{region}"),
                    notifications: format!("https://notifications.{region}"),
                    icons: format!("https://icons.{}", if region == "bitwarden.com" { "bitwarden.net" } else { region }),
                    share: if region == "bitwarden.com" { "https://send.bitwarden.com/#".into() } else { format!("https://vault.{region}/#/send/") },
                });
            }
        }
        let local = matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]");
        if url.scheme() != "https" && !local {
            return Err("The server address must start with https://".into());
        }
        Ok(Urls { api: format!("{s}/api"), identity: format!("{s}/identity"), notifications: format!("{s}/notifications"), share: format!("{s}/#/send/"), icons: format!("{s}/icons") })
    }
}

#[derive(Debug, Clone)]
pub enum ApiError {
    /// No answer from the server; try again later.
    Offline,
    /// The session has ended and the user has to sign in again.
    SignedOut,
    NotFound,
    TwoFactor { providers: Vec<u8>, email_token: Option<String> },
    NewDevice,
    Server(String),
}
impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Offline => "Can't reach the server. Check the address and your connection.",
            Self::SignedOut => "Your session has ended. Sign in again.",
            Self::NotFound => "The server no longer has that item.",
            Self::TwoFactor { .. } => "A two-step login code is needed.",
            Self::NewDevice => "A new device code is needed.",
            Self::Server(m) => m,
        })
    }
}
impl From<reqwest::Error> for ApiError {
    fn from(_: reqwest::Error) -> Self {
        // The error text can include the URL, so it isn't shown or logged.
        ApiError::Offline
    }
}
type Result<T> = std::result::Result<T, ApiError>;

#[derive(Default)]
struct Tokens {
    access: Zeroizing<String>,
    refresh: Zeroizing<String>,
    expires: Option<Instant>,
}

pub struct Api {
    http: reqwest::Client,
    pub urls: Urls,
    tokens: Mutex<Tokens>,
}

/// Second factor for a login attempt.
#[derive(Clone)]
pub enum Factor {
    TwoStep { provider: u8, code: String },
    NewDevice(String),
}

pub struct LoginResult {
    pub wrapped_user_key: String,
    pub refresh_token: Zeroizing<String>,
}

impl Api {
    pub fn new(urls: Urls) -> Self {
        let mut h = reqwest::header::HeaderMap::new();
        h.insert("Bitwarden-Client-Name", "cli".parse().unwrap());
        h.insert("Bitwarden-Client-Version", API_VERSION.parse().unwrap());
        h.insert("Device-Type", DEVICE_TYPE.to_string().parse().unwrap());
        let http = reqwest::Client::builder()
            .user_agent(concat!("Cryptarch/", env!("CARGO_PKG_VERSION")))
            .default_headers(h)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .pool_idle_timeout(Duration::from_secs(300))
            .tcp_nodelay(true)
            .build()
            .expect("TLS is available");
        Api { http, urls, tokens: Default::default() }
    }

    pub async fn set_refresh(&self, refresh: Zeroizing<String>) {
        *self.tokens.lock().await = Tokens { refresh, ..Default::default() };
    }
    pub async fn refresh_token(&self) -> Zeroizing<String> {
        self.tokens.lock().await.refresh.clone()
    }

    /// The current refresh token, or None if a request holds the lock.
    pub fn refresh_token_now(&self) -> Option<Zeroizing<String>> {
        self.tokens.try_lock().ok().map(|t| t.refresh.clone())
    }

    pub async fn prelogin(&self, email: &str) -> Result<Kdf> {
        let r = self.http.post(format!("{}/accounts/prelogin", self.urls.identity))
            .json(&json!({ "email": email })).send().await?;
        let v = body(r).await?;
        let num = |k: &str| get(&v, k).as_u64().map(|n| n as u32);
        Ok(Kdf {
            kind: num("kdf").unwrap_or(0),
            iterations: num("kdfIterations").ok_or_else(|| ApiError::Server("This doesn't look like a Bitwarden server.".into()))?,
            memory_mib: num("kdfMemory"),
            parallelism: num("kdfParallelism"),
            salt: text(&v, "salt").unwrap_or(email).to_owned(),
        })
    }

    pub async fn login(&self, email: &str, hash: &str, device_id: &str, factor: Option<&Factor>) -> Result<LoginResult> {
        let device = DEVICE_TYPE.to_string();
        let mut form = vec![
            ("grant_type", "password"), ("scope", "api offline_access"), ("client_id", "cli"),
            ("username", email), ("password", hash), ("deviceType", &device),
            ("deviceIdentifier", device_id), ("deviceName", "Cryptarch"),
        ];
        let p;
        match factor {
            Some(Factor::TwoStep { provider, code }) => {
                p = provider.to_string();
                form.extend([("twoFactorToken", code.as_str()), ("twoFactorProvider", &p), ("twoFactorRemember", "0")]);
            }
            Some(Factor::NewDevice(code)) => form.push(("newDeviceOtp", code)),
            None => {}
        }
        let v = body(self.http.post(format!("{}/connect/token", self.urls.identity))
            .header("Auth-Email", URL_SAFE_NO_PAD.encode(email))
            .form(&form).send().await?).await?;
        let t = self.store_tokens(&mut *self.tokens.lock().await, &v)?;
        let unlock = get(get(&v, "userDecryptionOptions"), "masterPasswordUnlock");
        let wrapped_user_key = text(&v, "key")
            .or_else(|| text(unlock, "masterKeyEncryptedUserKey"))
            .ok_or_else(|| ApiError::Server("This account has no master password, so Cryptarch can't unlock it.".into()))?
            .to_owned();
        Ok(LoginResult { wrapped_user_key, refresh_token: t })
    }

    fn store_tokens(&self, t: &mut Tokens, v: &Value) -> Result<Zeroizing<String>> {
        // OAuth fields are lowercase on every server.
        let access = v["access_token"].as_str().ok_or_else(|| ApiError::Server("The server sent an unexpected reply.".into()))?;
        t.access = Zeroizing::new(access.into());
        if let Some(r) = v["refresh_token"].as_str() {
            t.refresh = Zeroizing::new(r.into());
        }
        let secs = v["expires_in"].as_u64().unwrap_or(3600);
        t.expires = Some(Instant::now() + Duration::from_secs(secs.saturating_sub(60)));
        Ok(t.refresh.clone())
    }

    /// A valid access token, refreshed when it is about to expire. Holding the
    /// lock during the refresh makes parallel requests share one refresh.
    pub async fn bearer(&self) -> Result<Zeroizing<String>> {
        let mut t = self.tokens.lock().await;
        if t.expires.is_some_and(|e| e > Instant::now()) {
            return Ok(t.access.clone());
        }
        if t.refresh.is_empty() {
            return Err(ApiError::SignedOut);
        }
        let r = self.http.post(format!("{}/connect/token", self.urls.identity))
            .form(&[("grant_type", "refresh_token"), ("client_id", "cli"), ("refresh_token", t.refresh.as_str())])
            .send().await?;
        if matches!(r.status(), StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED) {
            return Err(ApiError::SignedOut);
        }
        let v = body(r).await?;
        self.store_tokens(&mut t, &v)?;
        Ok(t.access.clone())
    }

    pub async fn expire_access(&self) {
        self.tokens.lock().await.expires = None;
    }

    pub async fn call(&self, method: Method, path: &str, json: Option<&Value>) -> Result<Value> {
        for attempt in 0..2 {
            let token = self.bearer().await?;
            let mut r = self.http.request(method.clone(), format!("{}{path}", self.urls.api)).bearer_auth(token.as_str());
            if let Some(j) = json {
                r = r.json(j);
            }
            let r = r.send().await?;
            if r.status() == StatusCode::UNAUTHORIZED && attempt == 0 {
                self.expire_access().await;
                continue;
            }
            return body(r).await;
        }
        Err(ApiError::SignedOut)
    }

    /// Upload an encrypted file to the Bitwarden server itself.
    pub async fn upload(&self, path: &str, name: String, data: Vec<u8>) -> Result<()> {
        let part = reqwest::multipart::Part::bytes(data).file_name(name).mime_str("application/octet-stream")?;
        let token = self.bearer().await?;
        let r = self.http.post(format!("{}{path}", self.urls.api)).bearer_auth(token.as_str())
            .timeout(UPLOAD_TIME).multipart(reqwest::multipart::Form::new().part("data", part)).send().await?;
        body(r).await.map(|_| ())
    }

    /// Upload to the storage address the server handed out. That is another
    /// company's service, so it gets no token or account details.
    pub async fn upload_to_storage(&self, url: &str, data: Vec<u8>) -> Result<()> {
        let refused = || ApiError::Server("The server gave an unexpected upload address.".into());
        let url = reqwest::Url::parse(url).ok().filter(|u| u.scheme() == "https").ok_or_else(refused)?;
        let version = url.query_pairs().find(|(k, _)| k == "sv").map(|(_, v)| v.into_owned()).ok_or_else(refused)?;
        let now = time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc2822).unwrap_or_default().replace("+0000", "GMT");
        let r = reqwest::Client::new().put(url).timeout(UPLOAD_TIME)
            .header("x-ms-date", now).header("x-ms-version", version).header("x-ms-blob-type", "BlockBlob")
            .body(data).send().await?;
        if r.status() == StatusCode::CREATED { Ok(()) } else { Err(ApiError::Offline) }
    }

    /// Fetch an encrypted file from the address the server gave. It can be another
    /// company's storage, so it gets no token or account details.
    pub async fn download(&self, url: &str) -> Result<Vec<u8>> {
        let refused = || ApiError::Server("The server gave an unexpected download address.".into());
        let url = reqwest::Url::parse(url).map_err(|_| refused())?;
        let ours = reqwest::Url::parse(&self.urls.api).is_ok_and(|a| a.origin() == url.origin());
        if url.scheme() != "https" && !ours {
            return Err(refused());
        }
        let mut r = reqwest::Client::new().get(url).timeout(UPLOAD_TIME).send().await?;
        if !r.status().is_success() {
            return Err(if r.status() == StatusCode::NOT_FOUND { ApiError::NotFound } else { ApiError::Offline });
        }
        let mut all = vec![];
        while let Some(part) = r.chunk().await? {
            if all.len() + part.len() > 600 * 1024 * 1024 {
                return Err(ApiError::Server("That file is too big.".into()));
            }
            all.extend_from_slice(&part);
        }
        Ok(all)
    }

    pub async fn send_email_code(&self, email: &str, hash: &str, device_id: &str, token: Option<&str>) -> Result<()> {
        let r = self.http.post(format!("{}/two-factor/send-email-login", self.urls.api))
            .json(&json!({ "email": email, "masterPasswordHash": hash, "deviceIdentifier": device_id,
                "ssoEmail2FaSessionToken": token }))
            .send().await?;
        body(r).await.map(|_| ())
    }
}

async fn body(r: reqwest::Response) -> Result<Value> {
    let status = r.status();
    let bytes = r.bytes().await?;
    if status.is_success() {
        return if bytes.is_empty() { Ok(Value::Null) } else {
            serde_json::from_slice(&bytes).map_err(|_| ApiError::Server("The server sent an unexpected reply.".into()))
        };
    }
    let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let providers = get(&v, "twoFactorProviders2");
    if let Some(map) = providers.as_object().filter(|m| !m.is_empty()) {
        return Err(ApiError::TwoFactor {
            providers: map.keys().filter_map(|k| k.parse().ok()).collect(),
            email_token: text(&v, "ssoEmail2faSessionToken").map(String::from),
        });
    }
    let message = text(get(&v, "errorModel"), "message").or_else(|| text(&v, "message"))
        .or_else(|| text(&v, "error_description"));
    if v["error"] == "device_error" && message.is_some_and(|m| m.to_lowercase().contains("verification required")) {
        return Err(ApiError::NewDevice);
    }
    Err(match status {
        StatusCode::NOT_FOUND => ApiError::NotFound,
        StatusCode::UNAUTHORIZED => ApiError::SignedOut,
        s if s.is_server_error() => ApiError::Offline,
        s => ApiError::Server(message.map_or_else(|| format!("The server refused the request ({}).", s.as_u16()), String::from)),
    })
}

/// The account id inside the access token. Only used to label requests, never trusted.
pub fn user_id(token: &str) -> Option<String> {
    let part = token.split('.').nth(1)?.trim_end_matches('=');
    let bytes = URL_SAFE_NO_PAD.decode(part).or_else(|_| B64.decode(part)).ok()?;
    serde_json::from_slice::<Value>(&bytes).ok()?["sub"].as_str().map(String::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn server_addresses() {
        assert_eq!(Urls::from_server("").unwrap().api, "https://api.bitwarden.com");
        assert_eq!(Urls::from_server("https://vault.bitwarden.eu/").unwrap().notifications, "https://notifications.bitwarden.eu");
        assert_eq!(Urls::from_server("pw.example.com").unwrap().identity, "https://pw.example.com/identity");
        assert!(Urls::from_server("http://pw.example.com").is_err());
        assert!(Urls::from_server("http://localhost:8080").is_ok());
    }
}
