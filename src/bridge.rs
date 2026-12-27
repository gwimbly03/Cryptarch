//! The link between the browser extension and the app.
//!
//! browser <-stdin/stdout-> `relay` in a second copy <-local pipe-> this module
//!
//! The browser only starts that copy for our extension's id. The app answers
//! only browsers the user has approved, and only while unlocked. Automatic
//! filling is limited to logins saved for the page's own address; the
//! extension's window can search and edit the whole vault. Items that ask for
//! the master password are never sent to the browser.
//!
//! An approved browser can also unlock the app, by passing on the master password
//! as it is typed. It isn't kept anywhere on the way. A setting turns this off.

use reqwest::Url;
use crate::util::Recipe;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;
use tokio::{io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt}, sync::{mpsc, oneshot}};

pub const HOST: &str = "com.cryptarch.bridge";
/// Fixed by the public key in extension/manifest.json.
pub const EXTENSION_ID: &str = "ahpojdmgcbcpgkhagmikenlmmdjjcige";
/// Set in tools/firefox.py, which makes the Firefox version.
pub const FIREFOX_ID: &str = "cryptarch@gwimbly03.github.io";
pub const MAX_MESSAGE: usize = 1024 * 1024 - 1;

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Request {
    pub cmd: String,
    pub account: Option<String>,
    pub token: String,
    pub url: String,
    pub item: String,
    /// Items whose website icons are wanted.
    pub items: Vec<String>,
    pub fields: Vec<String>,
    pub by_hand: bool,
    pub username: String,
    pub password: Zeroizing<String>,
    pub query: String,
    /// Which list to search: site, all, favorites, a kind, folder:<id>, health, trash…
    pub shelf: String,
    /// Which value to copy.
    pub field: String,
    /// The user confirmed filling a login on a site it isn't saved for.
    pub anyway: bool,
    pub draft: Option<Edit>,
    /// A new folder's name.
    pub name: String,
    pub passkey: Option<crate::passkey::Wish>,
    pub recipe: Option<Recipe>,
    pub share: Option<ShareAsk>,
    /// How a page describes its extra login boxes, such as an account ID.
    pub boxes: Vec<Vec<String>>,
    /// What the user typed into them.
    pub extras: Vec<Extra>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Extra {
    pub label: String,
    pub value: Zeroizing<String>,
    /// Everything the page calls the box.
    pub names: Vec<String>,
}

/// A link asked for in the extension: an item's login, or typed text.
#[derive(Deserialize, Default)]
#[serde(default)]
pub struct ShareAsk {
    pub password_only: bool,
    pub name: String,
    pub text: Zeroizing<String>,
    pub hours: u32,
    pub opens: u32,
    /// anyone, password or emails
    pub access: String,
    pub password: Zeroizing<String>,
    pub emails: String,
    pub hide_email: bool,
    /// Only for a link that exists.
    pub paused: bool,
}

/// An item as edited in the extension.
#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Edit {
    /// login, note, card, identity or ssh; only for a new item.
    pub kind: String,
    /// Fields of a card, identity or new SSH key.
    pub special: Vec<(String, Zeroizing<String>)>,
    /// The organization's folder to put a new item in.
    pub shared: Option<String>,
    pub name: String,
    pub username: String,
    pub password: Zeroizing<String>,
    pub totp: Zeroizing<String>,
    pub uris: Vec<String>,
    pub notes: Zeroizing<String>,
    pub folder: Option<String>,
    pub favorite: bool,
    pub custom: Option<Vec<crate::model::Custom>>,
}

pub struct Ask {
    pub request: Request,
    pub reply: oneshot::Sender<Value>,
}

/// Identifies an approved browser. The prefix changes whenever the extension is
/// given more access, so browsers approved for less have to be approved again.
pub fn browser_print(token: &str) -> String {
    fingerprint(&format!("full-access:{token}"))
}

pub fn fingerprint(token: &str) -> String {
    Sha256::digest(token.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// Six digits the user compares in both windows.
pub fn code(print: &str) -> String {
    let n = u32::from_str_radix(&print[..8], 16).unwrap_or(0) % 1_000_000;
    format!("{:03} {:03}", n / 1000, n % 1000)
}

/// Where the app listens. Tied to the data folder, so it's per user.
pub fn address(data: &Path) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(format!(r"\\.\pipe\cryptarch-{}", &fingerprint(&data.to_string_lossy().to_lowercase())[..24]))
    } else {
        data.join("bridge.sock")
    }
}

#[cfg(windows)]
pub async fn serve(data: PathBuf, tx: mpsc::UnboundedSender<Ask>) {
    use tokio::net::windows::named_pipe::ServerOptions;
    let name = address(&data);
    // `first_pipe_instance` refuses to share the name with another program.
    let Ok(mut pipe) = ServerOptions::new().first_pipe_instance(true).reject_remote_clients(true).create(&name) else { return };
    loop {
        if pipe.connect().await.is_err() {
            return;
        }
        let Ok(next) = ServerOptions::new().reject_remote_clients(true).create(&name) else { return };
        tokio::spawn(talk(std::mem::replace(&mut pipe, next), tx.clone()));
    }
}

#[cfg(unix)]
pub async fn serve(data: PathBuf, tx: mpsc::UnboundedSender<Ask>) {
    let path = address(&data);
    let _ = std::fs::remove_file(&path);
    let Ok(l) = tokio::net::UnixListener::bind(&path) else { return };
    let _ = std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600));
    while let Ok((s, _)) = l.accept().await {
        tokio::spawn(talk(s, tx.clone()));
    }
}

/// Ask an already running copy to do something. False if there is none.
pub fn poke(data: &Path, cmd: &str) -> bool {
    use std::io::{Read, Write};
    let at = address(data);
    #[cfg(windows)]
    let link = std::fs::OpenOptions::new().read(true).write(true).open(at);
    #[cfg(unix)]
    let link = std::os::unix::net::UnixStream::connect(at);
    let Ok(mut link) = link else { return false };
    let msg = serde_json::json!({ "cmd": cmd }).to_string();
    let mut len = [0; 4];
    link.write_all(&(msg.len() as u32).to_le_bytes()).and_then(|_| link.write_all(msg.as_bytes()))
        .and_then(|_| link.read_exact(&mut len)).is_ok()
}

/// Length-prefixed JSON, the same framing browsers use.
async fn talk(mut s: impl AsyncRead + AsyncWrite + Unpin, tx: mpsc::UnboundedSender<Ask>) -> Option<()> {
    loop {
        let len = s.read_u32_le().await.ok()? as usize;
        if len > MAX_MESSAGE {
            return None;
        }
        let mut buf = Zeroizing::new(vec![0; len]);
        s.read_exact(&mut buf).await.ok()?;
        let msg: Value = serde_json::from_slice(&buf).ok()?;
        let id = msg["id"].clone();
        let request = serde_json::from_value(msg).unwrap_or_default();
        let (reply, answer) = oneshot::channel();
        tx.send(Ask { request, reply }).ok()?;
        let mut out = answer.await.ok()?;
        out["id"] = id;
        let out = Zeroizing::new(serde_json::to_vec(&out).ok()?);
        s.write_u32_le(out.len() as u32).await.ok()?;
        s.write_all(&out).await.ok()?;
        s.flush().await.ok()?;
    }
}

/// Whether a saved address applies to a page, following Bitwarden's match rules:
/// 0 base domain (the default), 1 host, 2 starts with, 3 exact, 4 regex, 5 never.
pub fn matches(saved: &str, rule: Option<i64>, page: &Url) -> bool {
    let Some(host) = page.host_str() else { return false };
    if !matches!(page.scheme(), "https" | "http") || rule == Some(5) {
        return false;
    }
    let saved = saved.trim();
    if rule == Some(4) {
        return regex::RegexBuilder::new(saved).case_insensitive(true).size_limit(1 << 20).build().is_ok_and(|r| r.is_match(page.as_str()));
    }
    let full = if saved.contains("://") { saved.to_owned() } else { format!("https://{saved}") };
    let Ok(url) = Url::parse(&full) else { return false };
    let Some(want) = url.host_str() else { return false };
    if !matches!(url.scheme(), "https" | "http") {
        return false;
    }
    // Never send a login saved for a secure page to an insecure one.
    if page.scheme() == "http" && !saved.starts_with("http://") && !local(host) {
        return false;
    }
    match rule {
        None | Some(0) => base(want) == base(host),
        Some(1) => want == host && url.port_or_known_default() == page.port_or_known_default(),
        Some(2) => want == host && page.as_str().starts_with(url.as_str()),
        Some(3) => page.as_str() == url.as_str(),
        _ => false,
    }
}

fn local(host: &str) -> bool {
    host == "localhost" || host == "127.0.0.1" || host == "[::1]"
}

/// `mail.example.co.uk` -> `example.co.uk`. Addresses without a public suffix
/// (IP addresses, intranet names) are compared whole.
fn base(host: &str) -> &str {
    let ip = host.starts_with('[') || host.parse::<std::net::Ipv4Addr>().is_ok();
    match psl::domain(host.as_bytes()) {
        Some(d) if !ip && d.suffix().is_known() => std::str::from_utf8(d.as_bytes()).unwrap_or(host),
        _ => host,
    }
}

/// A warning heuristic only. A resemblance must never authorize a fill.
fn visual_label(label: &str) -> String {
    let (text, _) = idna::domain_to_unicode(label);
    text.chars().map(|c| match c {
        '0' | 'о' | 'ο' => 'o', '1' | 'і' | 'ι' | 'l' => 'i',
        'а' | 'α' => 'a', 'е' | 'ε' => 'e', 'с' => 'c', 'х' | 'χ' => 'x',
        'р' | 'ρ' => 'p', 'у' => 'y', 'ѕ' | '5' => 's', 'ν' => 'v',
        _ => c,
    }).collect::<String>().replace("rn", "m")
}

pub fn lookalike(sites: &[(String, Option<i64>)], page: &Url) -> Option<String> {
    let host = page.host_str()?.trim_end_matches('.');
    if local(host) || host.parse::<std::net::IpAddr>().is_ok() || host.starts_with('[') { return None }
    let domain = base(host);
    let (label, _) = domain.split_once('.')?;
    let mut similar = None;
    for (site, rule) in sites {
        if matches!(rule, Some(4 | 5)) { continue }
        let full = if site.contains("://") { site.clone() } else { format!("https://{site}") };
        let Ok(url) = Url::parse(&full) else { continue };
        let Some(saved) = url.host_str() else { continue };
        let want = base(saved.trim_end_matches('.'));
        if domain == want { return None }
        let Some((brand, _)) = want.split_once('.') else { continue };
        let bait = host.starts_with(&format!("{want}.")) || host.contains(&format!(".{want}."));
        if !bait && (brand.len() < 4 || brand.len().abs_diff(label.len()) > 2 && !brand.starts_with("xn--") && !label.starts_with("xn--")) { continue }
        let a = visual_label(brand);
        let b = visual_label(label);
        if bait || a == b || (a.len() >= 5 && strsim::osa_distance(&a, &b) == 1) {
            similar = Some(want.to_owned());
        }
    }
    similar
}

/// Browsers keep the path they were given. Give them the new one when the program
/// there is gone, as after moving the folder, or is the separate one that versions
/// up to 0.10.0 came with. Does nothing unless they were set up before.
pub fn mend(data: &Path) {
    let old = std::fs::read(data.join(format!("{HOST}.json"))).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    let Some(old) = old.and_then(|v| v["path"].as_str().map(PathBuf::from)) else { return };
    if !old.exists() || old.file_stem().is_some_and(|n| n == "cryptarch-bridge") {
        let _ = register(data);
    }
}

/// Tell installed browsers where this program is.
pub fn register(data: &Path) -> Result<(), String> {
    let exe = std::env::current_exe().ok()
        .map(crate::platform::stable_path)
        .ok_or("Cryptarch can't tell where it is installed.")?;
    // Firefox names the extension differently, and each refuses the other's file.
    let mut done = false;
    for (firefox, name, who, id) in [
        (false, format!("{HOST}.json"), "allowed_origins", format!("chrome-extension://{EXTENSION_ID}/")),
        (true, format!("{HOST}.firefox.json"), "allowed_extensions", FIREFOX_ID.to_owned()),
    ] {
        let manifest = serde_json::json!({ "name": HOST, "description": "Cryptarch browser link", "path": exe, "type": "stdio", who: [id] });
        let file = data.join(name);
        let text = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
        std::fs::write(&file, &text).map_err(|e| format!("Couldn't write the browser link file: {e}"))?;
        done |= install(&file, &text, firefox);
    }
    done.then_some(()).ok_or(if cfg!(windows) { "Windows didn't let Cryptarch register with your browsers.".into() } else { "No supported browser found.".into() })
}

#[cfg(windows)]
fn install(file: &Path, _: &[u8], firefox: bool) -> bool {
    let user = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    let browsers: &[&str] = if firefox { &["Mozilla"] } else { &["Google\\Chrome", "Chromium", "Microsoft\\Edge", "BraveSoftware\\Brave-Browser"] };
    let mut done = false;
    for browser in browsers {
        // Registered under the app's former name.
        let _ = user.delete_subkey_all(format!("Software\\{browser}\\NativeMessagingHosts\\com.flintkey.bridge"));
        done |= user.create_subkey(format!("Software\\{browser}\\NativeMessagingHosts\\{HOST}"))
            .and_then(|(k, _)| k.set_value("", &file.to_string_lossy().as_ref())).is_ok();
    }
    done
}

#[cfg(target_os = "linux")]
fn chromium_dirs(config: &Path) -> Vec<PathBuf> {
    fn children(dir: &Path) -> impl Iterator<Item = PathBuf> {
        std::fs::read_dir(dir).into_iter().flatten().flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.path())
    }

    // Check both browser/ and vendor/browser/. Electron apps also have
    // Local State, so require a Chromium profile as well.
    let mut found = Vec::new();
    for root in children(config) {
        for dir in std::iter::once(root.clone()).chain(children(&root)) {
            if dir.join("Local State").is_file() && children(&dir).any(|profile| {
                let name = profile.file_name().unwrap_or_default().to_string_lossy();
                (name == "Default" || name.starts_with("Profile ")) && profile.join("Preferences").is_file()
            }) {
                found.push(dir);
            }
        }
    }
    found
}

#[cfg(not(windows))]
fn install(_: &Path, text: &[u8], firefox: bool) -> bool {
    let (config, home) = (dirs::config_dir().unwrap_or_default(), dirs::home_dir().unwrap_or_default());
    // (a folder that is there when the browser is, where the file goes in it)
    let places: Vec<(PathBuf, &str)> = if firefox {
        vec![(home.join(".mozilla"), "native-messaging-hosts"), (config.join("mozilla"), "native-messaging-hosts"),
            (config.join("Mozilla"), "NativeMessagingHosts")]
    } else {
        let dirs = ["google-chrome", "chromium", "microsoft-edge", "BraveSoftware/Brave-Browser", "BraveSoftware/Brave-Origin", "Google/Chrome", "Chromium", "Microsoft Edge"]
            .iter().map(|b| config.join(b));
        #[cfg(target_os = "linux")]
        let dirs = dirs.chain(chromium_dirs(&config));
        dirs.collect::<std::collections::BTreeSet<_>>().into_iter()
            .map(|dir| (dir, "NativeMessagingHosts")).collect()
    };
    let mut done = false;
    for (dir, name) in places {
        if dir.is_dir() {
            let hosts = dir.join(name);
            done |= std::fs::create_dir_all(&hosts).and_then(|_| std::fs::write(hosts.join(format!("{HOST}.json")), text)).is_ok();
        }
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    #[test]
    fn detects_chromium_profiles() {
        let config = std::env::temp_dir().join(format!("cryptarch-profiles-{}", std::process::id()));
        std::fs::create_dir(&config).unwrap();
        for (dir, profile) in [("fork", "Default"), ("vendor/browser", "Profile 2"), ("electron", "Cache")] {
            let root = config.join(dir);
            std::fs::create_dir_all(root.join(profile)).unwrap();
            std::fs::write(root.join("Local State"), "{}").unwrap();
            std::fs::write(root.join(profile).join("Preferences"), "{}").unwrap();
        }
        let mut found = chromium_dirs(&config);
        found.sort();
        std::fs::remove_dir_all(&config).unwrap();
        assert_eq!(found, [config.join("fork"), config.join("vendor/browser")]);
    }

    /// The ids are repeated in files the compiler doesn't see.
    #[test]
    fn extension_ids_match() {
        assert!(include_str!("../tools/firefox.py").contains(&format!("\"{FIREFOX_ID}\"")));
        let m: Value = serde_json::from_str(include_str!("../extension/manifest.json")).unwrap();
        use base64::Engine;
        let key = base64::engine::general_purpose::STANDARD.decode(m["key"].as_str().unwrap()).unwrap();
        let id: String = Sha256::digest(key)[..16].iter().flat_map(|b| [b >> 4, b & 15]).map(|n| (b'a' + n) as char).collect();
        assert_eq!(id, EXTENSION_ID);
    }

    #[test]
    fn flags_lookalikes_without_authorizing_them() {
        let sites = vec![("https://login.example.com".to_string(), None)];
        for host in ["examp1e.com", "exampel.com", "example.net", "example.com.evil.org", "еxаmple.com"] {
            let url = Url::parse(&format!("https://{host}")).unwrap();
            assert_eq!(lookalike(&sites, &url).as_deref(), Some("example.com"), "{host}");
            assert!(!matches(&sites[0].0, None, &url));
        }
        for host in ["shop.example.com", "other.org", "localhost"] {
            assert!(lookalike(&sites, &Url::parse(&format!("https://{host}")).unwrap()).is_none());
        }
    }

    #[test]
    fn logins_only_go_to_their_own_site() {
        let m = |saved: &str, rule: Option<i64>, page: &str| matches(saved, rule, &Url::parse(page).unwrap());
        assert!(m("https://example.com", None, "https://login.example.com/x"));
        assert!(m("example.co.uk", None, "https://www.example.co.uk/"));
        assert!(!m("https://example.co.uk", None, "https://other.co.uk/"));
        assert!(!m("https://example.com", None, "https://example.com.evil.net/"));
        assert!(!m("https://example.com", None, "https://notexample.com/"));
        assert!(!m("https://alice.github.io", None, "https://mallory.github.io/"));
        assert!(!m("https://example.com", None, "http://example.com/"));
        assert!(!m("example.com", None, "http://example.com/"));
        assert!(m("http://192.168.1.1", None, "http://192.168.1.1/login"));
        assert!(!m("http://192.168.1.1", None, "http://10.0.1.1/"));
        assert!(!m("https://a.example.com", Some(1), "https://b.example.com/"));
        assert!(!m("https://example.com", Some(1), "https://example.com:8443/"));
        assert!(!m("https://example.com", Some(2), "https://example.com.evil.net/"));
        assert!(m("https://example.com/app", Some(2), "https://example.com/app/login"));
        assert!(!m("https://example.com", Some(5), "https://example.com/"));
        assert!(!m("androidapp://com.example", None, "https://example.com/"));
    }
}
