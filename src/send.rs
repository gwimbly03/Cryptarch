//! Sharing with people outside the vault, using Bitwarden Send.
//!
//! Every share has its own random seed. The content is encrypted here with a
//! key made from that seed, and the seed travels only in the link, after the
//! `#`, which browsers don't send to the server.

use crate::{
    api::{Api, ApiError},
    crypto::SymKey,
    model::{get, text},
};
use base64::{engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD}, Engine};
use rand::{rngs::OsRng, RngCore};
use reqwest::Method;
use serde_json::{json, Value};
use std::{path::{Path, PathBuf}, sync::Arc};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use zeroize::Zeroizing;

type Secret = Zeroizing<String>;

pub const MAX_FILE: u64 = 100 * 1024 * 1024;
/// Lifetimes on offer, in hours. The server deletes the content afterwards.
pub const LIFETIMES: [(u32, &str); 7] = [(1, "1 hour"), (24, "1 day"), (48, "2 days"), (72, "3 days"), (168, "7 days"), (336, "14 days"), (720, "30 days")];

#[derive(Clone)]
pub enum Access {
    Anyone,
    Password(Secret),
    /// Only these addresses; the server emails them a code.
    Emails(Vec<String>),
}

#[derive(Clone)]
pub struct NewShare {
    pub name: String,
    pub text: Secret,
    pub file: Option<PathBuf>,
    pub hours: u32,
    /// How many times it can be opened; 0 for no limit.
    pub opens: u32,
    pub access: Access,
    /// Leaves the sender's email off the page. Bitwarden then shows a warning there.
    pub hide_email: bool,
}

/// What can be changed about a link that exists, filled in with how it is now.
#[derive(Clone)]
pub struct Change {
    pub id: String,
    pub name: String,
    /// Empty for a file, whose content can't be changed.
    pub text: Secret,
    pub file: Option<String>,
    pub ends: i64,
    /// Hours from now until it ends; 0 leaves the time alone.
    pub hours: u32,
    pub opens: u32,
    /// An empty password leaves the one it has.
    pub access: Access,
    pub hide_email: bool,
    /// The link stays, but doesn't open.
    pub paused: bool,
}

/// A link that already exists.
#[derive(Clone, Debug)]
pub struct Share {
    pub id: String,
    pub name: String,
    pub link: String,
    /// The file's name, or None for text.
    pub file: Option<String>,
    pub ends: i64,
    pub opened: u64,
    pub limit: Option<u64>,
    pub guarded: bool,
    pub paused: bool,
}

impl Share {
    pub fn describe(&self, now: i64) -> String {
        let left = self.ends - now;
        let time = match left {
            i64::MIN..=0 => "Ended".into(),
            1..=5399 => format!("Ends in {} min", (left / 60).max(1)),
            5400..=129_599 => format!("Ends in {} hours", (left + 1800) / 3600),
            _ => format!("Ends in {} days", (left + 43_200) / 86_400),
        };
        let opened = match self.limit {
            Some(n) => format!("opened {} of {n}", self.opened),
            None => format!("opened {} times", self.opened),
        };
        format!("{}{time}, {opened}{}", if self.paused { "Paused. " } else { "" }, if self.guarded { ", protected" } else { "" })
    }

    pub fn from_raw(v: &Value, user: &SymKey, base: &str) -> Option<Share> {
        let seed = user.decrypt(text(v, "key")?).ok()?;
        let key = SymKey::for_share(&seed);
        let ends = OffsetDateTime::parse(text(v, "deletionDate")?, &Rfc3339).ok()?;
        let file = get(v, "file");
        Some(Share {
            id: text(v, "id")?.into(),
            name: key.decrypt_str(text(v, "name")?).ok()?.to_string(),
            link: format!("{base}{}/{}", text(v, "accessId")?, URL_SAFE_NO_PAD.encode(&*seed)),
            file: text(file, "fileName").and_then(|f| key.decrypt_str(f).ok()).map(|f| f.to_string()),
            ends: ends.unix_timestamp(),
            opened: get(v, "accessCount").as_u64().unwrap_or(0),
            limit: get(v, "maxAccessCount").as_u64(),
            guarded: text(v, "password").is_some() || text(v, "emails").is_some(),
            paused: get(v, "disabled") == true,
        })
    }
}

impl Change {
    pub fn from_raw(v: &Value, user: &SymKey) -> Option<Change> {
        let key = SymKey::for_share(&user.decrypt(text(v, "key")?).ok()?);
        let share = Share::from_raw(v, user, "")?;
        let words = match get(v, "type").as_u64() {
            Some(0) => key.decrypt_str(text(get(v, "text"), "text")?).ok()?,
            Some(1) => Default::default(),
            _ => return None,
        };
        Some(Change {
            text: words, hours: 0, opens: share.limit.unwrap_or(0) as u32,
            access: match (text(v, "password"), text(v, "emails")) {
                (Some(_), _) => Access::Password(Default::default()),
                (_, Some(e)) => Access::Emails(e.split(',').map(String::from).collect()),
                _ => Access::Anyone,
            },
            hide_email: get(v, "hideEmail") == true, paused: share.paused,
            id: share.id, name: share.name, file: share.file, ends: share.ends,
        })
    }
}

/// Who may open it, as the server wants it.
fn guard(req: &mut Value, access: &Access, seed: &[u8]) -> Result<(), String> {
    (req["authType"], req["password"], req["emails"]) = (json!(2), Value::Null, Value::Null);
    match access {
        Access::Anyone => {}
        Access::Password(p) if p.is_empty() => return Err("Choose a password for the link first.".into()),
        Access::Password(p) => {
            req["authType"] = json!(1);
            req["password"] = json!(password_proof(p, seed));
        }
        Access::Emails(list) => {
            let list: Vec<String> = list.iter().map(|e| e.trim().to_lowercase()).filter(|e| !e.is_empty()).collect();
            if list.is_empty() || list.iter().any(|e| !e.contains('@') || e.contains(char::is_whitespace)) {
                return Err("Check the email addresses. Separate them with commas.".into());
            }
            req["authType"] = json!(0);
            req["emails"] = json!(list.join(","));
        }
    }
    Ok(())
}

/// Change a share, keeping its link. `old` is the server's record of it, and so is the reply.
pub async fn change(api: Arc<Api>, user: SymKey, old: Value, new: Change) -> Result<Value, String> {
    if new.name.trim().is_empty() {
        return Err("Give the link a name first.".into());
    }
    let unreadable = || "This link can't be changed here.".to_string();
    let wrapped = text(&old, "key").ok_or_else(unreadable)?;
    let seed = user.decrypt(wrapped).map_err(|_| unreadable())?;
    let key = SymKey::for_share(&seed);
    let mut req = json!({
        "type": get(&old, "type"),
        "key": wrapped,
        "name": key.encrypt(new.name.trim().as_bytes()),
        "notes": get(&old, "notes"),
        "deletionDate": get(&old, "deletionDate"),
        "expirationDate": get(&old, "expirationDate"),
        "maxAccessCount": (new.opens > 0).then_some(new.opens),
        "disabled": new.paused,
        "hideEmail": new.hide_email,
    });
    if new.hours > 0 {
        let ends = OffsetDateTime::now_utc() + time::Duration::hours(new.hours.min(720) as i64);
        req["deletionDate"] = json!(ends.format(&Rfc3339).map_err(|e| e.to_string())?);
        req["expirationDate"] = Value::Null;
    }
    match get(&old, "type").as_u64() {
        Some(0) if new.text.is_empty() => return Err("There's nothing to share yet.".into()),
        Some(0) => req["text"] = json!({ "text": key.encrypt(new.text.as_bytes()), "hidden": get(get(&old, "text"), "hidden") }),
        Some(1) => {}
        _ => return Err(unreadable()),
    }
    let had_password = text(&old, "password").is_some();
    match &new.access {
        Access::Password(p) if p.is_empty() && had_password => {
            (req["authType"], req["password"], req["emails"]) = (json!(1), Value::Null, Value::Null);
        }
        a => guard(&mut req, a, &seed)?,
    }
    let at = format!("/sends/{}", uuid::Uuid::parse_str(&new.id).map_err(|_| unreadable())?);
    let replaces = had_password && matches!(&new.access, Access::Password(p) if !p.is_empty());
    if replaces {
        // Bitwarden's server ignores a new password while there is one. Take the old
        // one off first, with the link paused so that nobody gets in without one.
        let mut off = req.clone();
        (off["disabled"], off["authType"], off["password"]) = (json!(true), json!(2), Value::Null);
        api.call(Method::PUT, &at, Some(&off)).await.map_err(|e| e.to_string())?;
    }
    let done = api.call(Method::PUT, &at, Some(&req)).await
        .map_err(|e| if replaces { format!("The new password wasn't saved, so the link is paused. Try again. {e}") } else { e.to_string() })?;
    if matches!(new.access, Access::Anyone) && text(&done, "password").is_some() {
        // Older servers only take a password off this way.
        return api.call(Method::PUT, &format!("{at}/remove-password"), None).await.map_err(|e| e.to_string());
    }
    Ok(done)
}

/// Create a share and upload its content. Returns the server's record of it.
pub async fn create(api: Arc<Api>, user: SymKey, new: NewShare) -> Result<Value, String> {
    if new.name.trim().is_empty() {
        return Err("Give the link a name first.".into());
    }
    let mut seed = Zeroizing::new([0u8; 16]);
    OsRng.fill_bytes(&mut *seed);
    let key = SymKey::for_share(&*seed);
    let ends = OffsetDateTime::now_utc() + time::Duration::hours(new.hours.clamp(1, 720) as i64);
    let mut req = json!({
        "key": user.encrypt(&*seed),
        "name": key.encrypt(new.name.trim().as_bytes()),
        "notes": null,
        "deletionDate": ends.format(&Rfc3339).map_err(|e| e.to_string())?,
        "expirationDate": null,
        "maxAccessCount": (new.opens > 0).then_some(new.opens),
        "disabled": false,
        "hideEmail": new.hide_email,
    });
    guard(&mut req, &new.access, &*seed)?;
    let Some(path) = new.file else {
        if new.text.is_empty() {
            return Err("There's nothing to share yet.".into());
        }
        req["type"] = json!(0);
        // The reader has to click before the text shows.
        req["text"] = json!({ "text": key.encrypt(new.text.as_bytes()), "hidden": true });
        return api.call(Method::POST, "/sends", Some(&req)).await.map_err(|e| e.to_string());
    };

    let k = key.clone();
    let (name, data) = tokio::task::spawn_blocking(move || seal_file(&path, &k)).await.map_err(|e| e.to_string())??;
    req["type"] = json!(1);
    req["file"] = json!({ "fileName": name });
    req["fileLength"] = json!(data.len());
    let made = api.call(Method::POST, "/sends/file/v2", Some(&req)).await.map_err(|e| e.to_string())?;
    let share = get(&made, "sendResponse").clone();
    let bad = || "The server sent an unexpected reply.".to_string();
    let id = text(&share, "id").ok_or_else(bad)?.to_owned();
    let sent = if get(&made, "fileUploadType").as_u64() == Some(1) {
        api.upload_to_storage(text(&made, "url").unwrap_or(""), data).await
    } else {
        let file = text(get(&share, "file"), "id").ok_or_else(bad)?;
        api.upload(&format!("/sends/{id}/file/{file}"), name, data).await
    };
    if let Err(e) = sent {
        // Don't leave a link to a file that never arrived.
        let _ = api.call(Method::DELETE, &format!("/sends/{id}"), None).await;
        return Err(match e {
            ApiError::Offline => "The upload failed. Try again.".into(),
            e => e.to_string(),
        });
    }
    Ok(share)
}

fn seal_file(path: &Path, key: &SymKey) -> Result<(String, Vec<u8>), String> {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).ok_or("Pick a file first.")?;
    let info = std::fs::metadata(path).map_err(|_| format!("Can't open {name}."))?;
    if !info.is_file() {
        return Err("Folders can't be shared. Zip it first.".into());
    }
    if info.len() > MAX_FILE {
        return Err("Files can be up to 100 MB.".into());
    }
    let data = Zeroizing::new(std::fs::read(path).map_err(|_| format!("Can't read {name}."))?);
    Ok((key.encrypt(name.as_bytes()), key.encrypt_bytes(&data)))
}

/// Lets the server check the password without learning it.
pub fn password_proof(password: &str, seed: &[u8]) -> String {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), seed, 100_000, &mut out);
    B64.encode(out)
}
