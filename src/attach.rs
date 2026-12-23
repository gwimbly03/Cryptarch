//! Files on items. Each is encrypted here with a key of its own, which is stored
//! with the item, so the server only ever holds ciphertext.

use crate::{
    api::{Api, ApiError},
    crypto::SymKey,
    model::{get, text, Item},
};
use reqwest::Method;
use serde_json::{json, Value};
use std::{path::Path, sync::Arc};
use zeroize::Zeroizing;

pub const LARGEST: u64 = 100 * 1024 * 1024;

fn say(e: ApiError) -> String {
    match e {
        ApiError::Offline => "The transfer failed. Try again.".into(),
        e => e.to_string(),
    }
}

/// Encrypt a file and add it to an item. Returns the item as it is now.
pub async fn add(api: Arc<Api>, item: Item, path: std::path::PathBuf) -> Result<Value, String> {
    let i = item.clone();
    let (name, key, data) = tokio::task::spawn_blocking(move || seal(&i, &path)).await.map_err(|e| e.to_string())??;
    let req = json!({ "key": key, "fileName": name, "fileSize": data.len(), "adminRequest": false, "lastKnownRevisionDate": item.revision });
    let made = api.call(Method::POST, &format!("/ciphers/{}/attachment/v2", item.id), Some(&req)).await.map_err(say)?;
    let id = text(&made, "attachmentId").ok_or("The server sent an unexpected reply.")?.to_owned();
    let at = format!("/ciphers/{}/attachment/{id}", item.id);
    let sent = if get(&made, "fileUploadType").as_u64() == Some(1) {
        api.upload_to_storage(text(&made, "url").unwrap_or(""), data).await
    } else {
        api.upload(&at, name, data).await
    };
    if let Err(e) = sent {
        // Don't leave the name of a file that never arrived.
        let _ = api.call(Method::DELETE, &at, None).await;
        return Err(say(e));
    }
    again(&api, &item.id).await
}

/// Download and decrypt a file, and write it where the user asked.
pub async fn save(api: Arc<Api>, item: Item, file: String, to: std::path::PathBuf) -> Result<(), String> {
    let a = item.attachments().into_iter().find(|a| a.id == file).ok_or("That file is gone.")?;
    let v = api.call(Method::GET, &format!("/ciphers/{}/attachment/{file}", item.id), None).await.map_err(say)?;
    let data = api.download(text(&v, "url").unwrap_or("")).await.map_err(say)?;
    tokio::task::spawn_blocking(move || {
        let key = a.key.as_ref().or(item.key()).ok_or("That file can't be decrypted.")?;
        let clear = key.decrypt_bytes(&data).map_err(|e| e.to_string())?;
        std::fs::write(&to, &*clear).map_err(|e| format!("Couldn't save the file: {e}"))
    }).await.map_err(|e| e.to_string())?
}

pub async fn remove(api: Arc<Api>, item: Item, file: String) -> Result<Value, String> {
    api.call(Method::DELETE, &format!("/ciphers/{}/attachment/{file}", item.id), None).await.map_err(say)?;
    again(&api, &item.id).await
}

async fn again(api: &Api, id: &str) -> Result<Value, String> {
    api.call(Method::GET, &format!("/ciphers/{id}/details"), None).await.map_err(say)
}

fn seal(item: &Item, path: &Path) -> Result<(String, String, Vec<u8>), String> {
    let vault = item.key().ok_or("This item can't be encrypted.")?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).ok_or("Pick a file first.")?;
    let info = std::fs::metadata(path).map_err(|_| format!("Can't open {name}."))?;
    if !info.is_file() {
        return Err("Folders can't be added. Zip it first.".into());
    }
    if info.len() > LARGEST {
        return Err("Files can be up to 100 MB.".into());
    }
    let data = Zeroizing::new(std::fs::read(path).map_err(|_| format!("Can't read {name}."))?);
    let key = SymKey::generate();
    Ok((vault.encrypt(name.as_bytes()), vault.encrypt(&key.to_bytes()), key.encrypt_bytes(&data)))
}

/// "1.4 MB", for people.
pub fn size(bytes: u64) -> String {
    match bytes {
        0..=1023 => format!("{bytes} bytes"),
        1024..=1_048_575 => format!("{} KB", bytes.div_ceil(1024)),
        _ => format!("{:.1} MB", bytes as f64 / 1_048_576.0),
    }
}

/// A name from the vault made safe to suggest: no folders, nothing Windows refuses.
pub fn safe_name(name: &str) -> String {
    let s: String = name.chars().map(|c| if c.is_control() || r#"/\:*?"<>|"#.contains(c) { '_' } else { c }).collect();
    let s = s.trim().trim_matches('.').trim();
    if s.is_empty() { "file".into() } else { s.chars().take(150).collect() }
}
