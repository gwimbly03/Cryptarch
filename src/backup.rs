//! A copy of the vault in one file, encrypted with a password of its own. It is
//! Bitwarden's "password protected" export, so Bitwarden's apps can import it.

use crate::{crypto::{Kdf, MasterKey, SymKey}, model::{Folder, Item}};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::{rngs::OsRng, RngCore};
use serde_json::{json, Value};
use std::{io::Write, path::Path};
use zeroize::Zeroizing;

/// Bitwarden's own default, and accepted by every version of its apps.
const ROUNDS: u32 = 600_000;
pub const SHORTEST: usize = 12;

/// How many items went in, and how many couldn't be read.
#[derive(Debug, PartialEq)]
pub struct Count {
    pub saved: usize,
    pub skipped: usize,
    /// Files stay on the server; only the items are in the backup.
    pub with_files: usize,
}

pub fn make(items: &[Item], folders: &[Folder], password: &str, shared: bool) -> Result<(String, Count), String> {
    if password.chars().count() < SHORTEST {
        return Err(format!("Use at least {SHORTEST} characters for the backup's password."));
    }
    let want: Vec<&Item> = items.iter().filter(|i| !i.trashed && (i.org.is_none() || (shared && i.can_view))).collect();
    let clear: Vec<Value> = want.iter().filter_map(|i| i.export()).collect();
    let count = Count { saved: clear.len(), skipped: want.len() - clear.len(), with_files: want.iter().filter(|i| !i.attachments().is_empty()).count() };
    let own: Vec<Value> = folders.iter().filter(|f| f.org.is_none()).map(|f| json!({ "id": f.id, "name": f.name })).collect();
    let text = Zeroizing::new(json!({ "encrypted": false, "folders": own, "items": clear }).to_string());

    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let salt = B64.encode(salt);
    let key = derive(password, &salt)?;
    let file = json!({
        "encrypted": true, "passwordProtected": true, "salt": salt, "kdfType": 0, "kdfIterations": ROUNDS,
        "encKeyValidation_DO_NOT_EDIT": key.encrypt(uuid::Uuid::new_v4().to_string().as_bytes()),
        "data": key.encrypt(text.as_bytes()),
    });
    Ok((serde_json::to_string_pretty(&file).map_err(|e| e.to_string())?, count))
}

fn derive(password: &str, salt: &str) -> Result<SymKey, String> {
    let kdf = Kdf { kind: 0, iterations: ROUNDS, memory_mib: None, parallelism: None, salt: salt.into() };
    Ok(MasterKey::derive(password, &kdf).map_err(|e| e.to_string())?.stretch())
}

/// Read a backup made here.
pub fn open(file: &str, password: &str) -> Result<Value, String> {
    let v: Value = serde_json::from_str(file).map_err(|_| "That isn't a backup.")?;
    let key = derive(password, v["salt"].as_str().unwrap_or(""))?;
    let text = key.decrypt_str(v["data"].as_str().unwrap_or("")).map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| e.to_string())
}

/// Write a backup, then read it back from disk to be sure that it opens.
pub fn save(path: &Path, items: &[Item], folders: &[Folder], password: &str, shared: bool) -> Result<Count, String> {
    let (text, count) = make(items, folders, password, shared)?;
    let part = path.with_extension("part");
    let write = || {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut f = o.open(&part)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&part, path)
    };
    write().map_err(|e| {
        let _ = std::fs::remove_file(&part);
        format!("Couldn't write the backup: {e}")
    })?;
    let back = std::fs::read_to_string(path).map_err(|e| e.to_string()).and_then(|t| open(&t, password))?;
    if back["items"].as_array().map(Vec::len) != Some(count.saved) {
        return Err("The backup didn't read back correctly. Try another place.".into());
    }
    Ok(count)
}
