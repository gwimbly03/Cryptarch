//! On-disk state. Vault data is kept exactly as the server sent it (encrypted);
//! the refresh token is encrypted with the user key. No plaintext secrets touch disk.

use crate::{api::Urls, bridge::fingerprint, crypto::Kdf, util::Recipe};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{fs, io, io::Write, path::PathBuf};

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// The account last used; the others are in `Store::accounts`.
    pub server: String,
    pub email: String,
    pub device_id: String,
    /// Minutes without input before locking; 0 never locks.
    pub lock_minutes: u64,
    /// Seconds before a copied secret is cleared; 0 never clears.
    pub clear_seconds: u64,
    /// Fingerprints of the browsers allowed to ask for logins.
    pub browsers: Vec<String>,
    /// Approved browsers may pass on the master password to unlock.
    pub browser_unlock: bool,
    /// Closing the window leaves the app running for the browser and shortcut.
    pub keep_running: bool,
    /// Global quick-search shortcut, such as `ctrl+alt+Space`; empty for none.
    pub shortcut: String,
    pub ssh_agent: bool,
    /// Ask before each use of an SSH key.
    pub ssh_ask: bool,
    pub recipe: Recipe,
    /// `dark`, `light`, `system`, or `shell` for the desktop shell's colours.
    pub theme: String,
    /// Answer sites' passkey requests in connected browsers.
    pub passkeys: bool,
    /// Website icons, looked up through the Bitwarden server.
    pub icons: bool,
    /// Show items inside their folders, in one tree.
    pub tree: bool,
    /// Look for new versions of Cryptarch on GitHub.
    pub updates: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            server: String::new(), email: String::new(), device_id: String::new(),
            lock_minutes: 15, clear_seconds: 30, browsers: vec![], browser_unlock: true, keep_running: true,
            shortcut: "ctrl+alt+Space".into(), ssh_agent: false, ssh_ask: true, recipe: Recipe::default(), 
            theme: if cfg!(target_os = "linux") { "shell" } else { "dark" }.into(), tree: true, icons: true, passkeys: true, updates: true,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Account {
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub email: String,
    pub kdf: Kdf,
    /// User key, wrapped by the stretched master key.
    pub wrapped_user_key: String,
    /// Refresh token, encrypted with the user key.
    pub refresh_token: String,
}

impl Account {
    pub fn id(&self) -> String {
        account_id(&self.server, &self.email)
    }
}

/// Names an account's folder. The same address on two servers is two accounts,
/// and two ways to write one server are the same account.
pub fn account_id(server: &str, email: &str) -> String {
    let server = Urls::from_server(server).map_or_else(|_| server.trim().to_owned(), |u| u.api);
    fingerprint(&format!("{server}\n{}", email.trim()).to_lowercase())[..32].to_owned()
}

#[derive(Clone)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn open() -> Self {
        let dir = std::env::var_os("CRYPTARCH_DATA")
            .map(PathBuf::from)
            .or_else(|| {
                let base = dirs::data_local_dir()?;
                let (dir, old) = (base.join("Cryptarch"), base.join("Flintkey"));
                // The app used to be called Flintkey; keep that sign-in and its settings.
                if !dir.exists() && old.is_dir() {
                    let _ = fs::rename(&old, &dir);
                }
                Some(dir)
            })
            .unwrap_or_else(|| PathBuf::from("cryptarch-data"));
        Self::at(dir)
    }

    pub fn at(dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&dir);
        #[cfg(unix)]
        let _ = fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700));
        Store { dir }
    }

    pub fn dir(&self) -> &std::path::Path {
        &self.dir
    }

    pub fn settings(&self) -> Settings {
        let mut s: Settings = self.read("settings.json").unwrap_or_default();
        if s.device_id.is_empty() {
            s.device_id = uuid::Uuid::new_v4().to_string();
            let _ = self.save_settings(&s);
        }
        s
    }
    pub fn save_settings(&self, s: &Settings) -> io::Result<()> {
        self.write("settings.json", s)
    }

    /// Where one account keeps its files.
    pub fn home(&self, id: &str) -> PathBuf {
        self.dir.join("accounts").join(id)
    }
    /// Every account signed in on this computer.
    pub fn accounts(&self) -> Vec<Account> {
        let mut all: Vec<Account> = fs::read_dir(self.dir.join("accounts")).into_iter().flatten().flatten()
            .filter_map(|d| self.account(d.file_name().to_str()?)).collect();
        all.sort_by(|a, b| (&a.email, &a.server).cmp(&(&b.email, &b.server)));
        all
    }
    pub fn account(&self, id: &str) -> Option<Account> {
        self.read(&format!("accounts/{id}/account.json")).filter(|a: &Account| a.id() == id)
    }
    pub fn save_account(&self, a: &Account) -> io::Result<()> {
        let id = a.id();
        fs::create_dir_all(self.home(&id))?;
        self.write(&format!("accounts/{id}/account.json"), a)
    }
    pub fn vault(&self, id: &str) -> Option<Value> {
        self.read(&format!("accounts/{id}/vault.json"))
    }
    pub fn save_vault(&self, id: &str, v: &Value) -> io::Result<()> {
        self.write(&format!("accounts/{id}/vault.json"), v)
    }
    /// Generated passwords, encrypted.
    pub fn made(&self, id: &str) -> Option<String> {
        self.read(&format!("accounts/{id}/generated.json"))
    }
    pub fn save_made(&self, id: &str, v: &str) -> io::Result<()> {
        self.write(&format!("accounts/{id}/generated.json"), &v)
    }
    pub fn forget_made(&self, id: &str) {
        let _ = fs::remove_file(self.home(id).join("generated.json"));
    }
    pub fn forget_account(&self, id: &str) {
        let _ = fs::remove_dir_all(self.home(id));
    }

    /// Versions up to 0.9.0 kept a single account directly in the data folder.
    /// Its old file goes last, so an interrupted move is finished next time.
    pub fn migrate(&self, s: &Settings) {
        let Some(mut a) = self.read::<Account>("account.json") else { return };
        (a.server, a.email) = (s.server.clone(), s.email.clone());
        let home = self.home(&a.id());
        if fs::create_dir_all(&home).is_err() {
            return;
        }
        for f in ["vault.json", "icons"] {
            let _ = fs::rename(self.dir.join(f), home.join(f));
        }
        if self.save_account(&a).is_ok() {
            let _ = fs::remove_file(self.dir.join("account.json"));
        }
    }

    fn read<T: for<'a> Deserialize<'a>>(&self, name: &str) -> Option<T> {
        serde_json::from_slice(&fs::read(self.dir.join(name)).ok()?).ok()
    }

    /// Write to a temporary file and rename, so a crash never leaves half a file.
    fn write<T: Serialize>(&self, name: &str, v: &T) -> io::Result<()> {
        let tmp = self.dir.join(format!("{name}.tmp"));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut f = opts.open(&tmp)?;
        f.write_all(&serde_json::to_vec(v)?)?;
        f.sync_all()?;
        drop(f);
        fs::rename(tmp, self.dir.join(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_account_is_an_address_on_a_server() {
        let id = account_id("", "sam@example.com");
        assert_eq!(id, account_id("https://vault.bitwarden.com/", " Sam@Example.com"));
        assert_ne!(id, account_id("vault.bitwarden.eu", "sam@example.com"));
        assert_ne!(id, account_id("", "dana@example.com"));
        assert_eq!(account_id("pw.example.com", "a@b.c"), account_id("https://PW.example.com/", "a@b.c"));
    }
}
