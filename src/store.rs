//! On-disk state. Vault data is kept exactly as the server sent it (encrypted);
//! the refresh token is encrypted with the user key. No plaintext secrets touch disk.

use crate::{crypto::Kdf, util::Recipe};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{fs, io, io::Write, path::PathBuf};

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub server: String,
    pub email: String,
    pub device_id: String,
    /// Minutes without input before locking; 0 never locks.
    pub lock_minutes: u64,
    /// Seconds before a copied secret is cleared; 0 never clears.
    pub clear_seconds: u64,
    /// Fingerprints of the browsers allowed to ask for logins.
    pub browsers: Vec<String>,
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
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            server: String::new(), email: String::new(), device_id: String::new(),
            lock_minutes: 15, clear_seconds: 30, browsers: vec![], keep_running: true,
            shortcut: "ctrl+alt+Space".into(), ssh_agent: false, ssh_ask: true, recipe: Recipe::default(), 
            theme: if cfg!(target_os = "linux") { "shell" } else { "dark" }.into(), tree: true, icons: true, passkeys: true,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Account {
    pub kdf: Kdf,
    /// User key, wrapped by the stretched master key.
    pub wrapped_user_key: String,
    /// Refresh token, encrypted with the user key.
    pub refresh_token: String,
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
    pub fn account(&self) -> Option<Account> {
        self.read("account.json")
    }
    pub fn save_account(&self, a: &Account) -> io::Result<()> {
        self.write("account.json", a)
    }
    pub fn vault(&self) -> Option<Value> {
        self.read("vault.json")
    }
    pub fn save_vault(&self, v: &Value) -> io::Result<()> {
        self.write("vault.json", v)
    }
    pub fn forget_account(&self) {
        for f in ["account.json", "vault.json"] {
            let _ = fs::remove_file(self.dir.join(f));
        }
        let _ = fs::remove_dir_all(self.dir.join("icons"));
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
