//! Updates from the releases on GitHub.
//!
//! Each release has `update.json`, which names its version and the hash of every
//! download, and `update.json.sig`, made by `ssh-keygen` with a key whose public
//! half is built in here. Nothing is installed unless both check out, and only a
//! higher version than this one is ever taken.

use serde::Deserialize;
use sha2::{Digest, Sha256};
use ssh_key::{PublicKey, SshSig};
use std::{
    collections::HashMap,
    io,
    path::{Path, PathBuf},
    sync::mpsc as std_mpsc,
    time::Duration,
};
use tokio::{sync::mpsc, time::Instant};

const RELEASES: &str = "https://github.com/gwimbly03/Cryptarch/releases";
/// Empty until `python tools/update.py key` has made one; updates are off then.
const KEY: &str = include_str!("../assets/update.pub");
const PURPOSE: &str = "cryptarch-update";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const FILE: &str = if cfg!(windows) { "Cryptarch.exe" } else { "cryptarch-linux-x86_64.tar.gz" };
const SETUP: &str = "Cryptarch-Setup.exe";
#[cfg(windows)]
mod windows;
const BIGGEST: u64 = 200 << 20;
const EVERY: Duration = Duration::from_secs(6 * 3600);

#[derive(Clone, PartialEq, Debug)]
pub enum State {
    Idle,
    Checking,
    /// This is the latest version.
    Current,
    Found(String),
    Fetching(String),
    Installing,
    /// In place; the next start runs it.
    Done(String),
    Failed(String),
}

pub enum Ask {
    Check,
    Install,
    /// Whether to look without being asked.
    Automatic(bool),
}

pub struct Updater {
    tx: mpsc::UnboundedSender<Ask>,
    pub rx: std_mpsc::Receiver<State>,
    pub state: State,
    /// Where the program is. Asked for early: Linux gives another answer once it is replaced.
    pub exe: PathBuf,
    pub uses_installer: bool,
    pub can_install: bool,
}

impl Updater {
    /// Managed builds can still check signed releases on request.
    pub fn start(data: &Path, automatic: bool, notify: impl Fn() + Send + 'static) -> Option<Updater> {
        let exe = std::env::current_exe().ok()?;
        let can_install = replaceable(&exe);
        let automatic = automatic && can_install;
        if KEY.trim().is_empty() {
            return None;
        }
        #[cfg(windows)]
        let uses_installer = windows::installed(&exe);
        #[cfg(not(windows))]
        let uses_installer = false;
        let (tx, asks) = mpsc::unbounded_channel();
        let (out, rx) = std_mpsc::channel();
        let (work, at) = (data.join("update"), exe.clone());
        std::thread::Builder::new().name("updates".into()).spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return };
            rt.block_on(run(at, work, uses_installer, automatic, asks, move |s| {
                let _ = out.send(s);
                notify();
            }));
        }).ok()?;
        Some(Updater { tx, rx, state: State::Idle, exe, uses_installer, can_install })
    }

    pub fn ask(&self, a: Ask) {
        if self.can_install || matches!(a, Ask::Check) {
            let _ = self.tx.send(a);
        }
    }
}

/// Only release builds, and on Linux only where `install.sh` puts the program.
fn replaceable(exe: &Path) -> bool {
    if cfg!(debug_assertions) || !cfg!(target_arch = "x86_64") {
        return false;
    }
    cfg!(windows) || cfg!(target_os = "linux") && dirs::home_dir().is_some_and(|h| exe == h.join(".local/bin/cryptarch"))
}

async fn run(exe: PathBuf, work: PathBuf, uses_installer: bool, mut automatic: bool, mut asks: mpsc::UnboundedReceiver<Ask>, tell: impl Fn(State)) {
    // A plain client: GitHub learns nothing about the vault or its server.
    let Ok(http) = reqwest::Client::builder().user_agent(concat!("Cryptarch/", env!("CARGO_PKG_VERSION"))).https_only(true)
        .connect_timeout(Duration::from_secs(15)).read_timeout(Duration::from_secs(60)).build() else { return };
    let mut next = Instant::now() + Duration::from_secs(10);
    loop {
        let ask = tokio::select! {
            a = asks.recv() => match a { Some(a) => Some(a), None => return },
            _ = tokio::time::sleep_until(next), if automatic => None,
        };
        match ask {
            Some(Ask::Automatic(on)) => {
                if on && !automatic {
                    next = Instant::now();
                }
                automatic = on;
            }
            Some(Ask::Check) => {
                next = Instant::now() + EVERY;
                tell(State::Checking);
                tell(match check(&http, RELEASES, KEY, VERSION).await {
                    Ok(Some(r)) => State::Found(r.version),
                    Ok(None) => State::Current,
                    Err(e) => State::Failed(e),
                });
            }
            Some(Ask::Install) => {
                // Asked again, as an even newer one may be out by now.
                let r = match check(&http, RELEASES, KEY, VERSION).await {
                    Ok(Some(r)) => r,
                    Ok(None) => {
                        tell(State::Current);
                        continue;
                    }
                    Err(e) => {
                        tell(State::Failed(e));
                        continue;
                    }
                };
                tell(State::Fetching(r.version.clone()));
                let done = match download(&http, RELEASES, &r, asset(uses_installer)).await {
                    #[cfg(windows)]
                    Ok(b) if uses_installer => {
                        tell(State::Installing);
                        windows::install(&exe, &work, &r, &b)
                    }
                    Ok(b) => place(&exe, &work, &b).map_err(|e| format!("Couldn't replace Cryptarch: {e}. Download it from GitHub instead.")),
                    Err(e) => Err(e),
                };
                match done {
                    Ok(()) => {
                        automatic = false;
                        tell(State::Done(r.version));
                    }
                    Err(e) => {
                        tell(State::Failed(e));
                        // Leaves the button there to try again.
                        tell(State::Found(r.version));
                    }
                }
            }
            // Unasked, so only good news is worth telling.
            None => {
                next = Instant::now() + EVERY;
                match check(&http, RELEASES, KEY, VERSION).await {
                    Ok(Some(r)) => tell(State::Found(r.version)),
                    Ok(None) => {}
                    Err(_) => next = Instant::now() + Duration::from_secs(1800),
                }
            }
        }
    }
}

fn asset(installed: bool) -> &'static str {
    if installed { SETUP } else { FILE }
}

#[derive(Deserialize, Debug)]
struct Release {
    version: String,
    files: HashMap<String, Entry>,
}

#[derive(Deserialize, Debug)]
struct Entry {
    size: u64,
    sha256: String,
}

fn parts(v: &str) -> Option<[u32; 3]> {
    let mut n = v.split('.').map(|p| p.bytes().all(|b| b.is_ascii_digit()).then(|| p.parse().ok()).flatten());
    let all = [n.next()??, n.next()??, n.next()??];
    n.next().is_none().then_some(all)
}

/// The release's contents, if the key signed exactly this text.
fn trusted(key: &str, text: &[u8], sig: &[u8]) -> Option<Release> {
    let key = PublicKey::from_openssh(key.trim()).ok()?;
    key.verify(PURPOSE, text, &SshSig::from_pem(sig).ok()?).ok()?;
    serde_json::from_slice(text).ok()
}

/// The latest release, if it is newer than `now`.
async fn check(http: &reqwest::Client, base: &str, key: &str, now: &str) -> Result<Option<Release>, String> {
    let text = get(http, &format!("{base}/latest/download/update.json"), 1 << 16).await?;
    let sig = get(http, &format!("{base}/latest/download/update.json.sig"), 1 << 16).await?;
    let r = trusted(key, &text, &sig).ok_or("The update isn't signed by Cryptarch's maker, so it was ignored.")?;
    let (new, now) = (parts(&r.version).ok_or("The update's version makes no sense.")?, parts(now).unwrap_or_default());
    Ok((new > now).then_some(r))
}

async fn download(http: &reqwest::Client, base: &str, r: &Release, name: &str) -> Result<Vec<u8>, String> {
    let want = r.files.get(name).ok_or("This update has no download for this computer.")?;
    let b = get(http, &format!("{base}/download/v{}/{name}", r.version), want.size.min(BIGGEST)).await?;
    verify_file(want, &b)?;
    Ok(b)
}

fn verify_file(want: &Entry, b: &[u8]) -> Result<(), String> {
    let hash: String = Sha256::digest(b).iter().map(|b| format!("{b:02x}")).collect();
    if b.len() as u64 != want.size || hash != want.sha256 {
        return Err("The download was damaged. Try again later.".into());
    }
    Ok(())
}

async fn get(http: &reqwest::Client, url: &str, most: u64) -> Result<Vec<u8>, String> {
    let lost = |_| "Couldn't get the update from GitHub. Try again later.".to_string();
    let mut r = http.get(url).send().await.and_then(|r| r.error_for_status()).map_err(lost)?;
    let mut b = vec![];
    while let Some(c) = r.chunk().await.map_err(lost)? {
        if (b.len() + c.len()) as u64 > most {
            return Err("The download is bigger than it should be.".into());
        }
        b.extend_from_slice(&c);
    }
    Ok(b)
}

/// On Windows the download is the program.
#[cfg(windows)]
fn place(exe: &Path, _: &Path, new: &[u8]) -> io::Result<()> {
    swap(exe, new)
}

/// On Linux it is the package, which knows how to install itself.
#[cfg(not(windows))]
fn place(_: &Path, work: &Path, new: &[u8]) -> io::Result<()> {
    use std::process::{Command, Stdio};
    let _ = std::fs::remove_dir_all(work);
    std::fs::create_dir_all(work)?;
    let file = work.join("cryptarch.tar.gz");
    let quiet = |c: &mut Command| match c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status() {
        Ok(s) if s.success() => Ok(()),
        Ok(_) => Err(io::Error::other("the package couldn't be installed")),
        Err(e) => Err(e),
    };
    let done = std::fs::write(&file, new)
        .and_then(|_| quiet(Command::new("tar").arg("-xzf").arg(&file).arg("-C").arg(work)))
        .and_then(|_| quiet(Command::new("sh").arg(work.join("cryptarch/install.sh"))));
    let _ = std::fs::remove_dir_all(work);
    done
}

fn beside(exe: &Path, end: &str) -> PathBuf {
    let mut name = exe.file_name().unwrap_or_default().to_owned();
    name.push(end);
    exe.with_file_name(name)
}

/// Windows doesn't let a running program be overwritten, but does let it be renamed.
#[cfg(any(windows, test))]
fn swap(exe: &Path, new: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let (fresh, old) = (beside(exe, ".new"), beside(exe, &format!(".old-{}", uuid::Uuid::new_v4().simple())));
    let write = || {
        let mut f = std::fs::File::create(&fresh)?;
        f.write_all(new)?;
        f.sync_all()
    };
    if let Err(e) = write().and_then(|_| std::fs::rename(exe, &old)) {
        let _ = std::fs::remove_file(&fresh);
        return Err(e);
    }
    std::fs::rename(&fresh, exe).inspect_err(|_| {
        let _ = std::fs::rename(&old, exe);
        let _ = std::fs::remove_file(&fresh);
    })
}

/// Remove what earlier updates left. A browser may still be running an old one; that goes next time.
pub fn tidy() {
    if let (true, Ok(exe)) = (cfg!(windows), std::env::current_exe()) {
        tidy_beside(&exe);
    }
}

fn tidy_beside(exe: &Path) {
    let start = beside(exe, ".old-").file_name().unwrap_or_default().to_string_lossy().into_owned();
    for f in exe.parent().and_then(|d| std::fs::read_dir(d).ok()).into_iter().flatten().flatten() {
        if f.file_name().to_string_lossy().strip_prefix(&start).is_some_and(|x| x.len() == 32) {
            let _ = std::fs::remove_file(f.path());
        }
    }
}

/// Start the new version. It waits for this one to be gone.
pub fn restart(exe: &Path) {
    use std::process::{Command, Stdio};
    let _ = Command::new(exe).arg("--updated").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn managed_builds_only_allow_manual_checks() {
        let (tx, mut requests) = mpsc::unbounded_channel();
        let updater = Updater {
            tx, rx: std_mpsc::channel().1, state: State::Idle,
            exe: PathBuf::new(), uses_installer: false, can_install: false,
        };
        updater.ask(Ask::Automatic(true));
        updater.ask(Ask::Install);
        updater.ask(Ask::Check);
        assert!(matches!(requests.try_recv(), Ok(Ask::Check)));
        assert!(requests.try_recv().is_err());
    }

    fn key() -> PrivateKey {
        PrivateKey::random(&mut rand::thread_rng(), Algorithm::Ed25519).unwrap()
    }
    fn public(k: &PrivateKey) -> String {
        k.public_key().to_openssh().unwrap()
    }
    fn sign(k: &PrivateKey, purpose: &str, text: &str) -> String {
        k.sign(purpose, HashAlg::Sha512, text.as_bytes()).unwrap().to_pem(LineEnding::LF).unwrap()
    }
    fn manifest(version: &str, body: &[u8]) -> String {
        let hash: String = Sha256::digest(body).iter().map(|b| format!("{b:02x}")).collect();
        serde_json::json!({ "version": version, "files": { "app": { "size": body.len(), "sha256": hash } } }).to_string()
    }

    /// Answers with the page for each path, or 404.
    async fn site(pages: Vec<(&'static str, Vec<u8>)>) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut b = vec![0; 4096];
                let n = s.read(&mut b).await.unwrap_or(0);
                let path = String::from_utf8_lossy(&b[..n]).split(' ').nth(1).unwrap_or("").to_owned();
                let (code, body) = pages.iter().find(|p| p.0 == path).map_or(("404 Not Found", &[][..]), |p| ("200 OK", &p.1[..]));
                let _ = s.write_all(format!("HTTP/1.1 {code}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).await;
                let _ = s.write_all(body).await;
            }
        });
        at
    }

    #[test]
    fn only_trusts_the_right_key_purpose_and_text() {
        let (k, text) = (key(), manifest("9.0.0", b"x"));
        let sig = sign(&k, PURPOSE, &text);
        assert_eq!(trusted(&public(&k), text.as_bytes(), sig.as_bytes()).unwrap().version, "9.0.0");
        assert!(trusted(&public(&key()), text.as_bytes(), sig.as_bytes()).is_none());
        assert!(trusted(&public(&k), text.replace('9', "8").as_bytes(), sig.as_bytes()).is_none());
        assert!(trusted(&public(&k), text.as_bytes(), sign(&k, "file", &text).as_bytes()).is_none());
        assert!(trusted(&public(&k), text.as_bytes(), b"").is_none());
        assert!(trusted("", text.as_bytes(), sig.as_bytes()).is_none());
    }

    #[tokio::test]
    async fn installed_updates_require_the_signed_setup_asset() {
        assert_eq!(asset(false), FILE);
        assert_eq!(asset(true), "Cryptarch-Setup.exe");
        let k = key();
        let text = manifest("2.0.0", b"setup").replace("\"app\"", "\"Cryptarch-Setup.exe\"");
        let http = reqwest::Client::new();
        for bytes in [b"setup", b"wrong"] {
            let at = site(vec![
                ("/latest/download/update.json", text.as_bytes().to_vec()),
                ("/latest/download/update.json.sig", sign(&k, PURPOSE, &text).into_bytes()),
                ("/download/v2.0.0/Cryptarch-Setup.exe", bytes.to_vec()),
            ]).await;
            let release = check(&http, &at, &public(&k), "1.0.0").await.unwrap().unwrap();
            assert_eq!(download(&http, &at, &release, asset(true)).await.is_ok(), bytes == b"setup");
        }
    }

    #[test]
    fn versions_compare_as_numbers() {
        assert!(parts("0.10.0") > parts("0.9.9"));
        for bad in ["", "1.2", "1.2.3.4", "1.2.x", "1.2.+3", "1.2.3/../x", "1..3"] {
            assert_eq!(parts(bad), None, "{bad}");
        }
        assert!(parts(VERSION).is_some());
    }

    #[tokio::test]
    async fn finds_checks_and_refuses() {
        let (k, app, http) = (key(), b"the new program".to_vec(), reqwest::Client::new());
        let text = manifest("0.2.0", &app);
        let sig = sign(&k, PURPOSE, &text);
        let pages = |app: &[u8]| vec![("/latest/download/update.json", text.clone().into_bytes()),
            ("/latest/download/update.json.sig", sig.clone().into_bytes()), ("/download/v0.2.0/app", app.to_vec())];
        let at = site(pages(&app)).await;
        let r = check(&http, &at, &public(&k), "0.1.9").await.unwrap().unwrap();
        assert_eq!(download(&http, &at, &r, "app").await.unwrap(), app);
        assert!(download(&http, &at, &r, "other").await.is_err());
        // Never the same version again, and never an older one.
        assert!(check(&http, &at, &public(&k), "0.2.0").await.unwrap().is_none());
        assert!(check(&http, &at, &public(&k), "0.10.0").await.unwrap().is_none());
        assert!(check(&http, &at, &public(&key()), "0.1.9").await.is_err());
        // Swapped for something else of the same size, or a longer one.
        for bad in [&b"the bad program"[..], b"the new program and more"] {
            assert!(download(&http, &site(pages(bad)).await, &r, "app").await.is_err());
        }
        assert!(check(&http, &site(vec![]).await, &public(&k), "0.1.9").await.is_err());
    }

    #[test]
    fn replaces_the_program_and_tidies_up() {
        let d = std::env::temp_dir().join(format!("cryptarch-update-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        let exe = d.join("Cryptarch (1).exe");
        std::fs::write(&exe, "old").unwrap();
        std::fs::write(d.join("Cryptarch (1).exe.old-notes"), "mine").unwrap();
        swap(&exe, b"new").unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"new");
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 3);
        tidy_beside(&exe);
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 2);
        assert!(swap(&d.join("missing.exe"), b"new").is_err());
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 2);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// What the release job does, with the real tools.
    #[cfg(unix)]
    #[test]
    fn accepts_what_the_release_script_signs() {
        use std::process::Command;
        let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tools/update.py");
        // Nix builds without the tools folder.
        if !Path::new(script).exists() {
            return;
        }
        let d = std::env::temp_dir().join(format!("cryptarch-sign-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(d.join("dist")).unwrap();
        std::fs::write(d.join("dist/app"), "program").unwrap();
        let ok = |c: &mut Command| assert!(c.status().unwrap().success());
        ok(Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-C", "test", "-f"]).arg(d.join("key")));
        let key = std::fs::read_to_string(d.join("key")).unwrap();
        ok(Command::new("python3").arg(script).arg("sign").arg(d.join("dist")).arg(d.join("key.pub")).env("UPDATE_KEY", key.replace('\n', "\r\n")));
        let read = |n: &str| std::fs::read(d.join(n)).unwrap();
        let r = trusted(&String::from_utf8(read("key.pub")).unwrap(), &read("dist/update.json"), &read("dist/update.json.sig")).unwrap();
        assert_eq!((r.version.as_str(), r.files["app"].size), (VERSION, 7));
        // The wrong key is noticed before anything is published.
        ok(Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(d.join("other")));
        let wrong = Command::new("python3").arg(script).arg("sign").arg(d.join("dist")).arg(d.join("other.pub")).env("UPDATE_KEY", key).output().unwrap();
        assert!(!wrong.status.success());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
