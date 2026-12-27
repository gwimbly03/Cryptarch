//! Everything that isn't drawing. Runs on its own threads and talks to the
//! interface through channels, so the window never waits on network or crypto.

use crate::{
    agent, attach, backup,
    api::{Api, ApiError, Factor, Urls},
    bridge,
    crypto::{self, CryptoError, Kdf, MasterKey, SymKey},
    icons::Icons,
    health::{self, Health, Print},
    made::{self, Made},
    model::{self, Draft, Folder, Item, Keys, Kind},
    push::{self, Push},
    send::{self, Change, NewShare, Share},
    shared::{self, Org},
    store::{account_id, Account, Settings, Store},
    util::{unix_now, Recipe, Totp},
};
use rayon::prelude::*;
use reqwest::Method;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    sync::{atomic::{AtomicU64, Ordering}, mpsc as std_mpsc, Arc},
    time::{Duration, Instant},
};
use tokio::{sync::{mpsc, oneshot}, task::JoinHandle};
use zeroize::Zeroizing;

type Secret = Zeroizing<String>;

#[path = "remote.rs"]
mod remote;
#[path = "passkey_flow.rs"]
mod passkey_flow;
pub use passkey_flow::{Choice, Question};

pub enum Cmd {
    Login { server: String, email: String, password: Secret },
    Factor(Factor),
    SendEmailCode,
    Unlock(Secret),
    /// Check the master password before showing a protected item.
    Verify { item: String, password: Secret },
    Save(Draft),
    /// Make a folder in the user's own vault; `/` in the name nests it.
    AddFolder(String),
    /// Folders inside it move along with it.
    RenameFolder { id: String, name: String },
    DeleteFolder(String),
    /// Make a folder for an organization, for the user alone or for everyone who
    /// can use the folder `like`.
    AddShared { org: String, name: String, like: Option<String> },
    /// Put an item in exactly these folders of its organization.
    Place { item: String, folders: Vec<String> },
    /// Put items in one of the user's own folders, or none.
    Move { items: Vec<String>, folder: Option<String> },
    TrashMany(Vec<String>),
    AddFile { item: String, path: std::path::PathBuf },
    SaveFile { item: String, file: String, path: std::path::PathBuf },
    DeleteFile { item: String, file: String },
    /// Write an encrypted copy of the vault. Needs the master password too.
    Backup { path: std::path::PathBuf, master: Secret, password: Secret, shared: bool },
    Trash(String),
    Restore(String),
    Refresh,
    /// The window regained focus; a good moment to check for changes.
    Poke,
    Settings(Settings),
    /// Lock every account.
    Lock,
    /// Sign out of the account on screen.
    SignOut,
    /// Go to another account by its id. The one left stays unlocked.
    Switch(String),
    /// Go to the sign-in screen, keeping the accounts already here.
    AddAccount,
    /// Register with installed browsers so the extension can reach the app.
    SetUpBrowsers,
    ForgetBrowsers,
    /// The user's answer to `Evt::Pair`.
    Pair { print: String, allow: bool },
    Share(NewShare),
    /// Ask for `Evt::ShareNow`, to change a link.
    ShareNow(String),
    ChangeShare(Change),
    Unshare(String),
    /// A generated password was copied; keep it in the history.
    Made(Secret),
    ClearMade,
    /// Ask the leak service about every password.
    CheckLeaks,
    /// Look up a website's icon.
    Icon(String),
    /// The user's answer to `Evt::Passkey`: one of the choices, another device, or no.
    Passkey { ask: String, choice: Option<usize>, password: Option<Secret>, other: bool },
    /// The window closed without an answer.
    DropPasskeys,
    /// The user's answer to `Evt::SshAsk`.
    Ssh { ask: u64, allow: bool, remember: bool },
}

/// An account signed in on this computer.
#[derive(Clone, Debug, PartialEq)]
pub struct Who {
    pub id: String,
    pub email: String,
    pub server: String,
    pub unlocked: bool,
}

impl Who {
    /// The server without the parts nobody reads.
    pub fn server_name(&self) -> &str {
        server_name(&self.server)
    }
}
pub fn server_name(server: &str) -> &str {
    let s = server.trim().trim_end_matches('/');
    let s = s.split_once("://").map_or(s, |s| s.1);
    if s.is_empty() { "bitwarden.com" } else { s }
}

pub enum Evt {
    SignedOut(Option<String>),
    /// All accounts, and which one is on screen. None while signing in.
    Accounts { all: Vec<Who>, at: Option<String> },
    /// Another account takes over; drop everything shown from the last one.
    Switched,
    /// Ready to sign in to one more account.
    AddAccount,
    Locked,
    TwoFactor(Vec<u8>),
    NewDevice,
    /// The vault is open. Items follow in the same event.
    Vault { items: Vec<Item>, folders: Vec<Folder> },
    /// Organizations the user can make shared folders in. Comes before `Vault`.
    Orgs(Vec<Org>),
    /// Generated passwords used lately, newest first.
    Made(Vec<Made>),
    /// The item was put in other shared folders, or why not.
    Placed(Result<(), String>),
    /// `live` is true when another device made the change.
    Upsert { item: Box<Item>, live: bool },
    Remove(String),
    Saved(String),
    /// The new folder's id, or why it wasn't made.
    FolderAdded(Result<String, String>),
    /// A folder was renamed or deleted, or why not.
    FolderChanged(Result<String, String>),
    /// A file on this item was added, saved or deleted, or why not.
    File(String, Result<String, String>),
    BackedUp(Result<String, String>),
    Verified { item: String, ok: bool },
    Link(Link),
    /// A short message for the user: a result or a problem.
    Notice(String),
    /// A browser asks to connect; the user compares the code.
    Pair { code: String, print: String },
    /// A program wants to use an SSH key.
    SshAsk { ask: u64, name: String, print: String, protected: bool },
    /// A site wants to use or make a passkey.
    Passkey(Question),
    /// The master password typed for it was wrong.
    PasskeyWrong(String),
    /// It was answered, or the page gave up.
    PasskeyGone(String),
    /// Weak, reused and leaked passwords by item id.
    Health { found: HashMap<String, Health>, leaks_checked: bool },
    Shares(Vec<Share>),
    /// A link as it is now, ready to be changed.
    ShareNow(Box<Change>),
    ShareChanged(Result<(), String>),
    /// A website's icon as a PNG, or none.
    Icon { site: String, png: Option<Arc<Vec<u8>>> },
    /// A new link is ready, or why it isn't.
    Shared(Result<String, String>),
    /// The extension wants to share a file, which is picked in the app.
    ShareFile,
    /// Open quick search.
    Quick,
    /// Open the window on one item.
    ShowItem(String),
    /// The extension asked for a value; `secret` ones are cleared later.
    Copy { what: String, text: Secret, secret: bool },
    /// The extension changed the generator's settings.
    Recipe(Recipe),
    /// Bring the window to the front.
    Show,
    /// Good news that needs no action, such as a code being sent.
    Info(String),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Link {
    Connecting,
    Live,
    Offline,
}

pub struct Handle {
    pub tx: mpsc::UnboundedSender<Cmd>,
    pub rx: std_mpsc::Receiver<Evt>,
    /// Unix time of the last input, for auto-lock.
    pub activity: Arc<AtomicU64>,
    rt: Option<tokio::runtime::Runtime>,
}

impl Drop for Handle {
    fn drop(&mut self) {
        // Don't hold up closing the window for a request in flight.
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

impl Handle {
    pub fn send(&self, c: Cmd) {
        let _ = self.tx.send(c);
    }
}

struct Attempt {
    api: Arc<Api>,
    server: String,
    email: String,
    kdf: Kdf,
    stretched: SymKey,
    hash: Secret,
    email_token: Option<String>,
}

struct Session {
    api: Arc<Api>,
    account: Account,
    keys: Arc<Keys>,
    profile: Value,
    blob_writes: bool,
    folders: Vec<Value>,
    collections: Vec<Value>,
    tree: Vec<Folder>,
    sends: Vec<Value>,
    policies: Vec<Value>,
    health: HashMap<String, Health>,
    /// Goes up with every change, so the extension knows when to look again.
    version: u64,
    items: HashMap<String, Item>,
    /// Order in which each item was last changed, so a slow reply can't
    /// overwrite a newer one.
    touched: HashMap<String, u64>,
    push: JoinHandle<()>,
    live: bool,
    syncing: bool,
    sync_again: bool,
    metadata_changed: u64,
    revision: Option<Value>,
    last_poll: Instant,
    saved_refresh: Secret,
    dirty: bool,
    leaks: HashMap<Print, u64>,
    /// When the master password was last typed.
    proven: Instant,
    icons: Arc<Icons>,
    /// Icons looked up so far; the inner value is none for sites without one.
    pictures: HashMap<String, Option<Arc<Vec<u8>>>>,
    fetching: HashSet<String>,
    /// The last password made for the extension, so the app can copy it.
    generated: Secret,
    made: Vec<Made>,
    leaks_checked: bool,
    recheck: bool,
    health_day: u64,
    // Encrypted pre-edit versions, discarded when this vault locks.
    undo: HashMap<String, (Arc<Value>, String, bool, u64)>,
    /// SSH keys the user allowed until the vault locks.
    ssh_allowed: HashSet<String>,
    ssh_waiting: HashMap<u64, SshWaiting>,
}

struct SshWaiting {
    item: Item,
    data: Vec<u8>,
    flags: u32,
    reply: oneshot::Sender<Vec<u8>>,
    since: Instant,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.push.abort();
    }
}

enum Done {
    Prelogin(Result<Attempt, String>),
    Login(Box<Attempt>, Result<(String, Secret), ApiError>),
    Unlock(Result<SymKey, CryptoError>, Account, Option<oneshot::Sender<Value>>),
    Sync(u64, Result<Value, ApiError>),
    Revision(Result<Value, ApiError>),
    Fetched { id: String, seq: u64, result: Result<Value, ApiError> },
    Saved(Result<Value, ApiError>, &'static str),
    Trashed(String, Result<Value, ApiError>),
    Folder(Result<Value, ApiError>, Option<oneshot::Sender<Value>>),
    /// Folders as they are now, those gone, and what to tell the user.
    Folders { changed: Vec<Value>, gone: Option<String>, result: Result<String, String> },
    AddedShared(Result<Value, String>),
    /// Shared folders with their new names, the one deleted, and what to tell the user.
    SharedFolders { named: Vec<(String, String)>, gone: Option<String>, result: Result<String, String> },
    Placed(String, Result<Option<Value>, String>),
    /// These items got a new value for a field.
    Many { items: Vec<String>, field: &'static str, to: Value, result: Result<String, String> },
    File { item: String, now: Option<Value>, result: Result<String, String> },
    BackedUp(Result<String, String>),
    /// Saved for the browser, which is waiting for the outcome.
    Stored(oneshot::Sender<Value>, Option<Arc<Value>>, Result<Value, ApiError>),
    Shared(Result<Value, String>, Option<oneshot::Sender<Value>>),
    ShareChanged(Result<Value, String>, Option<oneshot::Sender<Value>>),
    Unshared(String, Result<Value, ApiError>),
    Health(HashMap<String, Health>),
    Leaks(Result<HashMap<Print, u64>, String>),
    EmailCode(Result<(), ApiError>),
    PasskeyProof(String, usize, bool),
    PasskeySaved(String, Value, Result<Value, ApiError>),
    Icon(String, Result<Option<Vec<u8>>, ()>),
    /// Only redraws the window.
    Wake,
}

/// `notify` runs after every event; its argument is true when the window should open.
pub fn start(store: Store, notify: impl Fn(bool) + Send + Sync + 'static) -> Handle {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2).thread_name("engine").enable_all().build().expect("runtime");
    let (tx, cmd) = mpsc::unbounded_channel();
    let (out, rx) = std_mpsc::channel();
    let activity = Arc::new(AtomicU64::new(unix_now()));
    let (done_tx, done_rx) = mpsc::unbounded_channel();
    let (push_tx, push_rx) = mpsc::unbounded_channel();
    let (ask_tx, ask_rx) = mpsc::unbounded_channel();
    rt.spawn(bridge::serve(store.dir().to_owned(), ask_tx));
    let settings = store.settings();
    store.migrate(&settings);
    let mut e = Engine {
        at: None, parked: HashMap::new(), settings, store, out, notify: Box::new(notify), activity: activity.clone(),
        attempt: None, session: None, epoch: 0, unlocking: 0, seq: 0, done_tx, push_tx, ssh_tx: None, ssh: None, passkeys: HashMap::new(), passkey_sites: HashSet::new(), unlocked_before: false,
    };
    let (ssh_tx, ssh_rx) = mpsc::unbounded_channel();
    e.ssh_tx = Some(ssh_tx);
    rt.spawn(e.run(cmd, done_rx, push_rx, ask_rx, ssh_rx));
    Handle { tx, rx, activity, rt: Some(rt) }
}

struct Engine {
    store: Store,
    settings: Settings,
    out: std_mpsc::Sender<Evt>,
    notify: Box<dyn Fn(bool) + Send + Sync>,
    activity: Arc<AtomicU64>,
    attempt: Option<Box<Attempt>>,
    /// The account on screen, locked or not. None while signing in.
    at: Option<String>,
    session: Option<Session>,
    /// Unlocked accounts that aren't on screen, by id. Their live updates are
    /// paused; they catch up when they come back.
    parked: HashMap<String, Session>,
    /// Bumped on switch, lock and sign-out; replies from an earlier epoch are dropped.
    epoch: u64,
    /// The epoch a master password is being checked in, so one is at a time.
    unlocking: u64,
    seq: u64,
    done_tx: mpsc::UnboundedSender<(u64, Done)>,
    push_tx: mpsc::UnboundedSender<(u64, Push)>,
    ssh_tx: Option<mpsc::UnboundedSender<agent::Ask>>,
    ssh: Option<JoinHandle<()>>,
    /// Passkey requests by their name.
    passkeys: HashMap<String, passkey_flow::Pending>,
    passkey_sites: HashSet<[u8; 32]>,
    unlocked_before: bool,
}

impl Engine {
    fn emit(&self, e: Evt) {
        let open = matches!(e, Evt::Show | Evt::ShareFile | Evt::ShowItem(_) | Evt::Quick | Evt::Pair { .. } | Evt::SshAsk { .. } | Evt::Passkey(_));
        let _ = self.out.send(e);
        (self.notify)(open);
    }

    fn spawn(&self, f: impl std::future::Future<Output = Done> + Send + 'static) {
        let (tx, epoch) = (self.done_tx.clone(), self.epoch);
        tokio::spawn(async move {
            let _ = tx.send((epoch, f.await));
        });
    }

    async fn run(
        mut self,
        mut cmd: mpsc::UnboundedReceiver<Cmd>,
        mut done: mpsc::UnboundedReceiver<(u64, Done)>,
        mut push: mpsc::UnboundedReceiver<(u64, Push)>,
        mut ask: mpsc::UnboundedReceiver<bridge::Ask>,
        mut ssh: mpsc::UnboundedReceiver<agent::Ask>,
    ) {
        self.switch_agent(self.settings.ssh_agent);
        let last = account_id(&self.settings.server, &self.settings.email);
        let first = self.store.account(&last).or_else(|| self.store.accounts().into_iter().next());
        match first {
            Some(a) => self.show(a),
            None => {
                self.emit_accounts();
                self.emit(Evt::SignedOut(None));
            }
        }
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                c = cmd.recv() => match c { Some(c) => self.on_cmd(c), None => return },
                Some((epoch, d)) = done.recv() => if epoch == self.epoch { self.on_done(d) },
                Some((epoch, p)) = push.recv() => if epoch == self.epoch { self.on_push(p) },
                Some(a) = ask.recv() => self.on_browser(a),
                Some(a) = ssh.recv() => self.on_ssh(a),
                _ = tick.tick() => self.on_tick(),
            }
        }
    }

    fn on_cmd(&mut self, c: Cmd) {
        match c {
            Cmd::Login { server, email, password } => {
                self.leave();
                self.spawn(async move { Done::Prelogin(prepare(server, email, password).await) });
            }
            Cmd::Factor(f) => {
                if let Some(a) = self.attempt.take() {
                    self.try_login(a, Some(f));
                }
            }
            Cmd::SendEmailCode => {
                if let Some(a) = &self.attempt {
                    let (api, email, hash) = (a.api.clone(), a.email.clone(), a.hash.clone());
                    let (dev, tok) = (self.settings.device_id.clone(), a.email_token.clone());
                    self.spawn(async move {
                        Done::EmailCode(api.send_email_code(&email, &hash, &dev, tok.as_deref()).await)
                    });
                }
            }
            Cmd::Unlock(pw) => self.unlock(pw, None),
            Cmd::Verify { item, password } => {
                let Some(s) = &self.session else { return };
                let account = s.account.clone();
                let (out, epoch, tx) = (self.out.clone(), self.epoch, self.done_tx.clone());
                tokio::spawn(async move {
                    let ok = blocking(move || open_user_key(&password, &account)).await.is_ok();
                    let _ = out.send(Evt::Verified { item, ok });
                    let _ = tx.send((epoch, Done::Wake));
                });
            }
            Cmd::Save(draft) => self.save(draft),
            Cmd::AddFolder(name) => self.add_folder(name, None),
            Cmd::Made(p) => self.note_made(&p, ""),
            Cmd::ClearMade => self.clear_made(),
            Cmd::AddShared { org, name, like } => self.add_shared(org, name, like),
            Cmd::Place { item, folders } => self.place(item, folders),
            Cmd::RenameFolder { id, name } => self.rename_folder(id, name),
            Cmd::DeleteFolder(id) => self.delete_folder(id),
            Cmd::Move { items, folder } => {
                let to = json!(folder);
                self.many(items, "/ciphers/move", json!({ "folderId": folder }), "folderId", to, "moved");
            }
            Cmd::TrashMany(items) => {
                let items = items.into_iter().filter(|i| self.session.as_ref().and_then(|s| s.items.get(i)).is_some_and(|i| i.can_edit)).collect();
                self.many(items, "/ciphers/delete", json!({}), "deletedDate", json!("now"), "moved to trash");
            }
            Cmd::AddFile { item, path } => self.file(item, move |api, i| async move {
                let name = path.file_name().map_or(String::new(), |n| n.to_string_lossy().into_owned());
                attach::add(api, i, path).await.map(|v| (Some(v), format!("{name} added")))
            }),
            Cmd::SaveFile { item, file, path } => self.file(item, move |api, i| async move { attach::save(api, i, file, path).await.map(|_| (None, "File saved".into())) }),
            Cmd::DeleteFile { item, file } => self.file(item, move |api, i| async move { attach::remove(api, i, file).await.map(|v| (Some(v), "File deleted".into())) }),
            Cmd::Backup { path, master, password, shared } => self.backup(path, master, password, shared),
            Cmd::Trash(id) => self.trash(id),
            Cmd::Restore(id) => self.restore(id),
            Cmd::Refresh => self.sync(),
            Cmd::Poke => {
                if self.session.as_ref().is_some_and(|s| s.last_poll.elapsed() > Duration::from_secs(3)) {
                    self.poll();
                }
            }
            Cmd::Settings(s) => {
                if s.ssh_agent != self.settings.ssh_agent {
                    self.switch_agent(s.ssh_agent);
                }
                // The account and paired browsers belong to the engine; the rest is the user's.
                let old = std::mem::replace(&mut self.settings, s);
                self.settings.server = old.server;
                self.settings.email = old.email;
                self.settings.device_id = old.device_id;
                self.settings.browsers = old.browsers;
                let _ = self.store.save_settings(&self.settings);
            }
            Cmd::SetUpBrowsers => self.emit(match bridge::register(self.store.dir()) {
                Ok(()) => Evt::Info("Ready. Now add the extension to your browser.".into()),
                Err(e) => Evt::Notice(e),
            }),
            Cmd::ForgetBrowsers => {
                self.settings.browsers.clear();
                let _ = self.store.save_settings(&self.settings);
                self.emit(Evt::Info("All browsers disconnected".into()));
            }
            Cmd::Pair { print, allow } => {
                if allow && self.session.is_some() && !self.settings.browsers.contains(&print) {
                    self.settings.browsers.push(print);
                    let _ = self.store.save_settings(&self.settings);
                    self.emit(Evt::Info("Browser connected".into()));
                }
            }
            Cmd::Share(new) => self.share(new, None),
            Cmd::ShareNow(id) => match self.share_now(&id) {
                Some(c) => self.emit(Evt::ShareNow(Box::new(c))),
                None => self.emit(Evt::Notice("This link can't be changed here.".into())),
            },
            Cmd::ChangeShare(new) => self.change_share(new, None),
            Cmd::Unshare(id) => self.unshare(id),
            Cmd::CheckLeaks => self.check_leaks(),
            Cmd::Icon(site) => self.icon(site),
            Cmd::Ssh { ask, allow, remember } => {
                let Some(s) = &mut self.session else { return };
                let Some(w) = s.ssh_waiting.remove(&ask).filter(|_| allow) else { return };
                if remember && !w.item.reprompt {
                    s.ssh_allowed.insert(w.item.id.clone());
                }
                sign(w.item, w.data, w.flags, w.reply);
            }
            Cmd::Passkey { ask, choice, password, other } => self.on_passkey(ask, choice, password, other),
            Cmd::DropPasskeys => self.drop_passkeys(),
            Cmd::Lock => self.lock(),
            Cmd::SignOut => {
                self.sign_out(None);
                // On to another account, if there is one, sooner an unlocked one.
                let mut rest = self.store.accounts();
                rest.sort_by_key(|a| !self.parked.contains_key(&a.id()));
                if let Some(a) = rest.into_iter().next() {
                    self.show(a);
                }
            }
            Cmd::Switch(id) => {
                if self.at.as_ref() != Some(&id) {
                    if let Some(a) = self.store.account(&id) {
                        self.leave();
                        self.show(a);
                    }
                }
            }
            Cmd::AddAccount => {
                self.leave();
                self.emit_accounts();
                self.emit(Evt::AddAccount);
            }
        }
    }

    fn unlock(&mut self, pw: Secret, reply: Option<oneshot::Sender<Value>>) {
        let Some(account) = self.account() else { return self.sign_out(None) };
        self.epoch += 1;
        self.unlocking = self.epoch;
        self.spawn(async move {
            let a = account.clone();
            let r = blocking(move || open_user_key(&pw, &a)).await;
            Done::Unlock(r, account, reply)
        });
    }

    fn icon(&mut self, site: String) {
        let Some(s) = self.session.as_mut().filter(|_| self.settings.icons) else { return };
        if let Some(png) = s.pictures.get(&site).cloned() {
            return self.emit(Evt::Icon { site, png });
        }
        if s.fetching.insert(site.clone()) {
            let icons = s.icons.clone();
            self.spawn(async move { Done::Icon(site.clone(), icons.load(site).await) });
        }
    }

    fn trash(&self, id: String) {
        let Some(s) = &self.session else { return };
        let api = s.api.clone();
        self.spawn(async move {
            let r = api.call(Method::PUT, &format!("/ciphers/{id}/delete"), None).await;
            Done::Trashed(id, r)
        });
    }

    fn restore(&self, id: String) {
        let Some(s) = &self.session else { return };
        let api = s.api.clone();
        self.spawn(async move { Done::Saved(api.call(Method::PUT, &format!("/ciphers/{id}/restore"), None).await, "Restored") });
    }

    fn switch_agent(&mut self, on: bool) {
        if let Some(t) = self.ssh.take() {
            t.abort();
            #[cfg(unix)]
            let _ = std::fs::remove_file(agent::address());
        }
        if let Some(tx) = self.ssh_tx.clone().filter(|_| on) {
            match agent::listen(tx) {
                Ok(f) => self.ssh = Some(tokio::spawn(f)),
                Err(e) => self.emit(Evt::Notice(e)),
            }
        }
    }

    fn on_ssh(&mut self, a: agent::Ask) {
        // While locked there are simply no keys; ssh then tries its other ones.
        let Some(s) = &mut self.session else { return };
        let mut keys = s.items.values().filter(|i| i.kind == Kind::Ssh && !i.trashed && !i.archived && i.can_view);
        match a {
            agent::Ask::List(reply) => {
                let mut found: Vec<_> = keys.filter_map(|i| Some((agent::public(i)?.0, i.name.clone()))).collect();
                found.sort_by(|a, b| a.1.cmp(&b.1));
                let _ = reply.send(found);
            }
            agent::Ask::Sign { key, data, flags, reply } => {
                let Some((item, print)) = keys.find_map(|i| agent::public(i).filter(|p| p.0 == key).map(|p| (i.clone(), p.1))) else { return };
                if !item.reprompt && (!self.settings.ssh_ask || s.ssh_allowed.contains(&item.id)) {
                    return sign(item, data, flags, reply);
                }
                self.seq += 1;
                let ask = self.seq;
                let e = Evt::SshAsk { ask, name: item.name.clone(), print, protected: item.reprompt };
                s.ssh_waiting.insert(ask, SshWaiting { item, data, flags, reply, since: Instant::now() });
                self.emit(e);
            }
        }
    }

    fn try_login(&self, a: Box<Attempt>, factor: Option<Factor>) {
        let dev = self.settings.device_id.clone();
        self.spawn(async move {
            let r = a.api.login(&a.email, &a.hash, &dev, factor.as_ref()).await;
            Done::Login(a, r.map(|l| (l.wrapped_user_key, l.refresh_token)))
        });
    }

    fn on_done(&mut self, d: Done) {
        match d {
            Done::Prelogin(Ok(a)) => self.try_login(Box::new(a), None),
            Done::Prelogin(Err(e)) => self.emit(Evt::Notice(e)),
            Done::Login(mut a, r) => match r {
                Ok((wrapped, refresh)) => match a.stretched.unwrap_key(&wrapped) {
                    Ok(user) => {
                        let account = Account {
                            server: a.server.clone(),
                            email: a.email.clone(),
                            kdf: a.kdf.clone(),
                            wrapped_user_key: wrapped,
                            refresh_token: user.encrypt(refresh.as_bytes()),
                        };
                        self.settings.server = a.server.clone();
                        self.settings.email = a.email.clone();
                        let _ = self.store.save_settings(&self.settings);
                        self.parked.remove(&account.id());
                        self.store.forget_account(&account.id());
                        if self.store.save_account(&account).is_err() {
                            self.emit(Evt::Notice("Couldn't save to disk. You'll need to sign in again next time.".into()));
                        }
                        self.open(a.api.clone(), account, user, refresh, None);
                    }
                    Err(e) => self.emit(Evt::Notice(e.to_string())),
                },
                Err(ApiError::TwoFactor { providers, email_token }) => {
                    a.email_token = email_token;
                    self.attempt = Some(a);
                    self.emit(Evt::TwoFactor(providers));
                }
                Err(ApiError::NewDevice) => {
                    self.attempt = Some(a);
                    self.emit(Evt::NewDevice);
                }
                Err(e) => {
                    // Keep the attempt so a mistyped code can be corrected.
                    self.attempt = Some(a);
                    self.emit(Evt::Notice(e.to_string()));
                }
            },
            Done::Unlock(Ok(user), account, reply) => {
                let api = Urls::from_server(&account.server).map(|u| Arc::new(Api::new(u)));
                let refresh = user.decrypt_str(&account.refresh_token);
                match (api, refresh) {
                    (Ok(api), Ok(refresh)) => {
                        let cached = self.store.vault(&account.id());
                        self.open(api, account, user, refresh, cached)
                    }
                    _ => self.sign_out(Some("Sign in again to continue.".into())),
                }
                if let Some(r) = reply {
                    let _ = r.send(json!({ "state": if self.session.is_some() { "ready" } else { "locked" } }));
                }
            }
            Done::Unlock(Err(e), _, reply) => {
                self.unlocking = 0;
                let e = match e {
                    CryptoError::BadMac => "That master password isn't right.".into(),
                    e => e.to_string(),
                };
                match reply {
                    Some(r) => { let _ = r.send(json!({ "state": "locked", "error": e })); }
                    None => self.emit(Evt::Notice(e)),
                }
            }
            Done::Sync(seq, r) => self.synced(seq, r),
            Done::Revision(r) => {
                let Some(s) = &mut self.session else { return };
                match r {
                    Ok(v) => {
                        if s.revision.as_ref() != Some(&v) {
                            s.revision = Some(v);
                            self.sync();
                        }
                    }
                    Err(ApiError::SignedOut) => self.session_ended(),
                    Err(_) => {}
                }
            }
            Done::Fetched { id, seq, result } => {
                let Some(s) = &self.session else { return };
                if s.touched.get(&id).is_some_and(|t| *t > seq) {
                    return self.fetch(id);
                }
                match result {
                    Ok(v) => self.upsert(v, seq, true),
                    Err(ApiError::NotFound) => self.remove(&id, seq),
                    Err(ApiError::SignedOut) => self.session_ended(),
                    Err(_) => self.sync(),
                }
            }
            Done::Saved(Ok(v), what) => {
                let id = model::text(&v, "id").unwrap_or("").to_owned();
                self.seq += 1;
                self.upsert(v, self.seq, false);
                self.emit(Evt::Saved(id));
                self.emit(Evt::Notice(what.into()));
            }
            Done::Trashed(id, Ok(_)) => {
                let Some(item) = self.session.as_ref().and_then(|s| s.items.get(&id)) else { return };
                let mut raw = (*item.raw).clone();
                raw["deletedDate"] = json!("now");
                self.seq += 1;
                self.upsert(raw, self.seq, false);
                self.emit(Evt::Notice("Moved to trash".into()));
            }
            Done::Saved(Err(ApiError::SignedOut), _) | Done::Trashed(_, Err(ApiError::SignedOut)) => self.session_ended(),
            Done::Saved(Err(e), _) | Done::Trashed(_, Err(e)) => {
                self.emit(Evt::Notice(format!("Not saved. {e}")));
                self.sync();
            }
            Done::Folder(Ok(v), reply) => {
                let Some(s) = &mut self.session else { return };
                let id = model::text(&v, "id").unwrap_or("").to_owned();
                s.folders.retain(|f| model::text(f, "id") != Some(&id));
                s.folders.push(v);
                s.tree = read_folders(s);
                s.dirty = true;
                s.version += 1;
                self.show_again();
                match reply {
                    Some(r) => { let _ = r.send(json!({ "state": "ready", "saved": id })); }
                    None => self.emit(Evt::FolderAdded(Ok(id))),
                }
                // A sync already on its way may not know about it yet.
                self.sync();
            }
            Done::Folder(Err(e), reply) => {
                let e = format!("Not saved. {e}");
                match reply {
                    Some(r) => { let _ = r.send(json!({ "state": "ready", "error": e })); }
                    None => self.emit(Evt::FolderAdded(Err(e))),
                }
            }
            Done::Folders { changed, gone, result } => {
                let Some(s) = &mut self.session else { return };
                let id = |v: &Value| model::text(v, "id").map(String::from);
                s.folders.retain(|f| id(f) != gone && !changed.iter().any(|c| id(c) == id(f)));
                s.folders.extend(changed);
                s.tree = read_folders(s);
                if let Some(g) = &gone {
                    // The server takes its items out of it.
                    let inside: Vec<String> = s.items.values().filter(|i| i.folder.as_ref() == Some(g)).map(|i| i.id.clone()).collect();
                    self.set_field(&inside, "folderId", &Value::Null);
                }
                self.show_again();
                self.emit(Evt::FolderChanged(result));
                self.sync();
            }
            Done::AddedShared(Err(e)) => self.emit(Evt::FolderAdded(Err(format!("Not saved. {e}")))),
            Done::AddedShared(Ok(v)) => {
                let Some(s) = &mut self.session else { return };
                self.seq += 1;
                s.metadata_changed = self.seq;
                let id = model::text(&v, "id").unwrap_or("").to_owned();
                s.collections.retain(|c| model::text(c, "id") != Some(&id));
                s.collections.push(v);
                s.tree = read_folders(s);
                self.show_again();
                self.emit(Evt::FolderAdded(Ok(id)));
                self.sync();
            }
            Done::SharedFolders { named, gone, result } => {
                let Some(s) = &mut self.session else { return };
                self.seq += 1;
                s.metadata_changed = self.seq;
                s.collections.retain(|c| gone.is_none() || model::text(c, "id") != gone.as_deref());
                for c in &mut s.collections {
                    if let Some((_, name)) = named.iter().find(|n| model::text(c, "id") == Some(&n.0)) {
                        model::put(c, "name", json!(name));
                    }
                }
                s.tree = read_folders(s);
                if let Some(g) = &gone {
                    let inside: Vec<(String, Vec<String>)> = s.items.values().filter(|i| i.collections.contains(g))
                        .map(|i| (i.id.clone(), i.collections.iter().filter(|c| *c != g).cloned().collect())).collect();
                    for (id, left) in inside {
                        self.set_field(&[id], "collectionIds", &json!(left));
                    }
                }
                self.show_again();
                self.emit(Evt::FolderChanged(result));
                // Which items the user can still see is up to the server.
                self.sync();
            }
            Done::Placed(item, result) => {
                self.seq += 1;
                match result {
                    Ok(Some(v)) => self.upsert(v, self.seq, false),
                    Ok(None) => self.remove(&item, self.seq),
                    Err(e) => return self.emit(Evt::Placed(Err(format!("Not saved. {e}")))),
                }
                self.emit(Evt::Placed(Ok(())));
            }
            Done::Many { items, field, to, result } => {
                self.set_field(&items, field, &to);
                self.show_again();
                self.emit(match result { Ok(m) => Evt::Info(m), Err(e) => Evt::Notice(e) });
                self.sync();
            }
            Done::File { item, now, result } => {
                if let Some(v) = now {
                    self.seq += 1;
                    self.upsert(v, self.seq, false);
                }
                self.emit(Evt::File(item, result));
            }
            Done::BackedUp(r) => self.emit(Evt::BackedUp(r)),
            Done::Stored(reply, before, Ok(v)) => {
                let id = model::text(&v, "id").unwrap_or("").to_owned();
                self.seq += 1;
                self.upsert(v, self.seq, true);
                let mut undo = None;
                if let Some(s) = self.session.as_mut() {
                    s.undo.retain(|_, (old, _, _, _)| model::text(old, "id") != Some(&id));
                    if let (Some(old), Some(now)) = (before, s.items.get(&id)) {
                        if s.undo.len() >= 100 {
                            if let Some(key) = s.undo.iter().min_by_key(|(_, entry)| entry.3).map(|(key, _)| key.clone()) {
                                s.undo.remove(&key);
                            }
                        }
                        let token = uuid::Uuid::new_v4().to_string();
                        s.undo.insert(token.clone(), (old, now.revision.clone(), now.trashed, self.seq));
                        undo = Some(token);
                    }
                }
                let _ = reply.send(json!({ "state": "ready", "saved": id, "undo": undo }));
            }
            Done::Stored(reply, _, Err(e)) => {
                let _ = reply.send(json!({ "state": "ready", "error": format!("Not saved. {e}") }));
            }
            Done::Shared(Ok(v), reply) => {
                let Some(s) = &mut self.session else { return };
                let Some(new) = Share::from_raw(&v, &s.keys.user, &s.api.urls.share) else { return };
                self.seq += 1;
                s.metadata_changed = self.seq;
                s.sends.push(v);
                s.dirty = true;
                s.version += 1;
                match reply {
                    Some(r) => { let _ = r.send(json!({ "state": "ready", "link": new.link })); }
                    None => self.emit(Evt::Shared(Ok(new.link))),
                }
                self.emit_shares();
                // A sync already on its way may not know about it yet.
                self.sync();
            }
            Done::Shared(Err(e), reply) => match reply {
                Some(r) => { let _ = r.send(json!({ "state": "ready", "error": e })); }
                None => self.emit(Evt::Shared(Err(e))),
            },
            Done::ShareChanged(result, reply) => {
                let result = result.map(|v| {
                    if let Some(s) = &mut self.session {
                        self.seq += 1;
                        s.metadata_changed = self.seq;
                        if let Some(old) = s.sends.iter_mut().find(|x| model::text(x, "id") == model::text(&v, "id")) {
                            *old = v;
                        }
                        s.dirty = true;
                        s.version += 1;
                    }
                    self.emit_shares();
                });
                match (reply, result) {
                    (Some(r), Ok(())) => { let _ = r.send(json!({ "state": "ready", "changed": true })); }
                    (Some(r), Err(e)) => { let _ = r.send(json!({ "state": "ready", "error": e })); }
                    (None, r) => self.emit(Evt::ShareChanged(r)),
                }
                // Also after a failure, which may have left the link paused.
                self.sync();
            }
            Done::Unshared(id, Ok(_)) | Done::Unshared(id, Err(ApiError::NotFound)) => {
                if let Some(s) = &mut self.session {
                    self.seq += 1;
                    s.metadata_changed = self.seq;
                    s.sends.retain(|v| model::text(v, "id") != Some(&id));
                    s.dirty = true;
                    s.version += 1;
                }
                self.emit_shares();
                self.emit(Evt::Info("The link no longer works".into()));
                self.sync();
            }
            Done::Unshared(_, Err(e)) => self.emit(Evt::Notice(format!("The link still works. {e}"))),
            Done::Health(found) => {
                let Some(s) = &mut self.session else { return };
                s.health = found.clone();
                s.version += 1;
                let leaks_checked = s.leaks_checked;
                self.emit(Evt::Health { found, leaks_checked });
            }
            Done::Leaks(Ok(l)) => {
                if let Some(s) = &mut self.session {
                    s.leaks = l;
                    s.leaks_checked = true;
                }
                self.check_health();
            }
            Done::Leaks(Err(e)) => self.emit(Evt::Notice(e)),
            Done::EmailCode(Ok(())) => self.emit(Evt::Info("Code sent. Check your email.".into())),
            Done::EmailCode(Err(e)) => self.emit(Evt::Notice(e.to_string())),
            Done::PasskeyProof(ask, choice, ok) => self.passkey_proof(ask, choice, ok),
            Done::PasskeySaved(ask, answer, r) => self.passkey_saved(ask, answer, r),
            Done::Icon(site, found) => {
                let Some(s) = &mut self.session else { return };
                s.fetching.remove(&site);
                let png = found.clone().ok().flatten().map(Arc::new);
                // An unreachable server is asked again later.
                if found.is_ok() {
                    s.pictures.insert(site.clone(), png.clone());
                }
                self.emit(Evt::Icon { site, png });
            }
            Done::Wake => (self.notify)(false),
        }
    }

    /// Open the live-update channel for the current epoch.
    fn listen(&self, api: Arc<Api>, refresh: Secret) -> JoinHandle<()> {
        let (tx, epoch, dev) = (self.push_tx.clone(), self.epoch, self.settings.device_id.clone());
        tokio::spawn(async move {
            if api.refresh_token().await.is_empty() {
                api.set_refresh(refresh).await;
            }
            let (itx, mut irx) = mpsc::unbounded_channel();
            let relay = async move {
                while let Some(p) = irx.recv().await {
                    if tx.send((epoch, p)).is_err() {
                        break;
                    }
                }
            };
            tokio::join!(push::run(api, dev, itx), relay);
        })
    }

    /// The account on screen, as stored.
    fn account(&self) -> Option<Account> {
        self.store.account(self.at.as_ref()?)
    }

    fn who(&self) -> Vec<Who> {
        self.store.accounts().into_iter().map(|a| {
            let id = a.id();
            let unlocked = self.parked.contains_key(&id) || (self.session.is_some() && self.at.as_ref() == Some(&id));
            Who { id, email: a.email, server: a.server, unlocked }
        }).collect()
    }

    fn emit_accounts(&self) {
        self.emit(Evt::Accounts { all: self.who(), at: self.at.clone() });
    }

    /// Step away from the account on screen. If it is unlocked it stays so in
    /// the background, until everything locks.
    fn leave(&mut self) {
        self.epoch += 1;
        self.attempt = None;
        if self.session.is_some() {
            // What a site was asking about belongs to this account. Requests that
            // came while locked stay: the user may be off to the right account.
            self.drop_passkeys();
        }
        if let (Some(mut s), Some(id)) = (self.session.take(), self.at.take()) {
            s.push.abort();
            s.ssh_waiting.clear();
            flush(&self.store, &mut s);
            self.parked.insert(id, s);
        }
        self.at = None;
        self.passkey_sites.clear();
        self.unlocked_before = false;
    }

    /// Bring an account to the screen, after `leave` or a sign-out.
    fn show(&mut self, a: Account) {
        let id = a.id();
        self.epoch += 1;
        (self.settings.server, self.settings.email) = (a.server, a.email);
        let _ = self.store.save_settings(&self.settings);
        self.at = Some(id.clone());
        let Some(mut s) = self.parked.remove(&id) else {
            self.emit_accounts();
            return self.emit(Evt::Locked);
        };
        // Replies that were on their way when it was parked have been dropped.
        s.push = self.listen(s.api.clone(), s.saved_refresh.clone());
        (s.live, s.syncing, s.sync_again) = (false, false, false);
        s.fetching.clear();
        s.version += 1;
        s.recheck = true;
        let (items, folders) = (s.items.values().cloned().collect(), s.tree.clone());
        let (found, leaks_checked) = (s.health.clone(), s.leaks_checked);
        self.session = Some(s);
        self.emit_accounts();
        self.emit(Evt::Switched);
        self.show_vault(items, folders);
        self.emit(Evt::Health { found, leaks_checked });
        self.emit_shares();
        self.emit(Evt::Link(Link::Connecting));
        self.resume_passkeys();
        self.sync();
    }

    /// Start a session. With a cached vault the list appears before any network traffic.
    fn open(&mut self, api: Arc<Api>, account: Account, user: SymKey, refresh: Secret, cached: Option<Value>) {
        self.epoch += 1;
        self.attempt = None;
        self.activity.store(unix_now(), Ordering::Relaxed);
        let (push, first, id) = (self.listen(api.clone(), refresh.clone()), refresh.clone(), account.id());
        let icons = Icons::new(api.urls.icons.clone(), self.store.home(&id).join("icons"), user.clone());
        self.at = Some(id);
        let made = made::load(&self.store, &account.id(), &user);
        self.session = Some(Session {
            made, proven: Instant::now(), icons, pictures: HashMap::new(), fetching: HashSet::new(),
            api: api.clone(), account, profile: Value::Null, blob_writes: false, folders: vec![], collections: vec![], tree: vec![], sends: vec![], policies: vec![], health: HashMap::new(), version: 0, items: HashMap::new(),
            keys: Arc::new(Keys { user, orgs: HashMap::new() }), touched: HashMap::new(), push,
            live: false, syncing: true, sync_again: false, metadata_changed: 0, revision: None, last_poll: Instant::now(),
            saved_refresh: first, dirty: false, leaks: HashMap::new(), generated: Default::default(), leaks_checked: false, recheck: false, health_day: 0, undo: HashMap::new(),
            ssh_allowed: HashSet::new(), ssh_waiting: HashMap::new(),
        });
        self.emit_accounts();
        if let Some(v) = cached {
            self.load(v);
            if self.session.is_none() { return; }
        }
        self.emit(Evt::Link(Link::Connecting));
        // After a fresh login the tokens are already in place.
        let seq = self.seq;
        self.spawn(async move {
            if api.refresh_token().await.is_empty() {
                api.set_refresh(refresh).await;
            }
            Done::Sync(seq, api.call(Method::GET, "/sync?excludeDomains=true", None).await)
        });
    }

    fn sync(&mut self) {
        let Some(s) = &mut self.session else { return };
        if s.syncing {
            s.sync_again = true;
            return;
        }
        s.syncing = true;
        let (api, seq) = (s.api.clone(), self.seq);
        self.spawn(async move { Done::Sync(seq, api.call(Method::GET, "/sync?excludeDomains=true", None).await) });
    }

    fn synced(&mut self, seq: u64, r: Result<Value, ApiError>) {
        let Some(s) = &mut self.session else { return };
        s.syncing = false;
        let again = std::mem::take(&mut s.sync_again);
        match r {
            // Shared folders and links do not use the per-item merge below.
            // Discard snapshots that predate a local edit to either list.
            Ok(_) if s.metadata_changed > seq => return self.sync(),
            Ok(mut v) => {
                // Changes that arrived while the sync was running win over its snapshot.
                let newer: Vec<String> = s.touched.iter().filter(|(_, t)| **t > seq).map(|(id, _)| id.clone()).collect();
                if !newer.is_empty() {
                    let mut list = model::list(&v, "ciphers").to_vec();
                    list.retain(|c| model::text(c, "id").is_none_or(|id| !newer.iter().any(|n| n == id)));
                    list.extend(newer.iter().filter_map(|id| s.items.get(id)).map(|i| (*i.raw).clone()));
                    v["ciphers"] = Value::Array(list);
                }
                s.dirty = true;
                self.load(v);
            }
            Err(ApiError::SignedOut) => return self.session_ended(),
            Err(ApiError::Offline) => {
                let live = s.live;
                if !live {
                    self.emit(Evt::Link(Link::Offline));
                }
            }
            Err(e) => self.emit(Evt::Notice(e.to_string())),
        }
        if again {
            self.sync();
        }
    }

    /// Replace the whole vault, decrypting the list on every core.
    fn load(&mut self, mut v: Value) {
        let Some(s) = &mut self.session else { return };
        let profile = model::get(&v, "profile").clone();
        let user = s.keys.user.clone();
        let mut orgs = HashMap::new();
        let account = model::get(&profile, "accountKeys");
        let pair = model::get(account, "publicKeyEncryptionKeyPair");
        let private = if user.is_modern() || !model::get(account, "signatureKeyPair").is_null() {
            match user.verify_account(account) {
                Ok((private, version)) => {
                    s.blob_writes = version >= 2;
                    Some(private)
                }
                Err(err) => {
                    s.dirty = false;
                    self.lock();
                    self.emit(Evt::Notice(format!("Could not verify account keys. Sign in again. {err}")));
                    return;
                }
            }
        } else {
            model::text(pair, "wrappedPrivateKey").or_else(|| model::text(&profile, "privateKey"))
                .and_then(|k| user.decrypt(k).ok())
                .and_then(|der| crypto::parse_private_key(&der).ok())
        };
        if let Some(p) = private {
            for o in model::list(&profile, "organizations") {
                if let (Some(id), Some(k)) = (model::text(o, "id"), model::text(o, "key")) {
                    if let Ok(k) = crypto::unwrap_org_key(&p, k) {
                        orgs.insert(id.to_owned(), k);
                    }
                }
            }
        }
        let keys = Arc::new(Keys { user, orgs });
        let field = if v.get("ciphers").is_some() { "ciphers" } else { "Ciphers" };
        let ciphers = match v[field].take() { Value::Array(a) => a, _ => vec![] };
        let mut items: Vec<Item> = ciphers.into_par_iter().filter_map(|c| Item::from_raw(c, &keys)).collect();
        s.folders = model::list(&v, "folders").to_vec();
        s.collections = ["collections", "sharedFolders"].iter().map(|k| model::list(&v, k)).find(|l| !l.is_empty()).unwrap_or(&[]).to_vec();
        s.sends = model::list(&v, "sends").to_vec();
        s.policies = model::list(&v, "policies").to_vec();
        s.profile = profile;
        s.keys = keys;
        s.tree = read_folders(s);
        for i in &mut items {
            tag(i, &s.tree);
        }
        s.items = items.iter().map(|i| (i.id.clone(), i.clone())).collect();
        let folders = s.tree.clone();
        s.recheck = true;
        s.version += 1;
        self.show_vault(items, folders);
        self.emit_shares();
        self.resume_passkeys();
    }

    fn upsert(&mut self, raw: Value, seq: u64, live: bool) {
        let Some(s) = &mut self.session else { return };
        let mut raw = raw;
        // Some replies leave out which shared folders the item is in.
        if model::collection_ids(&raw).is_none() {
            if let Some(old) = model::text(&raw, "id").and_then(|id| s.items.get(id)) {
                raw["collectionIds"] = json!(old.collections);
            }
        }
        let Some(mut item) = Item::from_raw(raw, &s.keys) else { return };
        tag(&mut item, &s.tree);
        if item.org.as_ref().is_some_and(|o| !s.keys.orgs.contains_key(o)) {
            // From an organisation joined since the last sync; that brings its key.
            self.sync();
            return;
        }
        s.touched.insert(item.id.clone(), seq);
        s.items.insert(item.id.clone(), item.clone());
        s.dirty = true;
        s.version += 1;
        s.recheck = true;
        self.emit(Evt::Upsert { item: Box::new(item), live });
    }

    fn remove(&mut self, id: &str, seq: u64) {
        let Some(s) = &mut self.session else { return };
        s.touched.insert(id.into(), seq);
        s.dirty = true;
        s.version += 1;
        s.recheck = true;
        if s.items.remove(id).is_some() {
            self.emit(Evt::Remove(id.into()));
        }
    }

    fn fetch(&mut self, id: String) {
        let Some(s) = &self.session else { return };
        self.seq += 1;
        let (api, seq) = (s.api.clone(), self.seq);
        self.spawn(async move {
            let result = api.call(Method::GET, &format!("/ciphers/{id}/details"), None).await;
            Done::Fetched { id, seq, result }
        });
    }

    fn on_push(&mut self, p: Push) {
        let Some(s) = &mut self.session else { return };
        match p {
            Push::Up => {
                s.live = true;
                self.emit(Evt::Link(Link::Live));
                // Catch anything that changed before the channel was open.
                self.sync();
            }
            Push::Down => {
                if std::mem::replace(&mut s.live, false) {
                    self.emit(Evt::Link(Link::Connecting));
                } else {
                    self.emit(Evt::Link(Link::Offline));
                }
            }
            // Ids go into a URL path, so only accept real ones.
            Push::Changed(id) if uuid::Uuid::parse_str(&id).is_ok() => self.fetch(id),
            Push::Changed(_) | Push::Resync => self.sync(),
            Push::Deleted(id) => {
                self.seq += 1;
                self.remove(&id, self.seq);
            }
            Push::LogOut => self.session_ended(),
        }
    }

    fn poll(&mut self) {
        let Some(s) = &mut self.session else { return };
        s.last_poll = Instant::now();
        let api = s.api.clone();
        self.spawn(async move { Done::Revision(api.call(Method::GET, "/accounts/revision-date", None).await) });
    }

    fn shares(&self) -> Vec<Share> {
        let Some(s) = &self.session else { return vec![] };
        let mut all: Vec<Share> = s.sends.iter().filter_map(|v| Share::from_raw(v, &s.keys.user, &s.api.urls.share)).collect();
        all.sort_by_key(|x| x.ends);
        all
    }

    fn emit_shares(&self) {
        self.emit(Evt::Shares(self.shares()));
    }

    fn share(&self, new: NewShare, reply: Option<oneshot::Sender<Value>>) {
        let Some(s) = &self.session else { return };
        let (api, user) = (s.api.clone(), s.keys.user.clone());
        self.spawn(async move { Done::Shared(send::create(api, user, new).await, reply) });
    }

    fn raw_share(&self, id: &str) -> Option<&Value> {
        self.session.as_ref()?.sends.iter().find(|v| model::text(v, "id") == Some(id))
    }

    fn share_now(&self, id: &str) -> Option<Change> {
        Change::from_raw(self.raw_share(id)?, &self.session.as_ref()?.keys.user)
    }

    fn change_share(&self, new: Change, reply: Option<oneshot::Sender<Value>>) {
        let Some(s) = &self.session else { return };
        let old = self.raw_share(&new.id).cloned();
        let (api, user) = (s.api.clone(), s.keys.user.clone());
        self.spawn(async move {
            Done::ShareChanged(match old {
                Some(old) => send::change(api, user, old, new).await,
                None => Err("That link is gone.".into()),
            }, reply)
        });
    }

    fn unshare(&self, id: String) {
        let Some(s) = &self.session else { return };
        if uuid::Uuid::parse_str(&id).is_err() {
            return;
        }
        let api = s.api.clone();
        self.spawn(async move {
            let r = api.call(Method::DELETE, &format!("/sends/{id}"), None).await;
            Done::Unshared(id, r)
        });
    }

    fn check_leaks(&self) {
        let Some(s) = &self.session else { return };
        let (items, known) = (s.items.values().cloned().collect(), s.leaks.clone());
        self.spawn(async move { Done::Leaks(health::leaks(items, known).await) });
    }

    fn check_health(&self) {
        let Some(s) = &self.session else { return };
        let (items, leaks): (Vec<Item>, _) = (s.items.values().cloned().collect(), s.leaks.clone());
        self.spawn(async move { Done::Health(blocking(move || health::check(&items, &leaks)).await) });
    }

    fn on_tick(&mut self) {
        self.expire_passkeys();
        if let Some(s) = &mut self.session {
            // Dropping a request tells ssh no; it has given up by now anyway.
            s.ssh_waiting.retain(|_, w| w.since.elapsed() < Duration::from_secs(90));
            // Expiry alerts also change when the vault stays open overnight.
            let today = unix_now() / 86_400;
            if std::mem::take(&mut s.recheck) || s.health_day != today {
                s.health_day = today;
                self.check_health();
            }
        }
        let limit = self.settings.lock_minutes * 60;
        let idle = unix_now().saturating_sub(self.activity.load(Ordering::Relaxed));
        if limit > 0 && idle >= limit {
            return self.lock();
        }
        for s in self.parked.values_mut() {
            flush(&self.store, s);
        }
        let Some(s) = &self.session else { return };
        // Safety net for servers with live updates switched off.
        let every = if s.live { 300 } else { 20 };
        let due = s.last_poll.elapsed() > Duration::from_secs(every);
        self.write_cache();
        if due {
            self.poll();
        }
    }

    fn write_cache(&mut self) {
        if let Some(s) = &mut self.session {
            flush(&self.store, s);
        }
    }

    fn add_folder(&self, name: String, reply: Option<oneshot::Sender<Value>>) {
        let Some(s) = &self.session else { return };
        let name = name.split('/').map(str::trim).filter(|p| !p.is_empty()).collect::<Vec<_>>().join("/");
        let problem = if name.is_empty() { Some("Give the folder a name first.") }
            else if s.tree.iter().any(|f| f.org.is_none() && f.name.eq_ignore_ascii_case(&name)) { Some("There's already a folder with that name.") }
            else { None };
        if let Some(e) = problem {
            return match reply {
                Some(r) => { let _ = r.send(json!({ "state": "ready", "error": e })); }
                None => self.emit(Evt::FolderAdded(Err(e.into()))),
            };
        }
        let (api, req) = (s.api.clone(), json!({ "name": s.keys.user.encrypt(name.as_bytes()) }));
        self.spawn(async move { Done::Folder(api.call(Method::POST, "/folders", Some(&req)).await, reply) });
    }

    fn note_made(&mut self, password: &str, site: &str) {
        let Some(s) = &mut self.session else { return };
        made::add(&mut s.made, password, site);
        made::save(&self.store, &s.account.id(), &s.keys.user, &s.made);
        let all = s.made.clone();
        self.emit(Evt::Made(all));
    }

    fn clear_made(&mut self) {
        let Some(s) = &mut self.session else { return };
        s.made.clear();
        made::save(&self.store, &s.account.id(), &s.keys.user, &[]);
        self.emit(Evt::Made(vec![]));
    }

    fn show_vault(&self, items: Vec<Item>, folders: Vec<Folder>) {
        if let Some(s) = &self.session {
            self.emit(Evt::Orgs(model::list(&s.profile, "organizations").iter().filter(|o| shared::can_add(o)).filter_map(|o| {
                let id = model::text(o, "id")?;
                s.keys.orgs.contains_key(id).then(|| Org { id: id.to_owned(), name: model::text(o, "name").unwrap_or("Organization").to_owned() })
            }).collect()));
            self.emit(Evt::Made(s.made.clone()));
        }
        self.emit(Evt::Vault { items, folders });
    }

    /// Send the interface the vault as it is now.
    fn show_again(&mut self) {
        let Some(s) = &mut self.session else { return };
        s.dirty = true;
        s.version += 1;
        let (items, folders) = (s.items.values().cloned().collect(), s.tree.clone());
        self.show_vault(items, folders);
    }

    /// Change one field of these items here, after the server has.
    fn set_field(&mut self, items: &[String], field: &str, to: &Value) {
        self.seq += 1;
        let Some(s) = &mut self.session else { return };
        for id in items {
            let Some(old) = s.items.get(id) else { continue };
            let mut raw = (*old.raw).clone();
            model::put(&mut raw, field, to.clone());
            if let Some(mut i) = Item::from_raw(raw, &s.keys) {
                tag(&mut i, &s.tree);
                s.touched.insert(id.clone(), self.seq);
                s.items.insert(id.clone(), i);
            }
        }
        s.recheck = true;
    }

    fn rename_folder(&self, id: String, name: String) {
        let Some(s) = &self.session else { return };
        let name = name.split('/').map(str::trim).filter(|p| !p.is_empty()).collect::<Vec<_>>().join("/");
        let Some(org) = s.tree.iter().find(|f| f.id == id).map(|f| f.org.as_ref().map(|o| o.0.clone())) else { return };
        let own = || s.tree.iter().filter(|f| f.org.as_ref().map(|o| &o.0) == org.as_ref());
        let Some(old) = own().find(|f| f.id == id).map(|f| f.name.clone()) else { return };
        let below = format!("{old}/");
        if name.is_empty() {
            return self.emit(Evt::FolderChanged(Err("Give the folder a name first.".into())));
        }
        if name.to_lowercase().starts_with(&below.to_lowercase()) {
            return self.emit(Evt::FolderChanged(Err("A folder can't go inside itself.".into())));
        }
        if own().any(|f| f.id != id && f.name.eq_ignore_ascii_case(&name)) {
            return self.emit(Evt::FolderChanged(Err("There's already a folder with that name.".into())));
        }
        // A folder's place is part of its name, so those inside are renamed too.
        let family = || own().filter(|f| f.id == id || f.name.starts_with(&below));
        let Some(key) = org.as_ref().map_or(Some(&s.keys.user), |o| s.keys.orgs.get(o)) else { return };
        let named = |f: &Folder| (f.id.clone(), key.encrypt(format!("{name}{}", &f.name[old.len()..]).as_bytes()));
        let api = s.api.clone();
        if let Some(org) = org.clone() {
            if let Some(f) = family().find(|f| !f.manage) {
                return self.emit(Evt::FolderChanged(Err(format!("You don't have permission to rename {}.", f.name))));
            }
            let all = family().map(named).collect();
            return self.spawn(async move {
                let (named, r) = shared::rename(&api, &org, all).await;
                Done::SharedFolders { named, gone: None, result: r.map(|_| "Folder renamed".into()).map_err(|e| format!("Not renamed. {e}")) }
            });
        }
        let all: Vec<(String, Value)> = family().map(named).map(|(id, name)| (id, json!({ "name": name }))).collect();
        self.spawn(async move {
            let mut changed = vec![];
            for (id, req) in all {
                match api.call(Method::PUT, &format!("/folders/{id}"), Some(&req)).await {
                    Ok(v) => changed.push(v),
                    Err(e) => return Done::Folders { changed, gone: None, result: Err(format!("Not renamed. {e}")) },
                }
            }
            Done::Folders { changed, gone: None, result: Ok("Folder renamed".into()) }
        });
    }

    fn delete_folder(&self, id: String) {
        let Some(s) = &self.session else { return };
        let Some(f) = s.tree.iter().find(|f| f.id == id) else { return };
        let api = s.api.clone();
        if let Some((org, _)) = f.org.clone() {
            if !f.removable {
                return self.emit(Evt::FolderChanged(Err("You don't have permission to delete this folder.".into())));
            }
            return self.spawn(async move {
                match shared::delete(&api, &org, &id).await {
                    Ok(()) => Done::SharedFolders { named: vec![], gone: Some(id), result: Ok("Folder deleted".into()) },
                    Err(e) => Done::SharedFolders { named: vec![], gone: None, result: Err(format!("Not deleted. {e}")) },
                }
            });
        }
        self.spawn(async move {
            match api.call(Method::DELETE, &format!("/folders/{id}"), None).await {
                Ok(_) | Err(ApiError::NotFound) => Done::Folders { changed: vec![], gone: Some(id), result: Ok("Folder deleted".into()) },
                Err(e) => Done::Folders { changed: vec![], gone: None, result: Err(format!("Not deleted. {e}")) },
            }
        });
    }

    fn add_shared(&self, org: String, name: String, like: Option<String>) {
        let Some(s) = &self.session else { return };
        let name = name.split('/').map(str::trim).filter(|p| !p.is_empty()).collect::<Vec<_>>().join("/");
        let here = |f: &&Folder| f.org.as_ref().is_some_and(|o| o.0 == org);
        let problem = if name.is_empty() { Some("Give the folder a name first.") }
            else if s.tree.iter().filter(here).any(|f| f.name.eq_ignore_ascii_case(&name)) { Some("There's already a folder with that name.") }
            else { None };
        if let Some(e) = problem {
            return self.emit(Evt::FolderAdded(Err(e.into())));
        }
        let (Some(me), Some(key)) = (shared::member(&s.profile, &org).map(String::from), s.keys.orgs.get(&org)) else {
            return self.emit(Evt::FolderAdded(Err("Not saved. The server didn't say who you are in this organization.".into())));
        };
        let (api, name) = (s.api.clone(), key.encrypt(name.as_bytes()));
        self.spawn(async move { Done::AddedShared(shared::add(&api, &org, &me, name, like).await) });
    }

    fn place(&self, item: String, mut folders: Vec<String>) {
        let Some(s) = &self.session else { return };
        let Some(i) = s.items.get(&item) else { return };
        let place = |id: &String| s.tree.iter().find(|f| f.id == *id);
        // Folders the user can't change keep the item, whatever was asked.
        folders.retain(|id| place(id).is_some_and(|f| f.writable && f.org.as_ref().map(|o| &o.0) == i.org.as_ref()));
        folders.extend(i.collections.iter().filter(|id| place(id).is_none_or(|f| !f.writable)).cloned());
        let problem = if i.org.is_none() || !i.can_edit || !i.can_view { Some("You don't have permission to move this item.") }
            else if folders.is_empty() { Some("Choose at least one folder.") }
            else { None };
        if let Some(e) = problem {
            return self.emit(Evt::Placed(Err(e.into())));
        }
        let api = s.api.clone();
        self.spawn(async move { let r = shared::place(&api, &item, &folders).await; Done::Placed(item, r) });
    }

    fn many(&self, items: Vec<String>, path: &'static str, req: Value, field: &'static str, to: Value, what: &'static str) {
        let Some(s) = &self.session else { return };
        let items: Vec<String> = items.into_iter().filter(|i| s.items.contains_key(i)).collect();
        if items.is_empty() {
            return self.emit(Evt::Notice("You don't have permission to change these items.".into()));
        }
        let api = s.api.clone();
        self.spawn(async move {
            let mut done = vec![];
            // Bitwarden's own server takes 500 at a time.
            for some in items.chunks(500) {
                let mut req = req.clone();
                req["ids"] = json!(some);
                if let Err(e) = api.call(Method::PUT, path, Some(&req)).await {
                    return Done::Many { items: done, field, to, result: Err(format!("Not all of them were {what}. {e}")) };
                }
                done.extend_from_slice(some);
            }
            let n = done.len();
            Done::Many { items: done, field, to, result: Ok(if n == 1 { format!("1 item {what}") } else { format!("{n} items {what}") }) }
        });
    }

    fn file<F>(&self, item: String, work: impl FnOnce(Arc<Api>, Item) -> F)
    where F: std::future::Future<Output = Result<(Option<Value>, String), String>> + Send + 'static {
        let Some(s) = &self.session else { return };
        let Some(i) = s.items.get(&item).cloned() else { return };
        let work = work(s.api.clone(), i);
        self.spawn(async move {
            match work.await {
                Ok((now, say)) => Done::File { item, now, result: Ok(say) },
                Err(e) => Done::File { item, now: None, result: Err(e) },
            }
        });
    }

    fn backup(&self, path: std::path::PathBuf, master: Secret, password: Secret, shared: bool) {
        let Some(s) = &self.session else { return };
        // Organizations can turn exports off for their members, but not for the
        // people who run them.
        let runs = |org: Option<&str>| model::list(&s.profile, "organizations").iter()
            .any(|o| model::text(o, "id") == org && model::get(o, "type").as_u64().is_some_and(|t| t <= 1));
        if s.policies.iter().any(|p| model::get(p, "type").as_u64() == Some(10) && model::get(p, "enabled").as_bool() == Some(true) && !runs(model::text(p, "organizationId"))) {
            return self.emit(Evt::BackedUp(Err("Your organization doesn't allow exporting the vault.".into())));
        }
        let (account, items, tree) = (s.account.clone(), s.items.values().cloned().collect::<Vec<_>>(), s.tree.clone());
        self.spawn(async move {
            Done::BackedUp(blocking(move || {
                open_user_key(&master, &account).map_err(|e| match e {
                    CryptoError::BadMac => "That master password isn't right.".to_string(),
                    e => e.to_string(),
                })?;
                let c = backup::save(&path, &items, &tree, &password, shared)?;
                let mut say = format!("Backup saved and checked: {}.", if c.saved == 1 { "1 item".into() } else { format!("{} items", c.saved) });
                if c.skipped > 0 {
                    say.push_str(&format!(" {} couldn't be read and were left out.", c.skipped));
                }
                if c.with_files > 0 {
                    say.push_str(&format!(" Files on {} of them aren't included.", c.with_files));
                }
                Ok(say)
            }).await)
        });
    }

    fn save(&mut self, draft: Draft) {
        match self.prepare_save(&draft) {
            Ok(call) => self.spawn(async move { Done::Saved(call.await, "Saved") }),
            Err(e) => self.emit(Evt::Notice(e)),
        }
    }

    /// Encrypt a draft now; the returned future sends it.
    fn prepare_save(&self, draft: &Draft) -> Result<impl std::future::Future<Output = Result<Value, ApiError>> + Send + 'static, String> {
        self.prepare_save_with(draft, None)
    }

    fn prepare_save_with(&self, draft: &Draft, passkeys: Option<Value>) -> Result<impl std::future::Future<Output = Result<Value, ApiError>> + Send + 'static, String> {
        self.prepare_previous(draft, passkeys, None)
    }

    fn prepare_previous(&self, draft: &Draft, passkeys: Option<Value>, previous: Option<&Item>) -> Result<impl std::future::Future<Output = Result<Value, ApiError>> + Send + 'static, String> {
        let s = self.session.as_ref().ok_or("Not saved. The vault is locked.")?;
        let user_id = model::text(&s.profile, "id").unwrap_or("");
        let original = match &draft.id {
            Some(id) => match s.items.get(id) {
                Some(i) if i.can_edit => Some(i),
                Some(_) => return Err("Not saved. You don't have permission to edit this item.".into()),
                None => return Err("Not saved. Another device deleted this item.".into()),
            },
            None => None,
        };
        let made;
        let draft = if original.is_none() && draft.kind == Kind::Ssh {
            let pem = draft.special.iter().find(|f| f.0 == "privateKey").map_or("", |f| f.1.as_str());
            made = Draft { special: agent::fields(pem, &draft.name)?, ..draft.clone() };
            &made
        } else {
            draft
        };
        let mut req = model::to_request(draft, previous.or(original), &s.keys, user_id).ok_or("Not saved. This item can't be encrypted.")?;
        if let (Some(_), Some(now)) = (previous, original) {
            req["lastKnownRevisionDate"] = model::get(&now.raw, "revisionDate").clone();
        }
        let fresh_key = if original.is_none() && draft.shared.is_none() {
            model::text(&req, "key").map(|v| s.keys.user.unwrap_key(v)).transpose().map_err(|e| e.to_string())?
        } else { None };
        if let Some(mut p) = passkeys {
            if let Some(key) = &fresh_key {
                model::rekey(&mut p, &s.keys.user, key).ok_or("Couldn't encrypt the passkey.")?;
            }
            model::set_passkeys(&mut req, p);
        }
        let was_blob = original.is_some_and(|i| model::text(&i.raw, "data").is_some());
        let personal = original.map_or(draft.shared.is_none(), |i| i.org.is_none() && draft.shared.is_none());
        if was_blob || (personal && s.blob_writes && model::text(&req, "key").is_some()) {
            let key = original.and_then(Item::key).or(fresh_key.as_ref()).ok_or("Missing item key.")?;
            crate::blob::seal(&mut req, key).map_err(|e| format!("Not saved. {e}"))?;
        }
        let (api, id) = (s.api.clone(), draft.id.clone());
        let shared = draft.shared.as_ref().filter(|_| id.is_none()).map(|x| x.1.clone());
        // An item that exists goes to an organization, or to another folder in its own.
        let mut give = None;
        let mut place = None;
        if let (Some(i), Some((org, to))) = (original, &draft.shared) {
            if !s.tree.iter().any(|f| f.id == *to && f.writable && f.org.as_ref().is_some_and(|o| o.0 == *org)) {
                return Err("Choose a folder in the organization first.".into());
            }
            match &i.org {
                None => {
                    let key = s.keys.orgs.get(org).ok_or("Not saved. The organization's key is missing.")?;
                    req = model::give(req, i, org, key)?;
                    give = Some(to.clone());
                }
                Some(o) if o != org => return Err("Not saved. An organization's item can't be moved to another one.".into()),
                Some(_) if i.collections[..] == [to.clone()] => {}
                Some(_) if i.collections.len() > 1 || !i.can_view => return Err("Not saved. Use Change shared folders for this item.".into()),
                Some(_) => place = Some(to.clone()),
            }
        }
        Ok(async move {
            if let (Some(id), Some(c)) = (&id, give) {
                let req = json!({ "cipher": req, "collectionIds": [c] });
                let mut now = api.call(Method::PUT, &format!("/ciphers/{id}/share"), Some(&req)).await?;
                if model::collection_ids(&now).is_none_or(|c| c.is_empty()) {
                    now["collectionIds"] = req["collectionIds"].clone();
                }
                return Ok(now);
            }
            if let (Some(id), Some(c)) = (&id, place) {
                let saved = api.call(Method::PUT, &format!("/ciphers/{id}"), Some(&req)).await?;
                return match shared::place(&api, id, &[c]).await {
                    Ok(now) => Ok(now.unwrap_or(saved)),
                    Err(e) => Err(ApiError::Server(format!("Your other changes were saved, but the item wasn't moved. {e}"))),
                };
            }
            if let Some(c) = shared {
                let req = json!({ "cipher": req, "collectionIds": [c] });
                let mut made = api.call(Method::POST, "/ciphers/create", Some(&req)).await?;
                // The reply may leave out where the item is.
                if model::collection_ids(&made).is_none_or(|c| c.is_empty()) {
                    made["collectionIds"] = req["collectionIds"].clone();
                }
                return Ok(made);
            }
            match &id {
                Some(id) => api.call(Method::PUT, &format!("/ciphers/{id}"), Some(&req)).await,
                None => api.call(Method::POST, "/ciphers", Some(&req)).await,
            }
        })
    }

    /// Lock every account, also those not on screen.
    fn lock(&mut self) {
        let parked = !self.parked.is_empty();
        for (_, mut s) in self.parked.drain() {
            flush(&self.store, &mut s);
        }
        if self.session.is_none() {
            // Someone may be typing a password here, so the screen stays.
            if parked {
                self.emit_accounts();
            }
            return;
        }
        self.write_cache();
        self.note_passkey_sites();
        self.drop_passkeys();
        self.epoch += 1;
        self.session = None;
        self.emit_accounts();
        self.emit(Evt::Locked);
    }

    fn session_ended(&mut self) {
        self.sign_out(Some(ApiError::SignedOut.to_string()));
    }

    fn sign_out(&mut self, why: Option<String>) {
        self.drop_passkeys();
        self.passkey_sites.clear();
        self.epoch += 1;
        self.session = None;
        self.attempt = None;
        if let Some(id) = self.at.take() {
            self.store.forget_account(&id);
        }
        self.unlocked_before = false;
        self.emit_accounts();
        self.emit(Evt::SignedOut(why));
    }
}

/// Write what changed in a session to disk, encrypted.
fn flush(store: &Store, s: &mut Session) {
    if let Some(r) = s.api.refresh_token_now().filter(|r| !r.is_empty() && *r != s.saved_refresh) {
        s.account.refresh_token = s.keys.user.encrypt(r.as_bytes());
        if store.save_account(&s.account).is_ok() {
            s.saved_refresh = r;
        }
    }
    if std::mem::take(&mut s.dirty) {
        let v = json!({ "profile": s.profile, "folders": s.folders, "collections": s.collections, "sends": s.sends, "policies": s.policies, "ciphers": s.items.values().map(|i| &*i.raw).collect::<Vec<_>>() });
        let _ = store.save_vault(&s.account.id(), &v);
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.expect("worker thread")
}

fn open_user_key(password: &str, a: &Account) -> Result<SymKey, CryptoError> {
    MasterKey::derive(password, &a.kdf)?.stretch().unwrap_key(&a.wrapped_user_key)
}

async fn prepare(server: String, email: String, password: Secret) -> Result<Attempt, String> {
    let email = email.trim().to_lowercase();
    let api = Arc::new(Api::new(Urls::from_server(&server)?));
    let kdf = api.prelogin(&email).await.map_err(|e| e.to_string())?;
    let k = kdf.clone();
    let (stretched, hash) = blocking(move || {
        MasterKey::derive(&password, &k).map(|m| (m.stretch(), m.auth_hash(&password)))
    }).await.map_err(|e| e.to_string())?;
    Ok(Attempt { api, server, email, kdf, stretched, hash, email_token: None })
}

fn sign(item: Item, data: Vec<u8>, flags: u32, reply: oneshot::Sender<Vec<u8>>) {
    tokio::task::spawn_blocking(move || {
        if let Some(sig) = agent::sign(&item, &data, flags) {
            let _ = reply.send(sig);
        }
    });
}

/// The user's folders and the organizations' shared ones, ready to show.
fn read_folders(s: &Session) -> Vec<Folder> {
    let folder = |v: &Value, name: String, org, (manage, removable)| Some(Folder {
        id: model::text(v, "id")?.to_owned(), label: name.clone(), name, org, depth: 0, writable: !model::get(v, "readOnly").as_bool().unwrap_or(false), manage, removable,
    });
    let unreadable = || "Name can't be read".to_owned();
    let mut all: Vec<Folder> = s.folders.iter()
        .filter_map(|f| folder(f, model::text(f, "name").and_then(|n| s.keys.user.decrypt_str(n).ok()).map_or_else(unreadable, |n| n.to_string()), None, (true, true)))
        .collect();
    let orgs: HashMap<&str, &str> = model::list(&s.profile, "organizations").iter()
        .filter_map(|o| Some((model::text(o, "id")?, model::text(o, "name").unwrap_or("Organization")))).collect();
    all.extend(s.collections.iter().filter_map(|c| {
        let org = model::text(c, "organizationId")?;
        let name = model::text(c, "name").and_then(|n| s.keys.orgs.get(org)?.decrypt_str(n).ok()).map(|n| n.to_string())
            // A personal space inside the organization is named after its owner.
            .filter(|n| !n.is_empty()).or_else(|| model::text(c, "defaultUserCollectionEmail").map(String::from))
            .unwrap_or_else(unreadable);
        let rights = shared::find(&s.profile, org).map_or((false, false), |o| shared::rights(o, c));
        folder(c, name, Some((org.to_owned(), orgs.get(org).copied().unwrap_or("Organization").to_owned())), rights)
    }));
    model::arrange(all)
}

/// Make an item findable by the shared folders and organization it belongs to.
fn tag(i: &mut Item, tree: &[Folder]) {
    for f in tree.iter().filter(|f| i.collections.contains(&f.id)) {
        i.search.push(("Shared folder".into(), f.name.clone()));
    }
    if let Some((_, name)) = tree.iter().filter_map(|f| f.org.as_ref()).find(|o| i.org.as_ref() == Some(&o.0)) {
        i.search.push(("Organization".into(), name.clone()));
    }
}
