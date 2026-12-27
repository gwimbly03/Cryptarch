//! The window. Draws from local state only; all slow work is in `engine`.

use crate::{
    api::Factor,
    agent, attach, backup,
    clip::Clipboard,
    engine::{self, Question, Cmd, Evt, Handle, Link, Who},
    health::Health,
    model::{Entry, Custom, Detail, Draft, Folder, Item, Kind},
    send::{self, Access, Change, NewShare, Share},
    palette::{self, Palette},
    platform::{self, Desk, Hub, Signal},
    search::{Finder, Marks},
    store::{Settings, Store},
    update::{self, State, Updater},
    util::{self, Recipe, Style, Totp},
};
use eframe::egui::{self, vec2, Align, Align2, Color32, CornerRadius, FontFamily, FontId, Key, Layout, Margin, Modifiers, RichText, Sense, Stroke, StrokeKind, TextEdit, Ui};
use std::{
    collections::{HashMap, HashSet},
    sync::{atomic::Ordering, mpsc, Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// The colours in use.
static NOW: RwLock<Palette> = RwLock::new(palette::DARK);
/// Website icons by site, and the ones still to be asked for.
static PICTURES: Mutex<Option<Pictures>> = Mutex::new(None);
#[derive(Default)]
struct Pictures {
    known: HashMap<String, Option<Picture>>,
    want: Vec<String>,
}
struct Picture {
    image: Arc<egui::ColorImage>,
    /// Belongs to the open window, so it is made again for the next one.
    texture: Option<egui::TextureHandle>,
}
fn pictures<T>(f: impl FnOnce(&mut Pictures) -> T) -> T {
    f(PICTURES.lock().unwrap().get_or_insert_default())
}

/// The open window, to repaint when the desktop's colours change.
static WINDOW: Mutex<Option<egui::Context>> = Mutex::new(None);

fn rgb(c: u32) -> Color32 {
    Color32::from_rgb((c >> 16) as u8, (c >> 8) as u8, c as u8)
}

macro_rules! colors {
    ($($name:ident)*) => { $(
        fn $name() -> Color32 {
            rgb(NOW.read().unwrap().$name)
        }
    )* };
}
colors! { base panel raised edge ink muted faint well spark alert good symbol choice_fill shard shard2 }

/// Follow the desktop shell's colours, if there are any.
pub fn watch_colors() {
    palette::watch(|| {
        if let Some(ctx) = &*WINDOW.lock().unwrap() {
            ctx.request_repaint();
        }
    });
}

const FLASH: Duration = Duration::from_millis(1800);
const ROW: f32 = 58.0;
/// Tree rows, and how far each level is indented.
const LEAF: f32 = 34.0;
const STEP: f32 = 18.0;

#[derive(PartialEq)]
enum Screen {
    Starting,
    Login,
    Factor(Vec<u8>),
    NewDevice,
    Unlock,
    Vault,
}

#[derive(Clone, PartialEq)]
enum Filter {
    All,
    Favorites,
    Kind(Kind),
    Org(String),
    /// Everything outside an organization.
    Mine,
    Health,
    Archive,
    Trash,
}

impl Filter {
    fn holds(&self, i: &Item) -> bool {
        match self {
            Filter::Trash => i.trashed,
            Filter::Archive => i.archived && !i.trashed,
            _ if i.trashed || i.archived => false,
            Filter::All | Filter::Health => true,
            Filter::Favorites => i.favorite,
            Filter::Kind(k) => i.kind == *k,
            Filter::Org(id) => i.org.as_ref() == Some(id),
            Filter::Mine => i.org.is_none(),
        }
    }
}

fn folder_name<'a>(folders: &'a [Folder], i: &Item) -> Option<&'a str> {
    let f = i.folder.as_ref()?;
    folders.iter().find(|x| x.org.is_none() && x.id == *f).map(|x| x.name.as_str())
}

/// Something that may first need the master password (the item's reprompt flag).
#[derive(Clone, Copy, PartialEq)]
enum Action {
    Show(usize),
    CopyPassword,
    CopyUsername,
    CopyCode,
    CopyField(usize),
    Edit,
    Share,
    Revisions,
    SaveFile(usize),
}

/// What a file dialog is open for.
enum Choosing {
    AddTo(String),
    Save { item: String, file: String },
    Backup,
}

#[derive(Default)]
struct BackupForm {
    password: Zeroizing<String>,
    again: Zeroizing<String>,
    master: Zeroizing<String>,
    shared: bool,
    show: bool,
    busy: bool,
    problem: String,
}

/// What was picked in a folder's menu.
enum Pick {
    Add(Option<Kind>),
    /// Make a shared folder in this organization.
    AddShared(String),
    Rename,
    Delete,
}
/// Slot in `shown` for the main password; custom fields use their own index.
const PASSWORD: usize = usize::MAX;

struct Open {
    id: String,
    detail: Detail,
    totp: Option<Totp>,
    shown: HashSet<usize>,
    verified: bool,
}

struct Editor {
    draft: Draft,
    show: bool,
    saving: bool,
    kind: Kind,
    stale: bool,
    /// Whose icon to preview, and since when that site has been typed.
    site: Option<String>,
    typed: Instant,
}

struct Placing {
    item: String,
    folders: HashSet<String>,
    busy: bool,
    problem: String,
}

/// A folder being added or renamed.
struct FolderForm {
    /// The folder to rename; None adds one.
    id: Option<String>,
    name: String,
    /// The folder it goes inside.
    parent: Option<String>,
    /// The organization it is in; None is the user's own vault.
    org: Option<String>,
    /// Everyone who can use the folder it goes inside can use this one too.
    same: bool,
    busy: bool,
    problem: String,
}

/// A site's passkey request, while the user decides.
struct PasskeyAsk {
    q: Question,
    choice: usize,
    password: Zeroizing<String>,
    show: bool,
    busy: bool,
    wrong: bool,
    since: Instant,
}

/// Which window the main thread should open next.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Window {
    Main,
    Quick,
}

/// The form for a new shared link, or for changing one.
struct ShareForm {
    /// The link being changed, as it was.
    old: Option<Box<Change>>,
    paused: bool,
    name: String,
    /// The item being shared, or None for typed text and files.
    item: Option<String>,
    password_only: bool,
    text: Zeroizing<String>,
    is_file: bool,
    file: Option<std::path::PathBuf>,
    hours: u64,
    opens: u64,
    /// 0 anyone, 1 password, 2 email addresses
    access: u8,
    password: Zeroizing<String>,
    show: bool,
    emails: String,
    hide_email: bool,
    busy: bool,
    problem: String,
    link: Option<String>,
}

impl ShareForm {
    fn new(name: String, item: Option<String>, is_file: bool) -> Self {
        ShareForm {
            old: None, paused: false, name, item, is_file, password_only: false, text: Default::default(), file: None, hours: 24, opens: 0, access: 0,
            password: Default::default(), show: false, emails: String::new(), hide_email: false, busy: false, problem: String::new(), link: None,
        }
    }

    fn change(c: Box<Change>) -> Self {
        let mut f = ShareForm::new(c.name.clone(), None, c.file.is_some());
        (f.text, f.hours, f.opens, f.hide_email, f.paused) = (c.text.clone(), 0, c.opens.into(), c.hide_email, c.paused);
        match &c.access {
            Access::Anyone => {}
            Access::Password(_) => f.access = 1,
            Access::Emails(e) => (f.access, f.emails) = (2, e.join(", ")),
        }
        f.old = Some(c);
        f
    }

    fn take_file(&mut self, p: std::path::PathBuf) {
        if self.name.is_empty() {
            self.name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        }
        self.file = Some(p);
        self.problem.clear();
    }
}

/// A row of the folder tree.
#[derive(Clone)]
enum Node {
    /// My vault (None) or an organization (its index in `folders`).
    Root(Option<usize>),
    Folder(usize),
    Item(usize),
}

#[derive(Clone)]
struct Line {
    node: Node,
    depth: usize,
    /// Items inside, for folders.
    count: usize,
    open: bool,
}

/// Lays out the tree. `shown` holds positions in `items`, in display order.
/// While searching, folders with matches are open and the rest are left out.
fn grow(folders: &[Folder], items: &[Item], shown: &[usize], open: &HashSet<String>, searching: bool) -> Vec<Line> {
    // Each folder's own items, then totals including the folders below it.
    let place: HashMap<&str, usize> = folders.iter().enumerate().map(|(n, f)| (f.id.as_str(), n)).collect();
    let mut own: Vec<Vec<usize>> = vec![vec![]; folders.len()];
    let mut loose: HashMap<Option<&str>, Vec<usize>> = HashMap::new();
    for &n in shown {
        let i = &items[n];
        let mut homes: Vec<usize> = i.collections.iter().chain(&i.folder).filter_map(|id| place.get(id.as_str()).copied()).collect();
        homes.sort_unstable();
        homes.dedup();
        if homes.is_empty() {
            loose.entry(i.org.as_deref()).or_default().push(n);
        }
        for h in homes {
            own[h].push(n);
        }
    }
    let end = |n: usize| (n + 1..folders.len()).find(|&m| folders[m].depth <= folders[n].depth || folders[m].org != folders[n].org).unwrap_or(folders.len());
    let within = |from: usize, to: usize| {
        let mut all: Vec<usize> = own[from..to].iter().flatten().copied().collect();
        all.sort_unstable();
        all.dedup();
        all
    };

    fn branch(n: usize, end: &dyn Fn(usize) -> usize, emit: &mut dyn FnMut(usize, usize) -> bool, leaves: &mut dyn FnMut(usize)) {
        let stop = end(n);
        if emit(n, stop) {
            let mut m = n + 1;
            while m < stop {
                branch(m, end, emit, leaves);
                m = end(m);
            }
            leaves(n);
        }
    }

    let mut roots: Vec<(Option<usize>, usize, usize)> = vec![];
    let mine = folders.iter().take_while(|f| f.org.is_none()).count();
    roots.push((None, 0, mine));
    let mut at = mine;
    while at < folders.len() {
        let to = (at..folders.len()).find(|&m| folders[m].org != folders[at].org).unwrap_or(folders.len());
        roots.push((Some(at), at, to));
        at = to;
    }
    let out = std::cell::RefCell::new(vec![]);
    for (root, from, to) in roots {
        let org = root.and_then(|n| folders[n].org.as_ref()).map(|o| o.0.as_str());
        let rest = loose.remove(&org).unwrap_or_default();
        let count = within(from, to).len() + rest.len();
        if count == 0 && (searching || from == to) {
            continue;
        }
        let is_open = searching || !open.contains(&format!("closed:{}", org.unwrap_or("")));
        out.borrow_mut().push(Line { node: Node::Root(root), depth: 0, count, open: is_open });
        if !is_open {
            continue;
        }
        let mut n = from;
        while n < to {
            branch(n, &end, &mut |n, stop| {
                let count = within(n, stop).len();
                if searching && count == 0 {
                    return false;
                }
                let is_open = searching || open.contains(&folders[n].id);
                out.borrow_mut().push(Line { node: Node::Folder(n), depth: folders[n].depth + 1, count, open: is_open });
                is_open
            }, &mut |n| out.borrow_mut().extend(own[n].iter().map(|&i| Line { node: Node::Item(i), depth: folders[n].depth + 2, count: 0, open: false })));
            n = end(n);
        }
        out.borrow_mut().extend(rest.iter().map(|&i| Line { node: Node::Item(i), depth: 1, count: 0, open: false }));
    }
    // Items of an organization that has no folders to show them under.
    let mut out = out.into_inner();
    let mut left: Vec<usize> = loose.into_values().flatten().collect();
    left.sort_unstable();
    out.extend(left.into_iter().map(|i| Line { node: Node::Item(i), depth: 0, count: 0, open: false }));
    out
}

struct SshAsk {
    ask: u64,
    name: String,
    print: String,
    protected: bool,
}

pub struct App {
    hub: Hub,
    signals: mpsc::Receiver<Signal>,
    desk: Desk,
    /// The window to open once the current one has closed.
    want: Option<Window>,
    now: Window,
    quit: bool,
    /// The window opened by itself for a question; close it again afterwards.
    popped: bool,
    had_focus: bool,
    ssh_asks: Vec<SshAsk>,
    passkey: Option<PasskeyAsk>,
    health: HashMap<String, Health>,
    leaks_checked: bool,
    checking: bool,
    /// The item whose earlier passwords are showing, and which are revealed.
    revisions: Option<(String, HashSet<usize>, Option<usize>)>,
    generator: Option<Zeroizing<String>>,
    shares: Vec<Share>,
    show_shares: bool,
    share: Option<ShareForm>,
    /// The file picker runs on its own thread and answers here.
    picking: Option<mpsc::Receiver<Option<std::path::PathBuf>>>,
    autostart: bool,
    h: Handle,
    clip: Clipboard,
    settings: Settings,
    /// Accounts on this computer, and the one on screen.
    accounts: Vec<Who>,
    at: Option<String>,
    screen: Screen,
    busy: bool,
    password: Zeroizing<String>,
    /// Whether the password box on screen shows its text.
    show_pw: bool,
    /// The current notice is good news, not a problem.
    good: bool,
    code: String,
    provider: u8,
    focus: bool,
    notice: Option<(String, Instant)>,
    link: Link,
    items: Vec<Item>,
    folders: Vec<Folder>,
    /// The folder chosen in the tree, where new items go.
    at_folder: Option<String>,
    lines: Vec<Line>,
    /// Folders open in the tree. My vault and organizations start open, and
    /// are listed as `closed:<id>` when shut.
    opened: HashSet<String>,
    /// The tree row last chosen; an item can be in several folders.
    cursor: Option<usize>,
    filter: Filter,
    query: String,
    visible: Vec<usize>,
    finder: Finder,
    stale: bool,
    open: Option<Open>,
    editor: Option<Editor>,
    new_folder: Option<FolderForm>,
    /// The folder to delete, once the user is sure, and its name typed as proof.
    drop_folder: Option<String>,
    typed_name: String,
    /// Generated passwords used lately, and those shown in the open list.
    made: Vec<crate::made::Made>,
    made_open: Option<HashSet<String>>,
    /// Organizations the user can make shared folders in.
    orgs: Vec<crate::shared::Org>,
    /// An item and the shared folders ticked for it.
    placing: Option<Placing>,
    /// Items chosen together, and where a Shift+click starts from.
    picked: HashSet<String>,
    anchor: Option<String>,
    /// Where the chosen items would go; the empty text is no folder.
    move_to: Option<String>,
    sure: bool,
    choosing: Option<(Choosing, mpsc::Receiver<Option<std::path::PathBuf>>)>,
    /// The item a file is being added to, saved from or deleted from.
    file_busy: Option<String>,
    /// A file to delete, once the user is sure.
    drop_file: Option<String>,
    backup: Option<BackupForm>,
    ask: Option<(Action, Zeroizing<String>, bool)>,
    confirm_trash: bool,
    show_settings: bool,
    settings_tab: usize,
    /// A browser asking to connect: (code, fingerprint).
    pairing: Option<(String, String)>,
    updates: Option<Updater>,
    /// Start the version just installed after quitting.
    restart: bool,
    flash: HashMap<String, Instant>,
    scroll_to: bool,
    was_focused: bool,
}

impl App {
    pub fn new(hub: Hub, signals: mpsc::Receiver<Signal>) -> Self {
        let store = Store::open();
        let settings = store.settings();
        let news = hub.clone();
        let newer = hub.clone();
        App {
            desk: Desk::start(hub.clone(), &settings.shortcut),
            hub,
            signals,
            want: None,
            now: Window::Main,
            quit: false,
            popped: false,
            had_focus: false,
            ssh_asks: vec![],
            passkey: None,
            health: HashMap::new(),
            leaks_checked: false,
            checking: false,
            revisions: None,
            generator: None,
            shares: vec![],
            show_shares: false,
            share: None,
            picking: None,
            autostart: platform::starts_at_sign_in(),
            updates: Updater::start(store.dir(), settings.updates, move || newer.send(Signal::News)),
            restart: false,
            h: engine::start(store, move |_| news.send(Signal::News)),
            clip: Clipboard::new(),
            settings,
            accounts: vec![],
            at: None,
            screen: Screen::Starting,
            busy: false,
            password: Default::default(),
            show_pw: false,
            good: false,
            code: String::new(),
            provider: 0,
            focus: true,
            notice: None,
            link: Link::Connecting,
            items: vec![],
            folders: vec![],
            at_folder: None,
            lines: vec![],
            opened: HashSet::new(),
            cursor: None,
            filter: Filter::All,
            query: String::new(),
            visible: vec![],
            finder: Finder::default(),
            stale: true,
            open: None,
            editor: None,
            new_folder: None,
            drop_folder: None,
            typed_name: String::new(),
            made: vec![],
            made_open: None,
            orgs: vec![],
            placing: None,
            picked: HashSet::new(),
            anchor: None,
            move_to: None,
            sure: false,
            choosing: None,
            file_busy: None,
            drop_file: None,
            backup: None,
            ask: None,
            confirm_trash: false,
            show_settings: false,
            settings_tab: 0,
            pairing: None,
            flash: HashMap::new(),
            scroll_to: false,
            was_focused: true,
        }
    }

    /// Runs between windows. Handles news, such as locking, while nothing is
    /// shown, and returns the next window to open or None to quit.
    pub fn next(&mut self) -> Option<Window> {
        self.hub.attach(None);
        loop {
            if self.quit {
                return None;
            }
            if let Some(w) = self.want.take() {
                self.now = w;
                return Some(w);
            }
            match self.signals.recv().ok()? {
                Signal::Show => self.want = Some(Window::Main),
                Signal::Quick => self.want = Some(Window::Quick),
                Signal::Quit => self.quit = true,
                Signal::News => {}
            }
            self.events(None);
        }
    }

    pub fn opened(&mut self, ctx: &egui::Context) {
        self.follow_theme(ctx);
        style(ctx);
        self.hub.attach(Some(ctx.clone()));
        self.focus = true;
        self.had_focus = false;
        self.was_focused = true;
        self.busy = false;
        if self.now == Window::Quick {
            self.filter = Filter::All;
            self.query.clear();
            self.stale = true;
        }
    }

    pub fn closed(&mut self) {
        pictures(|p| p.known.values_mut().flatten().for_each(|x| x.texture = None));
        self.password = Default::default();
        self.generator = None;
        // Questions left open count as a no, unless another window takes over.
        if self.want.is_some() {
            return;
        }
        self.answer_browser(false);
        while !self.ssh_asks.is_empty() {
            self.answer_ssh(false, false);
        }
        self.passkey = None;
        self.h.send(Cmd::DropPasskeys);
        self.popped = false;
        if !self.settings.keep_running && self.want.is_none() {
            self.quit = true;
        }
    }

    /// Bring up the main window, whatever is showing now.
    fn raise(&mut self, ctx: Option<&egui::Context>) {
        match ctx {
            Some(c) if self.now == Window::Main => show_window(c),
            Some(c) => {
                self.want = Some(Window::Main);
                c.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            None => self.want = Some(Window::Main),
        }
    }

    fn save_settings(&self) {
        self.h.send(Cmd::Settings(self.settings.clone()));
    }

    fn say(&mut self, s: impl Into<String>) {
        self.notice = Some((s.into(), Instant::now()));
        self.good = false;
    }

    fn go(&mut self, s: Screen) {
        self.screen = s;
        self.busy = false;
        self.focus = true;
        self.show_pw = false;
        self.code.clear();
    }

    /// Drop everything decrypted, including text-field undo history.
    fn wipe(&mut self, ctx: Option<&egui::Context>) {
        self.clip.clear_pending();
        self.health.clear();
        self.leaks_checked = false;
        self.checking = false;
        self.generator = None;
        self.revisions = None;
        self.shares.clear();
        self.show_shares = false;
        self.share = None;
        self.picking = None;
        self.ssh_asks.clear();
        self.passkey = None;
        self.items = vec![];
        self.folders = vec![];
        self.visible = vec![];
        self.lines = vec![];
        self.opened.clear();
        self.cursor = None;
        self.open = None;
        pictures(|p| *p = Pictures::default());
        self.editor = None;
        self.new_folder = None;
        self.drop_folder = None;
        self.orgs = vec![];
        self.made = vec![];
        self.made_open = None;
        self.placing = None;
        self.picked.clear();
        self.anchor = None;
        self.move_to = None;
        self.sure = false;
        self.choosing = None;
        self.file_busy = None;
        self.drop_file = None;
        self.backup = None;
        self.at_folder = None;
        self.ask = None;
        self.pairing = None;
        self.flash.clear();
        self.query.clear();
        self.finder.set("");
        self.filter = Filter::All;
        self.password = Default::default();
        self.notice = None;
        self.show_settings = false;
        self.confirm_trash = false;
        if let Some(c) = ctx {
            c.data_mut(|d| d.clear());
        }
    }

    /// The program to start after quitting, if an update asked for that.
    pub fn updated(&self) -> Option<std::path::PathBuf> {
        self.updates.as_ref().filter(|_| self.restart).map(|u| u.exe.clone())
    }

    /// What the update button says, and whether it can be clicked.
    fn update_text(&self) -> Option<(String, bool)> {
        let updater = self.updates.as_ref()?;
        if !updater.can_install { return None; }
        Some(match &updater.state {
            State::Found(v) if updater.uses_installer => (format!("Update & restart ({v})"), true),
            State::Found(v) => (format!("Update to {v}"), true),
            State::Installing => ("Installing…".into(), false),
            State::Fetching(v) => (format!("Downloading {v}…"), false),
            State::Done(_) => ("Restart to update".into(), true),
            _ => return None,
        })
    }

    fn update_now(&mut self, ctx: &egui::Context) {
        let Some(u) = &mut self.updates else { return };
        match &u.state {
            State::Found(_) if u.uses_installer && self.editor.is_some() => self.say("Save or cancel your changes first."),
            State::Found(_) if u.uses_installer && (self.file_busy.is_some() || self.backup.as_ref().is_some_and(|b| b.busy)) =>
                self.say("Wait for the file to finish first."),
            State::Found(v) => {
                u.state = State::Fetching(v.clone());
                u.ask(update::Ask::Install);
            }
            // Leaving would throw away what was typed.
            State::Done(_) if self.editor.is_some() => self.say("Save or cancel your changes first."),
            State::Done(_) if self.file_busy.is_some() || self.backup.as_ref().is_some_and(|b| b.busy) => self.say("Wait for the file to finish first."),
            State::Done(_) => {
                (self.restart, self.quit) = (true, true);
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            _ => {}
        }
    }

    fn events(&mut self, ctx: Option<&egui::Context>) {
        while let Some(s) = self.updates.as_ref().and_then(|u| u.rx.try_recv().ok()) {
            if let State::Failed(e) = &s {
                self.say(e.clone());
            }
            if let Some(u) = &mut self.updates {
                // Restart from this unelevated process, never from the installer.
                if u.uses_installer && matches!(s, State::Done(_)) && self.editor.is_none()
                    && self.file_busy.is_none() && !self.backup.as_ref().is_some_and(|b| b.busy) {
                    (self.restart, self.quit) = (true, true);
                    if let Some(ctx) = ctx {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
                u.state = s;
            }
        }
        while let Ok(e) = self.h.rx.try_recv() {
            match e {
                Evt::SignedOut(why) => {
                    self.wipe(ctx);
                    self.go(Screen::Login);
                    if let Some(w) = why {
                        self.say(w);
                    }
                }
                Evt::Accounts { all, at } => {
                    if let Some(w) = all.iter().find(|w| at.as_ref() == Some(&w.id)) {
                        (self.settings.server, self.settings.email) = (w.server.clone(), w.email.clone());
                    }
                    (self.accounts, self.at) = (all, at);
                }
                Evt::Switched => {
                    self.wipe(ctx);
                    self.go(Screen::Starting);
                }
                Evt::AddAccount => {
                    self.wipe(ctx);
                    self.settings.email.clear();
                    self.settings.server.clear();
                    self.go(Screen::Login);
                }
                Evt::Locked => {
                    self.wipe(ctx);
                    self.go(Screen::Unlock);
                }
                Evt::TwoFactor(p) => {
                    self.password = Default::default();
                    self.provider = [0, 3, 1].into_iter().find(|x| p.contains(x)).unwrap_or(255);
                    if self.provider == 1 {
                        self.h.send(Cmd::SendEmailCode);
                    }
                    self.go(Screen::Factor(p));
                }
                Evt::NewDevice => {
                    self.password = Default::default();
                    self.go(Screen::NewDevice);
                }
                Evt::Made(m) => self.made = m,
                Evt::Orgs(o) => self.orgs = o,
                Evt::Placed(Ok(())) => {
                    self.placing = None;
                    self.say("Shared folders changed");
                    self.good = true;
                }
                Evt::Placed(Err(e)) => match &mut self.placing {
                    Some(p) => (p.busy, p.problem) = (false, e),
                    None => self.say(e),
                },
                Evt::Vault { mut items, folders } => {
                    if self.screen != Screen::Vault {
                        self.password = Default::default();
                        self.notice = None;
                        self.go(Screen::Vault);
                    } else if !self.items.is_empty() {
                        // Point out what a background sync brought in.
                        let old: HashMap<&str, &str> = self.items.iter().map(|i| (i.id.as_str(), i.revision.as_str())).collect();
                        let now = Instant::now();
                        for i in &items {
                            if old.get(i.id.as_str()) != Some(&i.revision.as_str()) {
                                self.flash.insert(i.id.clone(), now);
                            }
                        }
                    }
                    items.sort_unstable_by(|a, b| (&a.sort, &a.id).cmp(&(&b.sort, &b.id)));
                    self.items = items;
                    self.folders = folders;
                    let gone = match &self.filter {
                        Filter::Org(o) => !self.folders.iter().any(|x| x.org.as_ref().is_some_and(|y| y.0 == *o)),
                        _ => false,
                    };
                    if gone {
                        self.filter = Filter::All;
                    }
                    self.stale = true;
                    self.reopen();
                }
                Evt::Upsert { item, live } => {
                    self.items.retain(|i| i.id != item.id);
                    let at = self.items.partition_point(|i| (&i.sort, &i.id) < (&item.sort, &item.id));
                    let id = item.id.clone();
                    if live {
                        self.flash.insert(id.clone(), Instant::now());
                        if let Some(e) = &mut self.editor {
                            e.stale |= e.draft.id.as_ref() == Some(&id);
                        }
                    }
                    self.items.insert(at, *item);
                    self.stale = true;
                    if self.open.as_ref().is_some_and(|o| o.id == id) {
                        self.reopen();
                    }
                }
                Evt::Remove(id) => {
                    self.items.retain(|i| i.id != id);
                    self.stale = true;
                    if self.open.as_ref().is_some_and(|o| o.id == id) {
                        self.open = None;
                    }
                }
                Evt::Saved(id) => {
                    self.busy = false;
                    if self.editor.as_ref().is_some_and(|e| e.saving) {
                        self.editor = None;
                        self.focus = true;
                        self.select(&id);
                        self.scroll_to = true;
                    }
                }
                Evt::FolderAdded(Ok(id)) => {
                    self.new_folder = None;
                    // Open the way to it.
                    if let Some(n) = self.folders.iter().position(|f| f.id == id) {
                        let mut depth = self.folders[n].depth;
                        for f in self.folders[..n].iter().rev() {
                            if f.depth < depth {
                                self.opened.insert(f.id.clone());
                                depth = f.depth;
                            }
                        }
                    }
                    let root = self.folders.iter().find(|f| f.id == id).and_then(|f| f.org.as_ref()).map_or("", |o| &o.0);
                    self.opened.remove(&format!("closed:{root}"));
                    self.at_folder = Some(id);
                    self.stale = true;
                    self.say("Folder added");
                    self.good = true;
                }
                Evt::FolderAdded(Err(e)) => match &mut self.new_folder {
                    Some(f) => (f.busy, f.problem) = (false, e),
                    None => self.say(e),
                },
                Evt::FolderChanged(Ok(s)) => {
                    self.new_folder = None;
                    self.say(s);
                    self.good = true;
                }
                Evt::FolderChanged(Err(e)) => match &mut self.new_folder {
                    Some(f) => (f.busy, f.problem) = (false, e),
                    None => self.say(e),
                },
                Evt::File(item, r) => {
                    if self.file_busy.as_ref() == Some(&item) {
                        self.file_busy = None;
                    }
                    self.good = r.is_ok();
                    self.notice = Some((r.unwrap_or_else(|e| e), Instant::now()));
                }
                Evt::BackedUp(Ok(s)) => {
                    self.backup = None;
                    self.say(s);
                    self.good = true;
                }
                Evt::BackedUp(Err(e)) => match &mut self.backup {
                    Some(b) => {
                        (b.busy, b.problem) = (false, e);
                        b.master = Default::default();
                    }
                    None => self.say(e),
                },
                Evt::Verified { item, ok } => {
                    let Some((action, pw, busy)) = &mut self.ask else { continue };
                    *busy = false;
                    pw.clear();
                    let action = *action;
                    if self.open.as_ref().is_some_and(|o| o.id == item) {
                        if ok {
                            self.ask = None;
                            if let Some(o) = &mut self.open {
                                o.verified = true;
                            }
                            self.act(action);
                        } else {
                            self.say("That master password isn't right.");
                        }
                    }
                }
                Evt::Link(l) => {
                    if l == Link::Live && self.link != Link::Live {
                        // Icons that couldn't be fetched may work now.
                        pictures(|p| p.known.retain(|_, v| v.is_some()));
                    }
                    self.link = l;
                }
                Evt::Icon { site, png } => {
                    let image = png.and_then(|b| crate::icons::pixels(&b)).map(|rgba| {
                        let side = crate::icons::SIZE as usize;
                        Picture { image: Arc::new(egui::ColorImage::from_rgba_unmultiplied([side, side], &rgba)), texture: None }
                    });
                    pictures(|p| p.known.insert(site, image));
                }
                Evt::Pair { code, print } => {
                    self.pairing = Some((code, print));
                    self.popped |= ctx.is_none();
                    self.raise(ctx);
                }
                Evt::SshAsk { ask, name, print, protected } => {
                    self.ssh_asks.push(SshAsk { ask, name, print, protected });
                    self.popped |= ctx.is_none();
                    self.raise(ctx);
                }
                Evt::Passkey(q) => {
                    self.passkey = Some(PasskeyAsk { q, choice: 0, password: Default::default(), show: false, busy: false, wrong: false, since: Instant::now() });
                    self.popped |= ctx.is_none();
                    self.raise(ctx);
                }
                Evt::PasskeyWrong(ask) => {
                    if let Some(p) = self.passkey.as_mut().filter(|p| p.q.ask == ask) {
                        (p.busy, p.wrong) = (false, true);
                        p.password = Default::default();
                    }
                }
                Evt::PasskeyGone(ask) => {
                    if self.passkey.take_if(|p| p.q.ask == ask).is_some() {
                        if let Some(c) = ctx {
                            self.answered(c);
                        }
                    }
                }
                Evt::Show => self.raise(ctx),
                Evt::Quick => match ctx {
                    None => self.want = Some(Window::Quick),
                    Some(_) => self.hub.send(Signal::Quick),
                },
                Evt::Shares(all) => self.shares = all,
                Evt::Shared(result) => {
                    if let Some(f) = &mut self.share {
                        f.busy = false;
                        match result {
                            Ok(link) => f.link = Some(link),
                            Err(e) => f.problem = e,
                        }
                    }
                }
                Evt::ShareNow(c) => {
                    if self.show_shares && self.share.is_none() {
                        self.share = Some(ShareForm::change(c));
                    }
                }
                Evt::ShareChanged(Ok(())) => {
                    self.share.take_if(|f| f.old.is_some());
                    self.say("Link changed");
                    self.good = true;
                }
                Evt::ShareChanged(Err(e)) => match &mut self.share {
                    Some(f) if f.old.is_some() => (f.busy, f.problem) = (false, e),
                    _ => self.say(e),
                },
                Evt::ShareFile => {
                    if self.screen == Screen::Vault {
                        self.share = Some(ShareForm::new(String::new(), None, true));
                    }
                    self.raise(ctx);
                }
                Evt::ShowItem(id) => {
                    self.filter = Filter::All;
                    self.query.clear();
                    self.stale = true;
                    self.editor = None;
                    self.select(&id);
                    self.scroll_to = true;
                    self.raise(ctx);
                }
                Evt::Copy { what, text, secret } => {
                    let clear = secret.then(|| Duration::from_secs(self.settings.clear_seconds));
                    self.clip.copy(&text, clear);
                    if ctx.is_some() {
                        self.say(format!("{what} copied"));
                    }
                }
                Evt::Recipe(new) => self.settings.recipe = new,
                Evt::Health { found, leaks_checked } => {
                    self.health = found;
                    self.leaks_checked = leaks_checked;
                    self.checking = false;
                    self.stale |= self.filter == Filter::Health;
                }
                Evt::Info(s) => {
                    self.busy = false;
                    self.say(s);
                    self.good = true;
                }
                Evt::Notice(s) => {
                    self.busy = false;
                    self.checking = false;
                    if let Some(e) = &mut self.editor {
                        e.saving = false;
                    }
                    self.say(s);
                }
            }
        }
    }

    fn item(&self, id: &str) -> Option<&Item> {
        self.items.iter().find(|i| i.id == id)
    }

    fn select(&mut self, id: &str) {
        self.confirm_trash = false;
        self.drop_file = None;
        self.ask = None;
        self.open = self.item(id).map(|i| {
            let detail = i.open();
            Open { id: i.id.clone(), totp: Totp::parse(&detail.totp), detail, shown: HashSet::new(), verified: false }
        });
    }

    /// Refresh the open item after a change, keeping what is revealed.
    fn reopen(&mut self) {
        if let Some(o) = self.open.take() {
            self.select(&o.id);
            if let Some(n) = &mut self.open {
                n.verified = o.verified;
                n.shown = o.shown;
            }
        }
    }

    fn act(&mut self, a: Action) {
        let Some(o) = &mut self.open else { return };
        let Some(item) = self.items.iter().find(|i| i.id == o.id) else { return };
        if item.reprompt && !o.verified && a != Action::CopyUsername {
            self.ask = Some((a, Default::default(), false));
            self.show_pw = false;
            self.focus = true;
            return;
        }
        let clear = Some(Duration::from_secs(self.settings.clear_seconds));
        let what = match a {
            Action::Show(i) => {
                if !o.shown.remove(&i) {
                    o.shown.insert(i);
                }
                return;
            }
            Action::Revisions => {
                self.revisions = Some((item.id.clone(), HashSet::new(), None));
                return;
            }
            Action::Share => {
                self.share = Some(ShareForm::new(item.name.clone(), Some(item.id.clone()), false));
                return;
            }
            Action::SaveFile(n) => {
                let Some(a) = item.attachments().into_iter().nth(n) else { return };
                self.choose(Choosing::Save { item: item.id.clone(), file: a.id }, attach::safe_name(&a.name));
                return;
            }
            Action::Edit => {
                let mut draft = item.draft();
                if let (Some(org), [at], true) = (&item.org, &item.collections[..], item.can_view) {
                    if self.folders.iter().any(|f| f.id == *at && f.writable) {
                        draft.shared = Some((org.clone(), at.clone()));
                    }
                }
                let kind = item.kind;
                self.editor = Some(Editor { draft, show: false, saving: false, kind, stale: false, site: None, typed: Instant::now() });
                self.focus = true;
                return;
            }
            Action::CopyPassword if !o.detail.password.is_empty() => {
                self.clip.copy(&o.detail.password, clear);
                "Password".to_owned()
            }
            Action::CopyUsername if !o.detail.username.is_empty() => {
                self.clip.copy(&o.detail.username, None);
                "Username".to_owned()
            }
            Action::CopyCode => {
                let Some(t) = &o.totp else { return };
                self.clip.copy(&t.code(util::unix_now()).0, clear);
                "Code".into()
            }
            Action::CopyField(i) => {
                let Some(f) = o.detail.fields.get(i) else { return };
                self.clip.copy(&f.value, clear.filter(|_| f.hidden || item.kind == Kind::Card));
                f.label.clone()
            }
            _ => return,
        };
        self.say(format!("{what} copied"));
    }

    fn copy_plain(&mut self, what: &str, s: &str) {
        if !s.is_empty() {
            self.clip.copy(s, None);
            self.say(format!("{what} copied"));
        }
    }

    /// Start what was picked in an add menu; `None` is a folder.
    fn add(&mut self, what: Option<Kind>) {
        match what {
            Some(k) => self.new_item(k),
            None => {
                let at = self.at_folder.as_ref().and_then(|id| self.folders.iter().find(|f| f.id == *id));
                let org = at.and_then(|f| f.org.as_ref()).map(|o| o.0.clone()).filter(|o| self.orgs.iter().any(|x| x.id == *o));
                // In an organization where the user can't add folders, it becomes their own.
                let parent = at.filter(|f| f.org.as_ref().map(|o| &o.0) == org.as_ref()).map(|f| f.id.clone());
                self.new_folder = Some(FolderForm { id: None, name: String::new(), parent, org, same: false, busy: false, problem: String::new() });
                self.focus = true;
            }
        }
    }

    fn new_item(&mut self, kind: Kind) {
        let at = self.at_folder.as_ref().and_then(|id| self.folders.iter().find(|x| x.id == *id));
        let (mut folder, mut shared) = (None, None);
        match at {
            Some(f) if !f.writable => {
                let text = format!("You can't add to {}, so this goes in your own vault.", f.label);
                self.say(text);
            }
            Some(f) => match &f.org {
                Some(o) => shared = Some((o.0.clone(), f.id.clone())),
                None => folder = Some(f.id.clone()),
            },
            None => {}
        }
        let special = match kind {
            Kind::Ssh => vec![("privateKey".to_owned(), Default::default())],
            k => k.form().iter().map(|e| (e.key.to_owned(), Default::default())).collect(),
        };
        let password = if kind == Kind::Login { self.settings.recipe.make() } else { Default::default() };
        self.editor = Some(Editor {
            draft: Draft { kind, folder, shared, special, password, custom: Some(vec![]), ..Default::default() },
            show: false, saving: false, kind, stale: false, site: None, typed: Instant::now(),
        });
        self.focus = true;
    }

    fn refilter(&mut self) {
        if !std::mem::take(&mut self.stale) {
            return;
        }
        let mut on_shelf: Vec<usize> = (0..self.items.len()).filter(|&n| self.filter.holds(&self.items[n])).collect();
        if self.filter == Filter::Health {
            let urgency = |n: &usize| self.health.get(&self.items[*n].id).map_or(0, Health::urgency);
            on_shelf.retain(|n| urgency(n) > 0);
            on_shelf.sort_by_key(|n| std::cmp::Reverse(urgency(n)));
        }
        self.finder.set(&self.query);
        self.visible = if self.finder.is_empty() { on_shelf } else {
            let folders = &self.folders;
            self.finder.search(&self.items, &on_shelf, |i| folder_name(folders, i))
        };
        self.lines = if self.in_tree() {
            grow(&self.folders, &self.items, &self.visible, &self.opened, !self.finder.is_empty())
        } else {
            vec![]
        };
    }

    /// Lists such as Trash are short and flat even when the tree is on.
    fn in_tree(&self) -> bool {
        self.now == Window::Main && !matches!(self.filter, Filter::Health | Filter::Trash | Filter::Archive)
    }

    fn line_item(&self, n: usize) -> Option<&Item> {
        match self.lines.get(n)?.node {
            Node::Item(i) => self.items.get(i),
            _ => None,
        }
    }

    /// The tree row of the open item, keeping to the one last chosen.
    fn cursor_line(&self) -> Option<usize> {
        let id = &self.open.as_ref()?.id;
        self.cursor.filter(|&c| self.line_item(c).is_some_and(|i| i.id == *id))
            .or_else(|| (0..self.lines.len()).find(|&n| self.line_item(n).is_some_and(|i| i.id == *id)))
    }

    /// Open the folders above the open item, so its row exists.
    fn reveal(&mut self) {
        let Some(i) = self.open.as_ref().and_then(|o| self.item(&o.id)) else { return };
        let mut open = vec![];
        if let Some(n) = self.folders.iter().position(|f| i.folder.as_ref() == Some(&f.id) || i.collections.contains(&f.id)) {
            let mut depth = usize::MAX;
            for f in self.folders[..=n].iter().rev() {
                if f.depth < depth {
                    open.push(f.id.clone());
                    depth = f.depth;
                }
                if depth == 0 {
                    break;
                }
            }
        }
        let root = format!("closed:{}", if i.folder.is_some() { "" } else { i.org.as_deref().unwrap_or("") });
        self.opened.remove(&root);
        self.opened.extend(open);
        self.stale = true;
        self.refilter();
    }

    fn step(&mut self, by: isize) {
        if self.in_tree() {
            let from = self.cursor_line().map_or(if by >= 0 { -1 } else { self.lines.len() as isize }, |n| n as isize);
            let mut n = from + if by == 0 { 1 } else { by.signum() };
            while n >= 0 && (n as usize) < self.lines.len() {
                if let Some(id) = self.line_item(n as usize).map(|i| i.id.clone()) {
                    self.select(&id);
                    self.cursor = Some(n as usize);
                    self.scroll_to = true;
                    return;
                }
                n += 1isize * if by < 0 { -1 } else { 1 };
            }
            return;
        }
        if self.visible.is_empty() {
            return;
        }
        let at = self.open.as_ref().and_then(|o| self.visible.iter().position(|&n| self.items[n].id == o.id));
        let to = match at {
            Some(p) => (p as isize + by).clamp(0, self.visible.len() as isize - 1) as usize,
            None => 0,
        };
        let id = self.items[self.visible[to]].id.clone();
        self.select(&id);
        self.scroll_to = true;
    }

    fn keys(&mut self, ctx: &egui::Context) {
        let hit = |m: Modifiers, k: Key| ctx.input_mut(|i| i.consume_key(m, k));
        if hit(Modifiers::COMMAND, Key::L) {
            self.h.send(Cmd::Lock);
        }
        // An open menu has the keyboard to itself.
        if egui::Popup::is_any_open(ctx) {
            return;
        }
        if self.ask.is_some() || self.show_settings || self.pairing.is_some() || self.generator.is_some() || self.revisions.is_some() || self.share.is_some() || self.new_folder.is_some() || self.drop_folder.is_some() || self.placing.is_some() || self.backup.is_some() || self.show_shares || !self.ssh_asks.is_empty() || self.passkey.is_some() {
            if hit(Modifiers::NONE, Key::Escape) {
                self.ask = None;
                self.show_settings = false;
                self.generator = None;
                self.made_open = None;
                self.revisions = None;
                self.new_folder = None;
                self.drop_folder = None;
                self.placing = None;
                self.backup = None;
                if self.share.take().is_none() {
                    self.show_shares = false;
                }
                self.answer_browser(false);
                self.answer_ssh(false, false);
                self.answer_passkey(None, false);
            }
            return;
        }
        if let Some(e) = &self.editor {
            if hit(Modifiers::COMMAND, Key::S) && !e.saving {
                self.save();
            } else if hit(Modifiers::NONE, Key::Escape) {
                self.editor = None;
                self.focus = true;
            }
            return;
        }
        let typing = ctx.memory(|m| m.focused().is_none())
            && ctx.input(|i| i.events.iter().any(|e| matches!(e, egui::Event::Text(_))));
        if typing {
            ctx.input(|i| i.events.iter().for_each(|e| if let egui::Event::Text(t) = e { self.query.push_str(t) }));
            self.stale = true;
            self.refilter();
            match self.visible.first().map(|&n| self.items[n].id.clone()) {
                Some(id) => self.select(&id),
                None => self.open = None,
            }
        }
        if hit(Modifiers::COMMAND, Key::F) || typing {
            self.focus = true;
        }
        if hit(Modifiers::COMMAND, Key::N) {
            self.new_item(Kind::Login);
        }
        if hit(Modifiers::NONE, Key::ArrowDown) {
            self.step(1);
        }
        if hit(Modifiers::NONE, Key::ArrowUp) {
            self.step(-1);
        }
        if hit(Modifiers::NONE, Key::Escape) {
            self.picked.clear();
            self.query.clear();
            self.stale = true;
            self.focus = true;
        }
        if hit(Modifiers::NONE, Key::Enter) {
            self.keep_visible_open();
            self.act(Action::CopyPassword);
        }
        if hit(Modifiers::COMMAND, Key::P) {
            self.act(Action::CopyPassword);
        }
        if hit(Modifiers::COMMAND, Key::T) {
            self.act(Action::CopyCode);
        }
        if hit(Modifiers::COMMAND, Key::U) {
            if let Some(u) = self.open.as_ref().map(|o| o.detail.username.clone()) {
                self.copy_plain("Username", &u);
            }
        }
    }

    fn save(&mut self) {
        let Some(e) = &mut self.editor else { return };
        if e.draft.name.trim().is_empty() {
            return self.say("Give the item a name first.");
        }
        e.saving = true;
        let d = e.draft.clone();
        self.h.send(Cmd::Save(d));
    }

    // ---- signed-out screens ----

    fn gate(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default().frame(egui::Frame::new().fill(base())).show(ctx, |ui| {
            let h = ui.available_height();
            ui.vertical_centered(|ui| {
                ui.add_space((h * 0.5 - 260.0).max(16.0));
                let (spot, _) = ui.allocate_exact_size(vec2(60.0, 60.0), Sense::hover());
                mark(ui.painter(), spot);
                ui.add_space(14.0);
                let left = ui.max_rect().center().x - 200.0;
                let spot = egui::Rect::from_min_size(egui::pos2(left, ui.cursor().top()), vec2(400.0, ui.available_height()));
                ui.scope_builder(egui::UiBuilder::new().max_rect(spot).layout(Layout::top_down(Align::Min)), |ui| {
                egui::Frame::new().fill(panel()).stroke(Stroke::new(1.0_f32, raised())).corner_radius(14).inner_margin(28).show(ui, |ui| {
                ui.with_layout(Layout::top_down(Align::Min), |ui| {
                    ui.spacing_mut().item_spacing.y = 6.0;
                    let enter = ui.input(|i| i.key_pressed(Key::Enter)) && !self.busy;
                    match &self.screen {
                        Screen::Login => self.login(ui, enter),
                        Screen::Unlock => self.unlock(ui, enter),
                        Screen::Factor(p) => {
                            let p = p.clone();
                            self.factor(ui, enter, &p)
                        }
                        Screen::NewDevice => self.new_device(ui, enter),
                        _ => {}
                    }
                    if let Some((n, _)) = &self.notice {
                        ui.add_space(10.0);
                        ui.label(RichText::new(n).color(if self.good { good() } else { alert() }));
                    }
                });
                });
                });
            });
        });
    }

    fn login(&mut self, ui: &mut Ui, enter: bool) {
        title(ui, "Sign in to your vault", "Works with Bitwarden accounts and self-hosted servers.");
        label(ui, "Email");
        let e = input(ui, TextEdit::singleline(&mut self.settings.email));
        label(ui, "Master password");
        let p = secret(ui, &mut self.password, &mut self.show_pw);
        label(ui, "Server");
        input(ui, TextEdit::singleline(&mut self.settings.server).hint_text("vault.bitwarden.com"));
        ui.label(RichText::new("Leave empty for bitwarden.com. Use vault.bitwarden.eu for the EU.").color(muted()).size(12.5));
        if std::mem::take(&mut self.focus) {
            if self.settings.email.is_empty() { e.request_focus() } else { p.request_focus() }
        }
        ui.add_space(10.0);
        let ready = !self.settings.email.trim().is_empty() && !self.password.is_empty();
        if (primary(ui, if self.busy { "Signing in…" } else { "Sign in" }, ready && !self.busy) || enter) && ready {
            self.busy = true;
            self.notice = None;
            self.h.send(Cmd::Login {
                server: self.settings.server.clone(),
                email: self.settings.email.clone(),
                password: self.password.clone(),
            });
        }
        if !self.accounts.is_empty() {
            ui.add_space(8.0);
            label(ui, "Already on this computer");
            self.other_accounts(ui);
        }
    }

    /// A button for each account other than the one on screen.
    fn other_accounts(&mut self, ui: &mut Ui) {
        let mut to = None;
        egui::ScrollArea::vertical().max_height(150.0).show(ui, |ui| {
            for w in self.accounts.iter().filter(|w| self.at.as_ref() != Some(&w.id)) {
                let b = egui::Button::new(account_text(w)).min_size(vec2(ui.available_width(), 0.0));
                if ui.add(b).clicked() {
                    to = Some(w.id.clone());
                }
            }
        });
        if let Some(id) = to {
            self.h.send(Cmd::Switch(id));
        }
    }

    /// The account on screen; opens a list of the others.
    fn switcher(&mut self, ui: &mut Ui) {
        let (mut to, mut add) = (None, false);
        let mut now = self.settings.email.clone();
        if self.accounts.iter().filter(|w| w.email == now).count() > 1 {
            now = format!("{now} · {}", engine::server_name(&self.settings.server));
        }
        egui::ComboBox::from_id_salt("account").selected_text(now).width(ui.available_width()).truncate().height(320.0).show_ui(ui, |ui| {
            for w in &self.accounts {
                let here = self.at.as_ref() == Some(&w.id);
                if ui.selectable_label(here, account_text(w)).clicked() && !here {
                    to = Some(w.id.clone());
                }
            }
            ui.separator();
            add = ui.selectable_label(false, "Add another account").clicked();
        }).response.on_hover_text("Switch account");
        if to.is_none() && !add {
            return;
        }
        // Leaving would throw away what was typed.
        if self.editor.is_some() {
            return self.say("Save or cancel your changes first.");
        }
        self.h.send(to.map_or(Cmd::AddAccount, Cmd::Switch));
    }

    fn unlock(&mut self, ui: &mut Ui, enter: bool) {
        title(ui, "Vault locked", &self.settings.email.clone());
        label(ui, "Master password");
        let p = secret(ui, &mut self.password, &mut self.show_pw);
        if std::mem::take(&mut self.focus) {
            p.request_focus();
        }
        ui.add_space(10.0);
        let ready = !self.password.is_empty() && !self.busy;
        if (primary(ui, if self.busy { "Unlocking…" } else { "Unlock" }, ready) || enter) && ready {
            self.busy = true;
            self.notice = None;
            self.h.send(Cmd::Unlock(self.password.clone()));
        }
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if ui.button("Sign out").clicked() {
                self.h.send(Cmd::SignOut);
            }
            if ui.button("Add another account").clicked() {
                self.h.send(Cmd::AddAccount);
            }
        });
        if self.accounts.len() > 1 {
            ui.add_space(8.0);
            label(ui, "Switch account");
            self.other_accounts(ui);
        }
    }

    fn factor(&mut self, ui: &mut Ui, enter: bool, providers: &[u8]) {
        let name = |p: u8| match p { 0 => "Authenticator app", 1 => "Email", _ => "YubiKey" };
        if self.provider == 255 {
            title(ui, "Two-step login", "This account only allows a passkey or Duo, which Cryptarch doesn't support. Add an authenticator app in Bitwarden's web vault, then try again.");
        } else {
            title(ui, "Two-step login", match self.provider {
                0 => "Enter the 6-digit code from your authenticator app.",
                1 => "Enter the code sent to your email.",
                _ => "Click the box, then touch your YubiKey.",
            });
            let usable: Vec<u8> = [0, 1, 3].into_iter().filter(|p| providers.contains(p)).collect();
            if usable.len() > 1 {
                ui.horizontal(|ui| {
                    for p in usable {
                        if ui.selectable_label(self.provider == p, name(p)).clicked() && self.provider != p {
                            self.provider = p;
                            self.focus = true;
                            if p == 1 {
                                self.h.send(Cmd::SendEmailCode);
                            }
                        }
                    }
                });
            }
            let ready = self.code_box(ui, enter);
            if ready {
                self.h.send(Cmd::Factor(Factor::TwoStep { provider: self.provider, code: self.code.trim().replace(' ', "") }));
            }
        }
        self.back(ui);
    }

    fn new_device(&mut self, ui: &mut Ui, enter: bool) {
        title(ui, "Check your email", "Bitwarden sent a code to confirm this new device.");
        if self.code_box(ui, enter) {
            self.h.send(Cmd::Factor(Factor::NewDevice(self.code.trim().into())));
        }
        self.back(ui);
    }

    fn code_box(&mut self, ui: &mut Ui, enter: bool) -> bool {
        label(ui, "Code");
        let c = input(ui, TextEdit::singleline(&mut self.code));
        if std::mem::take(&mut self.focus) {
            c.request_focus();
        }
        ui.add_space(10.0);
        let ready = !self.code.trim().is_empty() && !self.busy;
        let go = (primary(ui, if self.busy { "Checking…" } else { "Continue" }, ready) || enter) && ready;
        if go {
            self.busy = true;
            self.notice = None;
        }
        go
    }

    fn back(&mut self, ui: &mut Ui) {
        ui.add_space(4.0);
        if ui.button("Back").clicked() {
            self.notice = None;
            self.go(Screen::Login);
        }
    }

    // ---- vault ----

    fn vault(&mut self, ctx: &egui::Context) {
        self.keys(ctx);
        self.refilter();
        if self.settings.tree {
            let side = egui::Frame::new().fill(panel()).inner_margin(Margin { left: 12, right: 8, top: 14, bottom: 10 });
            egui::SidePanel::left("tree").default_width(360.0).width_range(270.0..=900.0).frame(side).show(ctx, |ui| self.tree(ui));
        } else {
            let side = egui::Frame::new().fill(panel()).inner_margin(Margin::symmetric(10, 14));
            egui::SidePanel::left("shelves").exact_width(216.0).resizable(false).show_separator_line(false).frame(side)
                .show(ctx, |ui| self.shelves(ui));
            let mid = egui::Frame::new().fill(base()).inner_margin(Margin { left: 12, right: 6, top: 14, bottom: 0 });
            egui::SidePanel::left("folders").default_width(380.0).width_range(240.0..=900.0).frame(mid)
                .show(ctx, |ui| self.list(ui));
        }
        egui::CentralPanel::default().frame(egui::Frame::new().fill(base()).inner_margin(Margin::symmetric(24, 18)))
            .show(ctx, |ui| {
                if self.editor.is_some() { self.edit(ui) } else if !self.picked.is_empty() { self.many(ui) } else { self.detail(ui) }
            });
        self.dialogs(ctx);
        self.toast(ctx);
    }

    /// Connection state and tools, laid out upwards from the bottom.
    fn dock(&mut self, ui: &mut Ui) {
        let (dot, text, tip) = match self.link {
            Link::Live => (good(), "Live", "Changes from other devices appear right away."),
            Link::Connecting => (spark(), "Connecting…", "Opening the live-update connection."),
            Link::Offline => (alert(), "No live updates", "Checking for changes every 20 seconds while reconnecting."),
        };
        ui.horizontal(|ui| {
            // In line with the account's name above.
            ui.add_space(8.0);
            let (r, _) = ui.allocate_exact_size(vec2(12.0, 18.0), Sense::hover());
            ui.painter().circle_filled(r.center(), 4.0, dot);
            ui.label(RichText::new(text).color(muted()).size(12.5));
        }).response.on_hover_text(tip);
        ui.add_space(8.0);
        // Given its full height; laid out upwards, it would grow down over the space below.
        let high = (ui.text_style_height(&egui::TextStyle::Button) + 2.0 * ui.spacing().button_padding.y).max(ui.spacing().interact_size.y);
        ui.allocate_ui_with_layout(vec2(ui.available_width(), high), Layout::left_to_right(Align::Center), |ui| self.switcher(ui));
        ui.add_space(4.0);
        // One row of icons, so the folders get the room.
        ui.allocate_ui_with_layout(vec2(ui.available_width(), 34.0), Layout::left_to_right(Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = ((ui.available_width() - 5.0 * 32.0) / 4.0).clamp(0.0, 14.0);
            if tool(ui, Icon::Sync, "Sync now", muted()).clicked() {
                self.h.send(Cmd::Refresh);
            }
            if tool(ui, Icon::Link, "Shared links", muted()).clicked() {
                self.show_shares = true;
            }
            if tool(ui, Icon::Dice, "Password generator", muted()).clicked() {
                self.generator = Some(self.settings.recipe.make());
                self.made_open = None;
                self.sure = false;
            }
            if tool(ui, Icon::Gear, "Settings", muted()).clicked() {
                self.show_settings = true;
            }
            if tool(ui, Icon::Lock, if self.accounts.len() > 1 { "Lock all accounts (Ctrl+L)" } else { "Lock (Ctrl+L)" }, muted()).clicked() {
                self.h.send(Cmd::Lock);
            }
        });
        if let Some((text, on)) = self.update_text() {
            ui.add_space(4.0);
            let size = vec2(ui.available_width(), 36.0);
            if ui.allocate_ui_with_layout(size, Layout::left_to_right(Align::Center), |ui| primary(ui, &text, on)).inner {
                self.update_now(ui.ctx());
            }
        }
        ui.add_space(6.0);
    }

    fn tree(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            let (spot, _) = ui.allocate_exact_size(vec2(30.0, 30.0), Sense::hover());
            mark(ui.painter(), spot.shrink(2.0));
            let name = |f: &Filter, folders: &[Folder]| match f {
                Filter::All => "All items".to_owned(),
                Filter::Favorites => "Favorites".into(),
                Filter::Kind(Kind::Login) => "Logins".into(),
                Filter::Kind(Kind::Card) => "Cards".into(),
                Filter::Kind(Kind::Identity) => "Identities".into(),
                Filter::Kind(Kind::Note) => "Secure notes".into(),
                Filter::Kind(_) => "SSH keys".into(),
                Filter::Health => "Vault health".into(),
                Filter::Archive => "Archive".into(),
                Filter::Trash => "Trash".into(),
                Filter::Mine => "My vault".into(),
                Filter::Org(id) => folders.iter().filter_map(|x| x.org.as_ref()).find(|o| o.0 == *id).map_or("Organization".into(), |o| o.1.clone()),
            };
            let mut all = vec![Filter::All, Filter::Favorites, Filter::Mine];
            for o in self.folders.iter().filter_map(|x| x.org.as_ref()) {
                if !all.contains(&Filter::Org(o.0.clone())) {
                    all.push(Filter::Org(o.0.clone()));
                }
            }
            all.extend([Kind::Login, Kind::Card, Kind::Identity, Kind::Note, Kind::Ssh].map(Filter::Kind));
            all.extend([Filter::Health, Filter::Archive, Filter::Trash]);
            let before = self.filter.clone();
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            if self.in_tree() {
                self.fold_buttons(ui);
            }
            ui.add_space(4.0);
            egui::ComboBox::from_id_salt("scope").selected_text(strong(&name(&before, &self.folders), 15.0)).width(ui.available_width() - 2.0).truncate().height(420.0).show_ui(ui, |ui| {
                for f in all {
                    let text = name(&f, &self.folders);
                    ui.selectable_value(&mut self.filter, f, text);
                }
            });
            });
            if self.filter != before {
                self.stale = true;
            }
        });
        ui.add_space(8.0);
        self.search_row(ui);
        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            self.dock(ui);
            ui.with_layout(Layout::top_down(Align::Min), |ui| if self.in_tree() { self.branches(ui) } else { self.rows(ui) });
        });
    }

    /// Placed from the right.
    fn fold_buttons(&mut self, ui: &mut Ui) {
        if tool(ui, Icon::Collapse, "Close all folders", muted()).clicked() {
            self.opened.clear();
            self.stale = true;
        }
        if tool(ui, Icon::Expand, "Open all folders", muted()).clicked() {
            self.opened = self.folders.iter().map(|f| f.id.clone()).collect();
            self.stale = true;
        }
    }

    fn branches(&mut self, ui: &mut Ui) {
        ui.add_space(4.0);
        self.refilter();
        if std::mem::take(&mut self.scroll_to) && self.open.is_some() {
            if self.cursor_line().is_none() {
                self.reveal();
            }
            self.cursor = self.cursor_line();
            if let Some(n) = self.cursor {
                ui.data_mut(|d| d.insert_temp(egui::Id::new("tree-goto"), n));
            }
        }
        if self.lines.is_empty() {
            ui.add_space(20.0);
            ui.label(RichText::new(if self.query.is_empty() { "Nothing here yet." } else { "Nothing matches, even allowing for typos." }).color(muted()));
            return;
        }
        let now = Instant::now();
        self.flash.retain(|_, t| now.duration_since(*t) < FLASH);
        ui.spacing_mut().item_spacing.y = 0.0;
        let mut area = egui::ScrollArea::vertical().auto_shrink(false);
        let seen = egui::Id::new("tree-offset");
        if let Some(n) = ui.data_mut(|d| d.remove_temp::<usize>(egui::Id::new("tree-goto"))) {
            // Bring the row into view, moving as little as possible.
            let (off, h) = ui.data(|d| d.get_temp::<(f32, f32)>(seen)).unwrap_or((0.0, ui.available_height()));
            let y = n as f32 * LEAF;
            if y < off {
                area = area.vertical_scroll_offset(y);
            } else if y + LEAF > off + h {
                area = area.vertical_scroll_offset(y + LEAF - h);
            }
        }
        let chosen = self.cursor_line();
        let mut clicked = None;
        let mut add = None;
        // Only rows on screen are drawn, however large the vault is.
        let out = area.show_rows(ui, LEAF, self.lines.len(), |ui, range| {
            for n in range {
                let l = &self.lines[n];
                let resp = match l.node {
                    Node::Item(i) => {
                        let item = &self.items[i];
                        let glow = self.flash.get(&item.id).map_or(0.0, |t| 1.0 - now.duration_since(*t).as_secs_f32() / FLASH.as_secs_f32());
                        let m = if self.finder.is_empty() { Marks::default() } else { self.finder.marks(item, folder_name(&self.folders, item)) };
                        leaf(ui, item, if self.picked.is_empty() { chosen == Some(n) } else { self.picked.contains(&item.id) }, glow, l.depth, &m)
                    }
                    Node::Folder(f) => {
                        let f = &self.folders[f];
                        let r = twig(ui, Icon::Folder, &f.label, l, self.at_folder.as_ref() == Some(&f.id)).on_hover_text(&f.name);
                        r.context_menu(|ui| {
                            let mut pick = add_menu(ui, Some(&f.label)).map(Pick::Add);
                            if f.manage || f.removable {
                                ui.separator();
                            }
                            if f.manage && shelf(ui, Icon::Pencil, "Rename or move", None, false).clicked() {
                                pick = Some(Pick::Rename);
                            }
                            if f.removable && shelf(ui, Icon::Trash, "Delete folder", None, false).clicked() {
                                pick = Some(Pick::Delete);
                            }
                            if let Some(p) = pick {
                                ui.close();
                                add = Some((Some(f.id.clone()), p));
                            }
                        });
                        r
                    }
                    Node::Root(None) => {
                        let r = twig(ui, Icon::Person, "My vault", l, false);
                        r.context_menu(|ui| if let Some(what) = add_menu(ui, None) {
                            add = Some((None, Pick::Add(what)));
                        });
                        r
                    }
                    Node::Root(Some(f)) => {
                        let o = self.folders[f].org.as_ref();
                        let r = twig(ui, Icon::Org, o.map_or("", |o| &o.1), l, false);
                        if let Some((id, _)) = o.filter(|o| self.orgs.iter().any(|x| x.id == o.0)) {
                            r.context_menu(|ui| {
                                ui.set_width(210.0);
                                if shelf(ui, Icon::Folder, "New shared folder", None, false).clicked() {
                                    ui.close();
                                    add = Some((None, Pick::AddShared(id.clone())));
                                }
                            });
                        }
                        r
                    }
                };
                if resp.clicked() {
                    clicked = Some(n);
                }
            }
        });
        ui.data_mut(|d| d.insert_temp(seen, (out.state.offset.y, out.inner_rect.height())));
        if !self.flash.is_empty() {
            ui.ctx().request_repaint();
        }
        if let Some((at, what)) = add {
            self.at_folder = at.clone();
            let f = at.and_then(|id| self.folders.iter().find(|f| f.id == id));
            match what {
                Pick::Add(_) if self.editor.is_some() => self.say("Save or cancel your changes first."),
                Pick::Add(what) => self.add(what),
                Pick::AddShared(org) => {
                    self.new_folder = Some(FolderForm { id: None, name: String::new(), parent: None, org: Some(org), same: false, busy: false, problem: String::new() });
                    self.focus = true;
                }
                Pick::Delete => {
                    self.drop_folder = f.map(|f| f.id.clone());
                    self.typed_name.clear();
                    self.focus = true;
                }
                Pick::Rename => {
                    let Some(f) = f else { return };
                    let (above, name) = f.name.rsplit_once('/').unwrap_or(("", &f.name));
                    let parent = self.folders.iter().find(|x| x.org == f.org && x.name == above).map(|x| x.id.clone());
                    let org = f.org.as_ref().map(|o| o.0.clone());
                    // Without a folder for the first part, all of it is the name.
                    let name = if parent.is_some() { name } else { &f.name }.to_owned();
                    self.new_folder = Some(FolderForm { id: Some(f.id.clone()), name, parent, org, same: false, busy: false, problem: String::new() });
                    self.focus = true;
                }
            }
            return;
        }
        let Some(n) = clicked else { return };
        self.at_folder = match self.lines[n].node {
            Node::Folder(f) => Some(self.folders[f].id.clone()),
            Node::Item(_) => self.at_folder.take(),
            _ => None,
        };
        let key = match self.lines[n].node {
            Node::Item(i) => {
                let id = self.items[i].id.clone();
                let order: Vec<String> = self.lines.iter().filter_map(|l| if let Node::Item(i) = l.node { Some(self.items[i].id.clone()) } else { None }).collect();
                if !self.pick(ui, &id, &order) {
                    self.select(&id);
                    self.cursor = Some(n);
                }
                return;
            }
            Node::Folder(f) => self.folders[f].id.clone(),
            Node::Root(f) => format!("closed:{}", f.and_then(|f| self.folders[f].org.as_ref()).map_or("", |o| &o.0)),
        };
        if !self.opened.remove(&key) {
            self.opened.insert(key);
        }
        self.cursor = None;
        self.stale = true;
    }

    fn shelves(&mut self, ui: &mut Ui) {
        let mut pick = None;
        ui.horizontal(|ui| {
            let (spot, _) = ui.allocate_exact_size(vec2(30.0, 30.0), Sense::hover());
            mark(ui.painter(), spot.shrink(2.0));
            ui.label(strong("Cryptarch", 16.0));
        });
        ui.add_space(10.0);
        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            self.dock(ui);
            ui.with_layout(Layout::top_down(Align::Min), |ui| {
                egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    let count = |f: &Filter| self.items.iter().filter(|i| f.holds(i)).count();
                    for (icon, name, f) in [
                        (Icon::All, "All items", Filter::All), (Icon::Star, "Favorites", Filter::Favorites),
                        (Icon::Key, "Logins", Filter::Kind(Kind::Login)), (Icon::Card, "Cards", Filter::Kind(Kind::Card)),
                        (Icon::Person, "Identities", Filter::Kind(Kind::Identity)), (Icon::Note, "Secure notes", Filter::Kind(Kind::Note)),
                        (Icon::Terminal, "SSH keys", Filter::Kind(Kind::Ssh)), (Icon::Archive, "Archive", Filter::Archive),
                        (Icon::Trash, "Trash", Filter::Trash),
                    ] {
                        let n = count(&f);
                        let always = matches!(f, Filter::All | Filter::Favorites | Filter::Kind(Kind::Login) | Filter::Trash);
                        if n == 0 && !always && self.filter != f {
                            continue;
                        }
                        if shelf(ui, icon, name, Some(n), self.filter == f).clicked() {
                            pick = Some(f);
                        }
                    }
                    let bad = self.health.values().filter(|h| h.urgency() > 0).count();
                    if shelf(ui, Icon::Shield, "Vault health", Some(bad), self.filter == Filter::Health).clicked() {
                        pick = Some(Filter::Health);
                    }
                });
            });
        });
        if let Some(f) = pick {
            self.filter = f;
            self.stale = true;
        }
    }

    fn list(&mut self, ui: &mut Ui) {
        self.search_row(ui);
        if !self.in_tree() {
            return self.rows(ui);
        }
        ui.allocate_ui_with_layout(vec2(ui.available_width(), 30.0), Layout::right_to_left(Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            self.fold_buttons(ui);
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| ui.label(RichText::new("Folders").color(muted()).size(12.5)));
        });
        self.branches(ui);
    }

    fn search_row(&mut self, ui: &mut Ui) {
        // The button is placed first, from the right, so the search box takes what is left.
        ui.allocate_ui_with_layout(vec2(ui.available_width(), 34.0), Layout::right_to_left(Align::Center), |ui| {
            ui.spacing_mut().button_padding = vec2(12.0, 8.0);
            let place = self.at_folder.as_ref().and_then(|id| self.folders.iter().find(|f| f.id == *id)).map(|f| f.label.as_str());
            if let Some(what) = ui.menu_button("New", |ui| add_menu(ui, place)).inner.flatten() {
                self.add(what);
            }
            self.search_box(ui);
        });
    }

    fn rows(&mut self, ui: &mut Ui) {
        ui.add_space(8.0);
        self.refilter();
        if self.filter == Filter::Health {
            self.health_header(ui);
        }
        if self.visible.is_empty() {
            ui.add_space(20.0);
            ui.label(RichText::new(if !self.query.is_empty() { "Nothing matches, even allowing for typos." } else if self.filter == Filter::Health { "No problems found." } else { "Nothing here yet." }).color(muted()));
            return;
        }
        let mut area = egui::ScrollArea::vertical().auto_shrink(false);
        if std::mem::take(&mut self.scroll_to) {
            let at = self.open.as_ref().and_then(|o| self.visible.iter().position(|&n| self.items[n].id == o.id));
            if let Some(p) = at {
                // Keep the selected row on screen, moving as little as possible.
                let id = ui.make_persistent_id(egui::Id::new("list-offset"));
                let (off, h) = ui.data(|d| d.get_temp::<(f32, f32)>(id)).unwrap_or((0.0, ui.available_height()));
                let y = p as f32 * ROW;
                if y < off {
                    area = area.vertical_scroll_offset(y);
                } else if y + ROW > off + h {
                    area = area.vertical_scroll_offset(y + ROW - h);
                }
            }
        }
        let now = Instant::now();
        self.flash.retain(|_, t| now.duration_since(*t) < FLASH);
        let mut clicked = None;
        ui.spacing_mut().item_spacing.y = 0.0;
        // Only the rows on screen are laid out, so the size of the vault doesn't matter.
        let out = area.show_rows(ui, ROW, self.visible.len(), |ui, range| {
            for n in range {
                let i = &self.items[self.visible[n]];
                let sel = if self.picked.is_empty() { self.open.as_ref().is_some_and(|o| o.id == i.id) } else { self.picked.contains(&i.id) };
                let glow = self.flash.get(&i.id).map_or(0.0, |t| 1.0 - now.duration_since(*t).as_secs_f32() / FLASH.as_secs_f32());
                let marks = if self.filter == Filter::Health {
                    Marks { line: self.health.get(&i.id).map(Health::text), ..Default::default() }
                } else if self.finder.is_empty() { Marks::default() } else { self.finder.marks(i, folder_name(&self.folders, i)) };
                if row(ui, i, sel, glow, &marks).clicked() {
                    clicked = Some(i.id.clone());
                }
            }
        });
        let id = ui.make_persistent_id(egui::Id::new("list-offset"));
        ui.data_mut(|d| d.insert_temp(id, (out.state.offset.y, out.inner_rect.height())));
        if !self.flash.is_empty() {
            ui.ctx().request_repaint();
        }
        if let Some(id) = clicked {
            let order: Vec<String> = self.visible.iter().map(|&n| self.items[n].id.clone()).collect();
            if !self.pick(ui, &id, &order) {
                self.select(&id);
            }
        }
    }

    /// Handle a click that chooses several items. False for a plain one.
    fn pick(&mut self, ui: &Ui, id: &str, order: &[String]) -> bool {
        let m = ui.input(|i| i.modifiers);
        (self.sure, self.confirm_trash) = (false, false);
        if self.editor.is_some() || !(m.command || m.shift) {
            self.picked.clear();
            self.anchor = Some(id.to_owned());
            return false;
        }
        // The item already open is the first of them.
        let first = self.anchor.clone().or_else(|| self.open.as_ref().map(|o| o.id.clone())).filter(|a| order.contains(a));
        if self.picked.is_empty() {
            self.picked.extend(first.clone());
        }
        let at = |x: &str| order.iter().position(|o| o == x);
        match (m.shift, first.as_deref().and_then(at), at(id)) {
            (true, Some(a), Some(b)) => self.picked.extend(order[a.min(b)..=a.max(b)].iter().cloned()),
            _ => {
                if !self.picked.remove(id) {
                    self.picked.insert(id.to_owned());
                }
                self.anchor = Some(id.to_owned());
            }
        }
        true
    }

    /// What can be done with several items at once.
    fn many(&mut self, ui: &mut Ui) {
        self.picked.retain(|p| self.items.iter().any(|i| i.id == *p));
        let chosen: Vec<&Item> = self.items.iter().filter(|i| self.picked.contains(&i.id)).collect();
        let n = chosen.len();
        let (trashed, fixed) = (chosen.iter().filter(|i| i.trashed).count(), chosen.iter().filter(|i| !i.can_edit).count());
        let (mut go, mut trash, mut clear) = (false, false, false);
        title(ui, &if n == 1 { "1 item selected".into() } else { format!("{n} items selected") }, "Ctrl+click adds or removes one. Shift+click selects everything in between.");
        ui.set_max_width(420.0);
        label(ui, "Move to");
        ui.horizontal(|ui| {
            let own = || self.folders.iter().filter(|f| f.org.is_none());
            let now = match &self.move_to {
                None => "Choose a folder",
                Some(id) => own().find(|f| f.id == *id).map_or("No folder", |f| f.name.as_str()),
            };
            egui::ComboBox::from_id_salt("move").selected_text(now).width(260.0).truncate().height(360.0).show_ui(ui, |ui| {
                ui.selectable_value(&mut self.move_to, Some(String::new()), "No folder");
                for f in own() {
                    ui.selectable_value(&mut self.move_to, Some(f.id.clone()), &f.name);
                }
            });
            go = ui.add_enabled(self.move_to.is_some() && trashed == 0, accent("Move")).clicked();
        });
        if trashed > 0 {
            ui.label(RichText::new("Items in the trash can't be moved. Restore them first.").color(muted()).size(12.5));
        }
        ui.add_space(14.0);
        ui.horizontal(|ui| {
            if self.sure {
                trash = ui.button(RichText::new(format!("Move {} to trash?", n - fixed)).color(alert())).clicked();
                if ui.button("Keep").clicked() {
                    self.sure = false;
                }
            } else {
                if ui.add_enabled(trashed == 0 && fixed < n, egui::Button::new("Move to trash")).clicked() {
                    self.sure = true;
                }
                clear = ui.button("Clear selection").clicked();
            }
        });
        if fixed > 0 && fixed < n {
            ui.add_space(4.0);
            ui.label(RichText::new(format!("{fixed} of them can't be deleted, because you don't have permission.")).color(muted()).size(12.5));
        }
        let ids: Vec<String> = chosen.iter().map(|i| i.id.clone()).collect();
        if go {
            self.h.send(Cmd::Move { items: ids, folder: self.move_to.take().filter(|f| !f.is_empty()) });
        } else if trash {
            self.open = None;
            self.h.send(Cmd::TrashMany(ids));
        }
        if go || trash || clear {
            self.picked.clear();
            self.sure = false;
        }
    }

    /// Open a file dialog on its own thread; `chosen` picks up the answer.
    fn choose(&mut self, what: Choosing, name: String) {
        if self.choosing.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let hub = self.hub.clone();
        let open = matches!(what, Choosing::AddTo(_));
        let json = matches!(what, Choosing::Backup);
        self.choosing = Some((what, rx));
        std::thread::spawn(move || {
            let mut d = rfd::FileDialog::new();
            if json {
                d = d.add_filter("Backup", &["json"]);
            }
            let _ = tx.send(if open { d.set_title("Choose a file to add").pick_file() } else { d.set_title("Save as").set_file_name(name).save_file() });
            hub.send(Signal::News);
        });
    }

    fn chosen(&mut self) {
        let Some(path) = self.choosing.as_ref().and_then(|c| c.1.try_recv().ok()) else { return };
        let Some((what, _)) = self.choosing.take() else { return };
        let Some(path) = path else { return };
        match what {
            Choosing::AddTo(item) => {
                self.file_busy = Some(item.clone());
                self.h.send(Cmd::AddFile { item, path });
            }
            Choosing::Save { item, file } => {
                self.file_busy = Some(item.clone());
                self.h.send(Cmd::SaveFile { item, file, path });
            }
            Choosing::Backup => {
                let Some(b) = &mut self.backup else { return };
                (b.busy, b.problem) = (true, String::new());
                self.h.send(Cmd::Backup { path, master: b.master.clone(), password: b.password.clone(), shared: b.shared });
            }
        }
    }

    fn drop_folder_dialog(&mut self, ctx: &egui::Context) {
        let Some(id) = self.drop_folder.clone() else { return };
        let Some(f) = self.folders.iter().find(|f| f.id == id) else { return self.drop_folder = None };
        let inside = |i: &&Item| if f.org.is_some() { i.collections.contains(&id) } else { i.folder.as_ref() == Some(&id) };
        let n = self.items.iter().filter(inside).count();
        let below = self.folders.iter().filter(|x| x.org == f.org && x.name.starts_with(&format!("{}/", f.name))).count();
        let mut text = match (n, &f.org) {
            (_, Some((_, name))) => {
                let only = self.items.iter().filter(inside).filter(|i| i.collections.len() == 1).count();
                let mut t = format!("This is a shared folder. It goes away for everyone in {name}.");
                match only {
                    0 => t.push_str(if n == 0 { " You see no items in it." } else { " Its items stay, because they are in other folders too." }),
                    1 => t.push_str(&format!(" One item is only in this folder. It isn't deleted, but afterwards only {name}'s owners and admins can reach it, in the web vault.")),
                    _ => t.push_str(&format!(" {only} items are only in this folder. They aren't deleted, but afterwards only {name}'s owners and admins can reach them, in the web vault.")),
                }
                if only > 0 {
                    t.push_str(" To avoid that, first put them in another folder.");
                }
                t
            }
            (0, _) => "It's empty.".to_owned(),
            (1, _) => "The item in it isn't deleted. It moves out of the folder.".into(),
            _ => format!("The {n} items in it aren't deleted. They move out of the folder."),
        };
        if below > 0 {
            text.push_str(&format!(" The {} inside it {}.", if below == 1 { "folder".into() } else { format!("{below} folders") }, if below == 1 { "stays" } else { "stay" }));
        }
        let (mut go, mut close) = (false, false);
        let m = egui::Modal::new("drop folder".into()).frame(egui::Frame::window(&ctx.style()).inner_margin(20)).show(ctx, |ui| {
            ui.set_width(340.0);
            title(ui, "Delete this folder?", &f.name);
            ui.label(text);
            let mut sure = true;
            if f.org.is_some() {
                ui.add_space(8.0);
                label(ui, &format!("Type {} to confirm", f.label));
                let n = input(ui, TextEdit::singleline(&mut self.typed_name));
                if std::mem::take(&mut self.focus) {
                    n.request_focus();
                }
                sure = self.typed_name.trim() == f.label;
            }
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                go = ui.add_enabled(sure, egui::Button::new(RichText::new("Delete folder").color(alert()))).clicked();
                close = ui.button("Keep it").clicked();
            });
        });
        if go {
            self.h.send(Cmd::DeleteFolder(id));
        }
        if go || close || m.should_close() {
            self.drop_folder = None;
        }
    }

    /// Choose which of the organization's folders an item is in.
    fn placing_dialog(&mut self, ctx: &egui::Context) {
        let Some(p) = &mut self.placing else { return };
        let Some(i) = self.items.iter().find(|i| i.id == p.item) else { return self.placing = None };
        let (mut go, mut close) = (false, false);
        let m = egui::Modal::new("placing".into()).frame(egui::Frame::window(&ctx.style()).inner_margin(20)).show(ctx, |ui| {
            ui.set_width(360.0);
            title(ui, "Shared folders", &i.name);
            ui.label("Everyone who can use a ticked folder can use this item. Anyone who only had it through a folder you untick loses it.");
            ui.add_space(8.0);
            egui::ScrollArea::vertical().max_height((ctx.content_rect().height() - 330.0).max(120.0)).show(ui, |ui| {
                ui.set_width(352.0);
                for f in self.folders.iter().filter(|f| f.org.as_ref().map(|o| &o.0) == i.org.as_ref()) {
                    let mut on = p.folders.contains(&f.id);
                    // A folder the user can only look at keeps what it has.
                    ui.add_enabled_ui(f.writable, |ui| {
                        ui.horizontal(|ui| {
                            ui.add_space(f.depth as f32 * 16.0);
                            if ui.checkbox(&mut on, &f.label).on_disabled_hover_text("You can't change this folder").changed() {
                                if on { p.folders.insert(f.id.clone()); } else { p.folders.remove(&f.id); }
                            }
                        });
                    });
                }
            });
            let before: HashSet<String> = i.collections.iter().cloned().collect();
            if p.folders.is_empty() {
                ui.label(RichText::new("Choose at least one folder.").color(muted()).size(12.5));
            }
            if !p.problem.is_empty() {
                ui.label(RichText::new(&p.problem).color(alert()));
            }
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                go = ui.add_enabled(!p.busy && !p.folders.is_empty() && p.folders != before, accent(if p.busy { "Saving…" } else { "Save" })).clicked();
                close = ui.button("Cancel").clicked();
            });
        });
        if go {
            (p.busy, p.problem) = (true, String::new());
            self.h.send(Cmd::Place { item: p.item.clone(), folders: p.folders.iter().cloned().collect() });
        }
        if close || m.should_close() {
            self.placing = None;
        }
    }

    fn backup_dialog(&mut self, ctx: &egui::Context) {
        let Some(b) = &mut self.backup else { return };
        let (mut go, mut close) = (false, false);
        let m = egui::Modal::new("backup".into()).frame(egui::Frame::window(&ctx.style()).inner_margin(20)).show(ctx, |ui| {
            ui.set_width(380.0);
            title(ui, "Back up this vault", "One encrypted file. Bitwarden's apps can import it too.");
            label(ui, "Password for the backup");
            let first = ui.push_id("new", |ui| secret(ui, &mut b.password, &mut b.show)).inner;
            if std::mem::take(&mut self.focus) {
                first.request_focus();
            }
            label(ui, "The same password again");
            ui.push_id("again", |ui| secret(ui, &mut b.again, &mut b.show));
            ui.label(RichText::new("Without it the backup can't be opened, by anyone. Keep it somewhere other than this vault.").color(muted()).size(12.5));
            ui.add_space(4.0);
            if self.folders.iter().any(|f| f.org.is_some()) || self.items.iter().any(|i| i.org.is_some()) {
                ui.checkbox(&mut b.shared, "Include items shared by my organizations");
            }
            label(ui, "Your master password");
            ui.push_id("master", |ui| secret(ui, &mut b.master, &mut b.show));
            if !b.problem.is_empty() {
                ui.add_space(4.0);
                ui.label(RichText::new(&b.problem).color(alert()));
            }
            ui.add_space(12.0);
            let ready = !b.busy && self.choosing.is_none() && !b.password.is_empty() && !b.master.is_empty();
            go = primary(ui, if b.busy { "Saving…" } else { "Choose where to save it" }, ready) && ready;
            close = ui.button("Cancel").clicked();
        });
        if go {
            b.problem = if b.password.chars().count() < backup::SHORTEST { format!("Use at least {} characters for the backup's password.", backup::SHORTEST) }
                else if *b.password != *b.again { "The two backup passwords aren't the same.".into() }
                else { String::new() };
            if b.problem.is_empty() {
                let day = &crate::model::now_iso()[..10];
                self.choose(Choosing::Backup, format!("cryptarch-backup-{day}.json"));
            }
        }
        if close || m.should_close() {
            self.backup = None;
        }
    }

    fn search_box(&mut self, ui: &mut Ui) {
        let r = ui.add(TextEdit::singleline(&mut self.query).hint_text("Search names, people, sites").desired_width(f32::INFINITY)
            .margin(Margin { left: 32, right: 8, top: 8, bottom: 8 }));
        draw(ui.painter(), Icon::Search, egui::pos2(r.rect.left() + 17.0, r.rect.center().y), if r.has_focus() { spark() } else { muted() });
        if self.editor.is_none() && self.ask.is_none() && self.pairing.is_none() && self.generator.is_none() && self.revisions.is_none() && self.share.is_none() && !self.show_shares && self.ssh_asks.is_empty() && self.passkey.is_none() && !self.show_settings && self.new_folder.is_none() && self.drop_folder.is_none() && self.placing.is_none() && self.backup.is_none() && std::mem::take(&mut self.focus) {
            r.request_focus();
            if let Some(mut st) = egui::text_edit::TextEditState::load(ui.ctx(), r.id) {
                let end = egui::text::CCursor::new(self.query.chars().count());
                st.cursor.set_char_range(Some(egui::text::CCursorRange::one(end)));
                st.store(ui.ctx(), r.id);
            }
        }
        if r.changed() {
            self.stale = true;
            self.refilter();
            if self.query.trim().is_empty() {
                return;
            }
            // Highlight the best match, so Enter always copies what is highlighted.
            match self.visible.first().map(|&n| self.items[n].id.clone()) {
                Some(id) => self.select(&id),
                None => self.open = None,
            }
            self.scroll_to = true;
        }
    }

    fn health_header(&mut self, ui: &mut Ui) {
        egui::Frame::new().fill(panel()).stroke(Stroke::new(1.0_f32, raised())).corner_radius(8).inner_margin(Margin::symmetric(14, 11)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let totals = crate::health::summary(self.health.values());
            ui.horizontal_wrapped(|ui| {
                for (name, n) in [("Weak", totals.weak), ("Reused", totals.reused), ("Leaked", totals.leaked),
                    ("Expiring", totals.expiring), ("Expired", totals.expired)] {
                    ui.label(RichText::new(format!("{name}  {n}")).strong());
                    ui.add_space(5.0);
                }
            });
            ui.label(RichText::new("Expiry covers the next 30 days. Add an Expires field as YYYY-MM-DD.").size(12.0).color(muted()));
            ui.label(RichText::new(if self.leaks_checked && totals.unchecked == 0 {
                "Checked for weak, reused and leaked passwords."
            } else {
                "Weak and reused passwords. To find leaked ones too, check them with Have I Been Pwned. Only the first 5 characters of each password's hash are sent."
            }).color(muted()).size(13.0));
            let text = if self.checking { "Checking…" } else if self.leaks_checked { "Check again" } else { "Check for leaks" };
            if ui.add_enabled(!self.checking, egui::Button::new(text)).clicked() {
                self.checking = true;
                self.h.send(Cmd::CheckLeaks);
            }
        });
        ui.add_space(6.0);
    }

    fn detail(&mut self, ui: &mut Ui) {
        let Some(o) = &self.open else {
            ui.add_space(ui.available_height() * 0.38);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new("Pick an item, or start typing to search.").color(muted()));
                ui.label(RichText::new("Enter copies the password of the first match.").color(muted()).size(12.5));
            });
            return;
        };
        let Some(item) = self.items.iter().find(|i| i.id == o.id) else { return };
        let (id, trashed, can_edit) = (item.id.clone(), item.trashed, item.can_edit);
        let mut act = None;
        let mut copy: Option<(&str, String)> = None;
        let mut favorite = false;
        let mut trash = false;
        let mut restore = false;
        let mut file = None;
        let mut add_file = false;
        let mut place_it = false;

        let shared: Vec<&str> = self.folders.iter().filter(|x| item.collections.contains(&x.id)).map(|x| x.name.as_str()).collect();
        let org = self.folders.iter().filter_map(|x| x.org.as_ref()).find(|o| item.org.as_ref() == Some(&o.0));
        let shared = org.map(|o| if shared.is_empty() { o.1.clone() } else { format!("{}: {}", o.1, shared.join(", ")) });
        let place = match (folder_name(&self.folders, item), shared) {
            (Some(f), Some(o)) => Some(format!("{f}, {o}")),
            (f, o) => f.map(String::from).or(o),
        };
        ui.horizontal(|ui| {
            ui.set_height(48.0);
            let (spot, _) = ui.allocate_exact_size(vec2(48.0, 48.0), Sense::hover());
            tile(ui.painter(), spot, &item.name, item.site.as_deref(), 12);
            ui.add_space(4.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let wide = ui.available_width() > 430.0;
                if trashed {
                    restore = ui.button("Restore").clicked();
                } else if can_edit {
                    if self.confirm_trash {
                        if ui.button("Keep").clicked() {
                            self.confirm_trash = false;
                        }
                        trash = ui.button(RichText::new("Move to trash?").color(alert())).clicked();
                    } else {
                        if named(ui, Icon::Trash, "Delete", wide).clicked() {
                            self.confirm_trash = true;
                        }
                        if named(ui, Icon::Pencil, "Edit", wide).clicked() {
                            act = Some(Action::Edit);
                        }
                        if item.kind == Kind::Login && item.can_view && named(ui, Icon::Link, "Share", wide).clicked() {
                            act = Some(Action::Share);
                        }
                        let (tip, color) = if item.favorite { ("Remove from favorites", spark()) } else { ("Add to favorites", muted()) };
                        favorite = tool(ui, Icon::Star, tip, color).clicked();
                    }
                }
                ui.with_layout(Layout::top_down(Align::Min), |ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.add(egui::Label::new(strong(&item.name, 22.0)).truncate());
                    ui.label(RichText::new(match place { Some(p) => format!("{} in {p}", item.kind.label()), None => item.kind.label().into() }).color(muted()).size(13.0));
                });
            });
        });
        ui.add_space(16.0);

        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            if let Some(e) = &item.broken {
                ui.label(RichText::new(e.to_string()).color(alert()));
            }
            if !item.can_view {
                ui.label(RichText::new("Your organization hides this item's password.").color(muted()));
            }
            if item.org.is_some() && can_edit && item.can_view && !trashed && self.folders.iter().filter(|f| f.org.as_ref().map(|o| &o.0) == item.org.as_ref()).count() > 1 {
                if ui.button("Change shared folders").clicked() {
                    place_it = true;
                }
                ui.add_space(8.0);
            }
            let d = &o.detail;
            if !d.username.is_empty() {
                line(ui, "Username", &d.username, false, |ui| {
                    if named(ui, Icon::Copy, "Copy", true).on_hover_text("Copy username (Ctrl+U)").clicked() {
                        copy = Some(("Username", d.username.to_string()));
                    }
                });
            }
            if !d.password.is_empty() {
                let shown = o.shown.contains(&PASSWORD);
                line(ui, "Password", if shown { &d.password } else { "••••••••••••" }, true, |ui| {
                    if named(ui, Icon::Copy, "Copy", true).on_hover_text("Copy password (Ctrl+P or Enter)").clicked() {
                        act = Some(Action::CopyPassword);
                    }
                    if named(ui, if shown { Icon::EyeOff } else { Icon::Eye }, if shown { "Hide" } else { "Show" }, true).clicked() {
                        act = Some(Action::Show(PASSWORD));
                    }
                });
            }
            if let Some(h) = self.health.get(&item.id).filter(|h| h.urgency() > 0) {
                ui.label(RichText::new(h.text()).color(alert()).size(13.0));
                ui.add_space(4.0);
            }
            if let Some(t) = &o.totp {
                let locked = item.reprompt && !o.verified;
                if code_card(ui, t, locked) {
                    act = Some(Action::CopyCode);
                }
            }
            for u in &d.uris {
                line(ui, "Website", u, false, |ui| {
                    if named(ui, Icon::Copy, "Copy", true).on_hover_text("Copy").clicked() {
                        copy = Some(("Address", u.clone()));
                    }
                    let web = if u.contains("://") { u.clone() } else { format!("https://{u}") };
                    if (web.starts_with("https://") || web.starts_with("http://")) && named(ui, Icon::Open, "Open", true).on_hover_text(&web).clicked() {
                        let _ = webbrowser::open(&web);
                    }
                });
            }
            for (n, f) in d.fields.iter().enumerate() {
                let shown = !f.hidden || o.shown.contains(&n);
                line(ui, &f.label, if shown { &f.value } else { "••••••••" }, f.hidden, |ui| {
                    if named(ui, Icon::Copy, "Copy", true).on_hover_text("Copy").clicked() {
                        if f.hidden || item.kind == Kind::Card { act = Some(Action::CopyField(n)) } else { copy = Some(("Value", f.value.to_string())) }
                    }
                    if f.hidden && named(ui, if shown { Icon::EyeOff } else { Icon::Eye }, if shown { "Hide" } else { "Show" }, true).clicked() {
                        act = Some(Action::Show(n));
                    }
                });
            }
            for k in item.passkeys() {
                let made = if k.created.is_empty() { String::new() } else { format!(", saved {}", util::when(&k.created, util::unix_now())) };
                line(ui, "Passkey", &format!("{} on {}{made}", if k.user_name.is_empty() { "Account" } else { &k.user_name }, k.rp), false, |_| {});
            }
            let [created, changed, password_changed] = item.dates();
            let past = item.history().len();
            if item.kind == Kind::Login && !d.password.is_empty() {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if named(ui, Icon::Clock, &if past == 0 { "Revisions".into() } else { format!("Revisions ({past})") }, true).clicked() {
                        act = Some(Action::Revisions);
                    }
                    let now = util::unix_now();
                    let text = match (password_changed, changed.or(created)) {
                        (Some(p), _) => format!("Password changed {}", util::when(p, now)),
                        (None, Some(c)) => format!("Last changed {}", util::when(c, now)),
                        _ => String::new(),
                    };
                    ui.add(egui::Label::new(RichText::new(text).color(muted()).size(12.5)).truncate());
                });
                ui.add_space(8.0);
            }
            let files = item.attachments();
            let busy = self.file_busy.as_ref() == Some(&item.id);
            for (n, a) in files.iter().enumerate() {
                line(ui, &format!("File, {}", attach::size(a.size)), if a.name.is_empty() { "Name can't be read" } else { &a.name }, false, |ui| {
                    if self.drop_file.as_ref() == Some(&a.id) {
                        if named(ui, Icon::Trash, "Delete for good?", true).clicked() {
                            file = Some(Cmd::DeleteFile { item: item.id.clone(), file: a.id.clone() });
                        }
                        if named(ui, Icon::Back, "Keep", true).clicked() {
                            self.drop_file = None;
                        }
                        return;
                    }
                    ui.add_enabled_ui(!busy && self.choosing.is_none(), |ui| {
                        if named(ui, Icon::Open, "Save", true).on_hover_text("Decrypt this file and save it on your computer").clicked() {
                            act = Some(Action::SaveFile(n));
                        }
                        if can_edit && !trashed && tool(ui, Icon::Trash, "Delete this file", muted()).clicked() {
                            self.drop_file = Some(a.id.clone());
                        }
                    });
                });
            }
            if can_edit && !trashed {
                ui.add_space(2.0);
                ui.horizontal(|ui| {
                    ui.add_enabled_ui(!busy && self.choosing.is_none(), |ui| {
                        add_file = named(ui, Icon::Plus, "Add a file", true).on_hover_text("Up to 100 MB. On bitwarden.com this needs a paid plan.").clicked();
                    });
                    if busy {
                        ui.spinner();
                        ui.label(RichText::new("Working on the file…").color(muted()).size(12.5));
                    }
                });
                ui.add_space(8.0);
            }
            if !d.notes.is_empty() {
                egui::Frame::new().fill(panel()).stroke(Stroke::new(1.0_f32, raised())).corner_radius(8).inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("Notes").color(muted()).size(12.5));
                if item.reprompt && !o.verified {
                    if ui.button("Show").clicked() {
                        act = Some(Action::Show(PASSWORD));
                    }
                } else {
                    ui.add(egui::Label::new(d.notes.as_str()).wrap().selectable(true));
                }
                });
            }
        });

        if favorite {
            let mut d = item.draft();
            d.favorite = !d.favorite;
            self.h.send(Cmd::Save(d));
        }
        if let Some((w, s)) = copy {
            self.copy_plain(w, &s);
        }
        if let Some(c) = file {
            self.drop_file = None;
            self.file_busy = Some(id.clone());
            self.h.send(c);
        }
        if place_it {
            if let Some(i) = self.items.iter().find(|i| i.id == id) {
                self.placing = Some(Placing { item: id.clone(), folders: i.collections.iter().cloned().collect(), busy: false, problem: String::new() });
            }
        }
        if add_file {
            self.choose(Choosing::AddTo(id.clone()), String::new());
        }
        if trash {
            self.confirm_trash = false;
            self.open = None;
            self.h.send(Cmd::Trash(id));
        } else if restore {
            self.h.send(Cmd::Restore(id));
        } else if let Some(a) = act {
            self.act(a);
        }
    }

    fn edit(&mut self, ui: &mut Ui) {
        let Some(e) = &mut self.editor else { return };
        let (mut save, mut cancel) = (false, false);
        ui.horizontal(|ui| {
            if e.kind == Kind::Login {
                // Show the icon once the typing stops, not for every letter.
                let site = crate::icons::site(&e.draft.name, e.draft.uris.iter().map(String::as_str)).filter(|_| self.settings.icons);
                if site != e.site {
                    (e.site, e.typed) = (site, Instant::now());
                }
                let wait = Duration::from_millis(600).saturating_sub(e.typed.elapsed());
                if !wait.is_zero() {
                    ui.ctx().request_repaint_after(wait);
                }
                let (spot, _) = ui.allocate_exact_size(vec2(36.0, 36.0), Sense::hover());
                let name = if e.draft.name.trim().is_empty() { "+" } else { &e.draft.name };
                tile(ui.painter(), spot, name, e.site.as_deref().filter(|_| wait.is_zero()), 9);
            }
            ui.label(RichText::new(match (&e.draft.id, e.kind) {
                (Some(_), _) => "Edit item",
                (None, Kind::Login) => "New login",
                (None, Kind::Card) => "New card",
                (None, Kind::Identity) => "New identity",
                (None, Kind::Ssh) => "New SSH key",
                (None, _) => "New secure note",
            }.to_string()).font(FontId::new(22.0, FontFamily::Name("strong".into()))));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                save = ui.add_enabled(!e.saving, accent(if e.saving { "Saving…" } else { "Save" })).on_hover_text("Ctrl+S").clicked();
                cancel = ui.button("Cancel").clicked();
            });
        });
        ui.add_space(8.0);
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.set_max_width(ui.available_width() - 12.0);
            ui.spacing_mut().item_spacing.y = 6.0;
            if e.stale {
                ui.label(RichText::new("Another device just changed this item. Saving will replace that change.").color(alert()));
            }
            label(ui, "Name");
            let n = input(ui, TextEdit::singleline(&mut e.draft.name));
            if std::mem::take(&mut self.focus) {
                n.request_focus();
            }
            let was = e.draft.id.as_ref().and_then(|id| self.items.iter().find(|i| i.id == *id));
            place_fields(ui, &self.folders, was, &mut e.draft);
            match e.kind {
                Kind::Ssh if e.draft.id.is_none() => {
                    ui.add_space(4.0);
                    ui.label(RichText::new("Leave this empty and a new Ed25519 key is made when you save. Or paste a private key you already have.").color(muted()));
                    if let Some((_, pem)) = e.draft.special.first_mut() {
                        ui.add(TextEdit::multiline(&mut **pem).font(FontId::monospace(12.5)).desired_rows(6).desired_width(f32::INFINITY).margin(Margin::symmetric(9, 7))
                            .hint_text("-----BEGIN OPENSSH PRIVATE KEY-----"));
                    }
                }
                Kind::Ssh => {
                    ui.label(RichText::new("The key itself can't be changed. Add a new one instead.").color(muted()));
                }
                k => own_fields(ui, k, &mut e.draft.special, &mut e.show),
            }
            if e.kind == Kind::Login {
                label(ui, "Username");
                input(ui, TextEdit::singleline(&mut e.draft.username));
                label(ui, "Password");
                secret(ui, &mut e.draft.password, &mut e.show);
                let changed = recipe(ui, &mut self.settings.recipe);
                let again = ui.button("Generate").clicked();
                if changed || again {
                    e.draft.password = self.settings.recipe.make();
                }
                if changed {
                    self.h.send(Cmd::Settings(self.settings.clone()));
                }
                label(ui, "Websites");
                if e.draft.uris.is_empty() {
                    e.draft.uris.push(String::new());
                }
                let mut remove = None;
                for (index, uri) in e.draft.uris.iter_mut().enumerate() {
                    ui.horizontal(|ui| {
                        let width = ui.available_width() - 40.0;
                        ui.add_sized(vec2(width, 32.0), TextEdit::singleline(uri).hint_text("https://example.com").margin(Margin::symmetric(9, 7)));
                        if ui.button("×").on_hover_text("Remove website").clicked() {
                            remove = Some(index);
                        }
                    });
                }
                if let Some(index) = remove {
                    e.draft.uris.remove(index);
                }
                if ui.button("Add website").clicked() {
                    e.draft.uris.push(String::new());
                }
                label(ui, "One-time code secret");
                input(ui, TextEdit::singleline(&mut *e.draft.totp).password(!e.show));
            }
            if let Some(custom) = &mut e.draft.custom {
                if !custom.is_empty() {
                    label(ui, "More fields");
                }
                let mut gone = None;
                for (n, c) in custom.iter_mut().enumerate() {
                    ui.push_id(("custom", n), |ui| {
                        ui.horizontal(|ui| {
                            let w = ui.available_width() - 40.0;
                            ui.add_sized(vec2(w * 0.38, 32.0), TextEdit::singleline(&mut c.name).hint_text("Name").margin(Margin::symmetric(9, 7)));
                            let hide = c.hidden && !e.show;
                            ui.add_sized(vec2(w * 0.62 - 8.0, 32.0), TextEdit::singleline(&mut *c.value).hint_text("Value").password(hide).margin(Margin::symmetric(9, 7)));
                            if tool(ui, Icon::Trash, "Remove field", muted()).clicked() {
                                gone = Some(n);
                            }
                        });
                        ui.checkbox(&mut c.hidden, "Hide the value");
                    });
                }
                if let Some(n) = gone {
                    custom.remove(n);
                }
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if e.kind == Kind::Login && !custom.iter().any(|c| c.name.eq_ignore_ascii_case("account id"))
                        && ui.button("Add account ID").on_hover_text("For sign-ins that also ask for an account, such as IAM users").clicked() {
                        custom.push(Custom { name: "Account ID".into(), ..Default::default() });
                    }
                    if ui.button("Add field").on_hover_text("Filled in when a box on the page has the same name").clicked() {
                        custom.push(Custom::default());
                    }
                });
            }
            label(ui, "Notes");
            input(ui, TextEdit::multiline(&mut *e.draft.notes).desired_rows(if e.kind == Kind::Note { 10 } else { 3 }));
            ui.add_space(4.0);
            ui.checkbox(&mut e.draft.favorite, "Favorite");
        });
        if save {
            self.save();
        } else if cancel {
            self.editor = None;
            self.focus = true;
        }
    }

    fn answer_browser(&mut self, allow: bool) {
        if let Some((_, print)) = self.pairing.take() {
            self.h.send(Cmd::Pair { print, allow });
        }
    }

    fn answer_ssh(&mut self, allow: bool, remember: bool) {
        if !self.ssh_asks.is_empty() {
            let a = self.ssh_asks.remove(0);
            self.h.send(Cmd::Ssh { ask: a.ask, allow, remember });
        }
    }

    fn answer_passkey(&mut self, choice: Option<usize>, other: bool) {
        let Some(p) = &mut self.passkey else { return };
        let (ask, password) = (p.q.ask.clone(), std::mem::take(&mut p.password));
        if choice.is_some() {
            // The engine closes the dialog once it has checked the password.
            (p.busy, p.wrong) = (true, false);
        } else {
            self.passkey = None;
        }
        self.h.send(Cmd::Passkey { ask, choice, password: (!password.is_empty()).then_some(password), other });
    }

    /// After answering a question that opened the window, put it away again.
    fn answered(&mut self, ctx: &egui::Context) {
        if self.popped && self.pairing.is_none() && self.ssh_asks.is_empty() && self.passkey.is_none() {
            self.popped = false;
            if self.settings.keep_running {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }

    // ---- quick search ----

    fn quick(&mut self, ctx: &egui::Context) {
        let close = |app: &mut Self, then: Option<Window>| {
            app.want = then.or(app.want);
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        };
        let focused = ctx.input(|i| i.viewport().focused.unwrap_or(true));
        self.had_focus |= focused;
        // Clicking elsewhere dismisses it, like a menu.
        if (self.had_focus && !focused) || ctx.input(|i| i.key_pressed(Key::Escape)) {
            return close(self, None);
        }
        if !matches!(self.screen, Screen::Vault | Screen::Unlock | Screen::Starting) || self.pairing.is_some() || !self.ssh_asks.is_empty() {
            return close(self, Some(Window::Main));
        }
        let mut copy = None;
        if self.screen == Screen::Vault {
            let hit = |m: Modifiers, k: Key| ctx.input_mut(|i| i.consume_key(m, k));
            if hit(Modifiers::NONE, Key::ArrowDown) {
                self.step(1);
            }
            if hit(Modifiers::NONE, Key::ArrowUp) {
                self.step(-1);
            }
            if hit(Modifiers::COMMAND, Key::T) {
                copy = Some(Action::CopyCode);
            } else if hit(Modifiers::COMMAND, Key::U) {
                copy = Some(Action::CopyUsername);
            } else if hit(Modifiers::NONE, Key::Enter) {
                copy = Some(Action::CopyPassword);
            }
        }
        egui::CentralPanel::default().frame(egui::Frame::new().fill(panel()).stroke(Stroke::new(1.0_f32, edge())).inner_margin(14)).show(ctx, |ui| {
            if self.screen != Screen::Vault {
                ui.horizontal(|ui| {
                    let (spot, _) = ui.allocate_exact_size(vec2(30.0, 30.0), Sense::hover());
                    mark(ui.painter(), spot.shrink(2.0));
                    ui.label(strong("Unlock to search", 16.0));
                });
                if self.accounts.len() > 1 {
                    ui.label(RichText::new(&self.settings.email).color(muted()));
                }
                let p = secret(ui, &mut self.password, &mut self.show_pw);
                if std::mem::take(&mut self.focus) {
                    p.request_focus();
                }
                if ui.input(|i| i.key_pressed(Key::Enter)) && !self.password.is_empty() && !self.busy {
                    self.busy = true;
                    self.notice = None;
                    self.h.send(Cmd::Unlock(self.password.clone()));
                }
                let text = if self.busy { "Unlocking…" } else { self.notice.as_ref().map_or("Press Enter to unlock.", |n| n.0.as_str()) };
                ui.label(RichText::new(text).color(if self.notice.is_some() && !self.busy { alert() } else { muted() }));
                return;
            }
            self.search_box(ui);
            ui.add_space(6.0);
            self.refilter();
            let room = ui.available_height() - 28.0;
            egui::ScrollArea::vertical().auto_shrink(false).max_height(room).show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                let mut picked = None;
                for &n in self.visible.iter().take(30) {
                    let i = &self.items[n];
                    let sel = self.open.as_ref().is_some_and(|o| o.id == i.id);
                    let m = if self.finder.is_empty() { Marks::default() } else { self.finder.marks(i, folder_name(&self.folders, i)) };
                    let r = row(ui, i, sel, 0.0, &m);
                    if sel && self.scroll_to {
                        r.scroll_to_me(None);
                    }
                    if r.clicked() {
                        picked = Some(i.id.clone());
                    }
                }
                self.scroll_to = false;
                if self.visible.is_empty() {
                    ui.add_space(12.0);
                    ui.label(RichText::new("Nothing matches, even allowing for typos.").color(muted()));
                }
                if let Some(id) = picked {
                    self.select(&id);
                    copy = Some(Action::CopyPassword);
                }
            });
            ui.add_space(6.0);
            let note = self.notice.as_ref().filter(|n| n.1.elapsed() < Duration::from_secs(3)).map(|n| n.0.as_str());
            ui.label(RichText::new(note.unwrap_or("Enter copies the password.  Ctrl+U username.  Ctrl+T code.  Esc closes.")).color(muted()).size(12.5));
        });
        if let Some(a) = copy {
            self.keep_visible_open();
            let before = self.notice.as_ref().map(|n| n.1);
            self.act(a);
            if self.ask.is_some() {
                // Needs the master password; carry on in the main window.
                close(self, Some(Window::Main));
            } else if self.notice.as_ref().map(|n| n.1) != before {
                close(self, None);
            } else {
                self.say("This item has nothing to copy there.");
            }
        }
    }

    /// Never act on an item that the search or shelf has hidden.
    fn keep_visible_open(&mut self) {
        self.refilter();
        if !self.open.as_ref().is_some_and(|o| self.visible.iter().any(|&n| self.items[n].id == o.id)) {
            self.open = None;
            self.step(0);
        }
    }

    // ---- dialogs ----

    fn folder_dialog(&mut self, ctx: &egui::Context) {
        let Some(f) = &mut self.new_folder else { return };
        let (mut close, mut make) = (false, false);
        let m = egui::Modal::new("folder".into()).frame(egui::Frame::window(&ctx.style()).inner_margin(20)).show(ctx, |ui| {
            ui.set_width(340.0);
            ui.label(strong(match (&f.id, &f.org) { (Some(_), _) => "Rename or move folder", (_, Some(_)) => "New shared folder", _ => "New folder" }, 22.0));
            label(ui, "Name");
            let n = input(ui, TextEdit::singleline(&mut f.name));
            if std::mem::take(&mut self.focus) {
                n.request_focus();
            }
            let org_name = |id: &Option<String>| id.as_ref().map_or("My vault", |id| self.folders.iter().filter_map(|x| x.org.as_ref()).find(|o| o.0 == *id).map(|o| o.1.as_str())
                .or(self.orgs.iter().find(|o| o.id == *id).map(|o| o.name.as_str())).unwrap_or("Organization")).to_owned();
            // A folder can't change owner afterwards.
            if f.id.is_none() && !self.orgs.is_empty() {
                label(ui, "Belongs to");
                let before = f.org.clone();
                egui::ComboBox::from_id_salt("owner").selected_text(org_name(&f.org)).width(ui.available_width()).truncate().show_ui(ui, |ui| {
                    ui.selectable_value(&mut f.org, None, "My vault");
                    for o in &self.orgs {
                        ui.selectable_value(&mut f.org, Some(o.id.clone()), &o.name);
                    }
                });
                if f.org != before {
                    (f.parent, f.same) = (None, false);
                }
            }
            label(ui, "Inside");
            // A folder can't go inside itself.
            let me = f.id.as_ref().and_then(|id| self.folders.iter().find(|x| x.id == *id)).map(|x| x.name.clone());
            let org = f.org.clone();
            let own = || self.folders.iter().filter(|x| x.org.as_ref().map(|o| &o.0) == org.as_ref() && me.as_ref().is_none_or(|m| x.name != *m && !x.name.starts_with(&format!("{m}/"))));
            let top = org_name(&org);
            let now = own().find(|x| f.parent.as_ref() == Some(&x.id)).map_or(top.as_str(), |x| x.name.as_str());
            egui::ComboBox::from_id_salt("parent").selected_text(now).width(ui.available_width()).truncate().show_ui(ui, |ui| {
                ui.selectable_value(&mut f.parent, None, &top);
                for x in own() {
                    ui.selectable_value(&mut f.parent, Some(x.id.clone()), &x.name);
                }
            });
            if f.org.is_some() {
                let parent = own().find(|x| f.parent.as_ref() == Some(&x.id));
                f.same &= parent.is_some_and(|x| x.manage);
                let small = |ui: &mut Ui, t: &str| ui.label(RichText::new(t).color(muted()).size(12.5));
                if f.id.is_some() {
                    ui.add_space(6.0);
                    small(ui, &format!("Everyone in {top} who uses this folder sees the new name. Who can use it stays the same."));
                } else {
                    label(ui, "Who can use it");
                    ui.radio_value(&mut f.same, false, "Only me for now");
                    if let Some(x) = parent.filter(|x| x.manage) {
                        ui.radio_value(&mut f.same, true, format!("The same people as {}", x.name));
                    }
                    small(ui, &format!("{top}'s owners and admins may be able to open it too. Give other people access in Bitwarden's web vault."));
                }
            }
            if !f.problem.is_empty() {
                ui.add_space(4.0);
                ui.label(RichText::new(&f.problem).color(alert()));
            }
            ui.add_space(12.0);
            let ready = !f.name.trim().is_empty() && !f.busy;
            make = (primary(ui, match (f.busy, &f.id) { (true, _) => "Saving…", (_, Some(_)) => "Save", _ => "Add folder" }, ready) || ui.input(|i| i.key_pressed(Key::Enter))) && ready;
            close = ui.button("Cancel").clicked();
        });
        if make {
            f.busy = true;
            f.problem.clear();
            let parent = self.folders.iter().find(|x| f.parent.as_ref() == Some(&x.id)).map_or(String::new(), |x| format!("{}/", x.name));
            let name = format!("{parent}{}", f.name.trim());
            self.h.send(match (&f.id, &f.org) {
                (Some(id), _) => Cmd::RenameFolder { id: id.clone(), name },
                (None, Some(org)) => Cmd::AddShared { org: org.clone(), name, like: f.parent.clone().filter(|_| f.same) },
                (None, None) => Cmd::AddFolder(name),
            });
        }
        if close || m.should_close() {
            self.new_folder = None;
        }
    }

    /// Generated passwords used lately, in place of the generator.
    fn made_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut shown) = self.made_open.take() else { return };
        let (mut back, mut copy, mut clear) = (false, None, false);
        let now = util::unix_now();
        let m = egui::Modal::new("made".into()).frame(egui::Frame::window(&ctx.style()).inner_margin(20)).show(ctx, |ui| {
            ui.set_width(460.0);
            title(ui, "Generator history", "Passwords you copied or used on a site.");
            if self.made.is_empty() {
                ui.label("Nothing yet.");
            }
            egui::ScrollArea::vertical().max_height((ctx.content_rect().height() - 270.0).max(160.0)).show(ui, |ui| {
                ui.set_width(452.0);
                for m in &self.made {
                    let open = shown.contains(&m.at);
                    let when = util::when(&m.at, now);
                    let about = if m.site.is_empty() { format!("Copied {when}") } else { format!("{}, {when}", m.site) };
                    line(ui, &about, if open { &m.password } else { "••••••••••••" }, true, |ui| {
                        if named(ui, Icon::Copy, "Copy", true).clicked() {
                            copy = Some(m.password.clone());
                        }
                        if named(ui, if open { Icon::EyeOff } else { Icon::Eye }, if open { "Hide" } else { "Show" }, true).clicked() && !shown.remove(&m.at) {
                            shown.insert(m.at.clone());
                        }
                    });
                }
            });
            ui.add_space(6.0);
            ui.label(RichText::new(format!("The last {} are kept, encrypted, on this computer only. Signing out removes them.", crate::made::MOST)).color(muted()).size(12.5));
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                back = ui.button("Back").clicked();
                if self.made.is_empty() {
                    return;
                }
                if self.sure {
                    clear = ui.button(RichText::new("Clear all of it?").color(alert())).clicked();
                    if ui.button("Keep").clicked() {
                        self.sure = false;
                    }
                } else if ui.button("Clear history").clicked() {
                    self.sure = true;
                }
            });
        });
        if let Some(p) = copy {
            self.clip.copy(&p, Some(Duration::from_secs(self.settings.clear_seconds)));
            self.say("Password copied");
        }
        if clear {
            self.h.send(Cmd::ClearMade);
        }
        if clear || back || m.should_close() {
            self.sure = false;
        }
        if !back && !m.should_close() {
            self.made_open = Some(shown);
        }
    }

    fn generator(&mut self, ctx: &egui::Context) {
        if self.generator.is_some() && self.made_open.is_some() {
            return self.made_dialog(ctx);
        }
        let Some(mut pw) = self.generator.take() else { return };
        let (mut close, mut copy, mut old) = (false, false, false);
        let m = egui::Modal::new("generator".into()).frame(egui::Frame::window(&ctx.style()).inner_margin(20)).show(ctx, |ui| {
            ui.set_width(420.0);
            ui.label(strong("Password generator", 22.0));
            ui.add_space(8.0);
            egui::Frame::new().fill(base()).corner_radius(8).inner_margin(14).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.add(egui::Label::new(colored(&pw, FontId::monospace(18.0), true)).wrap());
            });
            let changed = recipe(ui, &mut self.settings.recipe);
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                copy = ui.add(accent("Copy")).clicked();
                if ui.button("Another").clicked() || changed {
                    pw = self.settings.recipe.make();
                }
                old = ui.button("History").clicked();
                close = ui.button("Done").clicked();
            });
            if changed {
                self.save_settings();
            }
        });
        if old {
            self.made_open = Some(HashSet::new());
        }
        if copy {
            self.h.send(Cmd::Made(pw.clone()));
            self.clip.copy(&pw, Some(Duration::from_secs(self.settings.clear_seconds)));
            self.say("Password copied");
        }
        if !close && !m.should_close() {
            self.generator = Some(pw);
        }
    }

    fn revisions_dialog(&mut self, ctx: &egui::Context) {
        let Some((id, mut shown, mut sure)) = self.revisions.take() else { return };
        let Some(item) = self.items.iter().find(|i| i.id == id) else { return };
        let (now, history, detail) = (util::unix_now(), item.history(), item.open());
        let can_restore = item.can_edit && !item.trashed;
        let (mut close, mut copy, mut restore) = (false, None, None);
        let m = egui::Modal::new("revisions".into()).frame(egui::Frame::window(&ctx.style()).inner_margin(20)).show(ctx, |ui| {
            ui.set_width(500.0);
            title(ui, "Password revisions", &item.name);
            egui::ScrollArea::vertical().max_height((ctx.content_rect().height() - 260.0).max(160.0)).show(ui, |ui| {
                ui.set_width(492.0);
                let since = history.first().map(|h| h.1.as_str()).or(item.dates()[2]).or(item.dates()[0]);
                let head = since.map_or("Current".into(), |d| format!("Current, since {}", util::when(d, now)));
                let rows = std::iter::once((head, &detail.password)).chain(history.iter().map(|h| (format!("Replaced {}", util::when(&h.1, now)), &h.0)));
                for (n, (label, pw)) in rows.enumerate() {
                    let open = shown.contains(&n);
                    line(ui, &label, if open { pw } else { "••••••••••••" }, true, |ui| {
                        if named(ui, Icon::Copy, "Copy", true).clicked() {
                            copy = Some(pw.clone());
                        }
                        if named(ui, if open { Icon::EyeOff } else { Icon::Eye }, if open { "Hide" } else { "Show" }, true).clicked() && !shown.remove(&n) {
                            shown.insert(n);
                        }
                        if n > 0 && can_restore {
                            let asked = sure == Some(n);
                            if named(ui, Icon::Back, if asked { "Use this one?" } else { "Restore" }, true).clicked() {
                                if asked { restore = Some(pw.clone()) } else { sure = Some(n) }
                            }
                        }
                    });
                }
            });
            ui.add_space(6.0);
            ui.label(RichText::new(if history.is_empty() {
                "No earlier passwords yet. They appear here once the password is changed."
            } else {
                "Bitwarden keeps the last 5 passwords. Restoring one only changes it here, not on the website."
            }).color(muted()).size(12.5));
            ui.add_space(8.0);
            close = ui.button("Done").clicked();
        });
        let draft = restore.map(|password| Draft { password, ..item.draft() });
        if let Some(p) = copy {
            self.clip.copy(&p, Some(Duration::from_secs(self.settings.clear_seconds)));
            self.say("Password copied");
        }
        if let Some(d) = draft {
            self.h.send(Cmd::Save(d));
        } else if !close && !m.should_close() {
            self.revisions = Some((id, shown, sure));
        }
    }

    fn shares_dialog(&mut self, ctx: &egui::Context) {
        if !self.show_shares || self.share.is_some() {
            return;
        }
        let (mut close, mut copy, mut end, mut new, mut edit) = (false, None, None, None, None);
        let m = egui::Modal::new("shares".into()).frame(egui::Frame::window(&ctx.style()).inner_margin(20)).show(ctx, |ui| {
            ui.set_width(460.0);
            title(ui, "Shared links", "Send text or a file to anyone. They only need the link, not an account.");
            ui.horizontal(|ui| {
                if ui.add(accent("Share a file")).clicked() {
                    new = Some(true);
                }
                if ui.button("Share text").clicked() {
                    new = Some(false);
                }
            });
            ui.add_space(10.0);
            let now = util::unix_now() as i64;
            egui::ScrollArea::vertical().max_height((ctx.content_rect().height() - 300.0).max(140.0)).show(ui, |ui| {
                ui.set_width(452.0);
                if self.shares.is_empty() {
                    ui.label(RichText::new("No links yet. To share a login, open it and click the link icon.").color(muted()));
                }
                for x in &self.shares {
                    let what = if x.file.is_some() { format!("File. {}", x.describe(now)) } else { x.describe(now) };
                    line(ui, &what, &x.name, false, |ui| {
                        if tool(ui, Icon::Trash, "Stop sharing", muted()).clicked() {
                            end = Some(x.id.clone());
                        }
                        if tool(ui, Icon::Pencil, "Edit", muted()).clicked() {
                            edit = Some(x.id.clone());
                        }
                        if tool(ui, Icon::Copy, "Copy link", muted()).clicked() {
                            copy = Some(x.link.clone());
                        }
                    });
                }
            });
            ui.add_space(8.0);
            close = ui.button("Done").clicked();
        });
        if let Some(l) = copy {
            self.copy_plain("Link", &l);
        }
        if let Some(id) = end {
            self.h.send(Cmd::Unshare(id));
        }
        if let Some(id) = edit {
            self.h.send(Cmd::ShareNow(id));
        }
        if let Some(file) = new {
            self.share = Some(ShareForm::new(String::new(), None, file));
        } else if close || m.should_close() {
            self.show_shares = false;
        }
    }

    fn pick_file(&mut self) {
        let (tx, rx) = mpsc::channel();
        self.picking = Some(rx);
        let hub = self.hub.clone();
        std::thread::spawn(move || {
            let _ = tx.send(rfd::FileDialog::new().set_title("Choose a file to share").pick_file());
            hub.send(Signal::News);
        });
    }

    fn share_dialog(&mut self, ctx: &egui::Context) {
        if let Some(Ok(p)) = self.picking.as_ref().map(|r| r.try_recv()) {
            self.picking = None;
            if let (Some(f), Some(p)) = (&mut self.share, p) {
                f.take_file(p);
            }
        }
        let dropped = ctx.input(|i| i.raw.dropped_files.iter().find_map(|f| f.path.clone()));
        if let Some(p) = dropped {
            let f = self.share.get_or_insert_with(|| ShareForm::new(String::new(), None, true));
            if f.is_file && !f.busy && f.link.is_none() && f.old.is_none() {
                f.take_file(p);
            }
        }
        let Some(mut f) = self.share.take() else { return };
        let (mut close, mut go, mut pick, mut copy) = (false, false, false, false);
        let m = egui::Modal::new("share".into()).frame(egui::Frame::window(&ctx.style()).inner_margin(20)).show(ctx, |ui| {
            ui.set_width(420.0);
            if let Some(link) = &f.link {
                title(ui, "Your link is ready", "Anyone you give it to can open it in a browser.");
                ui.add(egui::Label::new(RichText::new(link).monospace().size(12.5)).wrap().selectable(true));
                ui.add_space(8.0);
                match f.access {
                    1 => { ui.label("Send the password another way, such as by phone, not in the same message."); }
                    2 => { ui.label("They'll get a code by email to confirm it's them."); }
                    _ => {}
                }
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    copy = ui.add(accent("Copy link")).clicked();
                    close = ui.button("Done").clicked();
                });
                return;
            }
            title(ui, if f.old.is_some() { "Edit link" } else if f.is_file { "Share a file" } else if f.item.is_some() { "Share this login" } else { "Share text" },
                if f.old.is_some() { "The link stays the same, so you don't have to send it again." } else { "Encrypted on this computer. Only someone with the link can read it." });
            let had_password = f.old.as_ref().is_some_and(|c| matches!(c.access, Access::Password(_)));
            ui.add_enabled_ui(!f.busy, |ui| {
                if let Some(file) = f.old.as_ref().and_then(|c| c.file.as_ref()) {
                    ui.add(egui::Label::new(file).truncate()).on_hover_text("To send another file, make a new link.");
                } else if f.is_file {
                    ui.horizontal(|ui| {
                        pick = ui.add_enabled(self.picking.is_none(), egui::Button::new("Choose file")).clicked();
                        let name = f.file.as_ref().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned());
                        ui.add(egui::Label::new(RichText::new(name.unwrap_or("Or drop one here. Up to 100 MB.".into())).color(if f.file.is_some() { ink() } else { muted() })).truncate());
                    });
                } else if f.item.is_some() {
                    ui.radio_value(&mut f.password_only, false, "Username, password and website");
                    ui.radio_value(&mut f.password_only, true, "Password only");
                } else {
                    input(ui, TextEdit::multiline(&mut *f.text).desired_rows(4).hint_text("What to share"));
                }
                label(ui, "Name, shown to the person you send it to");
                input(ui, TextEdit::singleline(&mut f.name));
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        label(ui, if f.old.is_some() { "Stops working" } else { "Stops working after" });
                        let mut times: Vec<(u64, String)> = send::LIFETIMES.iter().map(|&(h, t)| (h as u64, if f.old.is_some() { format!("{t} from now") } else { t.into() })).collect();
                        if f.old.is_some() {
                            times.insert(0, (0, "When it did before".into()));
                        }
                        let times: Vec<(u64, &str)> = times.iter().map(|(h, t)| (*h, t.as_str())).collect();
                        choice(ui, "hours", &mut f.hours, &times);
                    });
                    ui.vertical(|ui| {
                        label(ui, "Can be opened");
                        let mut times = vec![(0, "Any number of times"), (1, "Once"), (3, "3 times"), (10, "10 times")];
                        // One made elsewhere can have any limit.
                        let own = f.old.as_ref().map_or(0, |c| c.opens as u64);
                        let own_text = format!("{own} times");
                        if !times.iter().any(|t| t.0 == own) {
                            times.push((own, &own_text));
                        }
                        choice(ui, "opens", &mut f.opens, &times);
                    });
                });
                label(ui, "Who can open it");
                ui.radio_value(&mut f.access, 0, "Anyone with the link");
                ui.radio_value(&mut f.access, 1, "Anyone with the link and a password");
                if f.access == 1 {
                    if had_password {
                        ui.label(RichText::new("Leave this empty to keep the password it has.").color(muted()).size(12.5));
                    }
                    secret(ui, &mut f.password, &mut f.show);
                    if ui.button("Generate").clicked() {
                        f.password = self.settings.recipe.make();
                        f.show = true;
                    }
                }
                ui.radio_value(&mut f.access, 2, "Only these email addresses");
                if f.access == 2 {
                    input(ui, TextEdit::singleline(&mut f.emails).hint_text("pat@example.com, lee@example.com"));
                }
                ui.add_space(6.0);
                ui.checkbox(&mut f.hide_email, "Hide my email address from them")
                    .on_hover_text("Bitwarden then shows them a warning that the sender is hidden.");
                if f.old.is_some() {
                    ui.checkbox(&mut f.paused, "Pause this link").on_hover_text("Nobody can open it until you turn this off again.");
                }
            });
            if !f.problem.is_empty() {
                ui.add_space(6.0);
                ui.label(RichText::new(&f.problem).color(alert()));
            }
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                let text = if f.old.is_some() { if f.busy { "Saving…" } else { "Save" } } else if !f.busy { "Create link" } else if f.is_file { "Uploading…" } else { "Creating…" };
                go = ui.add_enabled(!f.busy, accent(text)).clicked();
                close = ui.button("Cancel").clicked();
            });
        });
        if copy {
            if let Some(l) = f.link.clone() {
                self.copy_plain("Link", &l);
            }
        }
        if pick {
            self.pick_file();
        }
        if go {
            f.problem.clear();
            let text = match &f.item {
                Some(id) => self.item(id).map(|i| i.login_text(f.password_only)).unwrap_or_default(),
                None => f.text.clone(),
            };
            let access = match f.access {
                1 => Access::Password(f.password.clone()),
                2 => Access::Emails(f.emails.split(',').map(String::from).collect()),
                _ => Access::Anyone,
            };
            let (name, hours, opens, hide_email) = (f.name.clone(), f.hours as u32, f.opens as u32, f.hide_email);
            if let Some(old) = &f.old {
                f.busy = true;
                self.h.send(Cmd::ChangeShare(Change { name, text, hours, opens, access, hide_email, paused: f.paused, ..(**old).clone() }));
            } else if f.is_file && f.file.is_none() {
                f.problem = "Choose a file first.".into();
            } else {
                f.busy = true;
                self.h.send(Cmd::Share(NewShare { name, text, file: f.file.clone().filter(|_| f.is_file), hours, opens, access, hide_email }));
            }
        }
        if !close && !m.should_close() {
            self.share = Some(f);
        }
    }

    fn ssh_dialog(&mut self, ctx: &egui::Context) {
        let Some(a) = self.ssh_asks.first() else { return };
        let mut answer = None;
        egui::Modal::new("ssh".into()).frame(egui::Frame::window(&ctx.style()).inner_margin(20)).show(ctx, |ui| {
            ui.set_width(360.0);
            title(ui, "Use this SSH key?", "A program on this computer wants to sign in with it.");
            ui.label(strong(&a.name, 16.0));
            ui.label(RichText::new(&a.print).monospace().size(12.0).color(muted()));
            ui.label(RichText::new("If you didn't just start something like ssh or git, don't allow it.").size(13.0));
            ui.add_space(12.0);
            if primary(ui, "Allow once", true) {
                answer = Some((true, false));
            }
            ui.horizontal(|ui| {
                if !a.protected && ui.button("Allow until locked").clicked() {
                    answer = Some((true, true));
                }
                if ui.button("Don't allow").clicked() {
                    answer = Some((false, false));
                }
            });
        });
        if let Some((allow, remember)) = answer {
            self.answer_ssh(allow, remember);
            self.answered(ctx);
        }
    }

    fn passkey_dialog(&mut self, ctx: &egui::Context) {
        let Some(p) = &mut self.passkey else { return };
        let (mut go, mut other, mut cancel) = (false, false, false);
        egui::Modal::new("passkey".into()).frame(egui::Frame::window(&ctx.style()).inner_margin(20)).show(ctx, |ui| {
            ui.set_width(360.0);
            let q = &p.q;
            if q.exists {
                title(ui, "You already have one", &format!("Cryptarch has a passkey for this account on {}.", q.site));
                cancel = primary(ui, "Close", true);
                other = ui.button("Use another device").clicked();
                return;
            }
            if q.create {
                title(ui, "Save a passkey?", &format!("For {} on {}", if q.user.is_empty() { "your account" } else { &q.user }, q.site));
            } else {
                title(ui, "Sign in with a passkey?", &format!("{} wants to sign you in.", q.site));
            }
            if q.create && q.choices.len() > 1 {
                ui.label(RichText::new("Keep it in").color(muted()).size(12.5));
            }
            egui::ScrollArea::vertical().max_height(230.0).show(ui, |ui| {
                for (n, c) in q.choices.iter().enumerate() {
                    let (r, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 50.0), Sense::click());
                    let on = p.choice == n && q.choices.len() > 1;
                    let fill = if on { choice_fill() } else if resp.hovered() && q.choices.len() > 1 { raised() } else { base() };
                    ui.painter().rect(r.shrink(1.0), 8.0, fill, Stroke::new(1.0_f32, if on { spark() } else { edge() }), StrokeKind::Inside);
                    tile(ui.painter(), egui::Rect::from_center_size(r.left_center() + vec2(27.0, 0.0), vec2(32.0, 32.0)), if c.item.is_some() { &c.name } else { &q.site }, c.site.as_deref(), 8);
                    let line = if c.replaces { format!("{} · replaces its passkey", c.user) } else { c.user.clone() };
                    let room = r.width() - 62.0;
                    marked(ui, r.left_top() + vec2(52.0, 8.0), room, "", &c.name, &[], FontId::new(14.0, FontFamily::Name("strong".into())), ink());
                    marked(ui, r.left_top() + vec2(52.0, 27.0), room, "", &line, &[], FontId::proportional(12.5), if on { ink() } else { muted() });
                    resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::RadioButton, true, on, format!("{}, {}", c.name, c.user)));
                    if resp.clicked() {
                        p.choice = n;
                    }
                }
            });
            let ask = q.password || q.choices.get(p.choice).is_some_and(|c| c.protected);
            if ask {
                label(ui, "Master password");
                let r = secret(ui, &mut p.password, &mut p.show);
                if !p.busy && p.password.is_empty() && !p.wrong {
                    r.request_focus();
                }
                if p.wrong {
                    ui.label(RichText::new("That master password isn't right.").color(alert()));
                }
            }
            ui.add_space(12.0);
            let ready = !p.busy && (!ask || !p.password.is_empty());
            // Enter means yes, but not when it was meant for whatever was in front
            // a moment ago, nor when another button here has the focus.
            let typing = ui.memory(|m| m.focused()).is_none() || ui.ctx().wants_keyboard_input();
            let enter = ui.input(|i| i.key_pressed(Key::Enter)) && p.since.elapsed() > Duration::from_millis(500);
            go = primary(ui, if q.create { "Save passkey" } else { "Sign in" }, ready) || (ready && enter && typing);
            ui.horizontal(|ui| {
                other = ui.button("Use another device").on_hover_text("Let the browser handle it: Windows Hello, a phone or a security key").clicked();
                cancel = ui.button("Cancel").clicked();
            });
        });
        let choice = p.choice;
        if go {
            self.answer_passkey(Some(choice), false);
        } else if other || cancel {
            self.answer_passkey(None, other);
            self.answered(ctx);
        }
    }

    fn dialogs(&mut self, ctx: &egui::Context) {
        self.passkey_dialog(ctx);
        self.revisions_dialog(ctx);
        self.shares_dialog(ctx);
        self.share_dialog(ctx);
        self.generator(ctx);
        self.folder_dialog(ctx);
        self.drop_folder_dialog(ctx);
        self.placing_dialog(ctx);
        self.backup_dialog(ctx);
        self.ssh_dialog(ctx);
        if let Some((code, _)) = self.pairing.clone() {
            let mut answer = None;
            egui::Modal::new("pair".into()).frame(egui::Frame::window(&ctx.style()).inner_margin(20)).show(ctx, |ui| {
                ui.set_width(320.0);
                title(ui, "Connect a browser?", "While Cryptarch is unlocked, this browser's extension will be able to search, show, fill in and change everything in your vault.");
                ui.label(RichText::new(&code).font(FontId::monospace(30.0)).color(spark()));
                ui.label("Allow this only if the extension shows the same code.");
                ui.add_space(12.0);
                if primary(ui, "Allow", true) {
                    answer = Some(true);
                }
                if ui.button("Don't allow").clicked() {
                    answer = Some(false);
                }
            });
            if let Some(a) = answer {
                self.answer_browser(a);
                self.answered(ctx);
            }
        }
        if let Some((_, pw, busy)) = &mut self.ask {
            let mut close = false;
            let r = egui::Modal::new("ask".into()).frame(egui::Frame::window(&ctx.style()).inner_margin(20)).show(ctx, |ui| {
                ui.set_width(300.0);
                title(ui, "Confirm it's you", "This item needs your master password.");
                let p = secret(ui, pw, &mut self.show_pw);
                if std::mem::take(&mut self.focus) {
                    p.request_focus();
                }
                ui.add_space(8.0);
                let ready = !pw.is_empty() && !*busy;
                let go = primary(ui, if *busy { "Checking…" } else { "Confirm" }, ready) || ui.input(|i| i.key_pressed(Key::Enter));
                if go && ready {
                    if let Some(o) = &self.open {
                        *busy = true;
                        self.h.send(Cmd::Verify { item: o.id.clone(), password: pw.clone() });
                    }
                }
                close = ui.button("Cancel").clicked();
            });
            if close || r.should_close() {
                self.ask = None;
            }
        }
        if self.show_settings {
            let (mut close, mut backup, mut install) = (false, false, false);
            let before = self.settings.clone();
            let r = egui::Modal::new("settings".into()).frame(egui::Frame::window(&ctx.style()).inner_margin(20)).show(ctx, |ui| {
                let width = (ctx.content_rect().width() - 64.0).clamp(300.0, 496.0);
                ui.set_width(width);
                title(ui, "Settings", &self.settings.email);
                ui.horizontal_wrapped(|ui| {
                    for (i, name) in ["Appearance", "Security", "Connections", "General", "About"].iter().enumerate() {
                        ui.selectable_value(&mut self.settings_tab, i, *name);
                    }
                });
                ui.separator();
                let height = (ctx.content_rect().height() - 240.0).clamp(150.0, 474.0);
                egui::ScrollArea::vertical().id_salt(("preferences", self.settings_tab))
                    .max_height(height).auto_shrink([false, false]).show(ui, |ui| {
                    ui.set_width(width - 14.0);
                    ui.spacing_mut().item_spacing.y = 7.0;
                    ui.add_space(4.0);
                    match self.settings_tab {
                        0 => {
                            theme_picker(ui, &mut self.settings.theme);
                            label(ui, "Layout");
                            ui.horizontal(|ui| {
                                ui.selectable_value(&mut self.settings.tree, true, "Folders only");
                                ui.selectable_value(&mut self.settings.tree, false, "Sidebar and folders");
                            });
                            if ui.checkbox(&mut self.settings.icons, "Show website icons")
                                .on_hover_text("Your Bitwarden server looks them up, or else the website itself is asked. Addresses in private networks are never used.").changed() {
                                pictures(|p| *p = Pictures::default());
                            }
                        }
                        1 => {
                            ui.label(strong("Vault protection", 16.0));
                            label(ui, "Lock when idle for");
                            choice(ui, "lock", &mut self.settings.lock_minutes, &[(1, "1 minute"), (5, "5 minutes"), (15, "15 minutes"), (60, "1 hour"), (240, "4 hours"), (0, "Never")]);
                            label(ui, "Clear passwords, cards and secrets after");
                            choice(ui, "clear", &mut self.settings.clear_seconds, &[(10, "10 seconds"), (30, "30 seconds"), (60, "1 minute"), (300, "5 minutes"), (0, "Never")]);
                            ui.add_space(8.0);
                            label(ui, "Backup");
                            backup = ui.button("Back up vault").on_hover_text("Save an encrypted copy of everything in this account to a file.").clicked();
                        }
                        2 => {
                            ui.label(strong("Browser and SSH", 16.0));
                            label(ui, "Browser extension");
                            ui.horizontal(|ui| {
                                if ui.button("Set up").on_hover_text("Lets Chromium browsers and Firefox find Cryptarch. Repeat after adding a browser or moving Cryptarch.").clicked() {
                                    self.h.send(Cmd::SetUpBrowsers);
                                }
                                if ui.button("Disconnect all").clicked() {
                                    self.h.send(Cmd::ForgetBrowsers);
                                }
                            });
                            ui.checkbox(&mut self.settings.browser_unlock, "Let connected browsers unlock Cryptarch")
                                .on_hover_text("You can then type your master password in the extension. Turn this off to only ever type it here.");
                            ui.checkbox(&mut self.settings.passkeys, "Use passkeys in connected browsers")
                                .on_hover_text("Sites can then save passkeys here and sign you in with them. Cryptarch asks you first.");
                            label(ui, "SSH keys");
                            ui.checkbox(&mut self.settings.ssh_agent, "Let ssh and git use the SSH keys in my vault");
                            if self.settings.ssh_agent {
                                ui.checkbox(&mut self.settings.ssh_ask, "Ask before each use");
                                if cfg!(unix) {
                                    ui.label(RichText::new("Add this to your shell profile:").color(muted()).size(12.5));
                                    ui.add(egui::Label::new(RichText::new(format!("export SSH_AUTH_SOCK={}", agent::address().display())).monospace().size(12.0)).selectable(true));
                                }
                            }
                        }
                        3 => {
                            ui.label(strong("Startup and shortcuts", 16.0));
                            ui.checkbox(&mut self.settings.keep_running, "Keep running when I close the window")
                                .on_hover_text("Needed for the browser extension, the shortcut and SSH keys. Use Quit in Settings or the tray to exit.");
                            if ui.checkbox(&mut self.autostart, "Start when I sign in to this computer").changed() && !platform::start_at_sign_in(self.autostart) {
                                self.autostart = platform::starts_at_sign_in();
                            }
                            label(ui, "Quick search shortcut");
                            let names = [("ctrl+alt+Space", "Ctrl+Alt+Space"), ("ctrl+shift+Space", "Ctrl+Shift+Space"), ("alt+shift+Space", "Alt+Shift+Space"), ("", "Off")];
                            let now = names.iter().find(|n| n.0 == self.settings.shortcut).map_or(self.settings.shortcut.clone(), |n| n.1.into());
                            egui::ComboBox::from_id_salt("shortcut").selected_text(now).width(180.0).show_ui(ui, |ui| {
                                for (v, t) in names {
                                    ui.selectable_value(&mut self.settings.shortcut, v.into(), t);
                                }
                            });
                            #[cfg(target_os = "linux")]
                            if std::env::var_os("WAYLAND_DISPLAY").is_some() {
                                ui.label(RichText::new("On Wayland, add a shortcut for \"cryptarch --quick\" in your desktop's keyboard settings instead.").color(muted()).size(12.5));
                            }
                            label(ui, "Updates");
                            let button = self.update_text();
                            if let Some(u) = &self.updates {
                                if u.can_install {
                                    ui.checkbox(&mut self.settings.updates, "Look for new versions automatically")
                                        .on_hover_text("Asks GitHub every few hours. Nothing is installed until you say so.");
                                }
                                if let Some((text, on)) = button {
                                    install = ui.add_enabled(on, egui::Button::new(text)).clicked();
                                } else {
                                    let checking = u.state == State::Checking;
                                    let text = if checking { "Checking…" } else { "Check for updates" };
                                    if ui.add_enabled(!checking, egui::Button::new(text)).clicked() {
                                        u.ask(update::Ask::Check);
                                    }
                                    match &u.state {
                                        State::Current => { ui.label("You have the latest version."); }
                                        State::Found(v) => { ui.label(format!("Cryptarch {v} is available. Update through your package manager or rebuild Cryptarch.")); }
                                        State::Failed(e) => { ui.colored_label(alert(), e); }
                                        _ => {}
                                    }
                                }
                            } else {
                                ui.label("Update checks are unavailable in this build.");
                            }
                        }
                        4 => about_page(ui, height - 8.0),
                        _ => unreachable!(),
                    }
                });
                ui.separator();
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui.button("Quit Cryptarch").on_hover_text("Exit completely, including the tray and browser connection.").clicked() {
                        self.quit = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    if ui.button(RichText::new("Sign out").color(alert())).clicked() {
                        self.h.send(Cmd::SignOut);
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        close = ui.add_sized(vec2(76.0, 32.0), accent("Done")).clicked();
                    });
                });
            });
            self.stale |= before.tree != self.settings.tree;
            let s = &self.settings;
            if before.shortcut != s.shortcut {
                self.desk.set_shortcut(&s.shortcut);
            }
            if let Some(u) = self.updates.as_ref().filter(|_| before.updates != s.updates) {
                u.ask(update::Ask::Automatic(s.updates));
            }
            // All of them, so a new setting can't be forgotten here.
            if before != *s {
                self.save_settings();
            }
            if backup {
                self.backup = Some(BackupForm::default());
                self.focus = true;
            }
            if install {
                self.update_now(ctx);
            }
            if close || backup || r.should_close() {
                self.show_settings = false;
            }
        }
    }

    fn toast(&mut self, ctx: &egui::Context) {
        let Some((text, at)) = &self.notice else { return };
        let life = Duration::from_millis(2200 + 45 * text.len() as u64);
        let Some(left) = life.checked_sub(at.elapsed()) else {
            self.notice = None;
            return;
        };
        egui::Area::new("toast".into()).anchor(Align2::RIGHT_BOTTOM, vec2(-20.0, -20.0)).interactable(false).order(egui::Order::Tooltip).show(ctx, |ui| {
            egui::Frame::new().fill(ink()).corner_radius(6).inner_margin(Margin::symmetric(14, 9)).show(ui, |ui| {
                ui.set_max_width(380.0);
                ui.label(RichText::new(text).color(base()));
            });
        });
        ctx.request_repaint_after(left);
    }
}

impl App {
    fn follow_theme(&self, ctx: &egui::Context) {
        let system = || if ctx.input(|i| i.raw.system_theme) == Some(egui::Theme::Light) { palette::LIGHT } else { palette::DARK };
        let want = palette::resolve(&self.settings.theme).unwrap_or_else(|| match self.settings.theme.as_str() {
            "light" => palette::LIGHT,
            "system" | "shell" | "gtk" | "qt" => system(),
            _ => palette::DARK,
        });
        if std::mem::replace(&mut *NOW.write().unwrap(), want) != want {
            paint(ctx);
        }
    }

    pub fn update(&mut self, ctx: &egui::Context) {
        let (active, focused) = ctx.input(|i| (!i.events.is_empty(), i.focused));
        if active {
            self.h.activity.store(util::unix_now(), Ordering::Relaxed);
        }
        if focused && !std::mem::replace(&mut self.was_focused, focused) {
            self.h.send(Cmd::Poke);
        }
        self.was_focused = focused;
        self.follow_theme(ctx);
        while let Ok(s) = self.signals.try_recv() {
            match s {
                Signal::Show => self.raise(Some(ctx)),
                Signal::Quick => {
                    show_window(ctx);
                    if self.now == Window::Main && self.editor.is_none() {
                        // Search everything, not whichever shelf was open.
                        self.filter = Filter::All;
                        self.query.clear();
                        self.stale = true;
                        self.focus = true;
                    }
                }
                Signal::Quit => {
                    self.quit = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                Signal::News => {}
            }
        }
        self.events(Some(ctx));
        self.chosen();
        match (self.now, &self.screen) {
            (Window::Quick, _) => self.quick(ctx),
            (_, Screen::Vault) => self.vault(ctx),
            _ => self.gate(ctx),
        }
        // Ask for the icons of the items just drawn. Each is asked for once.
        if self.settings.icons && self.screen == Screen::Vault {
            for site in pictures(|p| {
                let want = std::mem::take(&mut p.want);
                p.known.extend(want.iter().map(|w| (w.clone(), None)));
                want
            }) {
                self.h.send(Cmd::Icon(site));
            }
        } else {
            pictures(|p| p.want.clear());
        }
    }
}

/// The kind of password to generate. True if anything changed.
fn recipe(ui: &mut Ui, r: &mut Recipe) -> bool {
    let before = r.clone();
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        for (s, name, tip) in [
            (Style::Random, "Random", "Letters, digits and symbols"),
            (Style::Words, "Words", "Several dictionary words, easy to type (the xkcd 936 idea)"),
            (Style::Memorable, "Memorable", "Made-up words you can say out loud"),
        ] {
            ui.selectable_value(&mut r.style, s, name).on_hover_text(tip);
        }
        let bits = r.bits();
        let (word, color) = if bits >= 75.0 { ("very strong", good()) } else if bits >= 55.0 { ("strong", good()) } else if bits >= 40.0 { ("fair", spark()) } else { ("weak", alert()) };
        ui.label(RichText::new(word).color(color).size(12.5)).on_hover_text(format!("About {bits:.0} bits"));
    });
    ui.horizontal(|ui| match r.style {
        Style::Random => {
            ui.add(egui::Slider::new(&mut r.length, 8..=64).text("characters"));
            ui.checkbox(&mut r.symbols, "Symbols");
        }
        _ => {
            if r.style == Style::Words {
                ui.add(egui::Slider::new(&mut r.words, 3..=10).text("words"));
            } else {
                ui.add(egui::Slider::new(&mut r.parts, 2..=6).text("words"));
            }
        }
    });
    if r.style != Style::Random {
        ui.horizontal(|ui| {
            ui.checkbox(&mut r.capitals, "Capitals");
            ui.checkbox(&mut r.number, "Number");
            let name = |s: &str| match s { "-" => "Hyphens", " " => "Spaces", "." => "Dots", "_" => "Underscores", _ => "Nothing" }.to_owned();
            egui::ComboBox::from_id_salt("between").selected_text(name(&r.separator)).width(110.0).show_ui(ui, |ui| {
                for s in ["-", " ", ".", "_", ""] {
                    ui.selectable_value(&mut r.separator, s.into(), name(s));
                }
            });
        });
    }
    before != *r
}

/// Shown for an instant before the first frame is drawn.
pub fn backdrop() -> [f32; 4] {
    base().to_normalized_gamma_f32()
}

fn show_window(ctx: &egui::Context) {
    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(egui::UserAttentionType::Informational));
}

// ---- small pieces ----

fn title(ui: &mut Ui, t: &str, sub: &str) {
    ui.label(strong(t, 24.0));
    ui.label(RichText::new(sub).color(muted()));
    ui.add_space(10.0);
}
/// An account's address, with its server and state on a second line.
fn account_text(w: &Who) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    job.append(&w.email, 0.0, egui::TextFormat::simple(FontId::proportional(14.0), ink()));
    let more = format!("\n{} · {}", w.server_name(), if w.unlocked { "Unlocked" } else { "Locked" });
    job.append(&more, 0.0, egui::TextFormat::simple(FontId::proportional(12.0), muted()));
    job
}
fn about_page(ui: &mut Ui, height: f32) {
    let size = (height * 0.30).clamp(74.0, 138.0);
    let area = egui::Rect::from_min_size(ui.cursor().min, vec2(ui.available_width(), height));
    let painter = ui.painter().with_clip_rect(area.intersect(ui.clip_rect()));
    painter.rect_filled(area, 12, base());
    // Fade two soft pools of the active palette into opposite corners.
    for (x, y, color) in [(0.05, 0.08, symbol()), (0.96, 0.90, spark())] {
        let center = area.min + vec2(x * area.width(), y * area.height());
        for n in (1..=32).rev() {
            let radius = area.width() * n as f32 / 46.0;
            painter.circle_filled(center, radius, color.gamma_multiply(0.008));
        }
    }
    ui.vertical_centered(|ui| {
        ui.add_space(((height - size - 136.0) * 0.5).max(8.0));
        let (spot, _) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
        mark(ui.painter(), spot);
        ui.add_space(16.0);
        let mut name = egui::text::LayoutJob::default();
        name.append("Cryptarch", 0.0, egui::TextFormat::simple(FontId::proportional(32.0), ink()));
        name.append(&format!("  v{}", update::VERSION), 0.0,
            egui::TextFormat::simple(FontId::proportional(15.0), spark()));
        ui.label(name);
        ui.label(RichText::new("by @gwimbly03").color(muted()).size(13.0));
        ui.add_space(12.0);
        if ui.add_sized(vec2(142.0, 36.0), egui::Button::new("View on GitHub").fill(raised()).corner_radius(9))
            .on_hover_text("Open the Cryptarch project in your browser")
            .clicked() {
            let _ = webbrowser::open("https://github.com/gwimbly03/Cryptarch");
        }
    });
}

fn theme_picker(ui: &mut Ui, theme: &mut String) {
    ui.label(strong("Theme", 16.0));
    ui.horizontal_wrapped(|ui| {
        for (id, name) in [("dark", "Dark"), ("light", "Light"), ("system", "System")] {
            ui.selectable_value(theme, id.into(), name);
        }
        #[cfg(target_os = "linux")]
        for (id, name) in [("shell", "Shell"), ("gtk", "Match GTK"), ("qt", "Match Qt")] {
            ui.selectable_value(theme, id.into(), name);
        }
    });
    if matches!(theme.as_str(), "gtk" | "qt" | "shell") && palette::resolve(theme).is_none() {
        ui.weak("No palette found. Following your computer’s light or dark mode.");
    }
    let cols = if ui.available_width() >= 360.0 { 2 } else { 1 };
    ui.spacing_mut().item_spacing.x = 8.0;
    let width = (ui.available_width() + 8.0) / cols as f32 - 8.0;
    for row in palette::PRESETS.chunks(cols) {
        ui.horizontal(|ui| {
            for &(id, name, p) in row {
                let selected = theme == id;
                let (rect, response) = ui.allocate_exact_size(vec2(width, 42.0), egui::Sense::click());
                response.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Button, ui.is_enabled(), selected, name));
                if response.clicked() {
                    *theme = id.into();
                }
                let hover = response.hovered() || response.has_focus();
                let border = if selected { egui::Stroke::new(2.0_f32, spark()) }
                    else { egui::Stroke::new(1.0_f32, if hover { ink() } else { edge() }) };
                ui.painter().rect(rect, 7, rgb(p.base), border, egui::StrokeKind::Inside);
                let center = rect.center();
                ui.painter().text(rect.left_center() + vec2(12.0, 0.0), Align2::LEFT_CENTER, name, FontId::proportional(13.0), rgb(p.ink));
                for (i, color) in [p.spark, p.symbol, p.good].iter().enumerate() {
                    ui.painter().circle_filled(egui::pos2(rect.right() - 12.0 - 10.0 * i as f32, center.y), 3.8, rgb(*color));
                }
            }
        });
    }
}

fn label(ui: &mut Ui, t: &str) {
    ui.add_space(4.0);
    ui.label(RichText::new(t).color(muted()).size(12.5));
}
fn input(ui: &mut Ui, t: TextEdit) -> egui::Response {
    ui.add(t.desired_width(f32::INFINITY).margin(Margin::symmetric(9, 7)))
}
/// A password box with an eye button that shows or hides the text.
fn secret(ui: &mut Ui, text: &mut String, show: &mut bool) -> egui::Response {
    let mut edit = TextEdit::singleline(text).password(!*show).desired_width(f32::INFINITY)
        .margin(Margin { left: 9, right: 38, top: 7, bottom: 7 });
    if *show {
        edit = edit.font(FontId::monospace(14.0));
    }
    let r = ui.add(edit);
    let spot = egui::Rect::from_min_max(egui::pos2(r.rect.right() - 36.0, r.rect.top()), r.rect.max);
    // Clickable but not a Tab stop, so Tab still goes to the next box.
    let b = ui.interact(spot, r.id.with("eye"), Sense::CLICK)
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(if *show { "Hide password" } else { "Show password" });
    if b.clicked() {
        *show = !*show;
        r.request_focus();
    }
    let color = if *show { spark() } else if b.hovered() { ink() } else { muted() };
    eye(ui.painter(), spot.center(), *show, color);
    r
}
/// An eye outline, crossed out while the text is hidden.
fn eye(p: &egui::Painter, c: egui::Pos2, open: bool, color: Color32) {
    let line = Stroke::new(1.5_f32, color);
    let lid = |side: f32| (0..=16).map(|n| {
        let t = n as f32 / 16.0;
        c + vec2((t - 0.5) * 18.0, side * 5.5 * (t * std::f32::consts::PI).sin())
    }).collect::<Vec<_>>();
    p.line(lid(1.0), line);
    p.line(lid(-1.0), line);
    p.circle_filled(c, 2.6, color);
    if !open {
        p.line_segment([c + vec2(-7.0, 7.0), c + vec2(7.0, -7.0)], line);
    }
}
fn accent(t: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(t).color(base())).fill(spark())
}
fn primary(ui: &mut Ui, t: &str, on: bool) -> bool {
    let w = ui.available_width();
    ui.add_enabled_ui(on, |ui| ui.add_sized(vec2(w, 36.0), accent(t)).clicked()).inner
}
fn choice(ui: &mut Ui, id: &str, v: &mut u64, options: &[(u64, &str)]) {
    let now = options.iter().find(|o| o.0 == *v).map_or("Custom", |o| o.1);
    egui::ComboBox::from_id_salt(id).selected_text(now).width(180.0).show_ui(ui, |ui| {
        for (n, t) in options {
            ui.selectable_value(v, *n, *t);
        }
    });
}

fn put(ui: &Ui, pos: egui::Pos2, width: f32, text: &str, size: f32, color: Color32) {
    let mut job = egui::text::LayoutJob::simple_singleline(text.to_owned(), FontId::proportional(size), color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(width);
    let g = ui.fonts_mut(|f| f.layout_job(job));
    ui.painter().galley(pos, g, color);
}

/// Digits and symbols stand out, so passwords are easier to read aloud.
fn colored(value: &str, font: FontId, on: bool) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    for c in value.chars() {
        let color = match c {
            _ if !on => ink(),
            '0'..='9' => spark(),
            c if c.is_alphanumeric() || c == ' ' || c == '•' => ink(),
            _ => symbol(),
        };
        job.append(c.encode_utf8(&mut [0; 4]), 0.0, egui::TextFormat::simple(font.clone(), color));
    }
    job
}

fn shelf(ui: &mut Ui, icon: Icon, name: &str, count: Option<usize>, selected: bool) -> egui::Response {
    let (r, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 31.0), Sense::click());
    if selected || resp.hovered() {
        ui.painter().rect_filled(r, 7.0, if selected { edge() } else { raised() });
    }
    let on = selected || resp.hovered();
    draw(ui.painter(), icon, r.left_center() + vec2(18.0, 0.0), if selected { spark() } else { muted() });
    put(ui, r.left_top() + vec2(35.0, 6.0), r.width() - 72.0, name, 14.0, if on { ink() } else { muted() });
    if let Some(n) = count.filter(|n| *n > 0) {
        ui.painter().text(r.right_center() - vec2(10.0, 0.0), Align2::RIGHT_CENTER, n, FontId::proportional(12.5), muted());
    }
    resp
}

/// A folder, organization or vault in the tree.
/// What can be added, as a menu. `Some(None)` is a folder.
fn add_menu(ui: &mut Ui, place: Option<&str>) -> Option<Option<Kind>> {
    let mut pick = None;
    ui.set_width(180.0);
    ui.spacing_mut().item_spacing.y = 1.0;
    if let Some(p) = place {
        ui.add(egui::Label::new(RichText::new(format!("Add to {p}")).color(muted()).size(12.5)).truncate());
        ui.add_space(3.0);
    }
    for (icon, name, kind) in [
        (Icon::Key, "Login", Kind::Login), (Icon::Card, "Card", Kind::Card), (Icon::Person, "Identity", Kind::Identity),
        (Icon::Note, "Secure note", Kind::Note), (Icon::Terminal, "SSH key", Kind::Ssh),
    ] {
        if shelf(ui, icon, name, None, false).clicked() {
            pick = Some(Some(kind));
        }
    }
    ui.separator();
    if shelf(ui, Icon::Folder, "Folder", None, false).clicked() {
        pick = Some(None);
    }
    if pick.is_some() {
        ui.close();
    }
    pick
}

/// Whose vault an item goes in, and which folder there. Items that exist already
/// stay with their owner, and one in an organization is always in a folder.
fn place_fields(ui: &mut Ui, folders: &[Folder], was: Option<&Item>, d: &mut Draft) {
    let home = was.and_then(|i| i.org.as_ref());
    let mut orgs: Vec<&(String, String)> = vec![];
    for o in folders.iter().filter(|f| f.writable || home.is_some()).filter_map(|f| f.org.as_ref()) {
        if !orgs.contains(&o) && home.is_none_or(|h| *h == o.0) {
            orgs.push(o);
        }
    }
    // In several folders, or in one the user can't change.
    let fixed = home.is_some() && d.shared.is_none();
    let owner = d.shared.as_ref().map(|s| s.0.clone()).or(home.cloned());
    let inside = |o: Option<&String>| folders.iter().filter(|f| f.org.as_ref().map(|x| &x.0) == o && (o.is_none() || f.writable)).collect::<Vec<_>>();
    let wide = ui.available_width();
    let half = (wide - 10.0) / 2.0;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        if !orgs.is_empty() {
            ui.vertical(|ui| {
                label(ui, "Vault");
                let now = orgs.iter().find(|o| Some(&o.0) == owner.as_ref()).map_or("My vault", |o| o.1.as_str());
                ui.add_enabled_ui(home.is_none(), |ui| {
                    egui::ComboBox::from_id_salt("vault").selected_text(now).width(half).truncate().show_ui(ui, |ui| {
                        if ui.selectable_label(owner.is_none(), "My vault").clicked() && owner.is_some() {
                            (d.folder, d.shared) = (was.and_then(|i| i.folder.clone()), None);
                        }
                        for o in &orgs {
                            if ui.selectable_label(owner.as_ref() == Some(&o.0), &o.1).clicked() && owner.as_ref() != Some(&o.0) {
                                // Others will see it, so where an existing item goes is for the user to say.
                                let first = if was.is_some() { Some(String::new()) } else { inside(Some(&o.0)).first().map(|f| f.id.clone()) };
                                (d.folder, d.shared) = (None, first.map(|f| (o.0.clone(), f)));
                            }
                        }
                    }).response.on_disabled_hover_text("Bitwarden can't move an item out of an organization. Make a new one in My vault instead.");
                });
            });
        }
        ui.vertical(|ui| {
            label(ui, "Folder");
            let owner = d.shared.as_ref().map(|s| s.0.clone());
            let at = d.shared.as_ref().map(|s| &s.1).or(d.folder.as_ref()).cloned();
            let name = |id: Option<&String>| folders.iter().find(|f| Some(&f.id) == id).map(|f| f.name.clone());
            let now = match was {
                Some(i) if fixed && i.collections.len() > 1 => format!("In {} folders", i.collections.len()),
                Some(i) if fixed => name(i.collections.iter().next()).unwrap_or_else(|| "No folder".into()),
                _ => name(at.as_ref()).unwrap_or_else(|| if owner.is_some() { "Choose a folder" } else { "No folder" }.into()),
            };
            ui.add_enabled_ui(!fixed, |ui| {
                egui::ComboBox::from_id_salt("folder").selected_text(now).width(if orgs.is_empty() { wide } else { half }).truncate().height(360.0).show_ui(ui, |ui| {
                    if owner.is_none() && ui.selectable_label(at.is_none(), "No folder").clicked() {
                        d.folder = None;
                    }
                    for f in inside(owner.as_ref()) {
                        // Indented as in the tree, so what is inside what can be seen.
                        let text = format!("{}{}", "      ".repeat(f.depth), f.label);
                        if ui.selectable_label(at.as_ref() == Some(&f.id), text).on_hover_text(&f.name).clicked() {
                            match &owner {
                                Some(o) => d.shared = Some((o.clone(), f.id.clone())),
                                None => d.folder = Some(f.id.clone()),
                            }
                        }
                    }
                }).response.on_disabled_hover_text("Use Change shared folders on the item instead.");
            });
        });
    });
    if let Some(o) = d.shared.as_ref().and_then(|s| orgs.iter().find(|o| o.0 == s.0)) {
        let moves = if was.is_some() && home.is_none() { " Once saved, it can't be moved back to My vault." } else { "" };
        ui.label(RichText::new(format!("Everyone in {} who can use this folder will see it.{moves}", o.1)).color(if moves.is_empty() { muted() } else { spark() }).size(12.5));
    }
}

/// The form of a card or identity; short fields go two to a line.
fn own_fields(ui: &mut Ui, kind: Kind, values: &mut [(String, Zeroizing<String>)], show: &mut bool) {
    let mut one = |ui: &mut Ui, e: &Entry| {
        let Some((_, v)) = values.iter_mut().find(|v| v.0 == e.key) else { return };
        label(ui, e.label);
        if e.hidden {
            ui.push_id(e.key, |ui| secret(ui, v, show));
        } else {
            input(ui, TextEdit::singleline(&mut **v).hint_text(match e.key { "expMonth" => "MM", "expYear" => "YYYY", _ => "" }));
        }
    };
    let form = kind.form();
    let mut n = 0;
    while n < form.len() {
        if form[n].half && form.get(n + 1).is_some_and(|e| e.half) {
            ui.columns(2, |c| {
                one(&mut c[0], &form[n]);
                one(&mut c[1], &form[n + 1]);
            });
            n += 2;
        } else {
            one(ui, &form[n]);
            n += 1;
        }
    }
}

fn twig(ui: &mut Ui, icon: Icon, name: &str, l: &Line, chosen: bool) -> egui::Response {
    let (r, resp) = ui.allocate_exact_size(vec2(ui.available_width(), LEAF), Sense::click());
    if resp.hovered() || chosen {
        ui.painter().rect_filled(r.shrink2(vec2(0.0, 1.0)), 7.0, raised());
    }
    guides(ui, r, l.depth);
    let x = l.depth.min(8) as f32 * STEP;
    let c = r.left_center() + vec2(11.0 + x, 0.0);
    let pts = if l.open { [vec2(-4.0, -2.0), vec2(0.0, 2.5), vec2(4.0, -2.0)] } else { [vec2(-2.0, -4.0), vec2(2.5, 0.0), vec2(-2.0, 4.0)] };
    ui.painter().line(pts.iter().map(|p| c + *p).collect(), Stroke::new(1.5_f32, muted()));
    draw(ui.painter(), icon, r.left_center() + vec2(31.0 + x, 0.0), if l.open { spark() } else { muted() });
    let font = if l.depth == 0 { "strong" } else { "" };
    let width = r.width() - 92.0 - x;
    if font.is_empty() {
        put(ui, r.left_top() + vec2(47.0 + x, 8.0), width, name, 14.0, ink());
    } else {
        marked(ui, r.left_top() + vec2(47.0 + x, 8.0), width, "", name, &[], FontId::new(14.0, FontFamily::Name("strong".into())), ink());
    }
    if l.count > 0 {
        ui.painter().text(r.right_center() - vec2(10.0, 0.0), Align2::RIGHT_CENTER, l.count, FontId::proportional(12.5), muted());
    }
    resp
}

/// An item inside the tree: name, then its username in a quieter colour.
fn leaf(ui: &mut Ui, i: &Item, selected: bool, glow: f32, depth: usize, m: &Marks) -> egui::Response {
    let (r, resp) = ui.allocate_exact_size(vec2(ui.available_width(), LEAF), Sense::click());
    let x = depth.min(8) as f32 * STEP;
    let mut card = r.shrink2(vec2(0.0, 1.0));
    card.min.x += (x - 2.0).max(0.0);
    if selected || resp.hovered() {
        ui.painter().rect_filled(card, 7.0, if selected { edge() } else { raised() });
    }
    if glow > 0.0 {
        ui.painter().rect(card, 7.0, spark().gamma_multiply(0.22 * glow), Stroke::new(1.0_f32, spark().gamma_multiply(glow)), StrokeKind::Inside);
    }
    guides(ui, r, depth);
    tile(ui.painter(), egui::Rect::from_center_size(r.left_center() + vec2(14.0 + x, 0.0), vec2(22.0, 22.0)), &i.name, i.site.as_deref(), 6);
    let room = r.width() - 40.0 - x - if i.favorite { 20.0 } else { 0.0 };
    let color = if i.broken.is_some() { alert() } else { ink() };
    let used = marked(ui, r.left_top() + vec2(33.0 + x, 8.0), room, "", &i.name, &m.name, FontId::proportional(14.0), color);
    if room - used > 60.0 {
        let label = m.label.as_ref().map(|l| format!("{l}: ")).unwrap_or_default();
        marked(ui, r.left_top() + vec2(33.0 + x + used + 9.0, 9.5), room - used - 9.0, &label, m.line.as_ref().unwrap_or(&i.subtitle), &m.line_at, FontId::proportional(12.5), muted());
    }
    if i.favorite {
        draw(ui.painter(), Icon::Star, r.right_center() - vec2(13.0, 0.0), spark());
    }
    resp.on_hover_text(format!("{}\n{}", i.name, i.subtitle))
}

/// Faint lines that show which folder a row is in.
fn guides(ui: &Ui, r: egui::Rect, depth: usize) {
    for d in 0..depth.min(8) {
        ui.painter().vline(r.left() + 11.0 + d as f32 * STEP, r.y_range(), Stroke::new(1.0_f32, edge().gamma_multiply(0.7)));
    }
}

fn row(ui: &mut Ui, i: &Item, selected: bool, glow: f32, m: &Marks) -> egui::Response {
    let (r, resp) = ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::click());
    let card = r.shrink2(vec2(0.0, 1.0));
    if selected || resp.hovered() {
        ui.painter().rect_filled(card, 9.0, if selected { edge() } else { raised() });
    }
    if glow > 0.0 {
        ui.painter().rect(card, 9.0, spark().gamma_multiply(0.22 * glow), Stroke::new(1.0_f32, spark().gamma_multiply(glow)), StrokeKind::Inside);
    }
    tile(ui.painter(), egui::Rect::from_center_size(r.left_center() + vec2(28.0, 0.0), vec2(36.0, 36.0)), &i.name, i.site.as_deref(), 9);
    let w = r.width() - 66.0 - if i.favorite { 20.0 } else { 0.0 };
    let name = FontId::new(14.5, FontFamily::Name("strong".into()));
    marked(ui, r.left_top() + vec2(56.0, 10.0), w, "", &i.name, &m.name, name, if i.broken.is_some() { alert() } else { ink() });
    let label = m.label.as_ref().map(|l| format!("{l}: ")).unwrap_or_default();
    marked(ui, r.left_top() + vec2(56.0, 30.0), w, &label, m.line.as_ref().unwrap_or(&i.subtitle), &m.line_at, FontId::proportional(12.5), muted());
    if i.favorite {
        draw(ui.painter(), Icon::Star, r.right_center() - vec2(16.0, 0.0), spark());
    }
    resp
}

/// One line of text with the matched characters picked out.
#[allow(clippy::too_many_arguments)]
fn marked(ui: &Ui, pos: egui::Pos2, width: f32, label: &str, text: &str, at: &[u32], font: FontId, color: Color32) -> f32 {
    let mut job = egui::text::LayoutJob::default();
    job.append(label, 0.0, egui::TextFormat::simple(font.clone(), color));
    if at.is_empty() {
        job.append(text, 0.0, egui::TextFormat::simple(font, color));
    } else {
        for (n, c) in text.chars().enumerate() {
            let hit = at.binary_search(&(n as u32)).is_ok();
            job.append(c.encode_utf8(&mut [0; 4]), 0.0, egui::TextFormat::simple(font.clone(), if hit { spark() } else { color }));
        }
    }
    job.wrap = egui::text::TextWrapping::truncate_at_width(width);
    let g = ui.fonts_mut(|f| f.layout_job(job));
    let used = g.size().x;
    ui.painter().galley(pos, g, color);
    used
}

fn strong(t: &str, size: f32) -> RichText {
    RichText::new(t).font(FontId::new(size, FontFamily::Name("strong".into()))).color(ink())
}

/// The website's icon, or a coloured square with the item's first letter.
fn tile(p: &egui::Painter, r: egui::Rect, name: &str, site: Option<&str>, corner: u8) {
    let texture = site.and_then(|s| pictures(|all| match all.known.get_mut(s) {
        Some(Some(pic)) => Some(pic.texture.get_or_insert_with(|| {
            let smooth = egui::TextureOptions { mipmap_mode: Some(egui::TextureFilter::Linear), ..egui::TextureOptions::LINEAR };
            p.ctx().load_texture("icon", pic.image.clone(), smooth)
        }).id()),
        Some(None) => None,
        None => {
            if !all.want.iter().any(|w| w == s) {
                all.want.push(s.into());
            }
            None
        }
    }));
    if let Some(t) = texture {
        let whole = egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0));
        p.add(egui::epaint::RectShape::filled(r, corner, Color32::WHITE).with_texture(t, whole));
        p.rect_stroke(r, corner, Stroke::new(1.0_f32, edge()), StrokeKind::Inside);
        return;
    }
    let hash = name.bytes().fold(5381u32, |h, b| h.wrapping_mul(33) ^ b as u32);
    let tiles = NOW.read().unwrap().tiles;
    let (bg, fg) = tiles[(hash >> 3) as usize % tiles.len()];
    let (bg, fg) = (rgb(bg), rgb(fg));
    p.rect_filled(r, corner, bg);
    let letter = name.chars().find(|c| c.is_alphanumeric()).map_or("?".into(), |c| c.to_uppercase().to_string());
    p.text(r.center(), Align2::CENTER_CENTER, letter, FontId::new(r.height() * 0.46, FontFamily::Name("strong".into())), fg);
}

/// The app's own mark: a cipher wheel turned around a keyhole.
fn mark(p: &egui::Painter, r: egui::Rect) {
    let (c, u) = (r.center(), r.width());
    let arc = |radius: f32, from: f32, to: f32, width: f32, color: Color32| {
        let pts = (0..=28).map(|n| {
            let a = (from + (to - from) * n as f32 / 28.0).to_radians();
            c + vec2(a.cos(), a.sin()) * radius * u
        }).collect();
        p.line(pts, Stroke::new(width * u, color));
    };
    for k in 0..3 {
        let a = k as f32 * 120.0 - 78.0;
        arc(0.44, a, a + 96.0, 0.1, shard());
    }
    for k in 0..2 {
        let a = k as f32 * 180.0 - 20.0;
        arc(0.3, a, a + 140.0, 0.065, shard2());
    }
    p.circle_filled(c - vec2(0.0, 0.05 * u), 0.09 * u, spark());
    let at = |x: f32, y: f32| c + vec2(x * u, y * u);
    p.add(egui::Shape::convex_polygon(vec![at(-0.035, 0.0), at(0.035, 0.0), at(0.075, 0.16), at(-0.075, 0.16)], spark(), Stroke::NONE));
}

/// A button with an icon and, where there is room, its name.
fn named(ui: &mut Ui, icon: Icon, text: &str, wide: bool) -> egui::Response {
    if !wide {
        return tool(ui, icon, text, muted());
    }
    let g = ui.painter().layout_no_wrap(text.to_owned(), FontId::proportional(13.5), ink());
    let (r, resp) = ui.allocate_exact_size(vec2(g.size().x + 38.0, 30.0), Sense::click());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, text));
    let on = resp.hovered() || resp.has_focus();
    ui.painter().rect(r, 7.0, if on { edge() } else { raised() }, Stroke::new(1.0_f32, edge()), StrokeKind::Inside);
    draw(ui.painter(), icon, r.left_center() + vec2(17.0, 0.0), if on { spark() } else { muted() });
    ui.painter().galley(egui::pos2(r.left() + 30.0, r.center().y - g.size().y / 2.0), g, ink());
    resp
}

/// A borderless icon button.
fn tool(ui: &mut Ui, icon: Icon, tip: &str, color: Color32) -> egui::Response {
    let (r, resp) = ui.allocate_exact_size(vec2(32.0, 32.0), Sense::click());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, tip));
    let on = resp.hovered() || resp.has_focus();
    if on {
        ui.painter().rect_filled(r, 7.0, edge());
    }
    draw(ui.painter(), icon, r.center(), if on && color == muted() { ink() } else { color });
    resp.on_hover_text(tip)
}

#[derive(Clone, Copy)]
enum Icon { Plus, All, Star, Key, Card, Person, Note, Terminal, Archive, Trash, Folder, Lock, Gear, Sync, Search, Copy, Open, Pencil, Eye, EyeOff, Shield, Dice, Link, Org, Expand, Collapse, Clock, Back }

/// Icons are drawn as strokes on a 16-point grid, so they stay sharp at any scale.
fn draw(p: &egui::Painter, icon: Icon, c: egui::Pos2, color: Color32) {
    let s = Stroke::new(1.4_f32, color);
    let at = |x: f32, y: f32| c + vec2(x - 8.0, y - 8.0);
    let path = |pts: &[(f32, f32)]| { p.line(pts.iter().map(|q| at(q.0, q.1)).collect(), s); };
    let rect = |x0: f32, y0: f32, x1: f32, y1: f32| { p.rect_stroke(egui::Rect::from_min_max(at(x0, y0), at(x1, y1)), 2.0, s, StrokeKind::Middle); };
    let arc = |x: f32, y: f32, r: f32, from: f32, to: f32| {
        p.line((0..=14).map(|n| { let a = (from + (to - from) * n as f32 / 14.0).to_radians(); at(x + r * a.cos(), y + r * a.sin()) }).collect(), s);
    };
    match icon {
        Icon::Plus => { path(&[(8.0, 3.0), (8.0, 13.0)]); path(&[(3.0, 8.0), (13.0, 8.0)]); }
        Icon::All => for (x, y) in [(2.0, 2.0), (9.0, 2.0), (2.0, 9.0), (9.0, 9.0)] { rect(x, y, x + 5.0, y + 5.0) },
        Icon::Star => path(&(0..=10).map(|n| {
            let a = (n as f32 * 36.0 - 90.0).to_radians();
            let r = if n % 2 == 0 { 7.0 } else { 3.1 };
            (8.0 + r * a.cos(), 8.4 + r * a.sin())
        }).collect::<Vec<_>>()),
        Icon::Key => { p.circle_stroke(at(5.0, 11.0), 3.2, s); path(&[(7.3, 8.7), (13.5, 2.5)]); path(&[(11.0, 5.0), (13.2, 7.2)]); }
        Icon::Card => { rect(1.5, 3.5, 14.5, 12.5); path(&[(1.5, 6.8), (14.5, 6.8)]); }
        Icon::Person => { p.circle_stroke(at(8.0, 5.0), 2.8, s); arc(8.0, 14.0, 5.5, 180.0, 360.0); }
        Icon::Note => { rect(3.0, 1.5, 13.0, 14.5); for y in [5.0, 8.0, 11.0] { path(&[(5.5, y), (if y > 10.0 { 8.5 } else { 10.5 }, y)]) } }
        Icon::Terminal => { rect(1.5, 2.5, 14.5, 13.5); path(&[(4.5, 6.0), (6.8, 8.0), (4.5, 10.0)]); path(&[(8.5, 10.3), (11.5, 10.3)]); }
        Icon::Archive => { rect(1.5, 2.5, 14.5, 6.0); path(&[(2.7, 6.0), (2.7, 13.5), (13.3, 13.5), (13.3, 6.0)]); path(&[(6.3, 9.0), (9.7, 9.0)]); }
        Icon::Trash => { path(&[(2.5, 4.0), (13.5, 4.0)]); path(&[(6.0, 4.0), (6.0, 2.0), (10.0, 2.0), (10.0, 4.0)]); path(&[(3.8, 4.0), (4.6, 14.0), (11.4, 14.0), (12.2, 4.0)]); }
        Icon::Folder => path(&[(1.5, 13.0), (1.5, 3.0), (6.0, 3.0), (7.6, 5.0), (14.5, 5.0), (14.5, 13.0), (1.5, 13.0)]),
        Icon::Lock => { rect(3.0, 7.0, 13.0, 14.0); arc(8.0, 5.2, 3.0, 180.0, 360.0); path(&[(5.0, 5.2), (5.0, 7.0)]); path(&[(11.0, 5.2), (11.0, 7.0)]); }
        Icon::Gear => for (y, x) in [(3.5, 10.5), (8.0, 5.5), (12.5, 9.0)] { path(&[(1.5, y), (x - 1.8, y)]); path(&[(x + 1.8, y), (14.5, y)]); p.circle_stroke(at(x, y), 1.8, s); },
        Icon::Sync => { arc(8.0, 8.0, 5.8, 200.0, 340.0); arc(8.0, 8.0, 5.8, 20.0, 160.0); path(&[(13.8, 2.6), (13.5, 6.2), (10.0, 5.8)]); path(&[(2.2, 13.4), (2.5, 9.8), (6.0, 10.2)]); }
        Icon::Search => { p.circle_stroke(at(7.0, 7.0), 4.8, s); path(&[(10.6, 10.6), (14.2, 14.2)]); }
        Icon::Copy => { rect(5.5, 5.5, 14.0, 14.0); path(&[(3.8, 10.5), (2.0, 10.5), (2.0, 2.0), (10.5, 2.0), (10.5, 3.8)]); }
        Icon::Open => { path(&[(7.0, 3.0), (2.5, 3.0), (2.5, 13.5), (13.0, 13.5), (13.0, 9.0)]); path(&[(7.0, 9.0), (13.8, 2.2)]); path(&[(9.5, 2.2), (13.8, 2.2), (13.8, 6.5)]); }
        Icon::Pencil => { path(&[(2.0, 14.0), (3.0, 10.2), (11.0, 2.2), (13.8, 5.0), (5.8, 13.0), (2.0, 14.0)]); path(&[(9.2, 4.0), (12.0, 6.8)]); }
        Icon::Shield => { path(&[(8.0, 1.5), (13.5, 3.5), (13.5, 8.0), (11.5, 12.0), (8.0, 14.5), (4.5, 12.0), (2.5, 8.0), (2.5, 3.5), (8.0, 1.5)]); path(&[(5.5, 8.0), (7.4, 9.9), (10.8, 6.2)]); }
        Icon::Dice => { rect(2.0, 2.0, 14.0, 14.0); for (x, y) in [(5.2, 5.2), (10.8, 5.2), (8.0, 8.0), (5.2, 10.8), (10.8, 10.8)] { p.circle_filled(at(x, y), 1.1, color); } }
        Icon::Link => { path(&[(6.8, 9.2), (9.2, 6.8)]); path(&[(7.0, 5.0), (9.3, 2.7), (11.4, 2.2), (13.4, 4.2), (13.3, 6.7), (11.0, 9.0)]); path(&[(9.0, 11.0), (6.7, 13.3), (4.6, 13.8), (2.6, 11.8), (2.7, 9.3), (5.0, 7.0)]); }
        Icon::Org => { rect(2.5, 2.0, 9.5, 14.0); path(&[(9.5, 6.5), (13.5, 6.5), (13.5, 14.0), (9.5, 14.0)]); for y in [5.0, 8.0, 11.0] { path(&[(5.0, y), (7.0, y)]); } }
        Icon::Expand => { path(&[(4.0, 6.0), (8.0, 2.5), (12.0, 6.0)]); path(&[(4.0, 10.0), (8.0, 13.5), (12.0, 10.0)]); }
        Icon::Collapse => { path(&[(4.0, 2.5), (8.0, 6.0), (12.0, 2.5)]); path(&[(4.0, 13.5), (8.0, 10.0), (12.0, 13.5)]); }
        Icon::Clock => { p.circle_stroke(at(8.0, 8.0), 6.0, s); path(&[(8.0, 4.5), (8.0, 8.0), (10.6, 9.6)]); }
        Icon::Back => { arc(8.4, 8.6, 5.0, 200.0, 440.0); path(&[(3.0, 3.4), (3.4, 7.2), (7.2, 6.8)]); }
        Icon::Eye => eye(p, c, true, color),
        Icon::EyeOff => eye(p, c, false, color),
    }
}

/// The one-time code with a countdown that runs down smoothly and changes
/// colour near the end. True when Copy is clicked.
fn code_card(ui: &mut Ui, t: &Totp, locked: bool) -> bool {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let (code, _) = t.code(now.as_secs());
    let period = t.period() as f64;
    let left = period - now.as_secs_f64() % period;
    // A new code refills the bar in a short sweep instead of a jump.
    let sweep = 1.0 - (1.0 - ((period - left) / 0.4).min(1.0)).powi(3);
    let part = (left / period * sweep) as f32;
    // Amber until the last ten seconds, then easing into red.
    let color = spark().lerp_to_gamma(alert(), (1.0 - left as f32 / 10.0).clamp(0.0, 1.0));
    let mut clicked = false;
    let card = egui::Frame::new().fill(panel()).stroke(Stroke::new(1.0_f32, raised())).corner_radius(8)
        .inner_margin(Margin { left: 14, right: 8, top: 9, bottom: 18 }).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.set_height(46.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 12.0;
                clicked = named(ui, Icon::Copy, "Copy", true).on_hover_text("Copy code (Ctrl+T)").clicked();
                // A fixed width, so the number doesn't make its neighbours jiggle.
                let (r, _) = ui.allocate_exact_size(vec2(34.0, 24.0), Sense::hover());
                ui.painter().text(r.right_center(), Align2::RIGHT_CENTER, format!("{}s", left.ceil() as u64), FontId::proportional(14.0), color);
                ui.with_layout(Layout::top_down(Align::Min), |ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(RichText::new("One-time code").color(muted()).size(12.5));
                    let mid = code.len() / 2;
                    let text = if locked { "••• •••".into() } else { format!("{} {}", &code[..mid], &code[mid..]) };
                    ui.add(egui::Label::new(RichText::new(text).font(FontId::monospace(23.0)).color(ink())).truncate());
                });
            });
        });
    }).response.rect;
    let track = egui::Rect::from_min_max(egui::pos2(card.left() + 14.0, card.bottom() - 13.0), egui::pos2(card.right() - 14.0, card.bottom() - 8.0));
    ui.painter().rect_filled(track, 2.5, edge());
    let mut fill = track;
    fill.set_width((track.width() * part).max(5.0));
    // Rounding to whole pixels would make the slow end of the bar tick along.
    ui.painter().add(egui::epaint::RectShape::filled(fill, 2.5, color).with_round_to_pixels(false));
    ui.add_space(2.0);
    // In step with the screen while someone is looking; otherwise wake just for the next code.
    if ui.input(|i| i.focused) {
        ui.ctx().request_repaint();
    } else {
        ui.ctx().request_repaint_after(Duration::from_secs_f64(left.clamp(0.005, 1.0)));
    }
    clicked
}

fn line(ui: &mut Ui, name: &str, value: &str, mono: bool, buttons: impl FnOnce(&mut Ui)) {
    egui::Frame::new().fill(panel()).stroke(Stroke::new(1.0_f32, raised())).corner_radius(8).inner_margin(Margin { left: 14, right: 8, top: 8, bottom: 8 }).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.set_height(40.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                buttons(ui);
                ui.with_layout(Layout::top_down(Align::Min), |ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.label(RichText::new(name).color(muted()).size(12.5));
                    let job = colored(value, if mono { FontId::monospace(15.5) } else { FontId::proportional(15.5) }, mono);
                    ui.add(egui::Label::new(job).truncate());
                });
            });
        });
    });
    ui.add_space(2.0);
}

fn style(ctx: &egui::Context) {
    // Use the system's interface fonts when present; egui's own otherwise.
    let mut fonts = egui::FontDefinitions::default();
    for (family, paths) in [
        (FontFamily::Proportional, ["C:\\Windows\\Fonts\\segoeui.ttf", "/System/Library/Fonts/SFNS.ttf"]),
        (FontFamily::Monospace, ["C:\\Windows\\Fonts\\consola.ttf", "/System/Library/Fonts/SFNSMono.ttf"]),
    ] {
        if let Some(b) = paths.iter().find_map(|p| std::fs::read(p).ok()) {
            let name = format!("system-{family}");
            fonts.font_data.insert(name.clone(), egui::FontData::from_owned(b).into());
            fonts.families.entry(family).or_default().insert(0, name);
        }
    }
    // A semibold face for names and titles.
    let mut heavy = fonts.families[&FontFamily::Proportional].clone();
    if let Ok(b) = std::fs::read("C:\\Windows\\Fonts\\seguisb.ttf") {
        fonts.font_data.insert("system-strong".into(), egui::FontData::from_owned(b).into());
        heavy.insert(0, "system-strong".into());
    }
    fonts.families.insert(FontFamily::Name("strong".into()), heavy);
    ctx.set_fonts(fonts);
    *WINDOW.lock().unwrap() = Some(ctx.clone());
    paint(ctx);
}

/// Apply the current theme's colours.
fn paint(ctx: &egui::Context) {
    let light = NOW.read().unwrap().light;
    ctx.set_theme(if light { egui::Theme::Light } else { egui::Theme::Dark });
    ctx.send_viewport_cmd(egui::ViewportCommand::SetTheme(if light { egui::SystemTheme::Light } else { egui::SystemTheme::Dark }));
    ctx.style_mut_of(if light { egui::Theme::Light } else { egui::Theme::Dark }, |s| {
        let v = &mut s.visuals;
        v.weak_text_color = Some(faint());
        v.panel_fill = base();
        v.window_fill = panel();
        v.window_stroke = Stroke::new(1.0_f32, edge());
        v.extreme_bg_color = well();
        v.text_edit_bg_color = Some(v.extreme_bg_color);
        v.selection.bg_fill = choice_fill();
        v.selection.stroke = Stroke::new(1.5_f32, spark());
        for w in [&mut v.widgets.noninteractive, &mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active, &mut v.widgets.open] {
            w.corner_radius = CornerRadius::same(7);
            w.expansion = 0.0;
            w.fg_stroke = Stroke::new(1.0_f32, ink());
        }
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, raised());
        v.widgets.inactive.weak_bg_fill = raised();
        v.widgets.inactive.bg_fill = raised();
        v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, edge());
        v.widgets.hovered.weak_bg_fill = edge();
        v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, muted());
        v.widgets.active.weak_bg_fill = edge();
        s.spacing.button_padding = vec2(10.0, 5.0);
        s.spacing.item_spacing = vec2(8.0, 6.0);
        // Nothing should lag behind a click.
        s.animation_time = 0.06;
        // Slim, rounded and always visible, so it shows how long a list is.
        s.spacing.scroll = egui::style::ScrollStyle {
            bar_width: 7.0, floating_width: 4.0, handle_min_length: 32.0, foreground_color: true,
            dormant_background_opacity: 0.0, active_background_opacity: 0.0, interact_background_opacity: 0.0,
            dormant_handle_opacity: 0.24, active_handle_opacity: 0.4, interact_handle_opacity: 0.65,
            ..egui::style::ScrollStyle::floating()
        };
        s.interaction.tooltip_delay = 0.4;
        for (_, f) in s.text_styles.iter_mut() {
            f.size = f.size.max(14.0);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{crypto::SymKey, model::{arrange, Keys}};
    use serde_json::json;

    #[test]
    fn tree_puts_every_item_in_its_folders() {
        let (user, org) = (SymKey::generate(), SymKey::generate());
        let keys = Keys { orgs: [("o".to_string(), org.clone())].into(), user: user.clone() };
        let item = |n: &str, folder: Option<&str>, shared: &[&str], in_org: bool| {
            let k = if in_org { &org } else { &user };
            Item::from_raw(json!({"id": n, "type": 1, "name": k.encrypt(n.as_bytes()), "folderId": folder, "collectionIds": shared,
                "organizationId": in_org.then_some("o"), "login": {}}), &keys).unwrap()
        };
        let folder = |id: &str, name: &str, o: bool| Folder { id: id.into(), name: name.into(), org: o.then(|| ("o".into(), "Acme".into())), depth: 0, label: String::new(), writable: true, manage: true, removable: true };
        let folders = arrange(vec![folder("w", "Work", false), folder("wd", "Work/DB", false), folder("e", "Empty", false), folder("c", "Clients", true), folder("ch", "Clients/Harbour", true)]);
        let items = vec![item("a", Some("w"), &[], false), item("b", Some("wd"), &[], false), item("loose", None, &[], false),
            item("both", None, &["c", "ch"], true), item("stray", None, &["unknown"], true)];
        let all: Vec<usize> = (0..items.len()).collect();
        let show = |open: &[&str], shown: &[usize], searching: bool| grow(&folders, &items, shown, &open.iter().map(|s| s.to_string()).collect(), searching).iter().map(|l| {
            let name = match l.node { Node::Root(None) => "Mine".into(), Node::Root(_) => "Acme".into(), Node::Folder(f) => format!("{}/", folders[f].label), Node::Item(i) => items[i].name.clone() };
            format!("{}{name}{}", ">".repeat(l.depth), if l.count > 0 { format!(" {}", l.count) } else { String::new() })
        }).collect::<Vec<_>>();
        assert_eq!(show(&[], &all, false), ["Mine 3", ">Empty/", ">Work/ 2", ">loose", "Acme 2", ">Clients/ 1", ">stray"]);
        assert_eq!(show(&["w", "wd", "c", "ch"], &all, false),
            ["Mine 3", ">Empty/", ">Work/ 2", ">>DB/ 1", ">>>b", ">>a", ">loose", "Acme 2", ">Clients/ 1", ">>Harbour/ 1", ">>>both", ">>both", ">stray"]);
        assert_eq!(show(&["closed:"], &all, false), ["Mine 3", "Acme 2", ">Clients/ 1", ">stray"]);
        assert_eq!(show(&[], &[1], true), ["Mine 1", ">Work/ 1", ">>DB/ 1", ">>>b"]);
    }

    #[test]
    fn tree_is_quick_with_a_big_vault() {
        let k = SymKey::generate();
        let keys = Keys { orgs: [("o".to_string(), k.clone())].into(), user: SymKey::generate() };
        let folders = arrange((0..400).map(|n| Folder { id: format!("c{n}"), name: if n % 5 == 0 { format!("Client {n}") } else { format!("Client {}/Site {n}", n - n % 5) },
            org: Some(("o".into(), "Acme".into())), depth: 0, label: String::new(), writable: true, manage: true, removable: true }).collect());
        let items: Vec<Item> = (0..3000).map(|n| Item::from_raw(json!({"id": format!("i{n}"), "type": 1, "name": k.encrypt(format!("Login {n}").as_bytes()),
            "organizationId": "o", "collectionIds": [format!("c{}", n % 400)], "login": {}}), &keys).unwrap()).collect();
        let all: Vec<usize> = (0..items.len()).collect();
        let open: HashSet<String> = folders.iter().map(|f| f.id.clone()).collect();
        let t = Instant::now();
        let lines = grow(&folders, &items, &all, &open, false);
        println!("3000 items in 400 folders laid out in {:?}", t.elapsed());
        assert_eq!(lines.len(), 1 + 400 + 3000);
    }
}
