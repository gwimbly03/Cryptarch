//! Living in the background: tray icon, global shortcut, starting at sign-in.

use eframe::egui;
use global_hotkey::{hotkey::HotKey, GlobalHotKeyEvent, GlobalHotKeyManager, HotKeyState};
use std::{
    path::PathBuf,
    sync::{mpsc, Arc, Mutex},
    thread,
    time::Duration,
};
use tray_icon::{menu::{Menu, MenuEvent, MenuItem}, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Signal {
    Show,
    Quick,
    Quit,
    /// The engine has news.
    News,
}

/// Reaches the main thread whether or not a window is open.
#[derive(Clone)]
pub struct Hub {
    tx: mpsc::Sender<Signal>,
    ctx: Arc<Mutex<Option<egui::Context>>>,
}

impl Hub {
    pub fn new() -> (Hub, mpsc::Receiver<Signal>) {
        let (tx, rx) = mpsc::channel();
        (Hub { tx, ctx: Default::default() }, rx)
    }

    pub fn send(&self, s: Signal) {
        let _ = self.tx.send(s);
        if let Some(c) = &*self.ctx.lock().unwrap() {
            c.request_repaint();
        }
    }

    /// The window now open, if any.
    pub fn attach(&self, ctx: Option<egui::Context>) {
        *self.ctx.lock().unwrap() = ctx;
    }
}

/// Owns the tray icon and shortcut, on a thread with its own message loop.
pub struct Desk {
    tx: mpsc::Sender<String>,
}

impl Desk {
    pub fn start(hub: Hub, shortcut: &str) -> Desk {
        let (tx, rx) = mpsc::channel();
        let _ = tx.send(shortcut.to_owned());
        let _ = thread::Builder::new().name("desk".into()).spawn(move || run(hub, rx));
        Desk { tx }
    }

    pub fn set_shortcut(&self, s: &str) {
        let _ = self.tx.send(s.to_owned());
    }
}

fn run(hub: Hub, rx: mpsc::Receiver<String>) {
    let menu = Menu::new();
    let items = [("show", "Open Cryptarch"), ("quick", "Quick search"), ("quit", "Quit")];
    for (id, text) in items {
        let _ = menu.append(&MenuItem::with_id(id, text, true, None));
    }
    let h = hub.clone();
    MenuEvent::set_event_handler(Some(Arc::new(move |e: MenuEvent| h.send(match e.id().0.as_str() {
        "show" => Signal::Show,
        "quick" => Signal::Quick,
        _ => Signal::Quit,
    }))));
    let h = hub.clone();
    TrayIconEvent::set_event_handler(Some(move |e| {
        if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
            h.send(Signal::Show);
        }
    }));
    GlobalHotKeyEvent::set_event_handler(Some(move |e: GlobalHotKeyEvent| {
        if e.state == HotKeyState::Pressed {
            hub.send(Signal::Quick);
        }
    }));
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../assets/cryptarch-small.png")).ok()
        .and_then(|i| tray_icon::Icon::from_rgba(i.rgba, i.width, i.height).ok());
    let mut tray = TrayIconBuilder::new().with_tooltip("Cryptarch").with_menu(Box::new(menu)).with_menu_on_left_click(false);
    if let Some(i) = icon {
        tray = tray.with_icon(i);
    }
    // Some Linux desktops have no tray. Starting the app again still opens it.
    let _tray = tray.build().ok();
    let keys = GlobalHotKeyManager::new().ok();
    let mut current: Option<HotKey> = None;
    loop {
        match wait(&rx) {
            Ok(s) => {
                if let Some(k) = &keys {
                    if let Some(old) = current.take() {
                        let _ = k.unregister(old);
                    }
                    current = s.parse::<HotKey>().ok().filter(|h| k.register(*h).is_ok());
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(_) => return,
        }
    }
}

#[cfg(not(windows))]
fn wait(rx: &mpsc::Receiver<String>) -> Result<String, mpsc::RecvTimeoutError> {
    rx.recv_timeout(Duration::from_secs(3600))
}

/// The tray and the shortcut both arrive as window messages on this thread.
#[cfg(windows)]
fn wait(rx: &mpsc::Receiver<String>) -> Result<String, mpsc::RecvTimeoutError> {
    use windows_sys::Win32::UI::WindowsAndMessaging::*;
    // SAFETY: plain message pumping on the thread that owns the windows.
    unsafe {
        MsgWaitForMultipleObjectsEx(0, std::ptr::null(), 500, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        let mut m: MSG = std::mem::zeroed();
        while PeekMessageW(&mut m, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    rx.recv_timeout(Duration::ZERO)
}

/// A path that survives updates. Nix store paths change with every version,
/// so prefer the profile link that points at the current one.
pub fn stable_path(p: PathBuf) -> PathBuf {
    if !p.starts_with("/nix/store") {
        return p;
    }
    let Some(name) = p.file_name() else { return p };
    std::env::var_os("PATH").iter().flat_map(std::env::split_paths)
        .filter(|d| !d.starts_with("/nix/store"))
        .map(|d| d.join(name)).find(|f| f.exists())
        .unwrap_or(p)
}

fn command() -> Option<PathBuf> {
    std::env::current_exe().ok().map(stable_path)
}

#[cfg(windows)]
const RUN: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";

#[cfg(windows)]
pub fn starts_at_sign_in() -> bool {
    winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER).open_subkey(RUN)
        .is_ok_and(|k| k.get_value::<String, _>("Cryptarch").is_ok())
}

#[cfg(windows)]
pub fn start_at_sign_in(on: bool) -> bool {
    let Ok((k, _)) = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER).create_subkey(RUN) else { return false };
    if !on {
        return k.delete_value("Cryptarch").is_ok();
    }
    command().is_some_and(|c| k.set_value("Cryptarch", &format!("\"{}\" --background", c.display())).is_ok())
}

#[cfg(not(windows))]
fn entry() -> Option<PathBuf> {
    dirs::config_dir().map(|d| d.join("autostart/cryptarch.desktop"))
}

#[cfg(not(windows))]
pub fn starts_at_sign_in() -> bool {
    entry().is_some_and(|e| e.exists())
}

#[cfg(not(windows))]
pub fn start_at_sign_in(on: bool) -> bool {
    let Some(e) = entry() else { return false };
    if !on {
        return std::fs::remove_file(e).is_ok();
    }
    let Some(c) = command() else { return false };
    let text = format!("[Desktop Entry]\nType=Application\nName=Cryptarch\nExec=\"{}\" --background\nIcon=cryptarch\nX-GNOME-Autostart-enabled=true\n", c.display());
    e.parent().is_some_and(|d| std::fs::create_dir_all(d).is_ok()) && std::fs::write(e, text).is_ok()
}
