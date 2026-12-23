//! Clipboard on its own thread, so a slow clipboard never stalls the interface.
//! Secrets are kept out of clipboard history and cleared after a delay.

use std::{sync::mpsc, thread, time::Duration};
use zeroize::Zeroizing;

enum Msg {
    Copy(Zeroizing<String>, Option<Duration>),
    Quit,
}

pub struct Clipboard {
    tx: mpsc::Sender<Msg>,
    join: Option<thread::JoinHandle<()>>,
}

impl Clipboard {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        let join = thread::Builder::new().name("clipboard".into()).spawn(move || run(rx)).ok();
        Clipboard { tx, join }
    }

    /// `clear_after` marks the text as secret.
    pub fn copy(&self, text: &str, clear_after: Option<Duration>) {
        let _ = self.tx.send(Msg::Copy(Zeroizing::new(text.to_owned()), clear_after));
    }
}

impl Default for Clipboard {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Clipboard {
    fn drop(&mut self) {
        let _ = self.tx.send(Msg::Quit);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn run(rx: mpsc::Receiver<Msg>) {
    let mut cb: Option<arboard::Clipboard> = None;
    let mut pending: Option<(Zeroizing<String>, std::time::Instant)> = None;
    loop {
        let msg = match &pending {
            Some((_, due)) => rx.recv_timeout(due.saturating_duration_since(std::time::Instant::now())),
            None => rx.recv().map_err(|_| mpsc::RecvTimeoutError::Disconnected),
        };
        if cb.is_none() {
            cb = arboard::Clipboard::new().ok();
        }
        match msg {
            Ok(Msg::Copy(text, clear)) => {
                pending = None;
                if let Some(c) = cb.as_mut() {
                    let set = c.set();
                    #[cfg(windows)]
                    let set = {
                        use arboard::SetExtWindows;
                        if clear.is_some() {
                            set.exclude_from_history().exclude_from_cloud().exclude_from_monitoring()
                        } else {
                            set
                        }
                    };
                    #[cfg(target_os = "linux")]
                    let set = {
                        use arboard::SetExtLinux;
                        if clear.is_some() { set.exclude_from_history() } else { set }
                    };
                    if set.text(text.as_str()).is_ok() {
                        pending = clear
                            .filter(|d| !d.is_zero())
                            .map(|d| (text, std::time::Instant::now() + d));
                    }
                }
            }
            other => {
                // Only clear what we put there; leave anything copied since alone.
                if let (Some((text, _)), Some(c)) = (pending.take(), cb.as_mut()) {
                    if c.get_text().map(Zeroizing::new).is_ok_and(|t| *t == *text) {
                        let _ = c.clear();
                    }
                }
                if !matches!(other, Err(mpsc::RecvTimeoutError::Timeout)) {
                    return;
                }
            }
        }
    }
}
