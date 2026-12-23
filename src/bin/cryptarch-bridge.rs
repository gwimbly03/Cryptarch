//! Started by the browser. Passes messages between the extension and the app,
//! and holds no secrets of its own.

use cryptarch::{bridge::{address, MAX_MESSAGE}, store::Store};
use serde_json::{json, Value};
use std::io::{self, Read, Write};
use zeroize::Zeroizing;

#[cfg(windows)]
type Link = std::fs::File;
#[cfg(unix)]
type Link = std::os::unix::net::UnixStream;

fn connect() -> io::Result<Link> {
    let at = address(Store::open().dir());
    #[cfg(unix)]
    return Link::connect(at);
    #[cfg(windows)]
    {
        let mut tries = 0;
        loop {
            match std::fs::OpenOptions::new().read(true).write(true).open(&at) {
                // All pipe instances busy for a moment.
                Err(e) if e.raw_os_error() == Some(231) && tries < 20 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                r => return r,
            }
        }
    }
}

/// Messages can hold passwords, so they are wiped once passed on.
fn read(r: &mut impl Read) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut len = [0; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_MESSAGE {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut b = Zeroizing::new(vec![0; len]);
    r.read_exact(&mut b)?;
    Ok(b)
}

fn write(w: &mut impl Write, b: &[u8]) -> io::Result<()> {
    w.write_all(&(b.len() as u32).to_le_bytes())?;
    w.write_all(b)?;
    w.flush()
}

fn exchange(link: &mut Option<Link>, msg: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    if link.is_none() {
        *link = Some(connect()?);
    }
    let l = link.as_mut().expect("just connected");
    write(l, msg)?;
    read(l)
}

fn launch(background: bool) -> bool {
    let Ok(me) = std::env::current_exe() else { return false };
    let app = me.with_file_name(if cfg!(windows) { "Cryptarch.exe" } else { "cryptarch" });
    let mut c = std::process::Command::new(app);
    if background {
        c.arg("--background");
    }
    use std::process::Stdio;
    c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // Detached and outside the browser's job, so closing the browser leaves the app open.
        c.creation_flags(0x0000_0008 | 0x0100_0000);
        if c.spawn().is_ok() {
            return true;
        }
        c.creation_flags(0x0000_0008);
    }
    c.spawn().is_ok()
}

fn main() {
    let (mut stdin, mut stdout) = (io::stdin().lock(), io::stdout().lock());
    let mut link = None;
    while let Ok(msg) = read(&mut stdin) {
        // The app may have been restarted since the last message, so try twice.
        let reply = exchange(&mut link, &msg).or_else(|_| {
            link = None;
            exchange(&mut link, &msg)
        });
        let reply = reply.unwrap_or_else(|_| {
            link = None;
            let m: Value = serde_json::from_slice(&msg).unwrap_or_default();
            // Only when the user asks for it, so quitting the app isn't undone
            // by the next page that loads.
            let started = match m["cmd"].as_str() {
                Some("show") => launch(false),
                Some("start") => launch(true),
                _ => false,
            };
            json!({ "id": m["id"], "state": if started { "ok" } else { "closed" } }).to_string().into_bytes().into()
        });
        if write(&mut stdout, &reply).is_err() {
            return;
        }
    }
}
