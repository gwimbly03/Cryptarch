mod support;

use cryptarch::{api::Factor, engine::{self, Cmd, Evt, Handle, Link, Who}, model::{Draft, Item, Kind}, store::{account_id, Settings, Store}};
use std::{path::PathBuf, time::{Duration, Instant}};
use support::{Mock, EMAIL, PASSWORD};
use zeroize::Zeroizing;

fn dir() -> PathBuf {
    std::env::temp_dir().join(format!("cryptarch-test-{}", uuid::Uuid::new_v4()))
}
fn wait<T>(h: &Handle, what: &str, f: impl Fn(Evt) -> Option<T>) -> T {
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        let e = h.rx.recv_timeout(end.saturating_duration_since(Instant::now())).unwrap_or_else(|_| panic!("timed out: {what}"));
        if let Some(t) = f(e) {
            return t;
        }
    }
}
/// Where the mock server's account is kept.
fn home(d: &std::path::Path, m: &Mock) -> PathBuf {
    Store::at(d.into()).home(&account_id(&m.url(), EMAIL))
}
fn secret(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.into())
}
fn sign_in(h: &Handle, m: &Mock, pw: &str) {
    h.send(Cmd::Login { server: m.url(), email: EMAIL.into(), password: secret(pw) });
}
fn vault(h: &Handle) -> Vec<Item> {
    wait(h, "vault", |e| if let Evt::Vault { items, .. } = e { Some(items) } else { None })
}
/// Wait for the live link and for the first syncs to finish. Returns the vault.
fn settle(h: &Handle) -> Vec<Item> {
    let (mut live, mut items) = (false, None);
    loop {
        match h.rx.recv_timeout(Duration::from_secs(if live && items.is_some() { 1 } else { 30 })) {
            Ok(Evt::Link(Link::Live)) => live = true,
            Ok(Evt::Vault { items: i, .. }) => items = Some(i),
            Ok(_) => {}
            Err(_) if live && items.is_some() => return items.unwrap(),
            Err(_) => panic!("never settled"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn changes_elsewhere_show_up_at_once() {
    let m = Mock::start(0, None, true).await;
    for n in 0..500 {
        m.put(m.login(&format!("Site {n}"), "me", "pw", "https://x.example"), None);
    }
    let h = engine::start(Store::at(dir()), |_| {});
    sign_in(&h, &m, PASSWORD);
    assert_eq!(settle(&h).len(), 500);

    let mut times = vec![];
    for n in 0..50 {
        let t = Instant::now();
        let c = m.put(m.login(&format!("New {n}"), "me", "fresh", "https://y.example"), None);
        let item = wait(&h, "upsert", |e| if let Evt::Upsert { item, live: true } = e { Some(item) } else { None });
        times.push(t.elapsed());
        assert_eq!((item.id.as_str(), item.open().password.as_str()), (c["id"].as_str().unwrap(), "fresh"));
    }
    times.sort();
    println!("saved elsewhere -> decrypted here: median {:?}, worst {:?}", times[25], times[49]);
    assert!(times[25] < Duration::from_millis(100));

    let id = m.ciphers.lock().unwrap().keys().next().unwrap().clone();
    m.delete(&id);
    assert_eq!(wait(&h, "remove", |e| if let Evt::Remove(i) = e { Some(i) } else { None }), id);
}

#[tokio::test(flavor = "multi_thread")]
async fn save_edit_trash_and_restore() {
    let m = Mock::start(0, None, true).await;
    let h = engine::start(Store::at(dir()), |_| {});
    sign_in(&h, &m, PASSWORD);
    vault(&h);
    let up = |h: &Handle| *wait(h, "own save", |e| if let Evt::Upsert { item, live: false } = e { Some(item) } else { None });
    h.send(Cmd::Save(Draft { name: "Bank".into(), username: "sam".into(), password: secret("one"), uris: vec!["https://bank.example".into()], ..Default::default() }));
    let a = up(&h);
    let mut d = a.draft();
    d.password = secret("two");
    d.custom = Some(vec![cryptarch::model::Custom {
        name: "Expires".into(), value: secret("2020-02-29"), hidden: false, index: None,
    }]);
    h.send(Cmd::Save(d));
    let b = up(&h);
    assert_eq!((a.id == b.id, b.open().password.as_str()), (true, "two"));
    let health = cryptarch::health::check(std::slice::from_ref(&b), &Default::default());
    assert!(health[&b.id].text().contains("Expired"));
    assert_eq!(b.raw["passwordHistory"].as_array().unwrap().len(), 1);
    h.send(Cmd::Trash(b.id.clone()));
    assert!(up(&h).trashed);
    h.send(Cmd::Restore(b.id.clone()));
    assert!(!up(&h).trashed);
    let stored = m.ciphers.lock().unwrap()[&b.id].to_string();
    assert!(!stored.contains("Bank") && !stored.contains("\"two\""), "server must only see ciphertext");
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_password_then_two_step() {
    let m = Mock::start(0, Some("123456"), true).await;
    let h = engine::start(Store::at(dir()), |_| {});
    sign_in(&h, &m, "nope");
    let msg = wait(&h, "refusal", |e| if let Evt::Notice(s) = e { Some(s) } else { None });
    assert!(msg.contains("incorrect"), "{msg}");
    sign_in(&h, &m, PASSWORD);
    assert_eq!(wait(&h, "2fa", |e| if let Evt::TwoFactor(p) = e { Some(p) } else { None }), vec![0]);
    h.send(Cmd::Factor(Factor::TwoStep { provider: 0, code: "123456".into() }));
    vault(&h);
}

#[tokio::test(flavor = "multi_thread")]
async fn unlocks_from_cache_and_disk_holds_no_plaintext() {
    let m = Mock::start(0, None, true).await;
    m.put(m.login("Greenhouse", "sam", "tomato-Vine-9", "https://g.example"), None);
    let d = dir();
    let h = engine::start(Store::at(d.clone()), |_| {});
    sign_in(&h, &m, PASSWORD);
    settle(&h);
    h.send(Cmd::Lock);
    wait(&h, "lock", |e| matches!(e, Evt::Locked).then_some(()));
    // The folder also holds the browser link's socket, which isn't a file.
    let within = |d: &std::path::Path| std::fs::read_dir(d).unwrap().map(|f| f.unwrap().path()).filter(|p| p.is_file()).collect::<Vec<_>>();
    let files = [within(&d), within(&home(&d, &m))].concat();
    assert!(files.len() >= 3);
    for f in files {
        let s = std::fs::read_to_string(f).unwrap();
        for w in ["Greenhouse", "tomato", "correct horse", "\"refresh\""] {
            assert!(!s.contains(w), "{w} found on disk");
        }
    }
    h.send(Cmd::Unlock(secret("wrong")));
    wait(&h, "refusal", |e| matches!(e, Evt::Notice(_)).then_some(()));
    drop(h);

    let h = engine::start(Store::at(d), |_| {});
    wait(&h, "locked start", |e| matches!(e, Evt::Locked).then_some(()));
    h.send(Cmd::Unlock(secret(PASSWORD)));
    assert_eq!(vault(&h)[0].open().password.as_str(), "tomato-Vine-9");
}

#[tokio::test(flavor = "multi_thread")]
async fn polling_covers_servers_without_live_updates() {
    let m = Mock::start(0, None, false).await;
    let h = engine::start(Store::at(dir()), |_| {});
    sign_in(&h, &m, PASSWORD);
    vault(&h);
    m.put(m.login("Late", "a", "b", "https://l.example"), None);
    tokio::time::sleep(Duration::from_secs(4)).await;
    h.send(Cmd::Poke);
    assert_eq!(vault(&h).len(), 1);
}

/// Talk to the app the way the browser does, through the real program.
struct Browser {
    child: std::process::Child,
    token: String,
}
impl Browser {
    fn new(data: &std::path::Path) -> Self {
        let child = std::process::Command::new(env!("CARGO_BIN_EXE_cryptarch")).arg("chrome-extension://ahpojdmgcbcpgkhagmikenlmmdjjcige/").env("CRYPTARCH_DATA", data)
            .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
        Browser { child, token: "t".repeat(64) }
    }
    fn ask(&mut self, mut m: serde_json::Value) -> serde_json::Value {
        use std::io::{Read, Write};
        m["id"] = 7.into();
        m["token"] = self.token.clone().into();
        let b = m.to_string();
        let i = self.child.stdin.as_mut().unwrap();
        i.write_all(&(b.len() as u32).to_le_bytes()).and_then(|_| i.write_all(b.as_bytes())).and_then(|_| i.flush()).unwrap();
        let o = self.child.stdout.as_mut().unwrap();
        let mut len = [0; 4];
        o.read_exact(&mut len).unwrap();
        let mut b = vec![0; u32::from_le_bytes(len) as usize];
        o.read_exact(&mut b).unwrap();
        serde_json::from_slice(&b).unwrap()
    }
}
impl Drop for Browser {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn extension_searches_edits_and_saves() {
    use serde_json::json;
    let m = Mock::start(0, None, true).await;
    m.put(m.login("Greenhouse", "john.smith@g.example", "tomato-Vine-9", "https://g.example"), None);
    let mut guarded = m.login("Payroll", "sam", "topsecret-1", "https://pay.example");
    guarded["reprompt"] = 1.into();
    m.put(guarded, None);
    let d = dir();
    let h = engine::start(Store::at(d.clone()), |_| {});
    let mut b = Browser::new(&d);
    wait(&h, "start", |e| matches!(e, Evt::SignedOut(_)).then_some(()));
    assert_eq!(b.ask(json!({"cmd": "search"}))["state"], "locked");
    sign_in(&h, &m, PASSWORD);
    settle(&h);

    // Nothing at all before the user approves.
    for cmd in ["search", "item", "fill", "generate", "copy", "edit", "logins", "shelves", "share_now", "change_share"] {
        let r = b.ask(json!({"cmd": cmd, "url": "https://g.example"}));
        assert_eq!((r["state"].as_str(), r.as_object().unwrap().len()), (Some("unpaired"), 3), "{cmd}: {r}");
    }
    let r = b.ask(json!({"cmd": "pair"}));
    let (code, print) = wait(&h, "pair", |e| if let Evt::Pair { code, print } = e { Some((code, print)) } else { None });
    assert_eq!(r["code"], code);
    h.send(Cmd::Pair { print, allow: true });
    wait(&h, "paired", |e| matches!(e, Evt::Info(_)).then_some(()));

    let r = b.ask(json!({"cmd": "search", "query": "jsmith", "shelf": "all"}));
    assert_eq!((r["total"].as_u64(), r["rows"][0]["name"].as_str()), (Some(1), Some("Greenhouse")));
    let id = r["rows"][0]["id"].clone();
    assert!(!r.to_string().contains("tomato"), "lists carry no passwords");
    assert_eq!(b.ask(json!({"cmd": "item", "item": id}))["password"], "tomato-Vine-9");

    let recipe = b.ask(json!({"cmd":"generate"}))["recipe"].clone();
    let on_site = b.ask(json!({"cmd":"generate_here","url":"https://g.example","recipe":{"length":17,"symbols":false}}));
    assert_eq!(on_site["password"].as_str().unwrap().len(), 17);
    assert_eq!(b.ask(json!({"cmd":"generate"}))["recipe"], recipe);
    let star = b.ask(json!({"cmd":"organize","item":id,"field":"favorite"}));
    assert!(star["undo"].is_string());
    assert_eq!(b.ask(json!({"cmd":"item","item":id}))["favorite"], true);
    assert_eq!(b.ask(json!({"cmd":"undo","item":id,"name":star["undo"]}))["saved"], id);
    assert_eq!(b.ask(json!({"cmd":"item","item":id}))["favorite"], false);
    let other = b.ask(json!({"cmd":"edit","draft":{"name":"Copy","username":"john.smith@g.example","password":"different","uris":["https://g.example"]}}))["saved"].clone();
    let pair = b.ask(json!({"cmd":"search","shelf":"duplicates"}));
    assert_eq!(pair["total"], 2);
    let rev = |key: &serde_json::Value| pair["rows"].as_array().unwrap().iter().find(|row| row["id"] == *key).unwrap()["revision"].clone();
    let mismatch = b.ask(json!({"cmd":"merge","item":id,"name":other,"items":[rev(&id),rev(&other)]}));
    assert!(mismatch["error"].as_str().unwrap().contains("passwords"));
    let trash = b.ask(json!({"cmd":"trash","item":other}));
    assert_eq!(b.ask(json!({"cmd":"search","shelf":"duplicates"}))["total"], 0);
    h.send(Cmd::Refresh);
    let _ = vault(&h);
    let restored = b.ask(json!({"cmd":"undo","item":other,"name":trash["undo"]}));
    assert_eq!(restored["saved"], other, "{restored}");
    b.ask(json!({"cmd":"trash","item":other}));

    let copy = b.ask(json!({"cmd":"edit","draft":{"name":"Second","username":"john.smith@g.example","password":"tomato-Vine-9","uris":["https://g.example"],"notes":"keep this"}}))["saved"].clone();
    let pair = b.ask(json!({"cmd":"search","shelf":"duplicates"}));
    let version = |key: &serde_json::Value| pair["rows"].as_array().unwrap().iter().find(|row| row["id"] == *key).unwrap()["revision"].clone();
    let combined = b.ask(json!({"cmd":"merge","item":id,"name":copy,"items":[version(&id),version(&copy)]}));
    assert_eq!(combined["saved"], id);
    assert!(b.ask(json!({"cmd":"item","item":id}))["notes"].as_str().unwrap().contains("keep this"));
    assert!(b.ask(json!({"cmd":"trash","item":copy,"field":"merged","query":"stale"}))["error"].is_string());
    b.ask(json!({"cmd":"trash","item":copy,"field":"merged","query":version(&copy)}));
    assert_eq!(b.ask(json!({"cmd":"undo","item":id,"name":combined["undo"]}))["saved"], id);
    // Filling is tied to the site unless the user confirms.
    let fill = |url: &str, by_hand: bool, anyway: bool| json!({"cmd": "fill", "item": id, "url": url, "fields": ["password"], "by_hand": by_hand, "anyway": anyway});
    assert_eq!(b.ask(fill("https://g.example/login", false, false))["password"], "tomato-Vine-9");
    let warning = b.ask(fill("https://g.example.unrelated.com", true, false));
    assert_eq!(warning["similar"], "g.example");
    assert!(warning.get("password").is_none());
    assert!(b.ask(fill("https://evil.example", true, false))["password"].is_null());
    assert!(b.ask(fill("https://evil.example", false, true))["password"].is_null());
    assert_eq!(b.ask(fill("https://evil.example", true, true))["password"], "tomato-Vine-9");

    // Protected items never reach the browser.
    let p = b.ask(json!({"cmd": "search", "query": "payroll"}))["rows"][0]["id"].clone();
    for r in [json!({"cmd": "item", "item": p}), json!({"cmd": "copy", "item": p, "field": "password"}),
        json!({"cmd": "fill", "item": p, "url": "https://pay.example", "fields": ["password"], "by_hand": true, "anyway": true}),
        json!({"cmd": "trash", "item": p})] {
        let a = b.ask(r);
        assert!(a["error"].is_string() && !a.to_string().contains("topsecret"), "{a}");
    }

    // Saving a typed login: known, changed, new.
    let check = |user: &str, pw: &str, url: &str| json!({"cmd": "check", "url": url, "username": user, "password": pw});
    assert_eq!(b.ask(check("john.smith@g.example", "tomato-Vine-9", "https://g.example"))["found"], "known");
    let c = b.ask(check("John.Smith@g.example", "pepper", "https://g.example"));
    assert_eq!((c["found"].as_str(), &c["item"]), (Some("changed"), &id));
    assert_eq!(b.ask(check("jane", "x", "https://g.example"))["found"], "new");
    assert!(b.ask(json!({"cmd": "save", "url": "https://g.example/x", "username": "", "password": "pepper", "item": id}))["saved"].is_string());
    assert_eq!(b.ask(json!({"cmd": "item", "item": id}))["password"], "pepper");
    assert!(b.ask(json!({"cmd": "save", "url": "https://evil.example", "password": "z", "item": id}))["error"].is_string());
    let n = b.ask(json!({"cmd": "save", "url": "https://www.new.example/a?b=c", "username": "sam", "password": "fresh"}))["saved"].clone();
    let i = b.ask(json!({"cmd": "item", "item": n}));
    assert_eq!((i["name"].as_str(), i["uris"][0].as_str()), (Some("new.example"), Some("https://www.new.example")));

    // Edit, delete, generate.
    let e = b.ask(json!({"cmd": "edit", "item": n, "draft": {"name": "Renamed", "username": "sam", "password": "fresh", "uris": ["https://new.example"], "folder": "f1"}}));
    assert_eq!(e["saved"], n);
    assert_eq!(b.ask(json!({"cmd": "search", "shelf": "folder:f1"}))["rows"][0]["name"], "Renamed");
    b.ask(json!({"cmd": "trash", "item": n}));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let deleted = b.ask(json!({"cmd": "search", "shelf": "trash"}));
    assert_eq!(deleted["total"], 3);
    assert!(deleted["rows"].as_array().unwrap().iter().any(|row| row["id"] == n));
    let g = b.ask(json!({"cmd": "generate", "recipe": {"style": "Words", "words": 900, "separator": " ", "number": false}}));
    assert_eq!(g["password"].as_str().unwrap().split(' ').count(), 10, "limits hold");
    // A link made and then changed; it stays the same link.
    let mut share = json!({"name": "Door", "text": "code 1", "hours": 24, "opens": 0, "access": "password", "password": "fern"});
    let link = b.ask(json!({"cmd": "share", "share": share}))["link"].clone();
    let x = b.ask(json!({"cmd": "shares"}))["shares"][0]["id"].clone();
    let now = b.ask(json!({"cmd": "share_now", "item": x}))["share"].clone();
    assert_eq!((&now["name"], &now["text"], &now["access"]), (&json!("Door"), &json!("code 1"), &json!("password")));
    (share["text"], share["hours"], share["opens"], share["password"], share["paused"]) = (json!("code 2"), json!(0), json!(3), json!(""), json!(true));
    assert_eq!(b.ask(json!({"cmd": "change_share", "item": x, "share": share}))["changed"], true);
    let now = b.ask(json!({"cmd": "share_now", "item": x}))["share"].clone();
    assert_eq!((&now["text"], &now["opens"], &now["access"], &now["paused"]), (&json!("code 2"), &json!(3), &json!("password"), &json!(true)));
    assert_eq!(b.ask(json!({"cmd": "shares"}))["shares"][0]["link"], link);
    share["name"] = json!("");
    assert!(b.ask(json!({"cmd": "change_share", "item": x, "share": share}))["error"].is_string());
    assert!(b.ask(json!({"cmd": "change_share", "item": "nope", "share": share}))["error"].is_string());
    b.ask(json!({"cmd": "lock"}));
    assert_eq!(b.ask(json!({"cmd": "item", "item": id}))["state"], "locked");
}

#[tokio::test(flavor = "multi_thread")]
async fn finds_weak_reused_and_leaked_passwords() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // A stand-in leak service that knows "password1" and records what it is sent.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    std::env::set_var("CRYPTARCH_LEAK_SERVICE", format!("http://{}", l.local_addr().unwrap()));
    let seen = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let mut b = vec![0; 4096];
            let n = s.read(&mut b).await.unwrap();
            log.lock().unwrap().push_str(&String::from_utf8_lossy(&b[..n]));
            let body = "0018A45C4D1DEF81644B54AB7F969B88D65:0\r\nFA6A8F6A5B4F5C6F0B1B9E1D0C2A3B4C5D6:3\r\n".to_string()
                + &cryptarch::health::print("password1").iter().map(|b| format!("{b:02X}")).collect::<String>()[5..] + ":2427158\r\n";
            s.write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
        }
    });
    let m = Mock::start(0, None, true).await;
    let long = "vK8#qLw2!zPx9@Rt5mNc";
    for (n, p) in [("Leaky", "password1"), ("Twin A", long), ("Twin B", long), ("Good", "Xh4$wQz7&nBv2*Lk9pTs")] {
        m.put(m.login(n, "u", p, "https://x.example"), None);
    }
    let h = engine::start(Store::at(dir()), |_| {});
    sign_in(&h, &m, PASSWORD);
    let items = settle(&h);
    h.send(Cmd::CheckLeaks);
    let found = wait(&h, "leaks", |e| if let Evt::Health { found, leaks_checked: true } = e { Some(found) } else { None });
    let of = |n: &str| &found[&items.iter().find(|i| i.name == n).unwrap().id];
    assert_eq!(of("Leaky").leaked, Some(2427158));
    assert!(of("Leaky").score < 2 && of("Leaky").urgency() > of("Twin A").urgency());
    assert_eq!((of("Twin A").shared, of("Twin A").leaked), (2, Some(0)));
    assert_eq!(of("Good").urgency(), 0);
    let sent = seen.lock().unwrap().clone();
    let paths: Vec<&str> = sent.lines().filter(|l| l.starts_with("GET ")).collect();
    assert_eq!(paths.len(), 3, "one lookup per distinct password");
    assert!(paths.iter().all(|p| p.len() == "GET /range/ABCDE HTTP/1.1".len()), "only five characters leave: {paths:?}");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn real_ssh_tools_can_use_vault_keys() {
    use std::process::Command;
    let d = dir();
    std::fs::create_dir_all(&d).unwrap();
    let sock = d.join("ssh.sock");
    std::env::set_var("CRYPTARCH_SSH_SOCK", &sock);
    let m = Mock::start(0, None, true).await;
    for (name, kind) in [("ed25519", "ed25519"), ("rsa", "rsa"), ("ecdsa", "ecdsa")] {
        let f = d.join(name);
        assert!(Command::new("ssh-keygen").args(["-q", "-N", "", "-t", kind, "-f"]).arg(&f).status().unwrap().success());
        let e = |s: &str| m.user.encrypt(s.as_bytes());
        let public = std::fs::read_to_string(f.with_extension("pub")).unwrap();
        m.put(serde_json::json!({"id": uuid::Uuid::new_v4().to_string(), "type": 5, "name": e(name), "edit": true,
            "sshKey": {"privateKey": e(&std::fs::read_to_string(&f).unwrap()), "publicKey": e(&public), "keyFingerprint": e("x")}}), None);
        std::fs::remove_file(&f).unwrap();
    }
    let store = Store::at(d.join("data"));
    let s = cryptarch::store::Settings { ssh_agent: true, ssh_ask: true, ..store.settings() };
    store.save_settings(&s).unwrap();
    let h = engine::start(store, |_| {});
    sign_in(&h, &m, PASSWORD);
    settle(&h);
    let run = |args: &[&str]| Command::new(args[0]).args(&args[1..]).env("SSH_AUTH_SOCK", &sock).current_dir(&d).output();
    let listed = String::from_utf8(run(&["ssh-add", "-L"]).unwrap().stdout).unwrap();
    assert_eq!(listed.lines().count(), 3, "{listed}");

    std::fs::write(d.join("msg"), "hello").unwrap();
    for name in ["ed25519", "rsa", "ecdsa"] {
        let public = format!("{name}.pub");
        let (sock, dd, p2) = (sock.clone(), d.clone(), public.clone());
        let signer = std::thread::spawn(move || Command::new("ssh-keygen").args(["-Y", "sign", "-n", "file", "-f", &p2, "msg"]).env("SSH_AUTH_SOCK", sock).current_dir(dd).output().unwrap());
        // It waits for the user.
        let (ask, n) = wait(&h, "ssh question", |e| if let Evt::SshAsk { ask, name, .. } = e { Some((ask, name)) } else { None });
        assert_eq!(n, name);
        h.send(Cmd::Ssh { ask, allow: true, remember: name == "rsa" });
        let o = signer.join().unwrap();
        assert!(o.status.success(), "{name}: {}", String::from_utf8_lossy(&o.stderr));
        let check = Command::new("sh").arg("-c").arg("ssh-keygen -Y check-novalidate -n file -s msg.sig < msg").current_dir(&d).output().unwrap();
        assert!(check.status.success(), "{name}: bad signature");
        std::fs::remove_file(d.join("msg.sig")).unwrap();
    }
    // "Until locked" is remembered; a refusal is a refusal.
    assert!(run(&["ssh-keygen", "-Y", "sign", "-n", "file", "-f", "rsa.pub", "msg"]).unwrap().status.success());
    let (s2, dd) = (sock.clone(), d.clone());
    let signer = std::thread::spawn(move || Command::new("ssh-keygen").args(["-Y", "sign", "-n", "file", "-f", "ed25519.pub", "msg"]).env("SSH_AUTH_SOCK", s2).current_dir(dd).output().unwrap());
    let ask = wait(&h, "question", |e| if let Evt::SshAsk { ask, .. } = e { Some(ask) } else { None });
    h.send(Cmd::Ssh { ask, allow: false, remember: false });
    assert!(!signer.join().unwrap().status.success());
    h.send(Cmd::Lock);
    wait(&h, "lock", |e| matches!(e, Evt::Locked).then_some(()));
    assert!(run(&["ssh-add", "-L"]).unwrap().stdout.is_empty() || !run(&["ssh-add", "-L"]).unwrap().status.success());
}

/// Opens a shared link the way a stranger's browser does, from the link alone.
/// The key steps are written out here on purpose, separately from the app's code.
#[tokio::test(flavor = "multi_thread")]
async fn shared_links_open_with_only_the_link() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use cryptarch::{crypto::SymKey, send::{Access, Change, NewShare}};
    let m = Mock::start(0, None, true).await;
    let d = dir();
    let h = engine::start(Store::at(d.clone()), |_| {});
    sign_in(&h, &m, PASSWORD);
    settle(&h);
    let link = |h: &Handle| wait(h, "link", |e| if let Evt::Shared(r) = e { Some(r) } else { None });
    let key_of = |l: &str| {
        let (_, tail) = l.split_once("/#/send/").unwrap();
        let (id, seed) = tail.split_once('/').unwrap();
        assert_eq!(id, "AcCeSsId");
        let seed = URL_SAFE_NO_PAD.decode(seed).unwrap();
        assert_eq!(seed.len(), 16);
        let mut k = [0u8; 64];
        hkdf::Hkdf::<sha2::Sha256>::new(Some(b"bitwarden-send"), &seed).expand(b"send", &mut k).unwrap();
        (SymKey::from_bytes(&k).unwrap(), seed)
    };
    let new = NewShare { name: "Wifi".into(), text: secret("Password: moss-Lantern-5"), file: None, hours: 24, opens: 3, access: Access::Password(secret("tell-them")), hide_email: false };
    h.send(Cmd::Share(new.clone()));
    let l = link(&h).unwrap();
    let (key, seed) = key_of(&l);
    let sent = m.sends.lock().unwrap()[0].clone();
    assert_eq!(key.decrypt_str(sent["text"]["text"].as_str().unwrap()).unwrap().as_str(), "Password: moss-Lantern-5");
    assert_eq!((sent["maxAccessCount"].as_u64(), sent["authType"].as_u64(), sent["hideEmail"].as_bool()), (Some(3), Some(1), Some(false)));
    let on_server = sent.to_string();
    let tail = l.rsplit('/').next().unwrap();
    assert!(!on_server.contains(tail) && !on_server.contains("moss") && !on_server.contains("Wifi") && !on_server.contains("tell-them"));
    let mut proof = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(b"tell-them", &seed, 100_000, &mut proof);
    assert_eq!(sent["password"], base64::engine::general_purpose::STANDARD.encode(proof));

    // A file, including bytes that aren't text.
    let content: Vec<u8> = (0..200_000u32).map(|n| (n % 251) as u8).collect();
    let path = d.join("Contract final.pdf");
    std::fs::write(&path, &content).unwrap();
    h.send(Cmd::Share(NewShare { name: "Contract".into(), file: Some(path), access: Access::Emails(vec![" Pat@Example.com ".into()]), ..new.clone() }));
    let (key, _) = key_of(&link(&h).unwrap());
    let sent = m.sends.lock().unwrap()[1].clone();
    assert_eq!(key.decrypt_str(sent["file"]["fileName"].as_str().unwrap()).unwrap().as_str(), "Contract final.pdf");
    assert_eq!(sent["emails"], "pat@example.com");
    let up = m.upload.lock().unwrap().clone();
    let at = up.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let blob = &up[at..at + sent["fileLength"].as_u64().unwrap() as usize];
    assert_eq!(blob[0], 2);
    let b = |x: &[u8]| base64::engine::general_purpose::STANDARD.encode(x);
    let plain = key.decrypt(&format!("2.{}|{}|{}", b(&blob[1..17]), b(&blob[49..]), b(&blob[17..49]))).unwrap();
    assert!(*plain == content);

    for bad in [NewShare { text: secret(""), ..new.clone() }, NewShare { access: Access::Password(secret("")), ..new.clone() },
        NewShare { access: Access::Emails(vec!["nope".into()]), ..new.clone() }, NewShare { file: Some(d.clone()), ..new.clone() }] {
        h.send(Cmd::Share(bad));
        assert!(link(&h).is_err());
    }
    let id = m.sends.lock().unwrap()[0]["id"].as_str().unwrap().to_owned();
    // Changing a link keeps the link itself, and whatever isn't changed.
    let now = |id: &str| {
        h.send(Cmd::ShareNow(id.into()));
        wait(&h, "link as it is", |e| if let Evt::ShareNow(c) = e { Some(*c) } else { None })
    };
    let change = |c: Change| {
        h.send(Cmd::ChangeShare(c));
        wait(&h, "changed", |e| if let Evt::ShareChanged(r) = e { Some(r) } else { None })
    };
    let at = |n: usize| m.sends.lock().unwrap()[n].clone();
    let proof_of = |pw: &str| {
        let mut proof = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<sha2::Sha256>(pw.as_bytes(), &seed, 100_000, &mut proof);
        base64::engine::general_purpose::STANDARD.encode(proof)
    };
    let was = at(0);
    let c = now(&id);
    assert_eq!((c.name.as_str(), c.text.as_str(), c.opens, c.paused), ("Wifi", "Password: moss-Lantern-5", 3, false));
    assert!(matches!(&c.access, Access::Password(p) if p.is_empty()));
    change(Change { name: "Guest wifi".into(), text: secret("fern-7"), opens: 10, ..c }).unwrap();
    let (key, _) = key_of(&l);
    let is = at(0);
    assert_eq!(key.decrypt_str(is["name"].as_str().unwrap()).unwrap().as_str(), "Guest wifi");
    assert_eq!(key.decrypt_str(is["text"]["text"].as_str().unwrap()).unwrap().as_str(), "fern-7");
    assert_eq!((&is["key"], &is["password"], &is["deletionDate"], is["maxAccessCount"].as_u64()), (&was["key"], &was["password"], &was["deletionDate"], Some(10)));
    // A new password takes hold, and the link is never open without one.
    m.changes.lock().unwrap().clear();
    change(Change { access: Access::Password(secret("new-one")), hours: 168, ..now(&id) }).unwrap();
    assert_eq!((at(0)["password"].as_str(), at(0)["disabled"].as_bool()), (Some(proof_of("new-one").as_str()), Some(false)));
    assert_ne!(at(0)["deletionDate"], was["deletionDate"]);
    assert!(m.changes.lock().unwrap().iter().all(|s| s["password"].is_string() || s["disabled"] == true));
    change(Change { access: Access::Anyone, paused: true, ..now(&id) }).unwrap();
    assert_eq!((at(0)["password"].clone(), at(0)["disabled"].as_bool()), (serde_json::Value::Null, Some(true)));
    assert!(change(Change { access: Access::Password(secret("")), ..now(&id) }).is_err());
    assert!(change(Change { text: secret(""), ..now(&id) }).is_err());
    assert!(change(Change { name: " ".into(), ..now(&id) }).is_err());
    // A file keeps its content.
    let (file, was) = (at(1)["id"].as_str().unwrap().to_owned(), at(1));
    let c = now(&file);
    assert!(c.file.as_deref() == Some("Contract final.pdf") && matches!(&c.access, Access::Emails(e) if e[..] == ["pat@example.com"]));
    change(Change { opens: 0, ..c }).unwrap();
    assert_eq!((&at(1)["file"], &at(1)["emails"], &at(1)["maxAccessCount"]), (&was["file"], &was["emails"], &serde_json::Value::Null));
    h.send(Cmd::Unshare(id));
    wait(&h, "removed", |e| matches!(e, Evt::Shares(s) if s.len() == 1 && s[0].name == "Contract").then_some(()));
    assert_eq!(m.sends.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn organization_folders_are_shown_and_kept() {
    let m = Mock::start(0, None, true).await;
    let raw = m.put(m.shared_login("Harbour Mailbox", "office@harbour.example", "gull-Rope-88", "c3"), None);
    let d = dir();
    let h = engine::start(Store::at(d.clone()), |_| {});
    sign_in(&h, &m, PASSWORD);
    let (items, folders) = wait(&h, "vault", |e| if let Evt::Vault { items, folders } = e { Some((items, folders)) } else { None });
    let shape: Vec<_> = folders.iter().map(|f| (f.org.as_ref().map(|o| o.1.as_str()), f.depth, f.label.as_str())).collect();
    let org = Some("Northquay");
    assert_eq!(shape, [(None, 0, "Home"), (None, 0, "Work"), (org, 0, "Clients"), (org, 1, "Harbour"), (org, 2, "Email"), (org, 0, "Internal")]);
    assert_eq!((items[0].open().password.as_str(), items[0].collections.as_slice()), ("gull-Rope-88", &["c3".to_string()][..]));
    while h.rx.recv_timeout(Duration::from_secs(1)).is_ok() {}
    // Bitwarden's reply to an edit doesn't say which shared folders the item is in.
    m.ciphers.lock().unwrap().get_mut(raw["id"].as_str().unwrap()).unwrap().as_object_mut().unwrap().remove("collectionIds");
    let mut draft = items[0].draft();
    draft.name = "Harbour Mail".into();
    h.send(Cmd::Save(draft));
    let after = wait(&h, "saved", |e| if let Evt::Upsert { item, .. } = e { Some(item) } else { None });
    assert_eq!((after.name.as_str(), after.collections.len()), ("Harbour Mail", 1));
    assert!(after.search.iter().any(|(l, v)| l == "Shared folder" && v == "Clients/Harbour/Email"));
    // Offline start: the folders come from the local copy.
    h.send(Cmd::Lock);
    h.send(Cmd::Unlock(secret(PASSWORD)));
    let n = wait(&h, "cached vault", |e| if let Evt::Vault { folders, .. } = e { Some(folders.len()) } else { None });
    assert_eq!(n, 6);
}

#[tokio::test(flavor = "multi_thread")]
async fn website_icons_are_fetched_once_and_kept_encrypted() {
    let m = Mock::start(0, None, true).await;
    let d = dir();
    let ask = |h: &Handle, site: &str| {
        h.send(Cmd::Icon(site.into()));
        wait(h, "icon", |e| if let Evt::Icon { site: s, png } = e { (s == site).then_some(png) } else { None })
    };
    let h = engine::start(Store::at(d.clone()), |_| {});
    sign_in(&h, &m, PASSWORD);
    settle(&h);
    let png = ask(&h, "registrar.example").expect("an icon");
    assert_eq!(cryptarch::icons::pixels(&png).unwrap().len(), 64 * 64 * 4);
    // The server's stand-in picture counts as no icon.
    assert!(ask(&h, "nothing.example").is_none());
    let asked = *m.icons.lock().unwrap();
    assert!(ask(&h, "registrar.example").is_some());

    // After a lock they come from disk, and the disk doesn't show the sites.
    h.send(Cmd::Lock);
    h.send(Cmd::Unlock(secret(PASSWORD)));
    vault(&h);
    assert_eq!(ask(&h, "registrar.example").as_deref(), Some(&*png));
    assert!(ask(&h, "nothing.example").is_none());
    assert_eq!(*m.icons.lock().unwrap(), asked);
    let files: Vec<_> = std::fs::read_dir(home(&d, &m).join("icons")).unwrap().flatten().collect();
    assert_eq!(files.len(), 2);
    assert!(files.iter().all(|f| !f.file_name().to_string_lossy().contains("example")));

    // Turned off, nothing is asked; signed out, the copies are gone.
    h.send(Cmd::Settings(cryptarch::store::Settings { icons: false, ..Store::at(d.clone()).settings() }));
    h.send(Cmd::Icon("billing.example".into()));
    h.send(Cmd::SignOut);
    wait(&h, "signed out", |e| matches!(e, Evt::SignedOut(_)).then_some(()));
    assert_eq!(*m.icons.lock().unwrap(), asked);
    assert!(!home(&d, &m).exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn passkeys_need_a_yes_and_stay_in_the_app() {
    use cryptarch::{engine::Question, passkey::{decode, encode, Passkey}};
    use serde_json::{json, Value};
    let m = Mock::start(0, None, true).await;
    m.put(m.login("Garden", "sam", "pw", "https://login.garden.example"), None);
    m.put(m.login("Elsewhere", "sam", "pw", "https://other.example"), None);
    let d = dir();
    let h = engine::start(Store::at(d.clone()), |_| {});
    let mut b = Browser::new(&d);
    sign_in(&h, &m, PASSWORD);
    settle(&h);
    let page = "https://login.garden.example/start";
    let wish = |ask: &str, create: bool| json!({"ask": ask, "create": create, "rp": "garden.example", "challenge": encode(b"challenge"), "verify": "preferred",
        "user": encode(b"u1"), "user_name": "sam", "rp_name": "Garden"});
    let go = |b: &mut Browser, url: &str, w: Value| b.ask(json!({"cmd": "passkey", "url": url, "passkey": w}));
    let question = |h: &Handle| wait(h, "question", |e| if let Evt::Passkey(q) = e { Some(q) } else { None });
    let yes = |q: &Question, n: usize| Cmd::Passkey { ask: q.ask.clone(), choice: Some(n), password: None, other: false };
    let result = |b: &mut Browser, ask: &str| loop {
        let r = b.ask(json!({"cmd": "passkey_result", "passkey": {"ask": ask}}));
        if r["wait"] != true {
            break r;
        }
        std::thread::sleep(Duration::from_millis(20));
    };

    // A browser that isn't approved, or a site using another's name, gets nothing.
    assert_eq!(go(&mut b, page, wish("a", true))["other"], true);
    b.ask(json!({"cmd": "pair"}));
    let print = wait(&h, "pair", |e| if let Evt::Pair { print, .. } = e { Some(print) } else { None });
    h.send(Cmd::Pair { print, allow: true });
    wait(&h, "paired", |e| matches!(e, Evt::Info(_)).then_some(()));
    assert_eq!(go(&mut b, "https://evil.example", wish("b", true))["other"], true);

    // Saved into the login the site already has.
    assert_eq!(go(&mut b, page, wish("c", true))["wait"], true);
    let q = question(&h);
    assert_eq!(q.choices.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), ["Garden", "New login"]);
    assert_eq!(b.ask(json!({"cmd": "passkey_result", "passkey": {"ask": "c"}}))["wait"], true, "nothing before the user's answer");
    h.send(yes(&q, 0));
    let made = result(&mut b, "c")["passkey"].clone();
    let item = m.ciphers.lock().unwrap().values().find(|c| c["login"]["fido2Credentials"].is_array()).cloned().expect("saved on the server");
    let stored = &item["login"]["fido2Credentials"][0];
    assert!(!item.to_string().contains("garden") && stored["creationDate"].is_string());
    let key = Passkey::read(|f| m.user.decrypt_str(stored[f].as_str().unwrap()).unwrap(), "").unwrap();
    assert_eq!(encode(&key.id), made["id"].as_str().unwrap());
    assert!(!made.to_string().contains(&*key.key));

    // The site says the account has one already.
    let mut again = wish("d", true);
    again["ids"] = json!([made["id"]]);
    go(&mut b, page, again);
    let q = question(&h);
    assert!(q.exists);
    h.send(Cmd::Passkey { ask: q.ask, choice: None, password: None, other: false });
    assert_eq!(result(&mut b, "d")["error"], "InvalidStateError");

    // Signing in: no, then yes. Another site finds none.
    go(&mut b, page, wish("e", false));
    let q = question(&h);
    h.send(Cmd::Passkey { ask: q.ask, choice: None, password: None, other: false });
    assert_eq!(result(&mut b, "e")["error"], "NotAllowedError");
    go(&mut b, page, wish("f", false));
    h.send(yes(&question(&h), 0));
    let r = result(&mut b, "f");
    assert_eq!((r["passkey"]["id"].clone(), r["passkey"]["user"].as_str()), (made["id"].clone(), Some(&*encode(b"u1"))));
    let mut other = wish("g", false);
    other["rp"] = "other.example".into();
    assert_eq!(go(&mut b, "https://other.example", other)["other"], true);

    // Picked under a login box: listed first, then used without a second question.
    let list = b.ask(json!({"cmd": "passkeys_here", "url": page, "passkey": wish("h", false)}));
    assert_eq!((list["passkeys"].as_array().unwrap().len(), &list["passkeys"][0]["id"]), (1, &made["id"]));
    let mut pick = wish("h", false);
    pick["pick"] = made["id"].clone();
    assert!(go(&mut b, page, pick)["passkey"]["signature"].is_string());

    // Locked: a site with a passkey waits for the unlock, others aren't held up.
    h.send(Cmd::Lock);
    wait(&h, "locked", |e| matches!(e, Evt::Locked).then_some(()));
    let mut other = wish("i", false);
    other["rp"] = "other.example".into();
    assert_eq!(go(&mut b, "https://other.example", other)["other"], true);
    assert_eq!(go(&mut b, page, wish("j", false))["wait"], true);
    h.send(Cmd::Unlock(secret(PASSWORD)));
    h.send(yes(&question(&h), 0));
    assert!(result(&mut b, "j")["passkey"].is_object());

    // A passkey from another app that counts its uses, on a protected item.
    let id = item["id"].as_str().unwrap().to_owned();
    let mut c = m.ciphers.lock().unwrap()[&id].clone();
    c["reprompt"] = 1.into();
    c["login"]["fido2Credentials"][0]["counter"] = m.user.encrypt(b"41").into();
    m.put(c, None);
    // Right after an unlock it may come with the first sync instead of on its own.
    wait(&h, "change", |e| match e {
        Evt::Upsert { item, .. } => item.reprompt.then_some(()),
        Evt::Vault { items, .. } => items.iter().any(|i| i.reprompt).then_some(()),
        _ => None,
    });
    go(&mut b, page, wish("k", false));
    let q = question(&h);
    assert!(q.choices[0].protected);
    let with = |p: &str| Cmd::Passkey { ask: "k".into(), choice: Some(0), password: Some(secret(p)), other: false };
    h.send(with("wrong"));
    wait(&h, "wrong", |e| matches!(e, Evt::PasskeyWrong(_)).then_some(()));
    h.send(with(PASSWORD));
    let auth = decode(result(&mut b, "k")["passkey"]["auth"].as_str().unwrap()).unwrap();
    assert_eq!((auth[32] & 0x04, &auth[33..37]), (0x04, &[0, 0, 0, 42][..]), "verified, counted up");
    let now = m.ciphers.lock().unwrap()[&id].clone();
    assert_eq!(*m.user.decrypt_str(now["login"]["fido2Credentials"][0]["counter"].as_str().unwrap()).unwrap(), "42");
}

fn accounts(h: &Handle, what: &str) -> (Vec<Who>, Option<String>) {
    wait(h, what, |e| if let Evt::Accounts { all, at } = e { Some((all, at)) } else { None })
}
fn locked(h: &Handle) {
    wait(h, "locked", |e| matches!(e, Evt::Locked).then_some(()))
}

#[tokio::test(flavor = "multi_thread")]
async fn accounts_are_kept_apart_and_switch_without_a_password() {
    // The same address on two servers, each with its own keys.
    let (a, b) = (Mock::start(0, None, true).await, Mock::start(0, None, true).await);
    let mine = a.put(a.login("Allotment", "sam", "marrow-41", "https://a.example"), None);
    b.put(b.login("Boathouse", "sam", "anchor-52", "https://b.example"), None);
    let (ia, ib) = (account_id(&a.url(), EMAIL), account_id(&b.url(), EMAIL));
    let d = dir();
    let h = engine::start(Store::at(d.clone()), |_| {});
    let only = |items: Vec<Item>, name: &str, pw: &str| {
        assert_eq!(items.iter().map(|i| (i.name.clone(), i.open().password.to_string())).collect::<Vec<_>>(), [(name.to_string(), pw.to_string())]);
    };
    sign_in(&h, &a, PASSWORD);
    only(settle(&h), "Allotment", "marrow-41");

    // Changing your mind about adding one leads back to an open vault.
    h.send(Cmd::AddAccount);
    wait(&h, "add", |e| matches!(e, Evt::AddAccount).then_some(()));
    h.send(Cmd::Switch(ia.clone()));
    only(settle(&h), "Allotment", "marrow-41");

    h.send(Cmd::AddAccount);
    sign_in(&h, &b, PASSWORD);
    only(settle(&h), "Boathouse", "anchor-52");

    // A change made while its account was away is there on return, and neither
    // vault sees the other's updates.
    let mut changed = a.login("Allotment", "sam", "marrow-42", "https://a.example");
    changed["id"] = mine["id"].clone();
    a.put(changed, None);
    h.send(Cmd::Switch(ia.clone()));
    let (all, at) = accounts(&h, "switch");
    assert_eq!((at, all.len(), all.iter().all(|w| w.unlocked)), (Some(ia.clone()), 2, true));
    only(settle(&h), "Allotment", "marrow-42");
    b.put(b.login("Cabin", "sam", "x", "https://c.example"), None);
    let end = Instant::now() + Duration::from_secs(2);
    while let Ok(e) = h.rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
        assert!(!matches!(e, Evt::Upsert { .. }), "the other account's change arrived here");
    }
    // What is saved goes to the account on screen.
    h.send(Cmd::Save(Draft { name: "Shed".into(), ..Default::default() }));
    wait(&h, "saved", |e| matches!(e, Evt::Saved(_)).then_some(()));
    assert_eq!((a.ciphers.lock().unwrap().len(), b.ciphers.lock().unwrap().len()), (2, 2));

    // Locking covers the one in the background too.
    h.send(Cmd::Lock);
    assert!(accounts(&h, "lock").0.iter().all(|w| !w.unlocked));
    locked(&h);
    h.send(Cmd::Switch(ib.clone()));
    locked(&h);
    drop(h);

    // The next start is on the account used last, with its own copy of the vault.
    let h = engine::start(Store::at(d.clone()), |_| {});
    assert_eq!(accounts(&h, "start").1, Some(ib.clone()));
    h.send(Cmd::Unlock(secret(PASSWORD)));
    only(vault(&h), "Boathouse", "anchor-52");

    // Signing out of one leaves the other.
    h.send(Cmd::SignOut);
    wait(&h, "signed out", |e| matches!(e, Evt::SignedOut(_)).then_some(()));
    assert_eq!(accounts(&h, "next").1, Some(ia.clone()));
    locked(&h);
    assert!(!Store::at(d.clone()).home(&ib).exists() && Store::at(d).home(&ia).exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_locks_a_background_account_while_signing_in() {
    let m = Mock::start(0, None, true).await;
    let store = Store::at(dir());
    store.save_settings(&Settings { lock_minutes: 1, ..store.settings() }).unwrap();
    let h = engine::start(store, |_| {});
    sign_in(&h, &m, PASSWORD);
    settle(&h);
    h.send(Cmd::AddAccount);
    assert!(accounts(&h, "add").0[0].unlocked);
    h.activity.store(0, std::sync::atomic::Ordering::Relaxed);
    assert!(!accounts(&h, "idle").0[0].unlocked);
    // The sign-in screen stays.
    assert!(!h.rx.try_iter().any(|e| matches!(e, Evt::Locked)));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_single_account_from_before_is_moved() {
    let m = Mock::start(0, None, true).await;
    m.put(m.login("Greenhouse", "sam", "tomato-9", "https://g.example"), None);
    let d = dir();
    let h = engine::start(Store::at(d.clone()), |_| {});
    sign_in(&h, &m, PASSWORD);
    settle(&h);
    h.send(Cmd::Lock);
    locked(&h);
    drop(h);
    // Lay it out the way 0.9.0 did.
    let at = home(&d, &m);
    let mut old: serde_json::Value = serde_json::from_slice(&std::fs::read(at.join("account.json")).unwrap()).unwrap();
    old.as_object_mut().unwrap().retain(|k, _| k != "server" && k != "email");
    std::fs::write(d.join("account.json"), old.to_string()).unwrap();
    std::fs::rename(at.join("vault.json"), d.join("vault.json")).unwrap();
    std::fs::remove_dir_all(d.join("accounts")).unwrap();

    let h = engine::start(Store::at(d.clone()), |_| {});
    locked(&h);
    h.send(Cmd::Unlock(secret(PASSWORD)));
    assert_eq!(vault(&h)[0].open().password.as_str(), "tomato-9");
    assert!(at.join("vault.json").exists() && !d.join("account.json").exists() && !d.join("vault.json").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn adds_every_kind_and_folders() {
    use serde_json::json;
    let m = Mock::start(0, None, true).await;
    let d = dir();
    let h = engine::start(Store::at(d.clone()), |_| {});
    sign_in(&h, &m, PASSWORD);
    settle(&h);
    let up = |h: &Handle| *wait(h, "saved", |e| match e {
        Evt::Upsert { item, live: false } => Some(item),
        Evt::Notice(s) if s.starts_with("Not saved") => panic!("{s}"),
        _ => None,
    });
    let made = |h: &Handle| wait(h, "folder", |e| if let Evt::FolderAdded(r) = e { Some(r) } else { None });

    h.send(Cmd::AddFolder(" Work / Servers ".into()));
    let folder = made(&h).unwrap();
    let stored = json!(*m.folders.lock().unwrap()).to_string();
    assert!(stored.contains(&folder) && !stored.contains("Servers"), "the server must only see ciphertext");
    h.send(Cmd::AddFolder("work/servers".into()));
    assert!(made(&h).is_err());

    // An SSH key without one pasted in: a new key, in that folder.
    h.send(Cmd::Save(Draft { kind: Kind::Ssh, name: "Deploy".into(), folder: Some(folder.clone()), ..Default::default() }));
    let key = up(&h);
    assert_eq!((key.kind, key.folder.as_ref()), (Kind::Ssh, Some(&folder)));
    assert!(cryptarch::agent::public(&key).is_some(), "the SSH agent can use it");

    // A card in an organization's folder.
    let number = ("number".to_string(), secret("5555 5555 5555 4444"));
    h.send(Cmd::Save(Draft { kind: Kind::Card, name: "Fuel".into(), special: vec![number, ("expMonth".into(), secret("02")), ("expYear".into(), secret("2020"))], shared: Some(("o1".into(), "c2".into())), ..Default::default() }));
    let card = up(&h);
    assert_eq!((card.subtitle.as_str(), card.org.as_deref(), card.collections.as_slice()), ("Mastercard ••4444", Some("o1"), &["c2".to_string()][..]));

    // The same from the browser.
    let mut b = Browser::new(&d);
    b.ask(json!({"cmd": "pair"}));
    let print = wait(&h, "pair", |e| if let Evt::Pair { print, .. } = e { Some(print) } else { None });
    h.send(Cmd::Pair { print, allow: true });
    wait(&h, "paired", |e| matches!(e, Evt::Info(_)).then_some(()));
    let health = cryptarch::health::check(std::slice::from_ref(&card), &Default::default());
    assert_eq!(health[&card.id].text(), "Expired");
    let month = card.open().fields.iter().position(|f| f.label == "Expiry month").unwrap();
    b.ask(json!({"cmd":"copy","item":card.id,"field":month.to_string()}));
    wait(&h, "protected clipboard", |e| matches!(e, Evt::Copy {secret:true, ..}).then_some(()));
    let pick = |url: &str, by_hand: bool| json!({"cmd": "fill_card", "item": card.id, "url": url, "by_hand": by_hand});
    assert!(b.ask(pick("http://shop.example", true))["error"].is_string());
    assert!(b.ask(pick("https://shop.example", false))["error"].is_string());
    let filled = b.ask(pick("https://shop.example", true));
    assert_eq!(filled["card"][1], json!(["number", "5555 5555 5555 4444"]));
    assert!(filled.get("notes").is_none());
    let f = b.ask(json!({"cmd": "add_folder", "name": "Family"}))["saved"].clone();
    assert!(b.ask(json!({"cmd": "add_folder", "name": "Family"}))["error"].is_string());
    let shelves = b.ask(json!({"cmd": "shelves"}));
    assert!(shelves["folders"].as_array().unwrap().iter().any(|x| x["id"] == f && x["name"] == "Family"));
    assert_eq!(shelves["forms"]["card"][1]["key"], "number");
    let n = b.ask(json!({"cmd": "edit", "draft": {"kind": "identity", "name": "Sam", "folder": f, "special": [["firstName", "Sam"], ["lastName", "Reyes"], ["passportNumber", "private-id"]]}}))["saved"].clone();
    let i = b.ask(json!({"cmd": "item", "item": n}));
    assert_eq!((i["kind"].as_str(), i["fields"][1]["value"].as_str(), &i["folder"]), (Some("Identity"), Some("Reyes"), &f));
    let site = "https://shop.example";
    let identity = b.ask(json!({"cmd":"fill_identity","item":n,"by_hand":true,"url":site}));
    assert!(identity["identity"].as_array().unwrap().contains(&json!(["firstName","Sam"])));
    assert!(!identity.to_string().contains("private-id"));
    assert!(b.ask(json!({"cmd":"fill_identity","item":n,"url":site}))["error"].is_string());
    let generated = b.ask(json!({"cmd":"generate_here","url":site}));
    let recent = b.ask(json!({"cmd":"recent_here","url":site}));
    assert!(recent["recent"].is_string() && recent.get("password").is_none());
    let recover = |url: &str| json!({"cmd":"recover_here","url":url,"item":recent["recent"],"by_hand":true});
    assert!(b.ask(recover("https://other.example")).get("password").is_none());
    assert_eq!(b.ask(recover(site))["password"], generated["password"]);
    let s = b.ask(json!({"cmd": "edit", "draft": {"kind": "note", "name": "Gate", "notes": "4471", "shared": "c4"}}))["saved"].clone();
    assert_eq!(b.ask(json!({"cmd": "item", "item": s}))["collections"], json!(["c4"]));
    assert!(b.ask(json!({"cmd": "edit", "draft": {"kind": "note", "name": "x", "shared": "nope"}}))["error"].is_string());
    assert!(b.ask(json!({"cmd": "edit", "draft": {"kind": "ssh", "name": "x", "special": [["privateKey", "junk"]]}}))["error"].is_string());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_approved_browser_can_unlock_and_switch() {
    use serde_json::json;
    let (a, c) = (Mock::start(0, None, true).await, Mock::start(0, None, true).await);
    let d = dir();
    let h = engine::start(Store::at(d.clone()), |_| {});
    sign_in(&h, &a, PASSWORD);
    settle(&h);
    let mut b = Browser::new(&d);
    let unlock = |pw: &str| json!({"cmd": "unlock", "password": pw, "by_hand": true});

    // A browser that isn't approved learns nothing and can't try passwords.
    h.send(Cmd::Lock);
    locked(&h);
    assert_eq!(b.ask(unlock(PASSWORD)), json!({"id": 7, "state": "locked"}));
    assert_eq!(b.ask(json!({"cmd": "status"})), json!({"id": 7, "state": "locked"}));
    h.send(Cmd::Unlock(secret(PASSWORD)));
    vault(&h);
    b.ask(json!({"cmd": "pair"}));
    let print = wait(&h, "pair", |e| if let Evt::Pair { print, .. } = e { Some(print) } else { None });
    h.send(Cmd::Pair { print, allow: true });
    wait(&h, "paired", |e| matches!(e, Evt::Info(_)).then_some(()));

    // Approved, it can, with the right password.
    b.ask(json!({"cmd": "lock"}));
    let s = b.ask(json!({"cmd": "status"}));
    assert_eq!((s["unlock"].as_bool(), s["accounts"][0]["email"].as_str()), (Some(true), Some(EMAIL)));
    let r = b.ask(unlock("nope"));
    assert_eq!((r["state"].as_str(), r["error"].as_str()), (Some("locked"), Some("That master password isn't right.")));
    assert_eq!(b.ask(json!({"cmd": "search"}))["state"], "locked");
    assert_eq!(b.ask(unlock(PASSWORD))["state"], "ready");
    assert_eq!(b.ask(json!({"cmd": "search"}))["state"], "ready");

    // Switching to a locked account and back.
    h.send(Cmd::AddAccount);
    let (ia, ic) = (account_id(&a.url(), EMAIL), account_id(&c.url(), EMAIL));
    // Locking from the browser also reaches an account in the background.
    wait(&h, "adding", |e| matches!(e, Evt::AddAccount).then_some(()));
    b.ask(json!({"cmd": "lock"}));
    assert!(accounts(&h, "locked behind").0.iter().all(|w| !w.unlocked));
    sign_in(&h, &c, PASSWORD);
    wait(&h, "second account", |e| matches!(e, Evt::Accounts { at: Some(at), .. } if at == ic).then_some(()));
    b.ask(json!({"cmd": "lock"}));
    let s = b.ask(json!({"cmd": "switch", "item": ia}));
    assert_eq!((s["state"].as_str(), s["account"].as_str(), s["accounts"].as_array().unwrap().len()), (Some("locked"), Some(ia.as_str()), 2));
    assert_eq!(b.ask(unlock(PASSWORD))["state"], "ready");
    assert_eq!(b.ask(json!({"cmd": "status"}))["account"], ia.as_str());
    assert_eq!(b.ask(json!({"cmd": "switch", "item": ic}))["state"], "locked");
    assert_eq!(b.ask(json!({"cmd": "switch", "item": ia}))["state"], "ready");

    // Unless the setting is off.
    h.send(Cmd::Settings(Settings { browser_unlock: false, ..Store::at(d.clone()).settings() }));
    b.ask(json!({"cmd": "lock"}));
    let s = b.ask(json!({"cmd": "status"}));
    assert!(s["unlock"].is_null() && s["accounts"].is_null());
    assert_eq!(b.ask(unlock(PASSWORD))["state"], "locked");
    assert_eq!(b.ask(json!({"cmd": "status"}))["state"], "locked");
}

#[tokio::test(flavor = "multi_thread")]
async fn folders_can_be_renamed_and_items_moved_together() {
    let m = Mock::start(0, None, true).await;
    for n in ["One", "Two", "Three"] {
        m.put(m.login(n, "sam", "pw", "https://x.example"), None);
    }
    let h = engine::start(Store::at(dir()), |_| {});
    sign_in(&h, &m, PASSWORD);
    let ids: Vec<String> = settle(&h).iter().map(|i| i.id.clone()).collect();
    let changed = |h: &Handle| wait(h, "folder", |e| if let Evt::FolderChanged(r) = e { Some(r) } else { None });
    let seen = |h: &Handle, what: &str, f: &dyn Fn(&[Item], &[cryptarch::model::Folder]) -> bool| {
        wait(h, what, |e| if let Evt::Vault { items, folders } = e { f(&items, &folders).then_some(()) } else { None })
    };

    h.send(Cmd::AddFolder("Work/Servers".into()));
    let inner = wait(&h, "added", |e| if let Evt::FolderAdded(r) = e { Some(r.unwrap()) } else { None });
    h.send(Cmd::Move { items: ids[..2].to_vec(), folder: Some(inner.clone()) });
    seen(&h, "moved", &|i, _| i.iter().filter(|i| i.folder.as_ref() == Some(&inner)).count() == 2);

    // What is inside a folder follows it.
    h.send(Cmd::RenameFolder { id: "f1".into(), name: "Office".into() });
    seen(&h, "renamed", &|_, f| f.iter().any(|f| f.id == inner && f.name == "Office/Servers") && f.iter().any(|f| f.id == "f1" && f.name == "Office"));
    assert!(changed(&h).is_ok());
    for (name, why) in [("home", "taken"), ("Office/Deeper", "inside itself"), (" / ", "empty")] {
        h.send(Cmd::RenameFolder { id: "f1".into(), name: name.into() });
        assert!(changed(&h).is_err(), "{why}");
    }
    let stored = serde_json::json!(*m.folders.lock().unwrap()).to_string();
    assert!(!stored.contains("Office") && !stored.contains("Servers"));

    // Deleting a folder keeps its items.
    h.send(Cmd::DeleteFolder(inner.clone()));
    seen(&h, "deleted", &|i, f| i.len() == 3 && i.iter().all(|i| i.folder.is_none()) && !f.iter().any(|f| f.id == inner));
    h.send(Cmd::TrashMany(ids.clone()));
    seen(&h, "trashed", &|i, _| i.iter().all(|i| i.trashed));
    assert!(m.ciphers.lock().unwrap().values().all(|c| c["deletedDate"].is_string()));
}

#[tokio::test(flavor = "multi_thread")]
async fn shared_folders_change_without_touching_who_can_use_them() {
    let m = Mock::start(0, None, true).await;
    m.collections.lock().unwrap().iter_mut().filter(|c| c["id"] == "c4").for_each(|c| c["readOnly"] = serde_json::json!(true));
    m.put(m.shared_login("Printer", "admin", "pw", "c1"), None);
    m.put(m.shared_login("Router", "admin", "pw", "c2"), None);
    let h = engine::start(Store::at(dir()), |_| {});
    sign_in(&h, &m, PASSWORD);
    let items = settle(&h);
    h.send(Cmd::Refresh);
    let orgs = wait(&h, "orgs", |e| if let Evt::Orgs(o) = e { Some(o) } else { None });
    assert_eq!(orgs.iter().map(|o| o.name.as_str()).collect::<Vec<_>>(), ["Northquay"]);
    let printer = items.iter().find(|i| i.name == "Printer").unwrap().id.clone();
    let get = |id: &str| m.collections.lock().unwrap().iter().find(|c| c["id"] == id).cloned();
    let who = |c: &serde_json::Value| (c["users"].clone(), c["groups"].clone(), c["externalId"].clone());
    let name = |c: &serde_json::Value| m.org_key.decrypt_str(c["name"].as_str().unwrap()).unwrap().to_string();
    let changed = |h: &Handle| wait(h, "folder", |e| if let Evt::FolderChanged(r) = e { Some(r) } else { None });
    let added = |h: &Handle| wait(h, "added", |e| if let Evt::FolderAdded(r) = e { Some(r) } else { None });
    let before = ["c1", "c2", "c3"].map(|c| who(&get(c).unwrap()));

    // Renaming takes the folders inside along, and leaves everyone's access as it was.
    h.send(Cmd::RenameFolder { id: "c1".into(), name: "Customers".into() });
    changed(&h).unwrap();
    assert_eq!(["c1", "c2", "c3"].map(|c| name(&get(c).unwrap())), ["Customers", "Customers/Harbour", "Customers/Harbour/Email"]);
    assert_eq!(["c1", "c2", "c3"].map(|c| who(&get(c).unwrap())), before);

    // When the server won't say who has access, nothing is sent.
    *m.coy.lock().unwrap() = true;
    h.send(Cmd::RenameFolder { id: "c1".into(), name: "Clients".into() });
    assert!(changed(&h).unwrap_err().contains("shut them out"));
    h.send(Cmd::AddShared { org: "o1".into(), name: "Customers/New".into(), like: Some("c1".into()) });
    assert!(added(&h).is_err());
    *m.coy.lock().unwrap() = false;
    assert_eq!(name(&get("c1").unwrap()), "Customers");
    // Nor for a folder the user can't manage, or a name that is taken.
    for (id, to) in [("c4", "Private"), ("c1", "internal"), ("c1", "Customers/Harbour/Deep")] {
        h.send(Cmd::RenameFolder { id: id.into(), name: to.into() });
        assert!(changed(&h).is_err());
    }
    h.send(Cmd::DeleteFolder("c4".into()));
    assert!(changed(&h).is_err() && get("c4").is_some());

    // Hold a snapshot taken before Docks exists until after the add succeeds.
    let (ready, captured) = std::sync::mpsc::channel();
    let (resume, paused) = tokio::sync::oneshot::channel();
    *m.pause_sync.lock().unwrap() = Some((ready, paused));

    // A new one is for the user alone, unless it follows the folder it is in.
    h.send(Cmd::AddShared { org: "o1".into(), name: "Audit".into(), like: None });
    let own = get(&added(&h).unwrap()).unwrap();
    captured.recv_timeout(Duration::from_secs(30)).unwrap();
    assert_eq!((own["users"].as_array().unwrap().len(), own["users"][0]["id"].as_str(), own["groups"].as_array().unwrap().len()), (1, Some("m-sam"), 0));
    h.send(Cmd::AddShared { org: "o1".into(), name: "Customers/Docks".into(), like: Some("c1".into()) });
    let id = added(&h).unwrap();
    resume.send(()).unwrap();
    let folders = wait(&h, "sync after add", |e| match e {
        Evt::Vault { folders, .. } => Some(folders),
        _ => None,
    });
    assert!(folders.iter().any(|folder| folder.id == id), "stale sync removed Docks");
    let docks = get(&id).unwrap();
    let ids = |c: &serde_json::Value| c["users"].as_array().unwrap().iter().map(|u| (u["id"].as_str().unwrap().to_owned(), u["manage"] == true)).collect::<std::collections::BTreeSet<_>>();
    assert_eq!((ids(&docks), &docks["groups"], name(&docks)), (ids(&get("c1").unwrap()), &get("c1").unwrap()["groups"], "Customers/Docks".into()));

    // Items move between them, but never out of all of them.
    let placed = |h: &Handle| wait(h, "placed", |e| if let Evt::Placed(r) = e { Some(r) } else { None });
    h.send(Cmd::Place { item: printer.clone(), folders: vec![id.clone(), "c1".into()] });
    placed(&h).unwrap();
    assert_eq!(m.ciphers.lock().unwrap()[&printer]["collectionIds"].as_array().unwrap().len(), 2);
    for folders in [vec![], vec!["c4".to_owned()], vec!["f1".to_owned()]] {
        h.send(Cmd::Place { item: printer.clone(), folders });
        assert!(placed(&h).is_err());
    }

    // Deleting one keeps items that are elsewhere too.
    h.send(Cmd::DeleteFolder("c1".into()));
    changed(&h).unwrap();
    let now = settle_vault(&h);
    assert_eq!(now.iter().find(|i| i.id == printer).unwrap().collections, [id]);
    assert_eq!(now.len(), 2);
}

/// The vault once it stops changing.
fn settle_vault(h: &Handle) -> Vec<Item> {
    let mut last = vault(h);
    while let Ok(e) = h.rx.recv_timeout(Duration::from_secs(1)) {
        if let Evt::Vault { items, .. } = e { last = items }
    }
    last
}

#[tokio::test(flavor = "multi_thread")]
async fn files_are_added_saved_and_deleted() {
    let m = Mock::start(0, None, true).await;
    let id = m.put(m.login("Boiler", "sam", "pw", "https://x.example"), None)["id"].as_str().unwrap().to_owned();
    let d = dir();
    let h = engine::start(Store::at(d.clone()), |_| {});
    sign_in(&h, &m, PASSWORD);
    settle(&h);
    let done = |h: &Handle| wait(h, "file", |e| if let Evt::File(_, r) = e { Some(r) } else { None });
    let up = |h: &Handle| *wait(h, "item", |e| if let Evt::Upsert { item, .. } = e { Some(item) } else { None });
    // Bytes that aren't text, with the server's own separators among them.
    let data: Vec<u8> = (0..70_000u32).map(|n| (n * 31 % 251) as u8).chain(*b"\r\n\r\n--x\r\n").collect();
    let (from, to) = (d.join("Manual (v2).pdf"), d.join("saved.pdf"));
    std::fs::write(&from, &data).unwrap();
    h.send(Cmd::AddFile { item: id.clone(), path: from });
    let item = up(&h);
    assert!(done(&h).is_ok());
    let a = item.attachments();
    assert_eq!((a.len(), a[0].name.as_str(), a[0].size > data.len() as u64), (1, "Manual (v2).pdf", true));
    let sent = m.upload.lock().unwrap().clone();
    assert!(!sent.windows(64).any(|w| w == &data[1000..1064]) && !String::from_utf8_lossy(&sent).contains("Manual"), "only ciphertext is sent");

    h.send(Cmd::SaveFile { item: id.clone(), file: a[0].id.clone(), path: to.clone() });
    done(&h).unwrap();
    assert!(std::fs::read(&to).unwrap() == data);

    // Editing the item afterwards doesn't lose the file.
    h.send(Cmd::Save(Draft { username: "dana".into(), ..item.draft() }));
    up(&h);
    h.send(Cmd::DeleteFile { item: id.clone(), file: a[0].id.clone() });
    done(&h).unwrap();
    assert!(m.ciphers.lock().unwrap()[&id]["attachments"].is_null());
    h.send(Cmd::SaveFile { item: id, file: "file1".into(), path: to });
    assert!(done(&h).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn backups_open_anywhere_bitwarden_does() {
    use serde_json::json;
    let m = Mock::start(0, None, true).await;
    let mut c = m.login("Greenhouse", "sam", "tomato-Vine-9", "https://g.example");
    c["folderId"] = json!("f1");
    c["login"]["totp"] = json!(m.user.encrypt(b"GEZDGNBVGY3TQOJQ"));
    c["fields"] = json!([{"type": 1, "name": m.user.encrypt(b"Pin"), "value": m.user.encrypt(b"4471")}]);
    m.put(c, None);
    m.put(m.shared_login("Harbour", "office", "gull-88", "c1"), None);
    let mut t = m.login("Thrown out", "x", "y", "https://t.example");
    t["deletedDate"] = json!("2026-01-01T00:00:00Z");
    m.put(t, None);
    let d = dir();
    let h = engine::start(Store::at(d.clone()), |_| {});
    sign_in(&h, &m, PASSWORD);
    settle(&h);
    let at = d.join("backup.json");
    let pw = "a password for the backup";
    let go = |master: &str, password: &str, shared: bool| {
        h.send(Cmd::Backup { path: at.clone(), master: secret(master), password: secret(password), shared });
        wait(&h, "backup", |e| if let Evt::BackedUp(r) = e { Some(r) } else { None })
    };
    assert!(go("nope", pw, false).unwrap_err().contains("master password") && go(PASSWORD, "short", false).is_err());
    assert!(!at.exists());
    assert!(go(PASSWORD, pw, false).unwrap().contains("1 item."));
    let text = std::fs::read_to_string(&at).unwrap();
    assert!(!text.contains("Greenhouse") && !text.contains("tomato"));
    assert!(cryptarch::backup::open(&text, "another password").is_err());
    let v = cryptarch::backup::open(&text, pw).unwrap();
    let i = &v["items"][0];
    assert_eq!((v["encrypted"].as_bool(), v["items"].as_array().unwrap().len(), i["type"].as_i64()), (Some(false), 1, Some(1)));
    assert_eq!([&i["name"], &i["folderId"], &i["login"]["password"], &i["login"]["totp"], &i["login"]["uris"][0]["uri"], &i["fields"][0]["value"]],
        [&json!("Greenhouse"), &json!("f1"), &json!("tomato-Vine-9"), &json!("GEZDGNBVGY3TQOJQ"), &json!("https://g.example"), &json!("4471")]);
    assert!(v["folders"].as_array().unwrap().iter().any(|f| f["id"] == "f1" && f["name"] == "Work"));
    assert!(go(PASSWORD, pw, true).unwrap().contains("2 items"));

    // The same file, opened by code that shares nothing with this program.
    let Ok(out) = std::process::Command::new("node").arg("tests/open_backup.mjs").arg(&at).arg(pw).output() else { return };
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&out.stderr)));
    assert_eq!(v["items"].as_array().unwrap().iter().filter(|i| i["login"]["password"] == "gull-88" && i["organizationId"].is_null()).count(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn generated_passwords_are_remembered_encrypted() {
    let m = Mock::start(0, None, true).await;
    let d = dir();
    // The list also comes along with every sync, so wait for the one that fits.
    let made = |h: &Handle, want: &[&str]| wait(h, "history", |e| if let Evt::Made(m) = e { m.iter().map(|m| m.password.as_str()).eq(want.iter().copied()).then_some(()) } else { None });
    let h = engine::start(Store::at(d.clone()), |_| {});
    sign_in(&h, &m, PASSWORD);
    settle(&h);
    h.send(Cmd::Made(secret("first-Try-1")));
    h.send(Cmd::Made(secret("second-Try-2")));
    made(&h, &["second-Try-2", "first-Try-1"]);
    let file = home(&d, &m).join("generated.json");
    // Short fragments like "Try" also occur in random Base64 ciphertext.
    let stored = std::fs::read_to_string(&file).unwrap();
    assert!(!stored.contains("first-Try-1") && !stored.contains("second-Try-2"));
    drop(h);

    // Still there after a restart, once unlocked.
    let h = engine::start(Store::at(d.clone()), |_| {});
    h.send(Cmd::Unlock(secret(PASSWORD)));
    made(&h, &["second-Try-2", "first-Try-1"]);
    h.send(Cmd::ClearMade);
    made(&h, &[]);
    assert!(!file.exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn items_move_into_an_organization_whole() {
    use cryptarch::crypto::SymKey;
    use serde_json::json;
    let m = Mock::start(0, None, true).await;
    let e = |k: &SymKey, s: &str| k.encrypt(s.as_bytes());
    // One encrypted with the user's key throughout, with everything that has to come along.
    let file_key = SymKey::generate();
    let mut plain = m.login("Router", "admin", "moss-1", "https://router.example");
    plain["fields"] = json!([{"type": 1, "name": e(&m.user, "PIN"), "value": e(&m.user, "4711"), "linkedId": null}]);
    plain["passwordHistory"] = json!([{"password": e(&m.user, "older-1"), "lastUsedDate": "2025-01-01T00:00:00Z"}]);
    plain["login"]["totp"] = json!(e(&m.user, "GEZDGNBVGY3TQOJQ"));
    plain["attachments"] = json!([{"id": "a1", "fileName": e(&m.user, "map.pdf"), "size": "9", "key": m.user.encrypt(&file_key.to_bytes())}]);
    // One with a key of its own, and one with a file from before files had keys.
    let own = SymKey::generate();
    let mut keyed = m.login("Switch", "", "", "");
    keyed["key"] = json!(m.user.encrypt(&own.to_bytes()));
    keyed["name"] = json!(e(&own, "Switch"));
    keyed["login"] = json!({"username": e(&own, "root"), "password": e(&own, "fern-2"), "totp": null, "uris": []});
    let mut old = m.login("Printer", "x", "y", "https://p.example");
    old["attachments"] = json!([{"id": "a2", "fileName": e(&m.user, "old.pdf"), "size": "9"}]);
    let ids: Vec<String> = [&plain, &keyed, &old].iter().map(|c| c["id"].as_str().unwrap().to_owned()).collect();
    for c in [plain, keyed, old] {
        m.put(c, None);
    }
    let h = engine::start(Store::at(dir()), |_| {});
    sign_in(&h, &m, PASSWORD);
    let items = settle(&h);
    let item = |id: &str| items.iter().find(|i| i.id == id).unwrap().clone();
    let to = |i: &Item, folder: &str| Draft { shared: Some(("o1".into(), folder.into())), ..i.draft() };
    let saved = |d: Draft| {
        let (id, at) = (d.id.clone().unwrap(), vec![d.shared.clone().unwrap().1]);
        h.send(Cmd::Save(d));
        wait(&h, "saved or refused", |e| match e {
            Evt::Upsert { item, .. } if item.id == id && item.collections == at => Some(Ok(*item)),
            Evt::Notice(n) if n != "Saved" => Some(Err(n)),
            _ => None,
        })
    };
    // Not without a folder, nor one the user can't use.
    for bad in ["", "f1", "nope"] {
        assert!(saved(to(&item(&ids[0]), bad)).is_err());
    }
    // Edited and moved at once.
    let mut d = to(&item(&ids[0]), "c3");
    d.username = "root".into();
    let now = saved(d).unwrap();
    assert_eq!((now.org.as_deref(), &now.collections[..], now.folder.as_ref()), (Some("o1"), &["c3".to_string()][..], None));
    let o = now.open();
    assert_eq!((o.username.as_str(), o.password.as_str(), o.totp.as_str(), o.uris[0].as_str()), ("root", "moss-1", "GEZDGNBVGY3TQOJQ", "https://router.example"));
    assert_eq!((now.custom()[0].value.as_str(), now.history()[0].0.as_str()), ("4711", "older-1"));
    let f = now.attachments().remove(0);
    assert_eq!((f.name.as_str(), f.key.unwrap().to_bytes()), ("map.pdf", file_key.to_bytes()));
    // On the server, none of it is left in the user's own key.
    let raw = m.ciphers.lock().unwrap()[&ids[0]].to_string();
    for s in raw.split('"').filter(|s| s.starts_with("2.") && s.contains('|')) {
        assert!(m.user.decrypt(s).is_err() && m.org_key.decrypt(s).is_ok());
    }
    let now = saved(to(&item(&ids[1]), "c2")).unwrap();
    assert_eq!((now.name.as_str(), now.open().password.as_str()), ("Switch", "fern-2"));
    assert_eq!(m.org_key.decrypt(m.ciphers.lock().unwrap()[&ids[1]]["key"].as_str().unwrap()).unwrap().to_vec(), own.to_bytes().to_vec());
    assert!(saved(to(&item(&ids[2]), "c2")).is_err_and(|e| e.contains("file")));
    assert!(m.ciphers.lock().unwrap()[&ids[2]]["organizationId"].is_null());
    // Within the organization, to another folder.
    let now = saved(Draft { name: "Core switch".into(), ..to(&now, "c1") }).unwrap();
    assert_eq!((now.name.as_str(), &now.collections[..]), ("Core switch", &["c1".to_string()][..]));
}


#[tokio::test(flavor = "multi_thread")]
async fn v2_blob_server_roundtrip() {
    let m = Mock::start_with_keys(0, None, true, true).await;
    let h = engine::start(Store::at(dir()), |_| {});
    sign_in(&h, &m, PASSWORD);
    vault(&h);
    let saved = || *wait(&h, "blob save", |e| match e {
        Evt::Upsert { item, live: false } => Some(item),
        Evt::Notice(e) if e != "Saved" => panic!("{e}"),
        _ => None,
    });
    h.send(Cmd::Save(Draft { name: "Blob account".into(), username: "alice".into(), password: secret("initial secret"), uris: vec!["https://a.example".into()], ..Default::default() }));
    let first = saved();
    let mut draft = first.draft();
    assert_eq!(draft.password.as_str(), "initial secret");
    draft.password = secret("changed secret");
    draft.uris.push("https://b.example".into());
    h.send(Cmd::Save(draft));
    let edited = saved();
    let wire = m.ciphers.lock().unwrap()[&edited.id].clone();
    assert!(wire["data"].is_string() && wire.get("login").is_none() && wire.get("name").is_none());
    assert!(!wire.to_string().contains("changed secret"));
    let other = engine::start(Store::at(dir()), |_| {});
    sign_in(&other, &m, PASSWORD);
    let items = vault(&other);
    let item = items.iter().find(|i| i.id == edited.id).unwrap();
    assert_eq!(item.draft().password.as_str(), "changed secret");
    assert_eq!(item.draft().uris.len(), 2);
    assert_eq!(item.export().unwrap()["passwordHistory"][0]["password"], "initial secret");
}
