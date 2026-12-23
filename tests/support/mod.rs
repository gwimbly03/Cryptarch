//! A small in-memory server that speaks enough of the Bitwarden protocol to
//! exercise the client: login, two-step codes, sync, item changes and live updates.
#![allow(dead_code)]

use cryptarch::crypto::{Kdf, MasterKey, SymKey};
use futures_util::{SinkExt, StreamExt};
use rmpv::Value as M;
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::{Arc, Mutex}};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::{TcpListener, TcpStream}, sync::broadcast};
use tokio_tungstenite::tungstenite::Message;

pub const EMAIL: &str = "sam@example.com";
pub const PASSWORD: &str = "correct horse battery";

pub struct Mock {
    pub user: SymKey,
    pub wrapped: String,
    pub hash: String,
    pub two_factor: Option<String>,
    pub ciphers: Mutex<BTreeMap<String, Value>>,
    pub folders: Mutex<Vec<Value>>,
    pub private: String,
    pub orgs: Vec<Value>,
    pub collections: Vec<Value>,
    pub org_key: SymKey,
    pub sends: Mutex<Vec<Value>>,
    /// The last file uploaded, exactly as received.
    pub upload: Mutex<Vec<u8>>,
    pub revision: Mutex<u64>,
    /// How many icons were asked for.
    pub icons: Mutex<u32>,
    pub hub: broadcast::Sender<Vec<u8>>,
    pub hub_enabled: bool,
    pub port: u16,
}

pub fn kdf() -> Kdf {
    Kdf { kind: 0, iterations: 600_000, memory_mib: None, parallelism: None, salt: EMAIL.into() }
}

impl Mock {
    pub async fn start(port: u16, two_factor: Option<&str>, hub_enabled: bool) -> Arc<Mock> {
        let l = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let mk = MasterKey::derive(PASSWORD, &kdf()).unwrap();
        let user = SymKey::generate();
        // An organization, with its key wrapped by the user's RSA key.
        use rsa::pkcs8::EncodePrivateKey;
        use base64::Engine;
        let mut rng = rand::rngs::OsRng;
        let pair = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let org_key = SymKey::generate();
        let wrapped_org = pair.to_public_key().encrypt(&mut rng, rsa::Oaep::new::<sha1::Sha1>(), &org_key.to_bytes()).unwrap();
        let collection = |id: &str, n: &str| json!({"id": id, "organizationId": "o1", "name": org_key.encrypt(n.as_bytes())});
        let folder = |id: &str, n: &str| json!({"id": id, "name": user.encrypt(n.as_bytes())});
        let m = Arc::new(Mock {
            wrapped: mk.stretch().encrypt(&user.to_bytes()),
            hash: mk.auth_hash(PASSWORD).to_string(),
            two_factor: two_factor.map(Into::into),
            ciphers: Default::default(),
            sends: Default::default(),
            upload: Default::default(),
            private: user.encrypt(pair.to_pkcs8_der().unwrap().as_bytes()),
            orgs: vec![json!({"id": "o1", "name": "Northquay", "key": format!("4.{}", base64::engine::general_purpose::STANDARD.encode(wrapped_org))})],
            collections: vec![collection("c3", "Clients/Harbour/Email"), collection("c1", "Clients"), collection("c2", "Clients/Harbour"), collection("c4", "Internal")],
            org_key,
            folders: Mutex::new(vec![folder("f1", "Work"), folder("f2", "Home")]),
            revision: Mutex::new(1),
            icons: Mutex::new(0),
            hub: broadcast::channel(256).0,
            hub_enabled,
            port: l.local_addr().unwrap().port(),
            user,
        });
        let m2 = m.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                tokio::spawn(serve(m2.clone(), s));
            }
        });
        m
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn login(&self, name: &str, user: &str, pw: &str, uri: &str) -> Value {
        let e = |s: &str| self.user.encrypt(s.as_bytes());
        json!({
            "id": uuid::Uuid::new_v4().to_string(), "type": 1, "name": e(name), "edit": true, "viewPassword": true,
            "favorite": false, "reprompt": 0, "folderId": null, "organizationId": null, "notes": null,
            "login": {"username": e(user), "password": e(pw), "totp": null, "uris": [{"uri": e(uri), "match": null}]}
        })
    }

    pub fn shared_login(&self, name: &str, user: &str, pw: &str, collection: &str) -> Value {
        let e = |s: &str| self.org_key.encrypt(s.as_bytes());
        let mut c = self.login("", "", "", "");
        c["name"] = e(name).into();
        c["login"] = json!({"username": e(user), "password": e(pw), "uris": []});
        c["organizationId"] = json!("o1");
        c["collectionIds"] = json!([collection]);
        c
    }

    /// Store an item and notify clients, as if another device had saved it.
    pub fn put(&self, mut c: Value, context: Option<&str>) -> Value {
        let id = c["id"].as_str().unwrap().to_owned();
        let mut r = self.revision.lock().unwrap();
        *r += 1;
        c["revisionDate"] = json!(format!("2026-01-01T00:00:00.{:07}Z", *r));
        let new = self.ciphers.lock().unwrap().insert(id.clone(), c.clone()).is_none();
        self.push(if new { 1 } else { 0 }, &id, context);
        c
    }

    pub fn delete(&self, id: &str) {
        *self.revision.lock().unwrap() += 1;
        self.ciphers.lock().unwrap().remove(id);
        self.push(2, id, None);
    }

    pub fn push(&self, ty: u8, id: &str, context: Option<&str>) {
        let v = M::Array(vec![1.into(), M::Map(vec![]), M::Nil, "ReceiveMessage".into(), M::Array(vec![M::Map(vec![
            ("ContextId".into(), context.map_or(M::Nil, Into::into)),
            ("Type".into(), ty.into()),
            ("Payload".into(), M::Map(vec![("Id".into(), id.into())])),
        ])])]);
        let mut b = vec![];
        rmpv::encode::write_value(&mut b, &v).unwrap();
        let mut out = vec![];
        let mut n = b.len();
        while n >= 0x80 {
            out.push(n as u8 | 0x80);
            n >>= 7;
        }
        out.push(n as u8);
        out.extend(b);
        let _ = self.hub.send(out);
    }
}

async fn serve(m: Arc<Mock>, mut s: TcpStream) {
    let mut head = [0u8; 4096];
    let n = s.peek(&mut head).await.unwrap_or(0);
    if head[..n].starts_with(b"GET /notifications/hub") {
        if !m.hub_enabled {
            let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n").await;
            return;
        }
        let mut rx = m.hub.subscribe();
        let Ok(mut ws) = tokio_tungstenite::accept_async(s).await else { return };
        let Some(Ok(hello)) = ws.next().await else { return };
        assert_eq!(hello.to_text().unwrap(), "{\"protocol\":\"messagepack\",\"version\":1}\u{1e}");
        let _ = ws.send(Message::binary(vec![b'{', b'}', 0x1e])).await;
        loop {
            tokio::select! {
                b = rx.recv() => match b {
                    Ok(b) => if ws.send(Message::binary(b)).await.is_err() { return },
                    Err(_) => return,
                },
                x = ws.next() => match x { Some(Ok(_)) => {}, _ => return },
            }
        }
    }

    let mut buf = vec![];
    let (head_end, len) = loop {
        let mut b = [0u8; 8192];
        let Ok(n) = s.read(&mut b).await else { return };
        if n == 0 {
            return;
        }
        buf.extend(&b[..n]);
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let h = String::from_utf8_lossy(&buf[..p]).to_lowercase();
            let len = h.lines().find_map(|l| l.strip_prefix("content-length: ")).map_or(0, |l| l.trim().parse().unwrap());
            if buf.len() >= p + 4 + len {
                break (p, len);
            }
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let body = String::from_utf8_lossy(&buf[head_end + 4..head_end + 4 + len]).to_string();
    if head.contains("multipart/form-data") {
        *m.upload.lock().unwrap() = buf[head_end + 4..head_end + 4 + len].to_vec();
    }
    let mut first = head.lines().next().unwrap().split(' ');
    let (method, path) = (first.next().unwrap(), first.next().unwrap());
    if path.starts_with("/demo/login") {
        let page = demo_page(path);
        let _ = s.write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{page}", page.len()).as_bytes()).await;
        return;
    }
    if let Some(site) = path.strip_prefix("/icons/").and_then(|p| p.strip_suffix("/icon.png")) {
        let icon = icon(site);
        *m.icons.lock().unwrap() += 1;
        let _ = s.write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: image/png\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", icon.len()).as_bytes()).await;
        let _ = s.write_all(&icon).await;
        return;
    }
    let (status, v) = route(&m, method, path, &head, &body);
    let out = if v.is_null() { String::new() } else { v.to_string() };
    let _ = s.write_all(format!("HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{out}", out.len()).as_bytes()).await;
}

/// Made-up site icons. Like some servers, this one answers with a stand-in
/// picture when a site has none.
fn icon(site: &str) -> Vec<u8> {
    use image::{Rgba, RgbaImage};
    let far = |x: u32, y: u32| ((x as f32 - 47.5).powi(2) + (y as f32 - 47.5).powi(2)).sqrt();
    let img = RgbaImage::from_fn(96, 96, |x, y| Rgba(match site {
        "registrar.example" => if far(x, y) < 44.0 && (far(x, y) > 28.0 || x.abs_diff(48) < 7) { [30, 110, 240, 255] } else { [0; 4] },
        "billing.example" => if (24..72).contains(&x) && (y / 12) % 2 == 1 { [255; 4] } else { [18, 150, 90, 255] },
        "ferry.example" => if y > 60 + (x / 8 % 2) * 6 || x.abs_diff(48) * 2 + 20 < y { [20, 24, 40, 255] } else { [0; 4] },
        "office.com" => if x < 46 && y < 46 { [240, 80, 30, 255] } else if x > 50 && y < 46 { [120, 185, 0, 255] } else if x < 46 && y > 50 { [0, 160, 240, 255] } else if x > 50 && y > 50 { [255, 185, 0, 255] } else { [0; 4] },
        _ => if far(x, y) < 40.0 { [128, 128, 128, 255] } else { [0; 4] },
    }));
    let mut b = std::io::Cursor::new(vec![]);
    img.write_to(&mut b, image::ImageFormat::Png).unwrap();
    b.into_inner()
}

fn route(m: &Mock, method: &str, path: &str, head: &str, body: &str) -> (u16, Value) {
    let form: BTreeMap<String, String> = reqwest::Url::parse(&format!("http://x/?{body}"))
        .map(|u| u.query_pairs().into_owned().collect()).unwrap_or_default();
    let is = |k: &str, v: &str| form.get(k).is_some_and(|x| x == v);
    if path == "/identity/accounts/prelogin" {
        return (200, json!({"kdf": 0, "kdfIterations": 600000, "kdfMemory": null, "kdfParallelism": null}));
    }
    if path == "/identity/connect/token" {
        let ok = json!({"access_token": "tok", "refresh_token": "refresh", "expires_in": 3600, "token_type": "Bearer", "Key": m.wrapped});
        if is("grant_type", "refresh_token") {
            return if is("refresh_token", "refresh") { (200, ok) } else { (400, json!({"error": "invalid_grant"})) };
        }
        if !is("username", EMAIL) || !is("password", &m.hash) {
            return (400, json!({"error": "invalid_grant", "ErrorModel": {"Message": "Username or password is incorrect. Try again."}}));
        }
        if let Some(code) = &m.two_factor {
            if !is("twoFactorToken", code) {
                return (400, json!({"error": "invalid_grant", "error_description": "Two factor required.", "TwoFactorProviders2": {"0": null}}));
            }
        }
        return (200, ok);
    }
    if let Some(what) = path.strip_prefix("/demo/") {
        // Stands in for another device while trying the app by hand.
        if what == "add" {
            m.put(m.login("Harbour Ferry Pass", "sam@example.com", "tide-Table-88", "https://ferry.example"), None);
        }
        return (200, json!({}));
    }
    if !head.to_lowercase().contains("authorization: bearer tok") {
        return (401, json!({}));
    }
    let device = "self";
    let id = path.strip_prefix("/api/ciphers/").map(|p| p.split('/').next().unwrap().to_owned());
    let stored = id.as_ref().and_then(|i| m.ciphers.lock().unwrap().get(i).cloned());
    match (method, path) {
        ("GET", p) if p.starts_with("/api/sync") => (200, json!({
            "profile": {"id": "u1", "email": EMAIL, "privateKey": m.private, "organizations": m.orgs},
            "folders": *m.folders.lock().unwrap(), "collections": m.collections, "sends": *m.sends.lock().unwrap(), "ciphers": m.ciphers.lock().unwrap().values().collect::<Vec<_>>(),
        })),
        ("POST", "/api/sends" | "/api/sends/file/v2") => {
            let mut c: Value = serde_json::from_str(body).unwrap();
            c["id"] = json!(uuid::Uuid::new_v4().to_string());
            c["accessId"] = json!("AcCeSsId");
            c["accessCount"] = json!(0);
            let file = path.ends_with("v2");
            if file {
                c["file"]["id"] = json!("file1");
            }
            m.sends.lock().unwrap().push(c.clone());
            (200, if file { json!({"fileUploadType": 0, "url": "x", "sendResponse": c}) } else { c })
        }
        ("POST", p) if p.starts_with("/api/sends/") && p.ends_with("/file/file1") => (200, Value::Null),
        ("DELETE", p) if p.starts_with("/api/sends/") => {
            m.sends.lock().unwrap().retain(|x| !p.ends_with(x["id"].as_str().unwrap()));
            (200, Value::Null)
        }
        ("GET", "/api/accounts/revision-date") => (200, json!(*m.revision.lock().unwrap())),
        ("POST", "/api/folders") => {
            let mut f: Value = serde_json::from_str(body).unwrap();
            f["id"] = json!(uuid::Uuid::new_v4().to_string());
            m.folders.lock().unwrap().push(f.clone());
            (200, f)
        }
        ("POST", "/api/ciphers/create") => {
            let r: Value = serde_json::from_str(body).unwrap();
            let mut c = r["cipher"].clone();
            assert!(c["organizationId"].is_string());
            c["id"] = json!(uuid::Uuid::new_v4().to_string());
            c["collectionIds"] = r["collectionIds"].clone();
            let mut made = m.put(c, Some(device));
            // Like the real server, say nothing about folders in the reply.
            made.as_object_mut().unwrap().remove("collectionIds");
            (200, made)
        }
        ("POST", "/api/ciphers") => {
            let mut c: Value = serde_json::from_str(body).unwrap();
            c["id"] = json!(uuid::Uuid::new_v4().to_string());
            (200, m.put(c, Some(device)))
        }
        ("PUT", p) if stored.is_some() => {
            let mut c = stored.unwrap();
            if p.ends_with("/delete") {
                c["deletedDate"] = json!("2026-01-02T00:00:00Z");
                m.put(c, Some(device));
                (200, Value::Null)
            } else if p.ends_with("/restore") {
                c["deletedDate"] = Value::Null;
                (200, m.put(c, Some(device)))
            } else {
                let mut n: Value = serde_json::from_str(body).unwrap();
                n["id"] = json!(id);
                (200, m.put(n, Some(device)))
            }
        }
        ("GET", _) if stored.is_some() => (200, stored.unwrap()),
        _ => (404, json!({"message": "Not found"})),
    }
}

/// Pages for trying the browser extension.
fn demo_page(path: &str) -> String {
    let form = "<form><p><label>Username <input name=user autocomplete=username></label><p><label>Password <input name=pass type=password></label><p><button type=button>Log in</button></form>";
    let body = match path.split_once('?').map_or("", |p| p.1) {
        "submit" => form.replace("<form>", "<form action='/demo/login?welcome' method=post>").replace("type=button", "type=submit"),
        "welcome" => "<p>Signed in.</p>".into(),
        "iam" => "<form action='/demo/login?welcome' method=post><div><div>ACCOUNT ID / ALIAS</div><input name=domainAcct></div><div><div>USERNAME</div><input name=iamUser></div><div><div>PASSWORD</div><input name=pass type=password></div><button>Log in</button></form>".into(),
        "signup" => "<form><input name=email type=email><input id=a type=password autocomplete=new-password><input id=b type=password autocomplete=new-password></form>".into(),
        "steps" => "<form><input name=user autocomplete=username></form>".into(),
        "passkey" => "<form><p><label>Username <input name=user autocomplete='username webauthn'></label><p><label>Password <input name=pass type=password></label>\
<p><button type=button id=make>Create a passkey</button> <button type=button id=use>Sign in with a passkey</button></form><pre id=out></pre><script>\
const rnd=()=>crypto.getRandomValues(new Uint8Array(32)),out=document.getElementById('out');\
const run=(f)=>async()=>{out.textContent='waiting';try{const c=await f();out.textContent=JSON.stringify(c)}catch(e){out.textContent=e.name}};\
make.onclick=run(()=>navigator.credentials.create({publicKey:{challenge:rnd(),rp:{name:'Demo Site'},user:{id:new TextEncoder().encode('user-1'),name:'demo.user',displayName:'Demo User'},pubKeyCredParams:[{type:'public-key',alg:-7}],authenticatorSelection:{residentKey:'required',userVerification:'preferred'}}}));\
use.onclick=run(()=>navigator.credentials.get({publicKey:{challenge:rnd()}}));</script>".into(),
        "late" => format!("<div id=x></div><script>setTimeout(()=>x.innerHTML='{form}',600)</script>"),
        "typed" => form.replace("autocomplete=username", "autocomplete=username value=someone-else"),
        "frame" => "<iframe width=500 height=300 src='http://127.0.0.1:8087/demo/login'></iframe>".into(),
        _ => form.to_string(),
    };
    format!("<!doctype html><title>Demo login</title><h1>Demo login</h1>{body}")
}
