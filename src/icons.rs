//! Website icons for items. They come from the Bitwarden server's own icon
//! service, as in the official apps, or else from the website itself. No other
//! company is asked. The copies on disk are encrypted and their file names don't show which sites they are for.

use crate::{crypto::SymKey, util::unix_now};
use hmac::{Hmac, Mac};
use image::{imageops::{overlay, FilterType}, DynamicImage, ImageReader, Rgba, RgbaImage};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::{io::Cursor, path::PathBuf, sync::{Arc, LazyLock}, time::Duration};
use tokio::sync::{OnceCell, Semaphore};

/// Icons are kept as square pictures of this many pixels.
pub const SIZE: u32 = 64;
const LARGEST: usize = 512 * 1024;
const DAY: u64 = 24 * 60 * 60;

/// Items without a website often name the service: "Client - Office 365 - admin".
/// Only names that can hardly mean anything else are here.
const KNOWN: &[(&str, &str)] = &[
    ("office 365", "office.com"), ("microsoft 365", "office.com"), ("o365", "office.com"), ("m365", "office.com"), ("office365", "office.com"),
    ("azure", "azure.microsoft.com"), ("entra", "entra.microsoft.com"), ("intune", "intune.microsoft.com"), ("sharepoint", "sharepoint.com"),
    ("onedrive", "onedrive.live.com"), ("outlook", "outlook.com"), ("skype", "skype.com"), ("microsoft", "microsoft.com"),
    ("google workspace", "workspace.google.com"), ("gmail", "gmail.com"), ("youtube", "youtube.com"), ("google", "google.com"),
    ("aws", "aws.amazon.com"), ("amazon", "amazon.com"), ("icloud", "icloud.com"), ("apple id", "apple.com"),
    ("github", "github.com"), ("gitlab", "gitlab.com"), ("bitbucket", "bitbucket.org"), ("docker", "docker.com"),
    ("atlassian", "atlassian.com"), ("jira", "atlassian.com"), ("confluence", "atlassian.com"), ("cloudflare", "cloudflare.com"),
    ("godaddy", "godaddy.com"), ("namecheap", "namecheap.com"), ("network solutions", "networksolutions.com"), ("digitalocean", "digitalocean.com"),
    ("wordpress", "wordpress.org"), ("cpanel", "cpanel.net"), ("shopify", "shopify.com"), ("squarespace", "squarespace.com"), ("wix", "wix.com"),
    ("cisco", "cisco.com"), ("meraki", "meraki.com"), ("webex", "webex.com"), ("fortinet", "fortinet.com"), ("fortigate", "fortinet.com"),
    ("sonicwall", "sonicwall.com"), ("watchguard", "watchguard.com"), ("sophos", "sophos.com"), ("palo alto", "paloaltonetworks.com"),
    ("ubiquiti", "ui.com"), ("unifi", "ui.com"), ("mikrotik", "mikrotik.com"), ("aruba", "arubanetworks.com"), ("netgear", "netgear.com"),
    ("tp link", "tp-link.com"), ("pfsense", "pfsense.org"), ("opnsense", "opnsense.org"), ("synology", "synology.com"), ("qnap", "qnap.com"),
    ("vmware", "vmware.com"), ("vcenter", "vmware.com"), ("esxi", "vmware.com"), ("proxmox", "proxmox.com"), ("veeam", "veeam.com"),
    ("datto", "datto.com"), ("acronis", "acronis.com"), ("connectwise", "connectwise.com"), ("ninjarmm", "ninjaone.com"), ("ninjaone", "ninjaone.com"),
    ("teamviewer", "teamviewer.com"), ("anydesk", "anydesk.com"), ("idrac", "dell.com"), ("dell", "dell.com"), ("lenovo", "lenovo.com"),
    ("quickbooks", "quickbooks.intuit.com"), ("adobe", "adobe.com"), ("autodesk", "autodesk.com"), ("dropbox", "dropbox.com"),
    ("salesforce", "salesforce.com"), ("hubspot", "hubspot.com"), ("mailchimp", "mailchimp.com"), ("paypal", "paypal.com"),
    ("facebook", "facebook.com"), ("instagram", "instagram.com"), ("linkedin", "linkedin.com"), ("netflix", "netflix.com"), ("spotify", "spotify.com"),
    ("uptime kuma", "uptimekuma.org"), ("uptimekuma", "uptimekuma.org"), ("grafana", "grafana.com"), ("nextcloud", "nextcloud.com"),
    ("bitwarden", "bitwarden.com"), ("postgresql", "postgresql.org"), ("mysql", "mysql.com"), ("ubuntu", "ubuntu.com"),
];

/// The site whose icon suits an item: its first public website, or a service its
/// name mentions. Addresses inside a private network are never looked up.
pub fn site<'a>(name: &str, uris: impl Iterator<Item = &'a str>) -> Option<String> {
    uris.filter_map(host).next().or_else(|| {
        let words: String = name.chars().map(|c| if c.is_alphanumeric() { c.to_ascii_lowercase() } else { ' ' }).collect();
        let words = format!(" {} ", words.split_whitespace().collect::<Vec<_>>().join(" "));
        KNOWN.iter().find(|(k, _)| words.match_indices(k).any(|(n, _)| {
            words.as_bytes()[n - 1] == b' ' && words.as_bytes()[n + k.len()] == b' '
        })).map(|(_, s)| (*s).into())
    })
}

fn host(uri: &str) -> Option<String> {
    let uri = uri.trim();
    let full = if uri.contains("://") { uri.to_owned() } else { format!("https://{uri}") };
    let url = reqwest::Url::parse(&full).ok().filter(|u| matches!(u.scheme(), "http" | "https"))?;
    let host = url.domain()?.trim_end_matches('.').to_ascii_lowercase();
    if !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') || host.ends_with(".arpa") {
        return None;
    }
    // `.example` can't be registered; the tests use it.
    let public = psl::suffix(host.as_bytes()).is_some_and(|s| s.is_known()) && psl::domain(host.as_bytes()).is_some();
    (public || (host.ends_with(".example"))).then_some(host)
}

pub struct Icons {
    http: reqwest::Client,
    base: String,
    dir: PathBuf,
    key: SymKey,
    names: [u8; 32],
    gate: Semaphore,
    /// The picture this server sends when it has no icon, if it does that.
    blank: OnceCell<Option<[u8; 32]>>,
}

impl Icons {
    pub fn new(base: String, dir: PathBuf, key: SymKey) -> Arc<Self> {
        let names = Sha256::new().chain_update(b"icon file names").chain_update(&*key.to_bytes()).finalize().into();
        // A client of its own: nothing here says who is asking.
        let http = reqwest::Client::builder().user_agent("Mozilla/5.0 (compatible; Cryptarch)")
            .connect_timeout(Duration::from_secs(8)).timeout(Duration::from_secs(20)).build().unwrap_or_default();
        Arc::new(Icons { http, base, dir, key, names, gate: Semaphore::new(6), blank: OnceCell::new() })
    }

    fn file(&self, site: &str) -> PathBuf {
        let mut m = Hmac::<Sha256>::new_from_slice(&self.names).expect("any length");
        m.update(site.as_bytes());
        self.dir.join(m.finalize().into_bytes()[..16].iter().map(|b| format!("{b:02x}")).collect::<String>())
    }

    /// A saved answer: the icon, or that there is none, while it is recent enough.
    fn saved(&self, site: &str) -> Option<Option<Vec<u8>>> {
        let text = std::fs::read_to_string(self.file(site)).ok()?;
        let plain = self.key.decrypt(&text).ok()?;
        let (when, png) = plain.split_at_checked(8)?;
        let age = unix_now().saturating_sub(u64::from_le_bytes(when.try_into().ok()?));
        let fresh = if png.is_empty() { 3 * DAY } else { 30 * DAY };
        (age < fresh).then(|| (!png.is_empty()).then(|| png.to_vec()))
    }

    fn save(&self, site: &str, png: Option<&[u8]>) {
        let mut plain = unix_now().to_le_bytes().to_vec();
        plain.extend(png.unwrap_or_default());
        let (file, _) = (self.file(site), std::fs::create_dir_all(&self.dir));
        let tmp = file.with_extension("tmp");
        if std::fs::write(&tmp, self.key.encrypt(&plain)).is_ok() {
            let _ = std::fs::rename(tmp, file);
        }
    }

    /// The icon as a PNG, `None` when the site has none, or an error when the
    /// server can't be asked right now.
    pub async fn load(self: Arc<Self>, site: String) -> Result<Option<Vec<u8>>, ()> {
        let (me, name) = (self.clone(), site.clone());
        if let Some(known) = tokio::task::spawn_blocking(move || me.saved(&name)).await.map_err(|_| ())? {
            return Ok(known);
        }
        let _turn = self.gate.acquire().await.map_err(|_| ())?;
        let mut found = self.fetch(&site).await?;
        // mail.example.com may have none while example.com does.
        if found.is_none() {
            if let Some(parent) = psl::domain(site.as_bytes()).and_then(|d| std::str::from_utf8(d.as_bytes()).ok()).filter(|d| *d != site) {
                found = self.fetch(parent).await?;
            }
        }
        let mut png = found.and_then(|b| tidy(&b));
        if png.is_none() && !site.ends_with(".example") {
            if let Ok(home) = reqwest::Url::parse(&format!("https://{site}/")) {
                png = self.from_site(home).await;
            }
        }
        let me = self.clone();
        tokio::task::spawn_blocking(move || {
            me.save(&site, png.as_deref());
            png
        }).await.map_err(|_| ())
    }

    async fn fetch(&self, site: &str) -> Result<Option<Vec<u8>>, ()> {
        let blank = *self.blank.get_or_try_init(|| async {
            Ok::<_, ()>(self.get("no-such-site.invalid").await?.map(|b| Sha256::digest(b).into()))
        }).await?;
        let found = self.get(site).await?;
        Ok(found.filter(|b| Some(<[u8; 32]>::from(Sha256::digest(b))) != blank))
    }

    /// Ask the website itself: the icons its home page names, then the usual place.
    /// Only the home page is opened, never the saved address with its details.
    async fn from_site(&self, home: reqwest::Url) -> Option<Vec<u8>> {
        let mut places = vec![];
        if let Ok(r) = self.http.get(home.clone()).header("accept", "text/html").timeout(Duration::from_secs(8)).send().await {
            let at = r.url().clone();
            if let Ok(Some(page)) = read(r).await {
                places = links(&String::from_utf8_lossy(&page), &at);
            }
            places.extend(at.join("/favicon.ico"));
        }
        places.extend(home.join("/favicon.ico"));
        places.dedup();
        for p in places.into_iter().take(4) {
            if let Ok(r) = self.http.get(p).timeout(Duration::from_secs(8)).send().await {
                if let Some(png) = read(r).await.ok().flatten().and_then(|b| tidy(&b)) {
                    return Some(png);
                }
            }
        }
        None
    }

    async fn get(&self, site: &str) -> Result<Option<Vec<u8>>, ()> {
        let r = self.http.get(format!("{}/{site}/icon.png", self.base)).send().await.map_err(|_| ())?;
        if r.status().is_server_error() || r.status().as_u16() == 429 {
            return Err(());
        }
        read(r).await
    }
}

/// A successful reply's contents, unless it is empty or too big.
async fn read(mut r: reqwest::Response) -> Result<Option<Vec<u8>>, ()> {
    if !r.status().is_success() {
        return Ok(None);
    }
    let mut all = vec![];
    while let Some(part) = r.chunk().await.map_err(|_| ())? {
        all.extend_from_slice(&part);
        if all.len() > LARGEST {
            return Ok(None);
        }
    }
    Ok((!all.is_empty()).then_some(all))
}

/// The icons a page names, the most suitable size first.
fn links(html: &str, at: &reqwest::Url) -> Vec<reqwest::Url> {
    static TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<link\s[^>]{1,2000}>").unwrap());
    static PART: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?is)\b(rel|href|sizes)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#).unwrap());
    let mut found: Vec<(u32, reqwest::Url)> = TAG.find_iter(html).take(200).filter_map(|t| {
        let part = |n: &str| PART.captures_iter(t.as_str()).find(|c| c[1].eq_ignore_ascii_case(n))
            .and_then(|c| (2..5).find_map(|i| c.get(i)).map(|m| m.as_str().trim().to_ascii_lowercase()));
        let rel = part("rel")?;
        let touch = rel.starts_with("apple-touch-icon");
        if !touch && !rel.split_whitespace().any(|r| r == "icon") {
            return None;
        }
        // Take the address from the page again: its capitals matter.
        let href = PART.captures_iter(t.as_str()).find(|c| c[1].eq_ignore_ascii_case("href"))
            .and_then(|c| (2..5).find_map(|i| c.get(i)).map(|m| m.as_str().trim().replace("&amp;", "&")))?;
        let url = at.join(&href).ok().filter(|u| matches!(u.scheme(), "http" | "https") && !u.path().ends_with(".svg"))?;
        let size = part("sizes").and_then(|s| s.split('x').next()?.parse().ok()).unwrap_or(if touch { 180 } else { 32 });
        Some((if size >= SIZE { size - SIZE } else { 1000 + SIZE - size }, url))
    }).collect();
    found.sort_by_key(|f| f.0);
    found.into_iter().map(|f| f.1).collect()
}

/// Turn whatever the site uses into one small square PNG that shows up on any
/// background: logos with see-through parts are put on a light or dark plate.
fn tidy(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut r = ImageReader::new(Cursor::new(bytes)).with_guessed_format().ok()?;
    let mut limits = image::Limits::default();
    (limits.max_image_width, limits.max_image_height, limits.max_alloc) = (Some(2048), Some(2048), Some(48 << 20));
    r.limits(limits);
    let img = r.decode().ok()?.into_rgba8();
    let (w, h) = img.dimensions();
    if w < 8 || h < 8 {
        return None;
    }
    let (mut seen, mut light) = (0u64, 0u64);
    for p in img.pixels().filter(|p| p[3] > 100) {
        seen += 1;
        light += (p[0] as u64 * 3 + p[1] as u64 * 6 + p[2] as u64) / 10;
    }
    if seen * 50 < (w * h) as u64 {
        return None;
    }
    let solid = w == h && [(w / 2, 0), (0, h / 2), (w - 1, h / 2), (w / 2, h - 1)].iter().all(|&(x, y)| img.get_pixel(x, y)[3] > 240)
        && seen * 100 >= (w * h) as u64 * 88;
    let plate = if light / seen > 215 && !solid { Rgba([0x20, 0x24, 0x2C, 255]) } else { Rgba([0xF6, 0xF7, 0xF9, 255]) };
    let room = if solid { SIZE } else { SIZE - 14 };
    let k = room as f32 / w.max(h) as f32;
    let (nw, nh) = (((w as f32 * k) as u32).clamp(1, room), ((h as f32 * k) as u32).clamp(1, room));
    let small = DynamicImage::ImageRgba8(img).resize_exact(nw, nh, if k < 1.0 { FilterType::Lanczos3 } else { FilterType::CatmullRom }).into_rgba8();
    // A solid picture with rounded corners continues its own colour into them.
    let back = if solid { let p = *small.get_pixel(nw / 2, 1); Rgba([p[0], p[1], p[2], 255]) } else { plate };
    let mut out = RgbaImage::from_pixel(SIZE, SIZE, back);
    overlay(&mut out, &small, ((SIZE - nw) / 2) as i64, ((SIZE - nh) / 2) as i64);
    let mut png = Cursor::new(vec![]);
    out.write_to(&mut png, image::ImageFormat::Png).ok()?;
    Some(png.into_inner())
}

/// The pixels of a tidied icon.
pub fn pixels(png: &[u8]) -> Option<Vec<u8>> {
    let img = image::load_from_memory_with_format(png, image::ImageFormat::Png).ok()?.into_rgba8();
    (img.dimensions() == (SIZE, SIZE)).then(|| img.into_raw())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_a_public_site() {
        let s = |n: &str, u: &[&str]| site(n, u.iter().copied());
        assert_eq!(s("x", &["https://10.0.0.1/", "http://nas", "http://files.corp.local", "https://Portal.GitHub.com/login"]).as_deref(), Some("portal.github.com"));
        assert_eq!(s("x", &["github.com"]).as_deref(), Some("github.com"));
        for private in ["192.168.1.1", "server", "http://dc01.ad.internal", "https://[::1]/", "androidapp://com.github", "", "com", "1.0.168.192.in-addr.arpa"] {
            assert_eq!(s("x", &[private]), None, "{private}");
        }
        assert_eq!(s("Harbour Cafe - Office 365 - admin", &[]).as_deref(), Some("office.com"));
        assert_eq!(s("core-sw1 Cisco Catalyst", &["http://10.1.1.1"]).as_deref(), Some("cisco.com"));
        assert_eq!(s("GitHub", &["https://git.acme.example"]).as_deref(), Some("git.acme.example"));
        assert_eq!(s("San Francisco office", &[]), None);
        assert_eq!(s("Laws and drawings", &[]), None);
    }

    #[test]
    fn tidies_any_picture() {
        let make = |w, h, f: &dyn Fn(u32, u32) -> [u8; 4], kind| {
            let mut b = Cursor::new(vec![]);
            RgbaImage::from_fn(w, h, |x, y| Rgba(f(x, y))).write_to(&mut b, kind).unwrap();
            b.into_inner()
        };
        let middle = |x: u32, y: u32| (6..26).contains(&x) && (6..26).contains(&y);
        let dark = make(32, 32, &|x, y| if middle(x, y) { [10, 10, 10, 255] } else { [0; 4] }, image::ImageFormat::Ico);
        let white = make(32, 32, &|x, y| if middle(x, y) { [255; 4] } else { [0; 4] }, image::ImageFormat::Png);
        let blue = make(180, 180, &|_, _| [0, 90, 255, 255], image::ImageFormat::Png);
        let corner = |b: &[u8]| pixels(&tidy(b).unwrap()).unwrap()[..4].to_vec();
        assert_eq!(corner(&dark), [0xF6, 0xF7, 0xF9, 255]);
        assert_eq!(corner(&white), [0x20, 0x24, 0x2C, 255]);
        assert_eq!(corner(&blue), [0, 90, 255, 255]);
        assert!(tidy(b"<svg/>").is_none() && tidy(&[]).is_none());
        assert!(tidy(&make(32, 32, &|_, _| [0; 4], image::ImageFormat::Png)).is_none());
    }

    #[tokio::test]
    async fn asks_the_site_itself() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let at = reqwest::Url::parse("https://acme.com/start/").unwrap();
        let html = r#"<LINK REL="shortcut icon" href=/small.ico sizes=16x16><link rel=stylesheet href=a.css><link href='img/Big.png?v=1&amp;x=2' rel='apple-touch-icon'><link rel="icon" href="logo.svg"><link rel="icon" href="data:image/png;base64,AA">"#;
        assert_eq!(links(html, &at).iter().map(|u| u.as_str()).collect::<Vec<_>>(), ["https://acme.com/start/img/Big.png?v=1&x=2", "https://acme.com/small.ico"]);

        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let home = reqwest::Url::parse(&format!("http://{}/", l.local_addr().unwrap())).unwrap();
        tokio::spawn(async move {
            let mut png = Cursor::new(vec![]);
            RgbaImage::from_pixel(64, 64, Rgba([200, 30, 30, 255])).write_to(&mut png, image::ImageFormat::Png).unwrap();
            while let Ok((mut s, _)) = l.accept().await {
                let mut b = [0; 2048];
                let n = s.read(&mut b).await.unwrap();
                let (status, body) = match String::from_utf8_lossy(&b[..n]).split(' ').nth(1).unwrap() {
                    "/" => (200, b"<html><link rel=icon href=/gone.png><link rel=icon sizes=64x64 href=/broken.png>".to_vec()),
                    "/broken.png" => (200, b"not a picture".to_vec()),
                    "/favicon.ico" => (200, png.get_ref().clone()),
                    _ => (404, vec![]),
                };
                let _ = s.write_all(format!("HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len()).as_bytes()).await;
                let _ = s.write_all(&body).await;
            }
        });
        let i = Icons::new("http://x".into(), std::env::temp_dir(), SymKey::generate());
        assert_eq!(pixels(&i.from_site(home).await.unwrap()).unwrap()[..4], [200, 30, 30, 255]);
    }

    #[test]
    fn saved_icons_say_nothing() {
        let dir = std::env::temp_dir().join(format!("cryptarch-icons-{}", uuid::Uuid::new_v4()));
        let i = Icons::new("http://x".into(), dir.clone(), SymKey::generate());
        i.save("github.com", Some(b"picture"));
        i.save("none.com", None);
        assert_eq!(i.saved("github.com"), Some(Some(b"picture".to_vec())));
        assert_eq!(i.saved("none.com"), Some(None));
        assert_eq!(i.saved("other.com"), None);
        for f in std::fs::read_dir(&dir).unwrap().flatten() {
            let text = std::fs::read_to_string(f.path()).unwrap();
            assert!(!f.file_name().to_string_lossy().contains("github") && !text.contains("picture"));
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
