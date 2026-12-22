//! Vault items. The list holds only decrypted names, usernames and addresses;
//! passwords and other secrets stay encrypted until an item is opened or copied.

use crate::{crypto::{self, CryptoError, SymKey}, passkey::Passkey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::HashMap, sync::Arc};
use zeroize::Zeroizing;

type Secret = Zeroizing<String>;

pub struct Keys {
    pub user: SymKey,
    pub orgs: HashMap<String, SymKey>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Login,
    Note,
    Card,
    Identity,
    Ssh,
    Other,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Login => "Login",
            Kind::Note => "Secure note",
            Kind::Card => "Card",
            Kind::Identity => "Identity",
            Kind::Ssh => "SSH key",
            Kind::Other => "Item",
        }
    }
}

#[derive(Clone)]
pub struct Item {
    pub id: String,
    pub kind: Kind,
    pub name: String,
    pub subtitle: String,
    /// Searchable text as (label, value): name, second line, then the rest.
    /// Hidden fields and notes are left out because they can hold secrets.
    pub search: Vec<(String, String)>,
    pub sort: String,
    /// Saved addresses with their match rule, for browser filling.
    pub sites: Vec<(String, Option<i64>)>,
    /// Whose icon to show, if any site fits.
    pub site: Option<String>,
    pub folder: Option<String>,
    pub org: Option<String>,
    /// The organization's shared folders this item is in.
    pub collections: Vec<String>,
    pub favorite: bool,
    pub trashed: bool,
    pub archived: bool,
    /// The item asks for the master password before showing secrets.
    pub reprompt: bool,
    pub can_edit: bool,
    pub can_view: bool,
    /// Decryption failed, so the item is shown but can't be opened.
    pub broken: Option<CryptoError>,
    pub revision: String,
    pub raw: Arc<Value>,
    key: Option<SymKey>,
}

/// One row in the detail pane.
#[derive(Clone)]
pub struct Field {
    pub label: String,
    pub value: Secret,
    pub hidden: bool,
}

#[derive(Clone, Default)]
pub struct Detail {
    pub username: Secret,
    pub password: Secret,
    pub totp: Secret,
    pub uris: Vec<String>,
    pub notes: Secret,
    /// Card, identity, SSH and custom fields.
    pub fields: Vec<Field>,
}

/// A custom text field while it is being edited.
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Custom {
    pub name: String,
    pub value: Secret,
    pub hidden: bool,
    /// Its place in the stored item; None for a new field.
    pub index: Option<usize>,
}

/// What the editor produces. `id: None` creates a new item.
#[derive(Clone, Default)]
pub struct Draft {
    pub id: Option<String>,
    pub note: bool,
    pub name: String,
    pub username: String,
    pub password: Secret,
    pub totp: Secret,
    pub uris: Vec<String>,
    pub notes: Secret,
    pub folder: Option<String>,
    pub favorite: bool,
    /// Custom text fields; None leaves the stored ones alone.
    pub custom: Option<Vec<Custom>>,
}

/// Servers differ in capitalisation (`Name` and `name`); accept both.
pub fn get<'a>(v: &'a Value, key: &str) -> &'a Value {
    static NULL: Value = Value::Null;
    if let Some(x) = v.get(key) {
        return x;
    }
    let mut c = key.chars();
    let pascal: String = c.next().map(|f| f.to_ascii_uppercase()).into_iter().chain(c).collect();
    v.get(&pascal).unwrap_or(&NULL)
}
pub fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    get(v, key).as_str().filter(|s| !s.is_empty())
}
pub fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    get(v, key).as_array().map_or(&[], |a| a.as_slice())
}

fn dec(key: &SymKey, v: &Value, field: &str) -> Secret {
    text(v, field)
        .and_then(|s| key.decrypt_str(s).ok())
        .unwrap_or_default()
}

/// Put a login's passkeys into a request for it.
pub fn set_passkeys(req: &mut Value, all: Value) {
    if let Some(login) = req.get_mut("login").filter(|l| l.is_object()) {
        map_remove(login, "fido2Credentials");
        login["fido2Credentials"] = all;
    }
}

impl Item {
    pub fn from_raw(raw: Value, keys: &Keys) -> Option<Item> {
        let id = text(&raw, "id")?.to_owned();
        let kind = match get(&raw, "type").as_i64() {
            Some(1) => Kind::Login,
            Some(2) => Kind::Note,
            Some(3) => Kind::Card,
            Some(4) => Kind::Identity,
            Some(5) => Kind::Ssh,
            _ => Kind::Other,
        };
        let org = text(&raw, "organizationId").map(String::from);
        let base = match &org {
            Some(o) => keys.orgs.get(o).ok_or(CryptoError::Unsupported),
            None => Ok(&keys.user),
        };
        let opened = base.and_then(|k| {
            let k = match text(&raw, "key") {
                Some(wrapped) => k.unwrap_key(wrapped)?,
                None => k.clone(),
            };
            let name = k.decrypt_str(text(&raw, "name").ok_or(CryptoError::Unsupported)?)?;
            Ok((k, name.to_string()))
        });
        let (key, name, broken) = match opened {
            Ok((k, n)) => (Some(k), n, None),
            Err(e) => (None, "Can't decrypt this item".into(), Some(e)),
        };

        let (mut subtitle, mut more) = (String::new(), Vec::<(String, String)>::new());
        let mut sites = vec![];
        if let Some(k) = &key {
            match kind {
                Kind::Login => {
                    let login = get(&raw, "login");
                    subtitle = dec(k, login, "username").to_string();
                    for u in list(login, "uris") {
                        let uri = dec(k, u, "uri").to_string();
                        sites.push((uri.clone(), get(u, "match").as_i64()));
                        more.push(("Website".into(), uri));
                    }
                }
                Kind::Card => {
                    let card = get(&raw, "card");
                    let number = dec(k, card, "number");
                    more.push(("Cardholder".into(), dec(k, card, "cardholderName").to_string()));
                    let digits: Vec<char> = number.chars().filter(|c| c.is_ascii_digit()).collect();
                    subtitle = dec(k, card, "brand").to_string();
                    if digits.len() > 4 {
                        subtitle.push_str(" ••");
                        subtitle.extend(&digits[digits.len() - 4..]);
                    }
                }
                Kind::Identity => {
                    let i = get(&raw, "identity");
                    subtitle = format!("{} {}", *dec(k, i, "firstName"), *dec(k, i, "lastName")).trim().into();
                    for (f, l) in [("email", "Email"), ("username", "Username"), ("company", "Company"), ("phone", "Phone"), ("address1", "Address"), ("city", "City")] {
                        more.push((l.into(), dec(k, i, f).to_string()));
                    }
                }
                _ => {}
            }
            for f in list(&raw, "fields").iter().filter(|f| get(f, "type").as_i64() == Some(0)) {
                more.push((dec(k, f, "name").to_string(), dec(k, f, "value").to_string()));
            }
        }
        if subtitle.is_empty() {
            subtitle = kind.label().into();
        }
        more.retain(|(_, v)| !v.is_empty());
        let mut search = vec![("Name".into(), name.clone()), (kind.label().into(), subtitle.clone())];
        search.append(&mut more);
        // New servers nest rights under `permissions`; older ones use flat flags.
        let can_view = get(&raw, "viewPassword").as_bool().unwrap_or(true);
        let site = (kind == Kind::Login && broken.is_none()).then(|| crate::icons::site(&name, sites.iter().map(|s| s.0.as_str()))).flatten();
        Some(Item {
            site,
            sort: name.to_lowercase(),
            folder: text(&raw, "folderId").map(String::from),
            collections: collection_ids(&raw).unwrap_or_default(),
            favorite: get(&raw, "favorite").as_bool().unwrap_or(false),
            trashed: text(&raw, "deletedDate").is_some(),
            archived: text(&raw, "archivedDate").is_some(),
            reprompt: get(&raw, "reprompt").as_i64().unwrap_or(0) != 0,
            can_edit: get(&raw, "edit").as_bool().unwrap_or(true) && can_view && key.is_some(),
            can_view,
            revision: text(&raw, "revisionDate").unwrap_or("").into(),
            raw: Arc::new(raw),
            id, kind, name, subtitle, search, sites, org, broken, key,
        })
    }

    /// Decrypt everything needed to show the item. Takes microseconds.
    pub fn open(&self) -> Detail {
        let Some(k) = &self.key else { return Detail::default() };
        let raw = &*self.raw;
        let mut d = Detail { notes: dec(k, raw, "notes"), ..Default::default() };
        let mut add = |src: &Value, name: &str, label: &str, hidden: bool| {
            let value = dec(k, src, name);
            if !value.is_empty() {
                d.fields.push(Field { label: label.into(), value, hidden });
            }
        };
        match self.kind {
            Kind::Login => {}
            Kind::Card => {
                let c = get(raw, "card");
                add(c, "cardholderName", "Cardholder", false);
                add(c, "number", "Number", true);
                add(c, "expMonth", "Expiry month", false);
                add(c, "expYear", "Expiry year", false);
                add(c, "code", "Security code", true);
            }
            Kind::Identity => {
                let i = get(raw, "identity");
                for (f, l, h) in [
                    ("title", "Title", false), ("firstName", "First name", false),
                    ("middleName", "Middle name", false), ("lastName", "Last name", false),
                    ("username", "Username", false), ("company", "Company", false),
                    ("email", "Email", false), ("phone", "Phone", false),
                    ("address1", "Address", false), ("address2", "Address 2", false),
                    ("address3", "Address 3", false), ("city", "City", false),
                    ("state", "State or province", false), ("postalCode", "Postal code", false),
                    ("country", "Country", false), ("ssn", "Social security number", true),
                    ("passportNumber", "Passport number", true), ("licenseNumber", "Licence number", true),
                ] {
                    add(i, f, l, h);
                }
            }
            Kind::Ssh => {
                let s = get(raw, "sshKey");
                add(s, "publicKey", "Public key", false);
                add(s, "keyFingerprint", "Fingerprint", false);
                add(s, "privateKey", "Private key", true);
            }
            _ => {}
        }
        for f in list(raw, "fields") {
            let ty = get(f, "type").as_i64().unwrap_or(0);
            if ty != 3 {
                d.fields.push(Field {
                    label: dec(k, f, "name").to_string(),
                    value: dec(k, f, "value"),
                    hidden: ty == 1,
                });
            }
        }
        if self.kind == Kind::Login {
            let l = get(raw, "login");
            d.username = dec(k, l, "username");
            d.password = dec(k, l, "password");
            d.totp = dec(k, l, "totp");
            d.uris = list(l, "uris").iter().map(|u| dec(k, u, "uri").to_string()).collect();
        }
        if !self.can_view {
            d.password = Default::default();
            d.totp = Default::default();
            d.fields.retain(|f| !f.hidden);
        }
        d
    }

    /// What someone else needs to sign in, as plain text for a shared link.
    pub fn login_text(&self, password_only: bool) -> Secret {
        let d = self.open();
        if password_only {
            return d.password;
        }
        let mut out = Zeroizing::new(String::with_capacity(512));
        let rows = [("Username", d.username.as_str()), ("Password", d.password.as_str())];
        for (label, v) in rows.into_iter().chain(d.uris.iter().map(|u| ("Website", u.as_str()))).filter(|r| !r.1.is_empty()) {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(label);
            out.push_str(": ");
            out.push_str(v);
        }
        out
    }

    pub fn draft(&self) -> Draft {
        let d = self.open();
        Draft {
            id: Some(self.id.clone()),
            note: self.kind != Kind::Login,
            name: self.name.clone(),
            username: d.username.to_string(),
            password: d.password,
            totp: d.totp,
            uris: d.uris,
            notes: d.notes,
            folder: self.folder.clone(),
            favorite: self.favorite,
            custom: Some(self.custom()),
        }
    }

    /// The text and hidden custom fields. Checkboxes and linked fields aren't edited here.
    pub fn custom(&self) -> Vec<Custom> {
        let Some(k) = self.key.as_ref().filter(|_| self.can_view) else { return vec![] };
        list(&self.raw, "fields").iter().enumerate().filter_map(|(n, f)| {
            let ty = get(f, "type").as_i64().unwrap_or(0);
            (ty == 0 || ty == 1).then(|| Custom { name: dec(k, f, "name").to_string(), value: dec(k, f, "value"), hidden: ty == 1, index: Some(n) })
        }).collect()
    }

    pub fn key(&self) -> Option<&SymKey> {
        self.key.as_ref()
    }

    pub fn has_passkeys(&self) -> bool {
        !list(get(&self.raw, "login"), "fido2Credentials").is_empty()
    }

    pub fn passkeys(&self) -> Vec<Passkey> {
        let Some(k) = self.key.as_ref().filter(|_| self.can_view && self.has_passkeys()) else { return vec![] };
        list(get(&self.raw, "login"), "fido2Credentials").iter()
            .filter_map(|c| Passkey::read(|f| dec(k, c, f), text(c, "creationDate").unwrap_or(""))).collect()
    }

    /// Whether every passkey here is for this account, so a new one replaces them.
    pub fn passkeys_only_for(&self, rp: &str, user: &[u8]) -> bool {
        let all = self.passkeys();
        all.len() == list(get(&self.raw, "login"), "fido2Credentials").len() && all.iter().all(|p| p.rp == rp && p.user == user)
    }

    /// The stored passkeys, with a new use count for one of them.
    pub fn with_counter(&self, id: &[u8], counter: u32) -> Option<Value> {
        let k = self.key.as_ref()?;
        let mut all = list(get(&self.raw, "login"), "fido2Credentials").to_vec();
        let c = all.iter_mut().find(|c| Passkey::read(|f| dec(k, c, f), "").is_some_and(|p| p.id == id))?;
        map_remove(c, "counter");
        c["counter"] = json!(k.encrypt(counter.to_string().as_bytes()));
        Some(Value::Array(all))
    }

    /// Earlier passwords, newest first, with when each was replaced. The server
    /// keeps the last five.
    pub fn history(&self) -> Vec<(Secret, String)> {
        let Some(k) = self.key.as_ref().filter(|_| self.can_view) else { return vec![] };
        let mut all: Vec<_> = list(&self.raw, "passwordHistory").iter()
            .map(|h| (dec(k, h, "password"), text(h, "lastUsedDate").unwrap_or("").to_owned()))
            .filter(|h| !h.0.is_empty()).collect();
        all.sort_by(|a, b| b.1.cmp(&a.1));
        all
    }

    /// When the item was created and last changed, and when its password was.
    pub fn dates(&self) -> [Option<&str>; 3] {
        [text(&self.raw, "creationDate"), text(&self.raw, "revisionDate"), text(get(&self.raw, "login"), "passwordRevisionDate")]
    }

    /// Values for a page's extra login boxes, such as an account ID. Each box is
    /// described by its label, name, id and placeholder.
    pub fn values_for(&self, boxes: &[Vec<String>]) -> Vec<Option<Secret>> {
        let custom = self.custom();
        boxes.iter().map(|b| best_field(&custom, b).map(|n| custom[n].value.clone()).filter(|v| !v.is_empty())).collect()
    }
}

/// The custom field that belongs in a box: the same name first, then one name
/// inside the other, so "Account ID" fits a box labelled "Account ID / Alias".
pub fn best_field(custom: &[Custom], described: &[String]) -> Option<usize> {
    let plain = |s: &str| s.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect::<String>();
    let boxes: Vec<String> = described.iter().map(|d| plain(d)).filter(|d| !d.is_empty()).collect();
    let names: Vec<String> = custom.iter().map(|c| plain(&c.name)).collect();
    let inside = |a: &str, b: &str| a.chars().count() >= 5 && b.contains(a);
    names.iter().position(|n| !n.is_empty() && boxes.contains(n))
        .or_else(|| names.iter().position(|n| boxes.iter().any(|b| inside(n, b) || inside(b, n))))
}

/// Bitwarden is renaming collections to shared folders; accept either.
pub fn collection_ids(raw: &Value) -> Option<Vec<String>> {
    ["collectionIds", "sharedFolderIds"].iter().find_map(|k| get(raw, k).as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
}

/// A folder in the sidebar: the user's own, or one shared by an organization.
#[derive(Clone, Debug, PartialEq)]
pub struct Folder {
    pub id: String,
    /// Full name; `/` separates levels.
    pub name: String,
    /// (id, name) of the organization that owns it.
    pub org: Option<(String, String)>,
    /// Levels below an existing parent, and the part of the name to show.
    pub depth: usize,
    pub label: String,
}

/// Sort folders and nest `A/B` under `A` where `A` exists, as Bitwarden does.
pub fn arrange(mut all: Vec<Folder>) -> Vec<Folder> {
    let key = |f: &Folder| (f.org.as_ref().map(|o| (o.1.to_lowercase(), o.0.clone())),
        f.name.split('/').map(|p| p.trim().to_lowercase()).collect::<Vec<_>>());
    all.sort_by_key(key);
    let mut open: Vec<(Option<String>, String)> = vec![];
    for f in &mut all {
        let org = f.org.as_ref().map(|o| o.0.clone());
        while open.last().is_some_and(|(o, p)| *o != org || !f.name.starts_with(&format!("{p}/"))) {
            open.pop();
        }
        f.depth = open.len();
        f.label = open.last().map_or(f.name.as_str(), |(_, p)| &f.name[p.len() + 1..]).trim().to_owned();
        open.push((org, f.name.clone()));
    }
    all
}

pub fn now_iso() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// Build the request body for a new or edited item.
///
/// An edit starts from the server's own copy and touches only fields that
/// changed, so passkeys, custom fields, match rules and anything else this
/// client doesn't display survive the round trip.
pub fn to_request(draft: &Draft, original: Option<&Item>, keys: &Keys, user_id: &str) -> Option<Value> {
    let key = match original {
        Some(o) => o.key.as_ref()?,
        None => &keys.user,
    };
    let enc = |s: &str| if s.is_empty() { Value::Null } else { Value::String(key.encrypt(s.as_bytes())) };
    let mut req = json!({
        "encryptedFor": user_id,
        "folderId": draft.folder,
        "favorite": draft.favorite,
        "name": key.encrypt(draft.name.as_bytes()),
        "notes": enc(&draft.notes),
    });
    let blank = json!({});
    let raw = original.map_or(&blank, |o| &*o.raw);
    if original.is_some() {
        for f in ["type", "organizationId", "reprompt", "key", "fields", "passwordHistory", "card",
            "identity", "secureNote", "sshKey", "bankAccount", "driversLicense", "passport", "archivedDate"] {
            let v = get(raw, f);
            if !v.is_null() {
                req[f] = v.clone();
            }
        }
        req["lastKnownRevisionDate"] = get(raw, "revisionDate").clone();
    } else {
        req["type"] = json!(if draft.note { 2 } else { 1 });
        req["reprompt"] = json!(0);
        if draft.note {
            req["secureNote"] = json!({ "type": 0 });
        }
    }
    if let Some(custom) = &draft.custom {
        let old = list(raw, "fields");
        let make = |c: &Custom| json!({ "type": c.hidden as u8, "name": key.encrypt(c.name.trim().as_bytes()), "value": enc(&c.value), "linkedId": null });
        let mut fields: Vec<Value> = old.iter().enumerate().filter_map(|(n, f)| {
            let ty = get(f, "type").as_i64().unwrap_or(0);
            if ty != 0 && ty != 1 {
                return Some(f.clone());
            }
            let c = custom.iter().find(|c| c.index == Some(n))?;
            let same = (ty == 1) == c.hidden && *dec(key, f, "name") == *c.name && *dec(key, f, "value") == *c.value;
            Some(if same { f.clone() } else { make(c) })
        }).collect();
        fields.extend(custom.iter().filter(|c| c.index.is_none_or(|n| n >= old.len()) && !c.name.trim().is_empty()).map(make));
        if !fields.is_empty() || !old.is_empty() {
            req["fields"] = Value::Array(fields);
        }
    }
    let is_login = original.map_or(!draft.note, |o| o.kind == Kind::Login);
    if is_login {
        let old = get(raw, "login");
        let mut login = if old.is_object() { old.clone() } else { json!({}) };
        let map = login.as_object_mut()?;
        let mut set = |name: &str, v: Value| {
            map.retain(|k, _| !k.eq_ignore_ascii_case(name));
            map.insert(name.into(), v);
        };
        set("username", enc(&draft.username));
        set("totp", enc(&draft.totp));
        let before = dec(key, old, "password");
        if *before != *draft.password {
            set("password", enc(&draft.password));
            if original.is_some() {
                set("passwordRevisionDate", json!(now_iso()));
                if !before.is_empty() {
                    let mut hist = vec![json!({ "password": key.encrypt(before.as_bytes()), "lastUsedDate": now_iso() })];
                    hist.extend(list(raw, "passwordHistory").iter().take(4).cloned());
                    req["passwordHistory"] = Value::Array(hist);
                }
            }
        }
        // Reuse the stored entry for unchanged addresses; it carries the match rule.
        let old_uris: Vec<(Secret, &Value)> =
            list(old, "uris").iter().map(|u| (dec(key, u, "uri"), u)).collect();
        let uris: Vec<Value> = draft.uris.iter().map(|u| u.trim()).filter(|u| !u.is_empty())
            .map(|u| match old_uris.iter().find(|(p, _)| p.as_str() == u) {
                Some((_, v)) => (*v).clone(),
                None => json!({ "uri": enc(u), "uriChecksum": enc(&crypto::uri_checksum(u)), "match": null }),
            })
            .collect();
        map_remove(&mut login, "uri");
        map_remove(&mut login, "uris");
        login["uris"] = Value::Array(uris);
        req["login"] = login;
    }
    Some(req)
}

fn map_remove(v: &mut Value, name: &str) {
    if let Some(m) = v.as_object_mut() {
        m.retain(|k, _| !k.eq_ignore_ascii_case(name));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edit_keeps_what_it_does_not_show() {
        let keys = Keys { user: SymKey::generate(), orgs: Default::default() };
        let item_key = SymKey::generate();
        let e = |s: &str| item_key.encrypt(s.as_bytes());
        let raw = json!({
            "id": "a", "type": 1, "name": e("Mail"), "key": keys.user.encrypt(&item_key.to_bytes()),
            "revisionDate": "2026-01-01T00:00:00Z", "reprompt": 1,
            "fields": [{"type": 1, "name": e("pin"), "value": e("1234")}],
            "login": { "username": e("me"), "password": e("old"), "uri": e("https://a.example"),
                "uris": [{"uri": e("https://a.example"), "match": 3}],
                "fido2Credentials": [{"credentialId": "x"}] }
        });
        let item = Item::from_raw(raw.clone(), &keys).unwrap();
        assert_eq!((item.name.as_str(), item.subtitle.as_str()), ("Mail", "me"));
        let mut d = item.draft();
        d.password = Zeroizing::new("new".into());
        d.uris.push("https://b.example".into());
        let req = to_request(&d, Some(&item), &keys, "u").unwrap();
        assert_eq!(req["key"], raw["key"]);
        assert_eq!(req["fields"], raw["fields"]);
        assert_eq!(req["reprompt"], 1);
        assert_eq!(req["login"]["fido2Credentials"], raw["login"]["fido2Credentials"]);
        assert_eq!(req["login"]["uris"][0], raw["login"]["uris"][0]);
        assert_eq!(*dec(&item_key, &req["login"], "password"), "new");
        assert_eq!(*dec(&item_key, &req["passwordHistory"][0], "password"), "old");
        // Restoring an earlier password keeps the one it replaces.
        let mut saved = req.clone();
        saved["id"] = json!("a");
        let now = Item::from_raw(saved, &keys).unwrap();
        assert_eq!(now.history()[0].0.as_str(), "old");
        let back = Draft { password: now.history()[0].0.clone(), ..now.draft() };
        let req2 = to_request(&back, Some(&now), &keys, "u").unwrap();
        let mut saved = req2.clone();
        saved["id"] = json!("a");
        let after = Item::from_raw(saved, &keys).unwrap();
        assert_eq!(after.open().password.as_str(), "old");
        let kept: Vec<String> = after.history().iter().map(|h| h.0.to_string()).collect();
        assert!(kept.len() == 2 && kept.contains(&"new".to_string()));
        assert_eq!(*dec(&item_key, &req["login"]["uris"][1], "uriChecksum"), crypto::uri_checksum("https://b.example"));
    }

    #[test]
    fn custom_fields_find_their_box_and_survive_edits() {
        let keys = Keys { user: SymKey::generate(), orgs: Default::default() };
        let e = |s: &str| keys.user.encrypt(s.as_bytes());
        let raw = json!({"id": "a", "type": 1, "name": e("Cloud"), "login": {"username": e("sam")}, "fields": [
            {"type": 0, "name": e("Account ID"), "value": e("1234")}, {"type": 2, "name": e("Flag"), "value": e("true")}, {"type": 1, "name": e("Recovery PIN"), "value": e("99")}]});
        let item = Item::from_raw(raw.clone(), &keys).unwrap();
        let b = |d: &[&str]| vec![d.iter().map(|s| s.to_string()).collect::<Vec<_>>()];
        let one = |d: &[&str]| item.values_for(&b(d))[0].as_ref().map(|v| v.to_string());
        assert_eq!(one(&["ACCOUNT ID / ALIAS", "iam-acct"]).as_deref(), Some("1234"));
        assert_eq!(one(&["", "account_id"]).as_deref(), Some("1234"));
        assert_eq!(one(&["account"]).as_deref(), Some("1234"));
        assert_eq!((one(&["Company"]), one(&["id"]), one(&["Search"])), (None, None, None));

        let mut d = item.draft();
        let c = d.custom.as_mut().unwrap();
        c[0].value = Zeroizing::new("5678".into());
        c.push(Custom { name: "Region".into(), value: Zeroizing::new("ca-west".into()), ..Default::default() });
        let req = to_request(&d, Some(&item), &keys, "u").unwrap();
        assert_eq!(*dec(&keys.user, &req["fields"][0], "value"), "5678");
        assert_eq!((&req["fields"][1], &req["fields"][2]), (&raw["fields"][1], &raw["fields"][2]));
        assert_eq!(*dec(&keys.user, &req["fields"][3], "name"), "Region");
        d.custom = Some(vec![]);
        assert_eq!(to_request(&d, Some(&item), &keys, "u").unwrap()["fields"], json!([raw["fields"][1]]));
        d.custom = None;
        assert_eq!(to_request(&d, Some(&item), &keys, "u").unwrap()["fields"], raw["fields"]);
    }

    #[test]
    fn folders_nest_under_existing_parents() {
        let f = |name: &str, org: Option<&str>| Folder { id: name.into(), name: name.into(), org: org.map(|o| (o.into(), o.into())), depth: 0, label: String::new() };
        let got = arrange(vec![f("Work/Servers/DB", None), f("Work", None), f("Home/Bills", None), f("work extras", None), f("Work/Servers", None), f("Work/X", Some("Acme"))]);
        let shape: Vec<_> = got.iter().map(|f| (f.depth, f.label.as_str())).collect();
        assert_eq!(shape, [(0, "Home/Bills"), (0, "Work"), (1, "Servers"), (2, "DB"), (0, "work extras"), (0, "Work/X")]);
    }

    #[test]
    fn unreadable_item_is_listed_not_dropped() {
        let keys = Keys { user: SymKey::generate(), orgs: Default::default() };
        let other = SymKey::generate();
        let i = Item::from_raw(json!({"id":"a","type":1,"name":other.encrypt(b"x")}), &keys).unwrap();
        assert_eq!(i.broken, Some(CryptoError::BadMac));
        assert!(!i.can_edit);
    }
}
