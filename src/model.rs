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

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Kind {
    #[default]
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

impl Kind {
    /// The fields of its own that this kind has, in the order of the form.
    pub fn form(self) -> &'static [Entry] {
        match self {
            Kind::Card => CARD,
            Kind::Identity => IDENTITY,
            _ => &[],
        }
    }
}

/// A field of a card or an identity.
pub struct Entry {
    /// Its name in the stored item.
    pub key: &'static str,
    pub label: &'static str,
    pub hidden: bool,
    /// Short enough to share a line with the next one.
    pub half: bool,
}
const fn entry(key: &'static str, label: &'static str, hidden: bool, half: bool) -> Entry {
    Entry { key, label, hidden, half }
}
const CARD: &[Entry] = &[
    entry("cardholderName", "Cardholder", false, false), entry("number", "Number", true, false),
    entry("expMonth", "Expiry month", false, true), entry("expYear", "Expiry year", false, true),
    entry("code", "Security code", true, false),
];
const IDENTITY: &[Entry] = &[
    entry("title", "Title", false, true), entry("firstName", "First name", false, true),
    entry("middleName", "Middle name", false, true), entry("lastName", "Last name", false, true),
    entry("username", "Username", false, true), entry("company", "Company", false, true),
    entry("email", "Email", false, false), entry("phone", "Phone", false, false),
    entry("address1", "Address", false, false), entry("address2", "Address 2", false, false),
    entry("address3", "Address 3", false, false), entry("city", "City", false, true),
    entry("state", "State or province", false, true), entry("postalCode", "Postal code", false, true),
    entry("country", "Country", false, true), entry("ssn", "Social security number", true, false),
    entry("passportNumber", "Passport number", true, false), entry("licenseNumber", "Licence number", true, false),
];

/// The card's brand as Bitwarden names it, from how its number starts.
fn brand(number: &str) -> Option<&'static str> {
    let digits: String = number.chars().filter(char::is_ascii_digit).collect();
    let start = |n: usize| digits.get(..n).and_then(|d| d.parse::<u32>().ok()).unwrap_or(0);
    Some(match (start(2), start(4)) {
        (40..=49, _) => "Visa",
        (51..=55, _) | (_, 2221..=2720) => "Mastercard",
        (34 | 37, _) => "Amex",
        (65, _) | (_, 6011 | 6440..=6499) => "Discover",
        (30 | 36 | 38, _) => "Diners Club",
        (35, _) => "JCB",
        (62, _) => "UnionPay",
        (50 | 56..=58, _) => "Maestro",
        _ => return None,
    })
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
    /// Only used for a new item; an existing one keeps its kind.
    pub kind: Kind,
    pub name: String,
    pub username: String,
    pub password: Secret,
    pub totp: Secret,
    pub uris: Vec<String>,
    pub notes: Secret,
    pub folder: Option<String>,
    /// (organization, shared folder) to put the item in, instead of the user's own vault.
    /// For one that is in an organization already, another folder there.
    pub shared: Option<(String, String)>,
    pub favorite: bool,
    /// The fields of a card, identity or new SSH key, by their stored name.
    pub special: Vec<(String, Secret)>,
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

/// A file on an item.
#[derive(Clone)]
pub struct Attachment {
    pub id: String,
    pub name: String,
    pub size: u64,
    /// None for old files, which use the item's own key.
    pub key: Option<SymKey>,
}

/// Set a field, whichever way the server capitalises it.
pub fn put(v: &mut Value, name: &str, to: Value) {
    map_remove(v, name);
    v[name] = to;
}

/// Decrypt everything in a stored object, with names as Bitwarden exports them.
fn clear(k: &SymKey, v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(m.iter().filter(|(n, _)| !n.eq_ignore_ascii_case("uriChecksum")).map(|(n, v)| {
            let mut c = n.chars();
            (c.next().map(|f| f.to_ascii_lowercase()).into_iter().chain(c).collect(), clear(k, v))
        }).collect()),
        Value::Array(a) => a.iter().map(|x| clear(k, x)).collect(),
        // Dates and such aren't encrypted; what can't be decrypted is left out.
        Value::String(s) if s.starts_with("7.") || (s.as_bytes().get(1) == Some(&b'.') && s.contains('|')) => k.decrypt_str(s).map_or(Value::Null, |p| Value::String(p.to_string())),
        other => other.clone(),
    }
}

impl Item {
    /// The whole item in the clear, for a backup. None if it can't be decrypted.
    pub fn export(&self) -> Option<Value> {
        let k = self.key.as_ref().filter(|_| self.broken.is_none())?;
        let raw = &*self.raw;
        let mut out = json!({
            "id": self.id, "organizationId": null, "collectionIds": null, "folderId": self.folder, "type": get(raw, "type"),
            "name": self.name, "notes": clear(k, get(raw, "notes")), "favorite": self.favorite, "reprompt": self.reprompt as u8,
            "fields": clear(k, get(raw, "fields")), "passwordHistory": clear(k, get(raw, "passwordHistory")),
            "creationDate": get(raw, "creationDate"), "revisionDate": get(raw, "revisionDate"), "archivedDate": get(raw, "archivedDate"), "deletedDate": null,
        });
        for part in ["login", "card", "identity", "secureNote", "sshKey", "bankAccount", "driversLicense", "passport"] {
            let v = get(raw, part);
            if v.is_object() {
                out[part] = clear(k, v);
            }
        }
        // An old copy of the first address; all of them are in `uris`.
        if let Some(l) = out.get_mut("login") {
            map_remove(l, "uri");
        }
        Some(out)
    }

    pub fn attachments(&self) -> Vec<Attachment> {
        let Some(k) = self.key.as_ref() else { return vec![] };
        list(&self.raw, "attachments").iter().filter_map(|a| {
            let size = get(a, "size");
            Some(Attachment {
                id: text(a, "id")?.into(),
                name: dec(k, a, "fileName").to_string(),
                size: size.as_u64().or_else(|| size.as_str()?.parse().ok()).unwrap_or(0),
                key: text(a, "key").and_then(|s| k.unwrap_key(s).ok()),
            })
        }).collect()
    }

    pub fn from_raw(mut raw: Value, keys: &Keys) -> Option<Item> {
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
            if !get(&raw, "data").is_null() {
                // Bitwarden also returns the serialized legacy fields in data.
                // Drop that duplicate so saves don't mistake it for a sealed item.
                let duplicate = text(&raw, "name").is_some_and(|name| {
                    text(&raw, "data").and_then(|s| serde_json::from_str::<Value>(s).ok())
                        .is_some_and(|data| {
                            text(&data, "name") == Some(name)
                                && !["format_version", "wrapped_cek", "envelope"]
                                    .iter().any(|field| data.get(field).is_some())
                        })
                });
                if duplicate {
                    map_remove(&mut raw, "data");
                } else {
                    crate::blob::open(&mut raw, &k)?;
                }
            }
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
                for e in CARD {
                    add(c, e.key, e.label, e.hidden);
                }
            }
            Kind::Identity => {
                let i = get(raw, "identity");
                for e in IDENTITY {
                    add(i, e.key, e.label, e.hidden);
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
            kind: self.kind,
            shared: None,
            special: self.special(),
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

    /// The card's or identity's own fields, for editing. Empty ones are included.
    pub fn special(&self) -> Vec<(String, Secret)> {
        let Some(k) = &self.key else { return vec![] };
        let from = get(&self.raw, if self.kind == Kind::Card { "card" } else { "identity" });
        self.kind.form().iter().map(|e| (e.key.to_owned(), dec(k, from, e.key))).collect()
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
    /// Whether the user may put items in it.
    pub writable: bool,
    /// Whether the user may rename it, and delete it.
    pub manage: bool,
    pub removable: bool,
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
        None => match &draft.shared {
            Some((org, _)) => keys.orgs.get(org)?,
            None => &keys.user,
        },
    };
    // New personal items keep their own key across user-key rotations.
    let wrapping = key;
    let fresh = (original.is_none() && wrapping.is_modern()).then(SymKey::generate);
    let key = fresh.as_ref().unwrap_or(wrapping);
    let kind = original.map_or(draft.kind, |o| o.kind);
    let enc = |s: &str| if s.is_empty() { Value::Null } else { Value::String(key.encrypt(s.as_bytes())) };
    let mut req = json!({
        "encryptedFor": user_id,
        "folderId": draft.folder,
        "favorite": draft.favorite,
        "name": key.encrypt(draft.name.as_bytes()),
        "notes": enc(&draft.notes),
    });
    if let Some(item_key) = fresh.as_ref() {
        req["key"] = json!(wrapping.wrap_key(item_key));
    }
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
        req["type"] = json!(match kind { Kind::Login => 1, Kind::Note => 2, Kind::Card => 3, Kind::Identity => 4, Kind::Ssh => 5, Kind::Other => return None });
        req["reprompt"] = json!(0);
        if kind == Kind::Note {
            req["secureNote"] = json!({ "type": 0 });
        }
        if let Some((org, _)) = &draft.shared {
            req["organizationId"] = json!(org);
        }
    }
    let own = match kind { Kind::Card => "card", Kind::Identity => "identity", Kind::Ssh if original.is_none() => "sshKey", _ => "" };
    if !own.is_empty() && !draft.special.is_empty() {
        let mut to = Some(get(raw, own)).filter(|o| o.is_object()).cloned().unwrap_or_else(|| json!({}));
        for (name, value) in &draft.special {
            let value = value.trim();
            // Bitwarden stores months as 1 to 12 and years in full.
            let value = match name.as_str() {
                "expMonth" => value.trim_start_matches('0').to_owned(),
                "expYear" if value.len() == 2 => format!("20{value}"),
                _ => value.to_owned(),
            };
            let value = Zeroizing::new(value);
            if original.is_some() && *dec(key, get(raw, own), name) == *value {
                continue;
            }
            if let Some(b) = brand(&value).filter(|_| name == "number") {
                map_remove(&mut to, "brand");
                to["brand"] = enc(b);
            }
            map_remove(&mut to, name);
            to[name.as_str()] = enc(&value);
        }
        req[own] = to;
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
    if kind == Kind::Login {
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

/// Turn the request that edits a user's own item into one that gives it to an organization.
/// Everything in it has to be readable with the organization's key afterwards.
pub fn give(mut req: Value, item: &Item, org_id: &str, org: &SymKey) -> Result<Value, String> {
    let key = item.key.as_ref().filter(|_| item.org.is_none()).ok_or("Not saved. This item can't be moved.")?;
    let files = list(&item.raw, "attachments");
    if files.iter().any(|a| text(a, "key").is_none()) {
        return Err("Not moved. A file on this item is stored in an old way that can't be moved. Save it, delete it here, then add it again after moving.".into());
    }
    if text(&item.raw, "key").is_some() {
        // The item has a key of its own, which everything in it uses. Only that is passed on.
        req["key"] = json!(org.wrap_key(key));
    } else {
        rekey(&mut req, key, org).ok_or("Not moved. Part of this item can't be read, and would be lost.")?;
        if !files.is_empty() {
            let mut all = json!({});
            for a in files {
                let mut f = json!({ "fileName": get(a, "fileName"), "key": get(a, "key") });
                rekey(&mut f, key, org).ok_or("Not moved. A file on this item can't be read.")?;
                all[text(a, "id").unwrap_or("")] = f;
            }
            req["attachments2"] = all;
        }
    }
    req["organizationId"] = json!(org_id);
    req["folderId"] = Value::Null;
    Ok(req)
}

/// Encrypt everything encrypted in `v` again, with another key.
pub(crate) fn rekey(v: &mut Value, from: &SymKey, to: &SymKey) -> Option<()> {
    match v {
        Value::Object(m) => m.values_mut().try_for_each(|x| rekey(x, from, to)),
        Value::Array(a) => a.iter_mut().try_for_each(|x| rekey(x, from, to)),
        Value::String(s) if s.starts_with("7.") || (s.as_bytes().get(1) == Some(&b'.') && s.contains('|')) => {
            *s = to.encrypt(&from.decrypt(s).ok()?);
            Some(())
        }
        _ => Some(()),
    }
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
    fn v2_login_preserves_websites_and_refuses_invalid_blobs() {
        use bitwarden_crypto::{SymmetricCryptoKey, SymmetricKeyAlgorithm};
        let raw = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::XAes256Gcm);
        let user = SymKey::from_bytes(raw.to_encoded().as_ref()).unwrap();
        let keys = Keys { user, orgs: Default::default() };
        let draft = Draft {
            name: "Mail".into(), username: "user".into(), kind: Kind::Login,
            uris: vec!["https://a.example".into(), "https://b.example".into()],
            ..Default::default()
        };
        let mut req = to_request(&draft, None, &keys, "user").unwrap();
        req["id"] = json!("a");
        assert!(req["key"].as_str().unwrap().starts_with("7."));
        let item = Item::from_raw(req.clone(), &keys).unwrap();
        assert_eq!(item.draft().uris, draft.uris);
        assert_eq!(item.subtitle, "user");
        req["data"] = json!("opaque");
        let blocked = Item::from_raw(req, &keys).unwrap();
        assert!(to_request(&draft, Some(&blocked), &keys, "user").is_none());
    }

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
    fn makes_and_edits_cards_and_identities() {
        let keys = Keys { user: SymKey::generate(), orgs: [("o".to_string(), SymKey::generate())].into() };
        let set = |v: &[(&str, &str)]| v.iter().map(|(k, v)| (k.to_string(), Zeroizing::new(v.to_string()))).collect::<Vec<_>>();
        let d = Draft { kind: Kind::Card, name: "Visa".into(), special: set(&[("number", "4111 1111 1111 1234"), ("expMonth", "09"), ("expYear", "29"), ("code", "")]), ..Default::default() };
        let mut req = to_request(&d, None, &keys, "u").unwrap();
        let get = |r: &Value, f: &str| dec(&keys.user, &r["card"], f).to_string();
        assert_eq!((req["type"].as_i64(), get(&req, "brand"), get(&req, "expMonth"), get(&req, "expYear")), (Some(3), "Visa".into(), "9".into(), "2029".into()));
        assert!(req["card"]["code"].is_null() && req.get("login").is_none());
        // An edit leaves alone what didn't change, and what isn't in the form.
        req["id"] = json!("a");
        req["card"]["later"] = json!("kept");
        let item = Item::from_raw(req.clone(), &keys).unwrap();
        assert_eq!(item.subtitle, "Visa ••1234");
        let mut d = item.draft();
        d.special.iter_mut().find(|f| f.0 == "code").unwrap().1 = Zeroizing::new("321".into());
        let again = to_request(&d, Some(&item), &keys, "u").unwrap();
        assert_eq!((&again["card"]["number"], &again["card"]["later"], get(&again, "code")), (&req["card"]["number"], &json!("kept"), "321".into()));

        // In an organization's folder it is encrypted for the organization.
        let d = Draft { kind: Kind::Identity, name: "Sam".into(), special: set(&[("firstName", "Sam")]), shared: Some(("o".into(), "c".into())), ..Default::default() };
        let req = to_request(&d, None, &keys, "u").unwrap();
        assert_eq!((req["type"].as_i64(), req["organizationId"].as_str()), (Some(4), Some("o")));
        assert_eq!(*dec(&keys.orgs["o"], &req["identity"], "firstName"), "Sam");
        assert_eq!([brand("5555 1"), brand("2221 0"), brand("3782"), brand("9"), brand("")], [Some("Mastercard"), Some("Mastercard"), Some("Amex"), None, None]);
    }

    #[test]
    fn folders_nest_under_existing_parents() {
        let f = |name: &str, org: Option<&str>| Folder { id: name.into(), name: name.into(), org: org.map(|o| (o.into(), o.into())), depth: 0, label: String::new(), writable: true, manage: true, removable: true };
        let got = arrange(vec![f("Work/Servers/DB", None), f("Work", None), f("Home/Bills", None), f("work extras", None), f("Work/Servers", None), f("Work/X", Some("Acme"))]);
        let shape: Vec<_> = got.iter().map(|f| (f.depth, f.label.as_str())).collect();
        assert_eq!(shape, [(0, "Home/Bills"), (0, "Work"), (1, "Servers"), (2, "DB"), (0, "work extras"), (0, "Work/X")]);
    }

    #[test]
    fn bitwarden_legacy_data_alongside_encrypted_fields() {
        let keys = Keys { user: SymKey::generate(), orgs: Default::default() };
        let key = SymKey::generate();
        let name = key.encrypt(b"Mail");
        let username = key.encrypt(b"user");
        let mut raw = json!({
            "id":"a", "type":1, "key":keys.user.wrap_key(&key),
            "name":name, "login":{"username":username},
            "data":json!({"Name":name,"Username":username}).to_string()
        });
        let item = Item::from_raw(raw.clone(), &keys).unwrap();
        assert_eq!(item.broken, None);
        assert_eq!(item.name, "Mail");
        assert_eq!(item.subtitle, "user");
        assert!(get(&item.raw, "data").is_null());
        raw["data"] = json!(json!({"format_version":1,"Name":name}).to_string());
        assert!(Item::from_raw(raw, &keys).unwrap().broken.is_some());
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
