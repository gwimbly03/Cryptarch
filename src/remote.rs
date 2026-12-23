//! What the browser extension can ask for. Runs on the engine's own loop, so
//! it always sees the current vault.

use super::*;
use crate::{bridge::{browser_print, code, matches, Ask, Extra, Request, ShareAsk}, model::Custom, search::{Finder, Marks}, send::Access};

/// Rows sent for one search. The rest are reachable by typing more.
const ROWS: usize = 100;
const PROTECTED: &str = "This item asks for your master password. Open it in Cryptarch.";

type Reply = oneshot::Sender<Value>;

fn ready() -> Value {
    json!({ "state": "ready" })
}
fn refuse(why: &str) -> Value {
    json!({ "state": "ready", "error": why })
}

fn form(k: Kind) -> Vec<Value> {
    k.form().iter().map(|e| json!({ "key": e.key, "label": e.label, "hidden": e.hidden, "half": e.half })).collect()
}

/// The typed boxes an item has no value for, or a different one.
fn new_extras<'a>(i: &Item, typed: &'a [Extra]) -> Vec<&'a Extra> {
    let custom = i.custom();
    typed.iter().filter(|e| usable(e) && model::best_field(&custom, &e.names).is_none_or(|n| *custom[n].value != *e.value)).collect()
}
fn usable(e: &Extra) -> bool {
    !e.label.trim().is_empty() && !e.value.is_empty() && e.value.len() <= 200
}
fn with_extras(mut custom: Vec<Custom>, typed: &[Extra]) -> Vec<Custom> {
    for e in typed.iter().filter(|e| usable(e)).take(5) {
        match model::best_field(&custom, &e.names) {
            Some(n) => custom[n].value = e.value.clone(),
            None => custom.push(Custom { name: e.label.trim().chars().take(60).collect(), value: e.value.clone(), hidden: false, index: None }),
        }
    }
    custom
}

impl Engine {
    pub(super) fn on_browser(&mut self, a: Ask) {
        // Commands that finish later take the reply with them.
        let mut reply = Some(a.reply);
        let answer = self.browser(&a.request, &mut reply);
        if let Some(r) = reply {
            let _ = r.send(answer);
        }
    }

    fn browser(&mut self, r: &Request, reply: &mut Option<Reply>) -> Value {
        // Opening a window reveals nothing, so these work before approval.
        match r.cmd.as_str() {
            "show" => { self.emit(Evt::Show); return json!({ "state": "ok" }) }
            "quick" => { self.emit(Evt::Quick); return json!({ "state": "ok" }) }
            "ping" | "start" => return json!({ "state": "ok" }),
            _ => {}
        }
        let print = browser_print(&r.token);
        if r.cmd.starts_with("passkey") {
            return self.passkey_command(r);
        }
        let approved = r.token.len() >= 32 && self.settings.browsers.contains(&print);
        match r.cmd.as_str() {
            "switch" if approved => self.on_cmd(Cmd::Switch(r.item.clone())),
            // Also while the account on screen is locked: others may not be.
            "lock" if approved => {
                self.lock();
                return json!({ "state": "locked" });
            }
            _ => {}
        }
        if self.session.is_none() {
            return self.while_locked(r, approved, reply);
        }
        let Some(s) = &self.session else { return Value::Null };
        if !approved {
            let code = code(&print);
            if r.cmd == "pair" && r.token.len() >= 32 {
                self.emit(Evt::Pair { code: code.clone(), print });
            }
            return json!({ "state": "unpaired", "code": code });
        }
        if r.by_hand {
            self.activity.store(unix_now(), Ordering::Relaxed);
        }
        let page = reqwest::Url::parse(&r.url).ok();
        let fits = |i: &Item| i.kind == Kind::Login && !i.trashed && !i.archived && i.can_view && i.broken.is_none()
            && page.as_ref().is_some_and(|p| i.sites.iter().any(|(u, rule)| matches(u, *rule, p)));
        let mut here: Vec<&Item> = s.items.values().filter(|i| fits(i)).collect();
        here.sort_by(|a, b| (!a.favorite, &a.sort, &a.id).cmp(&(!b.favorite, &b.sort, &b.id)));
        let item = s.items.get(&r.item);

        match r.cmd.as_str() {
            "status" => json!({ "state": "ready", "account": self.at, "accounts": self.accounts_for_browser(), "theme": crate::palette::for_browser(&self.settings.theme), "version": s.version, "here": here.len(), "live": s.live }),
            "logins" => {
                let logins: Vec<Value> = here.iter()
                    .map(|i| json!({ "id": i.id, "name": i.name, "username": i.subtitle, "protected": i.reprompt })).collect();
                json!({ "state": "ready", "logins": logins, "theme": crate::palette::for_browser(&self.settings.theme) })
            }
            // The address is checked again here, so a login only goes to its own
            // site unless the user confirmed otherwise in the extension's window.
            "fill" => match item.filter(|i| fits(i) || (r.by_hand && r.anyway && i.kind == Kind::Login && i.can_view)) {
                Some(i) if i.reprompt => refuse(PROTECTED),
                Some(i) => {
                    let d = i.open();
                    let want = |f: &str| r.fields.iter().any(|x| x == f);
                    let mut out = ready();
                    if want("username") {
                        out["username"] = json!(d.username.as_str());
                    }
                    if want("password") {
                        out["password"] = json!(d.password.as_str());
                    }
                    if let Some(t) = Totp::parse(&d.totp).filter(|_| want("code")) {
                        out["code"] = json!(t.code(unix_now()).0);
                    }
                    // Only the fields that belong in a box on the page are sent.
                    if !r.boxes.is_empty() && r.boxes.len() <= 20 {
                        out["extra"] = json!(i.values_for(&r.boxes).iter().map(|v| v.as_ref().map(|v| v.as_str())).collect::<Vec<_>>());
                    }
                    out
                }
                None => json!({ "state": "ready", "elsewhere": true, "error": "That login isn't saved for this site." }),
            },
            // Is a login the user just typed already saved, changed, or new?
            "check" => {
                let opened: Vec<_> = here.iter().map(|i| (*i, i.open())).collect();
                let same_user = |d: &model::Detail| r.username.is_empty() || d.username.eq_ignore_ascii_case(&r.username);
                let known = json!({ "state": "ready", "found": "known" });
                if let Some((i, _)) = opened.iter().find(|(_, d)| same_user(d) && *d.password == *r.password) {
                    // The login is known, but a box like "Account ID" may not be.
                    let extra: Vec<&str> = new_extras(i, &r.extras).iter().map(|e| e.label.as_str()).collect();
                    if extra.is_empty() || !i.can_edit || i.reprompt {
                        return known;
                    }
                    return json!({ "state": "ready", "found": "changed", "item": i.id, "name": i.name, "username": r.username, "extra": extra });
                }
                if r.username.is_empty() && opened.len() > 1 {
                    return known;
                }
                match opened.iter().find(|(_, d)| same_user(d)) {
                    Some((i, _)) if !i.can_edit || i.reprompt => known,
                    Some((i, d)) => json!({ "state": "ready", "found": "changed", "item": i.id, "name": i.name, "username": d.username.as_str() }),
                    None => json!({ "state": "ready", "found": "new" }),
                }
            }
            // Save what was typed on a page.
            "save" => {
                let draft = if r.item.is_empty() {
                    let Some((host, origin)) = page.as_ref().and_then(|u| Some((u.host_str()?, u.origin().ascii_serialization()))) else { return refuse("That page can't be saved.") };
                    Draft {
                        name: host.trim_start_matches("www.").into(), username: r.username.clone(),
                        password: r.password.clone(), uris: vec![origin], custom: Some(with_extras(vec![], &r.extras)), ..Default::default()
                    }
                } else {
                    match item.filter(|i| fits(i) && i.can_edit && !i.reprompt) {
                        Some(i) => Draft { password: r.password.clone(), custom: Some(with_extras(i.custom(), &r.extras)), ..i.draft() },
                        None => return refuse("That login isn't saved for this site."),
                    }
                };
                self.store_for(draft, reply)
            }

            // ---- the extension's own window ----
            "shelves" => {
                let count = |f: &dyn Fn(&Item) -> bool| s.items.values().filter(|i| f(i)).count();
                let shelves: Vec<Value> = [("favorites", "Favorites"), ("login", "Logins"), ("card", "Cards"), ("identity", "Identities"), ("note", "Secure notes"),
                    ("ssh", "SSH keys"), ("health", "Password health"), ("archive", "Archive"), ("trash", "Trash")].iter()
                    .map(|(id, name)| json!({ "id": id, "name": name, "count": count(&|i| self.on_shelf(i, id)) })).collect();
                let folders: Vec<Value> = s.tree.iter().map(|f| json!({
                    "id": f.id, "writable": f.writable, "name": f.name, "label": f.label, "depth": f.depth,
                    "count": count(&|i| self.on_shelf(i, &format!("{}:{}", if f.org.is_some() { "shared" } else { "folder" }, f.id))),
                    "org": f.org.as_ref().map(|o| &o.0), "org_name": f.org.as_ref().map(|o| &o.1),
                })).collect();
                json!({ "state": "ready", "shelves": shelves, "folders": folders, "leaks_checked": s.leaks_checked,
                    "forms": { "card": form(Kind::Card), "identity": form(Kind::Identity) } })
            }
            "search" => {
                let mut on: Vec<&Item> = if r.shelf == "site" { here } else { s.items.values().filter(|i| self.on_shelf(i, &r.shelf)).collect() };
                if r.shelf == "health" {
                    let urgency = |i: &Item| s.health.get(&i.id).map_or(0, Health::urgency);
                    on.sort_by_key(|i| (std::cmp::Reverse(urgency(i)), &i.sort, &i.id));
                } else if r.shelf != "site" {
                    on.sort_by(|a, b| (&a.sort, &a.id).cmp(&(&b.sort, &b.id)));
                }
                let folder = |i: &Item| i.folder.as_ref().and_then(|f| s.tree.iter().find(|x| x.org.is_none() && x.id == *f)).map(|x| x.name.as_str());
                let mut finder = Finder::default();
                finder.set(&r.query);
                let all: Vec<usize> = (0..on.len()).collect();
                let hits = if finder.is_empty() { all } else { finder.search(&on, &all, folder) };
                let rows: Vec<Value> = hits.iter().take(ROWS).map(|&n| {
                    let i = on[n];
                    let m = if finder.is_empty() { Marks::default() } else { finder.marks(i, folder(i)) };
                    let mut row = json!({
                        "id": i.id, "name": i.name, "name_at": m.name, "label": m.label, "line": m.line.as_ref().unwrap_or(&i.subtitle), "line_at": m.line_at,
                        "favorite": i.favorite, "protected": i.reprompt, "login": i.kind == Kind::Login, "here": fits(i),
                    });
                    if let Some(site) = i.site.as_ref().filter(|_| self.settings.icons) {
                        row["site"] = json!(site);
                    }
                    if let Some(h) = s.health.get(&i.id).filter(|_| r.shelf == "health") {
                        row["line"] = json!(h.text());
                        row["line_at"] = json!([]);
                    }
                    row
                }).collect();
                json!({ "state": "ready", "rows": rows, "total": hits.len(), "theme": crate::palette::for_browser(&self.settings.theme) })
            }
            // Icons of the sites these items are for. What isn't here yet is fetched
            // and left out, so the extension asks again.
            "icons" => {
                let mut found = serde_json::Map::new();
                let (mut size, mut missing) = (0, vec![]);
                for site in r.items.iter().take(ROWS).filter_map(|id| s.items.get(id)?.site.clone()) {
                    match s.pictures.get(&site) {
                        // Browsers accept replies up to 1 MB.
                        Some(Some(png)) if size + png.len() < 500_000 => {
                            size += png.len();
                            let data = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &**png);
                            found.insert(site, json!(format!("data:image/png;base64,{data}")));
                        }
                        Some(Some(_)) => {}
                        Some(None) => { found.insert(site, json!(false)); }
                        None => missing.push(site),
                    }
                }
                missing.into_iter().for_each(|m| self.icon(m));
                json!({ "state": "ready", "icons": found })
            }
            // The reply's own "id" belongs to the message, so it can't name the item.
            "item" => {
                let Some(i) = item else { return refuse("That item is gone.") };
                if i.reprompt {
                    return json!({ "state": "ready", "name": i.name, "protected": true, "error": PROTECTED });
                }
                let d = i.open();
                let [created, changed, password_changed] = i.dates();
                let code = Totp::parse(&d.totp).map(|t| { let now = unix_now(); let (c, left) = t.code(now); json!({ "code": c, "next": t.code(now + left).0, "period": t.period() }) });
                json!({
                    "state": "ready", "site": i.site.as_ref().filter(|_| self.settings.icons), "name": i.name, "kind": i.kind.label(), "login": i.kind == Kind::Login, "username": d.username.as_str(),
                    "password": d.password.as_str(), "code": code, "totp": d.totp.as_str(), "uris": d.uris, "notes": d.notes.as_str(),
                    "fields": d.fields.iter().map(|f| json!({ "label": f.label, "value": f.value.as_str(), "hidden": f.hidden })).collect::<Vec<_>>(),
                    "passkeys": i.passkeys().iter().map(|p| json!({ "site": p.rp, "user": p.user_name, "created": p.created })).collect::<Vec<_>>(),
                    "history": i.history().iter().map(|h| json!({ "password": h.0.as_str(), "date": h.1 })).collect::<Vec<_>>(),
                    "created": created, "changed": changed, "password_changed": password_changed,
                    "files": i.attachments().iter().map(|a| json!({ "name": a.name, "size": crate::attach::size(a.size) })).collect::<Vec<_>>(),
                    "custom": i.custom(), "special": i.special(), "folder": i.folder, "collections": i.collections, "favorite": i.favorite, "trashed": i.trashed, "can_edit": i.can_edit, "here": fits(i),
                    "problem": i.broken.as_ref().map(|e| e.to_string()),
                    "health": s.health.get(&i.id).filter(|h| h.urgency() > 0).map(Health::text),
                })
            }
            // The app does the copying, so secrets skip clipboard history and get cleared.
            "copy" => {
                let Some(i) = item.filter(|i| !i.reprompt) else { return refuse(PROTECTED) };
                let d = i.open();
                let (what, text, secret) = match r.field.as_str() {
                    "username" => ("Username".to_owned(), d.username, false),
                    "password" => ("Password".into(), d.password, true),
                    "notes" => ("Notes".into(), d.notes, true),
                    "code" => ("Code".into(), Totp::parse(&d.totp).map(|t| Zeroizing::new(t.code(unix_now()).0)).unwrap_or_default(), true),
                    f if f.starts_with("old:") => match f[4..].parse::<usize>().ok().and_then(|n| i.history().into_iter().nth(n)) {
                        Some(h) => ("Old password".into(), h.0, true),
                        None => return refuse("There's nothing to copy."),
                    },
                    f => match f.parse::<usize>().ok().and_then(|n| d.fields.get(n).cloned()) {
                        Some(f) => (f.label, f.value, f.hidden),
                        None => return refuse("There's nothing to copy."),
                    },
                };
                if text.is_empty() {
                    return refuse("There's nothing to copy.");
                }
                self.emit(Evt::Copy { what, text, secret });
                ready()
            }
            "edit" => {
                let Some(e) = &r.draft else { return refuse("Nothing to save.") };
                if e.name.trim().is_empty() {
                    return refuse("Give the item a name first.");
                }
                if item.is_some_and(|i| i.reprompt) {
                    return refuse(PROTECTED);
                }
                let kind = match e.kind.as_str() {
                    "note" => Kind::Note, "card" => Kind::Card, "identity" => Kind::Identity, "ssh" => Kind::Ssh, _ => Kind::Login,
                };
                let shared = match e.shared.as_ref().filter(|c| !c.is_empty()) {
                    Some(c) => match s.tree.iter().find(|f| f.id == *c && f.writable).and_then(|f| f.org.as_ref()) {
                        Some(o) => Some((o.0.clone(), c.clone())),
                        None => return refuse("You can't add items to that folder."),
                    },
                    None => None,
                };
                let draft = Draft {
                    id: (!r.item.is_empty()).then(|| r.item.clone()), kind, shared, special: e.special.clone(), name: e.name.clone(), username: e.username.clone(),
                    password: e.password.clone(), totp: e.totp.clone(), uris: e.uris.clone(), notes: e.notes.clone(),
                    folder: e.folder.clone().filter(|f| !f.is_empty()), favorite: e.favorite, custom: e.custom.clone(),
                };
                self.store_for(draft, reply)
            }
            "add_folder" => { self.add_folder(r.name.clone(), reply.take()); Value::Null }
            "trash" | "restore" => {
                let Some(i) = item else { return refuse("That item is gone.") };
                if i.reprompt || !i.can_edit {
                    return refuse(if i.reprompt { PROTECTED } else { "You don't have permission to change this item." });
                }
                if r.cmd == "trash" { self.trash(r.item.clone()) } else { self.restore(r.item.clone()) }
                ready()
            }
            "generate" | "generate_here" => {
                if let Some(new) = r.recipe.clone() {
                    // Keep numbers from the browser within what the app offers.
                    let mut new = new;
                    new.length = new.length.clamp(8, 64);
                    new.words = new.words.clamp(3, 10);
                    new.parts = new.parts.clamp(2, 6);
                    new.separator = new.separator.chars().take(3).collect();
                    self.settings.recipe = new.clone();
                    let _ = self.store.save_settings(&self.settings);
                    self.emit(Evt::Recipe(new));
                }
                let recipe = &self.settings.recipe;
                let made = recipe.make();
                let out = json!({ "state": "ready", "password": made.as_str(), "bits": recipe.bits().round(), "recipe": recipe });
                if let Some(s) = &mut self.session {
                    s.generated = made.clone();
                }
                // Put straight into a page, where it could get lost.
                if r.cmd == "generate_here" {
                    let site = reqwest::Url::parse(&r.url).ok().and_then(|u| u.host_str().map(String::from)).unwrap_or_default();
                    self.note_made(&made, &site);
                }
                out
            }
            "copy_generated" => {
                let text = s.generated.clone();
                self.note_made(&text, "");
                self.emit(Evt::Copy { what: "Password".into(), text, secret: true });
                ready()
            }
            "made" => json!({ "state": "ready", "made": s.made.iter().map(|m| json!({ "id": m.at, "password": m.password.as_str(), "site": m.site, "when": crate::util::when(&m.at, unix_now()) })).collect::<Vec<_>>() }),
            "copy_made" => {
                let Some(m) = s.made.iter().find(|m| m.at == r.item) else { return refuse("That password is gone from the history.") };
                self.emit(Evt::Copy { what: "Password".into(), text: m.password.clone(), secret: true });
                ready()
            }
            "clear_made" => { self.clear_made(); ready() }
            "shares" => {
                let now = unix_now() as i64;
                let all: Vec<Value> = self.shares().iter()
                    .map(|x| json!({ "id": x.id, "name": x.name, "link": x.link, "file": x.file, "about": x.describe(now) })).collect();
                json!({ "state": "ready", "shares": all })
            }
            "share" => {
                let Some(a) = &r.share else { return refuse("There's nothing to share yet.") };
                let (name, text) = if r.item.is_empty() {
                    (a.name.clone(), a.text.clone())
                } else {
                    match item {
                        Some(i) if i.reprompt => return refuse(PROTECTED),
                        Some(i) if i.kind == Kind::Login && i.can_view => (i.name.clone(), i.login_text(a.password_only)),
                        _ => return refuse("That item can't be shared."),
                    }
                };
                let Some(access) = access(a) else { return refuse("Choose who can open the link.") };
                self.share(NewShare { name, text, file: None, hours: a.hours, opens: a.opens, access, hide_email: a.hide_email }, reply.take());
                Value::Null
            }
            "share_now" => {
                let Some(c) = self.share_now(&r.item) else { return refuse("This link can't be changed here.") };
                let (access, emails) = match &c.access {
                    Access::Anyone => ("anyone", String::new()),
                    Access::Password(_) => ("password", String::new()),
                    Access::Emails(e) => ("emails", e.join(", ")),
                };
                json!({ "state": "ready", "share": { "id": c.id, "name": c.name, "text": c.text.as_str(), "file": c.file, "opens": c.opens,
                    "access": access, "emails": emails, "hide_email": c.hide_email, "paused": c.paused } })
            }
            "change_share" => {
                let (Some(a), Some(now)) = (&r.share, self.share_now(&r.item)) else { return refuse("That link is gone.") };
                let Some(access) = access(a) else { return refuse("Choose who can open the link.") };
                self.change_share(Change { name: a.name.clone(), text: a.text.clone(), hours: a.hours, opens: a.opens, access, hide_email: a.hide_email, paused: a.paused, ..now }, reply.take());
                Value::Null
            }
            "unshare" => { self.unshare(r.item.clone()); ready() }
            "share_file" => { self.emit(Evt::ShareFile); ready() }
            "leaks" => { self.check_leaks(); ready() }
            "sync" => { self.sync(); ready() }
            "show_item" => { self.emit(Evt::ShowItem(r.item.clone())); ready() }
            _ => ready(),
        }
    }

    /// An approved browser may see which accounts there are, and unlock them.
    fn while_locked(&mut self, r: &Request, approved: bool, reply: &mut Option<Reply>) -> Value {
        let mut out = json!({ "state": "locked", "theme": crate::palette::for_browser(&self.settings.theme) });
        if !approved {
            return json!({ "state": "locked" });
        }
        if self.at.is_none() || !self.settings.browser_unlock {
            return out;
        }
        if r.cmd == "unlock" {
            if r.password.is_empty() || !r.by_hand {
                out["error"] = json!("Type your master password.");
            } else if self.unlocking == self.epoch {
                out["error"] = json!("Still checking the last one.");
            } else {
                self.unlock(r.password.clone(), reply.take());
            }
            return out;
        }
        out["unlock"] = json!(true);
        out["account"] = json!(self.at);
        out["accounts"] = self.accounts_for_browser();
        out
    }

    fn accounts_for_browser(&self) -> Value {
        self.who().iter().map(|w| json!({ "id": w.id, "email": w.email, "server": w.server_name(), "unlocked": w.unlocked })).collect()
    }

    /// Whether an item belongs in one of the extension's lists.
    fn on_shelf(&self, i: &Item, shelf: &str) -> bool {
        match shelf {
            "trash" => return i.trashed,
            "archive" => return i.archived && !i.trashed,
            _ if i.trashed || i.archived => return false,
            _ => {}
        }
        match shelf {
            "favorites" => i.favorite,
            "login" => i.kind == Kind::Login,
            "card" => i.kind == Kind::Card,
            "identity" => i.kind == Kind::Identity,
            "note" => i.kind == Kind::Note,
            "ssh" => i.kind == Kind::Ssh,
            "health" => self.session.as_ref().and_then(|s| s.health.get(&i.id)).is_some_and(|h| h.urgency() > 0),
            f if f.starts_with("shared:") => i.collections.iter().any(|c| *c == f[7..]),
            // Items to show directly under a vault, outside any folder.
            f if f.starts_with("loose:") => {
                let tree = self.session.as_ref().map_or(&[][..], |s| &s.tree);
                let org = &f[6..];
                i.org.as_deref().unwrap_or("") == org && !tree.iter().any(|x| i.folder.as_ref() == Some(&x.id) || i.collections.contains(&x.id))
            }
            "mine" => i.org.is_none(),
            f if f.starts_with("org:") => i.org.as_deref() == Some(&f[4..]),
            f => f.strip_prefix("folder:").is_none_or(|id| i.folder.as_deref() == Some(id)),
        }
    }

    /// Save a draft and answer once the server has.
    fn store_for(&self, draft: Draft, reply: &mut Option<Reply>) -> Value {
        match self.prepare_save(&draft) {
            Err(e) => refuse(&e),
            Ok(call) => {
                if let Some(reply) = reply.take() {
                    self.spawn(async move { Done::Stored(reply, call.await) });
                }
                Value::Null
            }
        }
    }
}

fn access(a: &ShareAsk) -> Option<Access> {
    Some(match a.access.as_str() {
        "password" => Access::Password(a.password.clone()),
        "emails" => Access::Emails(a.emails.split(',').map(String::from).collect()),
        "anyone" => Access::Anyone,
        _ => return None,
    })
}
