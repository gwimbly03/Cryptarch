//! Passkey requests from pages, from arriving to being answered. The extension
//! asks once, then collects the answer, so other requests aren't held up while
//! the user decides.

use super::*;
use crate::{bridge::{browser_print, matches, Request}, passkey::{self, Place, Wish}};

const PATIENCE: Duration = Duration::from_secs(120);
/// How long typing the master password counts as proof of who is there.
const TRUST: Duration = Duration::from_secs(10 * 60);

/// What the app shows the user.
#[derive(Clone)]
pub struct Question {
    pub ask: String,
    pub create: bool,
    pub site: String,
    pub user: String,
    /// The account already has a passkey here, so a second one isn't made.
    pub exists: bool,
    pub choices: Vec<Choice>,
    /// The site wants proof that it's really the user.
    pub password: bool,
}

#[derive(Clone)]
pub struct Choice {
    /// None makes a new login.
    pub item: Option<String>,
    pub id: Vec<u8>,
    pub name: String,
    pub user: String,
    pub site: Option<String>,
    /// The item asks for the master password each time.
    pub protected: bool,
    /// Saving here replaces the passkey this login has for the same account.
    pub replaces: bool,
}

pub struct Pending {
    browser: String,
    wish: Wish,
    place: Place,
    page: String,
    since: Instant,
    question: Option<Question>,
    answer: Option<Value>,
}

fn no(error: &str) -> Value {
    json!({ "state": "ready", "error": error })
}
fn native() -> Value {
    json!({ "state": "ready", "other": true })
}
const REFUSED: &str = "NotAllowedError";

impl Engine {
    pub(super) fn passkey_command(&mut self, r: &Request) -> Value {
        let browser = browser_print(&r.token);
        if r.token.len() < 32 || !self.settings.browsers.contains(&browser) || !self.settings.passkeys {
            return native();
        }
        let Some(wish) = r.passkey.clone().filter(|w| !w.ask.is_empty() || r.cmd == "passkeys_here" || r.cmd == "passkeys_on") else { return native() };
        match r.cmd.as_str() {
            "passkeys_on" => json!({ "state": "ready", "on": self.account().is_some() }),
            "passkey_result" => {
                let Some(p) = self.passkeys.get(&wish.ask).filter(|p| p.browser == browser) else { return no(REFUSED) };
                if p.answer.is_none() {
                    return json!({ "state": "ready", "wait": true });
                }
                self.passkeys.remove(&wish.ask).and_then(|p| p.answer).unwrap_or_else(native)
            }
            "passkey_cancel" => {
                if self.passkeys.get(&wish.ask).is_some_and(|p| p.browser == browser) {
                    self.passkeys.remove(&wish.ask);
                    self.emit(Evt::PasskeyGone(wish.ask));
                }
                json!({ "state": "ready" })
            }
            _ => {
                let Some(place) = reqwest::Url::parse(&r.url).ok().and_then(|u| Place::check(&u, &wish.rp)) else { return native() };
                if passkey::decode(&wish.challenge).is_none() && r.cmd == "passkey" {
                    return native();
                }
                if r.cmd == "passkeys_here" {
                    let rows: Vec<Value> = self.passkeys_for(&place, &wish).iter()
                        .map(|c| json!({ "id": passkey::encode(&c.id), "name": c.name, "username": c.user, "protected": c.protected })).collect();
                    return json!({ "state": if self.session.is_some() { "ready" } else { "locked" }, "passkeys": rows });
                }
                if self.session.is_none() {
                    // Only bother the user if there may be a passkey for this site.
                    let known = !self.unlocked_before || self.passkey_sites.contains(&site_hash(&place.rp));
                    if self.account().is_none() || !(wish.create || known) {
                        return native();
                    }
                    self.emit(Evt::Show);
                }
                // One question at a time from each browser.
                let old: Vec<String> = self.passkeys.iter().filter(|(_, p)| p.browser == browser && p.answer.is_none()).map(|(k, _)| k.clone()).collect();
                for ask in old {
                    self.answer_passkey(&ask, no(REFUSED));
                    self.emit(Evt::PasskeyGone(ask));
                }
                let ask = wish.ask.clone();
                self.passkeys.insert(ask.clone(), Pending { browser, wish, place, page: r.url.clone(), since: Instant::now(), question: None, answer: None });
                self.ask_passkey(&ask);
                match self.passkeys.get(&ask).is_some_and(|p| p.answer.is_some()) {
                    true => self.passkeys.remove(&ask).and_then(|p| p.answer).unwrap_or_else(native),
                    false => json!({ "state": "ready", "wait": true }),
                }
            }
        }
    }

    fn answer_passkey(&mut self, ask: &str, v: Value) {
        if let Some(p) = self.passkeys.get_mut(ask) {
            p.answer = Some(v);
            p.question = None;
            p.since = Instant::now();
        }
    }

    /// Passkeys in the vault that fit a sign-in.
    fn passkeys_for(&self, place: &Place, wish: &Wish) -> Vec<Choice> {
        let Some(s) = &self.session else { return vec![] };
        let allowed: Vec<Vec<u8>> = wish.ids.iter().filter_map(|i| passkey::decode(i)).collect();
        if allowed.is_empty() && !wish.ids.is_empty() {
            return vec![];
        }
        let mut found: Vec<Choice> = s.items.values().filter(|i| usable(i)).flat_map(|i| i.passkeys().into_iter().map(move |p| (i, p)))
            .filter(|(_, p)| p.rp == place.rp && (allowed.is_empty() || allowed.contains(&p.id)))
            .map(|(i, p)| Choice {
                item: Some(i.id.clone()), id: p.id, name: i.name.clone(), user: if p.user_name.is_empty() { i.subtitle.clone() } else { p.user_name },
                site: i.site.clone(), protected: i.reprompt, replaces: false,
            }).collect();
        found.sort_by(|a, b| (&a.name, &a.user, &a.id).cmp(&(&b.name, &b.user, &b.id)));
        found
    }

    /// Put the question to the user, or answer at once when there's nothing to ask.
    fn ask_passkey(&mut self, ask: &str) {
        let (Some(p), Some(s)) = (self.passkeys.get(ask), &self.session) else { return };
        let (wish, place) = (p.wish.clone(), p.place.clone());
        let proof = wish.verify == "required" && s.proven.elapsed() > TRUST;
        let mut q = Question {
            ask: ask.into(), create: wish.create, site: place.rp.clone(), user: wish.user_name.clone(), exists: false, choices: vec![], password: proof,
        };
        if wish.create {
            q.exists = !wish.ids.is_empty() && !self.passkeys_for(&place, &wish).is_empty();
            let user = passkey::decode(&wish.user).unwrap_or_default();
            let page = reqwest::Url::parse(&p.page).ok();
            let mut fit: Vec<&Item> = s.items.values().filter(|i| usable(i) && i.can_edit && !i.reprompt
                && page.as_ref().is_some_and(|u| i.sites.iter().any(|(a, rule)| matches(a, *rule, u)))).collect();
            fit.sort_by(|a, b| (!a.subtitle.eq_ignore_ascii_case(&q.user), &a.sort, &a.id).cmp(&(!b.subtitle.eq_ignore_ascii_case(&q.user), &b.sort, &b.id)));
            for i in fit {
                // Bitwarden's apps show one passkey for each login. Never replace
                // one that is for another account.
                let replaces = i.has_passkeys();
                if replaces && !i.passkeys_only_for(&place.rp, &user) {
                    continue;
                }
                q.choices.push(Choice { item: Some(i.id.clone()), id: vec![], name: i.name.clone(), user: i.subtitle.clone(), site: i.site.clone(), protected: false, replaces });
            }
            let new = Choice { item: None, id: vec![], name: "New login".into(), user: q.user.clone(), site: crate::icons::site("", [place.host.as_str()].into_iter()), protected: false, replaces: false };
            // First is what the dialog has selected: the same account if saved, else a new login.
            let same = q.choices.first().is_some_and(|c| c.user.eq_ignore_ascii_case(&q.user));
            q.choices.insert(same as usize, new);
        } else {
            q.choices = self.passkeys_for(&place, &wish);
            let picked = passkey::decode(&wish.pick).filter(|p| !p.is_empty());
            if let Some(id) = &picked {
                q.choices.retain(|c| c.id == *id);
            }
            let Some(first) = q.choices.first() else { return self.answer_passkey(ask, native()) };
            // Picking it in the browser was the approval.
            if picked.is_some() && !first.protected && !proof {
                if let Some(p) = self.passkeys.get_mut(ask) {
                    p.question = Some(q);
                }
                return self.use_passkey(ask, 0);
            }
        }
        if let Some(p) = self.passkeys.get_mut(ask) {
            p.question = Some(q.clone());
        }
        self.emit(Evt::Passkey(q));
    }

    /// The user's answer to `Evt::Passkey`.
    pub(super) fn on_passkey(&mut self, ask: String, choice: Option<usize>, password: Option<Secret>, other: bool) {
        let Some(q) = self.passkeys.get(&ask).and_then(|p| p.question.clone()) else { return self.emit(Evt::PasskeyGone(ask)) };
        let Some((n, c)) = choice.and_then(|n| q.choices.get(n).map(|c| (n, c))).filter(|_| !other) else {
            return self.answer_passkey(&ask, if other { native() } else if q.exists { no("InvalidStateError") } else { no(REFUSED) });
        };
        self.activity.store(unix_now(), Ordering::Relaxed);
        if !(q.password || c.protected) {
            return self.use_passkey(&ask, n);
        }
        let (Some(s), Some(password)) = (&self.session, password) else { return };
        let account = s.account.clone();
        self.spawn(async move { Done::PasskeyProof(ask, n, blocking(move || open_user_key(&password, &account)).await.is_ok()) });
    }

    pub(super) fn passkey_proof(&mut self, ask: String, choice: usize, ok: bool) {
        if !ok {
            return self.emit(Evt::PasskeyWrong(ask));
        }
        if let Some(s) = &mut self.session {
            s.proven = Instant::now();
        }
        self.use_passkey(&ask, choice);
    }

    fn use_passkey(&mut self, ask: &str, choice: usize) {
        let done = self.carry_out(ask, choice);
        self.emit(Evt::PasskeyGone(ask.into()));
        match done {
            Ok(Some(v)) => self.answer_passkey(ask, v),
            Ok(None) => {} // answered once it is saved
            Err(e) => {
                self.emit(Evt::Notice(e));
                self.answer_passkey(ask, no(REFUSED));
            }
        }
    }

    fn carry_out(&mut self, ask: &str, choice: usize) -> Result<Option<Value>, String> {
        let gone = || "That passkey is gone.".to_string();
        let (p, s) = (self.passkeys.get(ask).ok_or_else(gone)?, self.session.as_ref().ok_or("The vault is locked.")?);
        let c = p.question.as_ref().and_then(|q| q.choices.get(choice)).ok_or_else(gone)?;
        let verified = s.proven.elapsed() <= TRUST;
        let item = match &c.item {
            Some(id) => Some(s.items.get(id).ok_or("Another device deleted this item.")?),
            None => None,
        };
        let (answer, draft, stored) = if p.wish.create {
            let vault = item.map_or(Some(&s.keys.user), |i| i.key()).ok_or("This item can't be encrypted.")?;
            let (stored, answer) = passkey::create(&p.wish, &p.place, verified, vault, &model::now_iso()).ok_or("The site's request wasn't valid.")?;
            let draft = item.map(Item::draft).unwrap_or_else(|| Draft {
                name: if p.wish.rp_name.trim().is_empty() { p.place.rp.clone() } else { p.wish.rp_name.trim().chars().take(100).collect() },
                username: p.wish.user_name.clone(), uris: vec![p.place.origin.clone()], ..Default::default()
            });
            (answer, draft, json!([stored]))
        } else {
            let (i, key) = item.and_then(|i| Some((i, i.passkeys().into_iter().find(|k| k.id == c.id && k.rp == p.place.rp)?))).ok_or_else(gone)?;
            let count = if key.counter > 0 { key.counter + 1 } else { 0 };
            let answer = key.sign(&p.place, &p.wish.challenge, verified, count).ok_or("That passkey couldn't be read.")?;
            if count == 0 {
                return Ok(Some(json!({ "state": "ready", "passkey": answer })));
            }
            // A few passkeys from other apps count their uses. Sites may refuse a
            // number that doesn't go up, so it is saved first.
            let stored = i.with_counter(&c.id, count).ok_or("That passkey couldn't be updated.")?;
            (answer, i.draft(), stored)
        };
        let call = self.prepare_save_with(&draft, Some(stored))?;
        let ask = ask.to_owned();
        self.spawn(async move { Done::PasskeySaved(ask, answer, call.await) });
        Ok(None)
    }

    pub(super) fn passkey_saved(&mut self, ask: String, answer: Value, r: Result<Value, ApiError>) {
        match r {
            Ok(v) => {
                let made = self.passkeys.get(&ask).is_some_and(|p| p.wish.create);
                self.seq += 1;
                self.upsert(v, self.seq, true);
                self.answer_passkey(&ask, json!({ "state": "ready", "passkey": answer }));
                if made {
                    self.emit(Evt::Info("Passkey saved".into()));
                }
            }
            // The site must not learn about a passkey that isn't in the vault.
            Err(e) => {
                self.answer_passkey(&ask, no(REFUSED));
                self.emit(Evt::Notice(format!("The passkey wasn't saved. {e}")));
            }
        }
    }

    /// After unlocking: ask what was waiting.
    pub(super) fn resume_passkeys(&mut self) {
        self.unlocked_before = true;
        let waiting: Vec<String> = self.passkeys.iter().filter(|(_, p)| p.answer.is_none() && p.question.is_none()).map(|(k, _)| k.clone()).collect();
        waiting.iter().for_each(|ask| self.ask_passkey(ask));
    }

    /// Before locking: remember which sites have passkeys, as hashes and in memory
    /// only, so a locked app speaks up just for those.
    pub(super) fn note_passkey_sites(&mut self) {
        if let Some(s) = &self.session {
            self.passkey_sites = s.items.values().filter(|i| usable(i)).flat_map(Item::passkeys).map(|p| site_hash(&p.rp)).collect();
        }
    }

    pub(super) fn drop_passkeys(&mut self) {
        let open: Vec<String> = self.passkeys.iter().filter(|(_, p)| p.answer.is_none()).map(|(k, _)| k.clone()).collect();
        for ask in open {
            self.answer_passkey(&ask, no(REFUSED));
        }
    }

    pub(super) fn expire_passkeys(&mut self) {
        let late: Vec<String> = self.passkeys.iter().filter(|(_, p)| p.answer.is_none() && p.since.elapsed() > PATIENCE).map(|(k, _)| k.clone()).collect();
        for ask in late {
            self.answer_passkey(&ask, no(REFUSED));
            self.emit(Evt::PasskeyGone(ask));
        }
        self.passkeys.retain(|_, p| p.answer.is_none() || p.since.elapsed() < Duration::from_secs(30));
    }
}

fn usable(i: &Item) -> bool {
    i.kind == Kind::Login && !i.trashed && !i.archived && i.can_view && i.broken.is_none()
}

fn site_hash(rp: &str) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(rp.as_bytes()).into()
}
