//! Passwords the generator made that were copied or put into a page, so one isn't
//! lost when it was never saved. Kept on this computer only, encrypted with the
//! account's key.

use crate::{crypto::SymKey, model::now_iso, store::Store};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const MOST: usize = 50;

#[derive(Clone, Serialize, Deserialize)]
pub struct Made {
    pub password: Zeroizing<String>,
    /// When it was used. No two are the same, so it also tells them apart.
    pub at: String,
    /// The site it was used on, or empty when it was copied.
    pub site: String,
}

pub fn load(store: &Store, account: &str, key: &SymKey) -> Vec<Made> {
    store.made(account).and_then(|s| key.decrypt_str(&s).ok()).and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

pub fn save(store: &Store, account: &str, key: &SymKey, all: &[Made]) {
    if all.is_empty() {
        return store.forget_made(account);
    }
    if let Ok(t) = serde_json::to_vec(all).map(Zeroizing::new) {
        let _ = store.save_made(account, &key.encrypt(&t));
    }
}

/// Newest first. One used again moves up instead of being listed twice.
pub fn add(all: &mut Vec<Made>, password: &str, site: &str) {
    if password.is_empty() {
        return;
    }
    let old = all.iter().position(|m| *m.password == password).map(|n| all.remove(n));
    let site = if site.is_empty() { old.map_or(String::new(), |m| m.site) } else { site.to_owned() };
    all.insert(0, Made { password: Zeroizing::new(password.to_owned()), at: now_iso(), site });
    all.truncate(MOST);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_latest_without_repeats() {
        let mut all = vec![];
        for n in 0..60 {
            add(&mut all, &format!("p{n}"), "");
        }
        assert_eq!((all.len(), all[0].password.as_str(), all[49].password.as_str()), (MOST, "p59", "p10"));
        add(&mut all, "p30", "x.example");
        add(&mut all, "p30", "");
        assert_eq!((all.len(), all[0].password.as_str(), all[0].site.as_str()), (MOST, "p30", "x.example"));
        add(&mut all, "", "x.example");
        assert_eq!(all.len(), MOST);
    }
}
