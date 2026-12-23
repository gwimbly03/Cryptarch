//! Finds weak, reused and leaked passwords.
//!
//! The leak check uses Have I Been Pwned's range service. Only the first five
//! characters of each password's SHA-1 hash leave the computer. That matches
//! hundreds of unrelated passwords; the comparison itself happens here.

use crate::model::{Item, Kind};
use futures_util::{stream, StreamExt};
use rayon::prelude::*;
use sha1::{Digest, Sha1};
use std::collections::{HashMap, HashSet};

pub type Print = [u8; 20];

#[derive(Clone, Default, Debug, PartialEq)]
pub struct Health {
    /// 0 (trivial) to 4 (strong).
    pub score: u8,
    /// Logins sharing this password, itself included; 1 means unique.
    pub shared: usize,
    pub leaked: Option<u64>,
}

impl Health {
    /// How urgent this is; 0 means nothing to fix.
    pub fn urgency(&self) -> u32 {
        let leaked = if self.leaked.unwrap_or(0) > 0 { 100 } else { 0 };
        leaked + (3u32.saturating_sub(self.score as u32)) * 10 + if self.shared > 1 { 5 + self.shared.min(4) as u32 } else { 0 }
    }

    pub fn text(&self) -> String {
        let mut out = vec![];
        if let Some(n) = self.leaked.filter(|n| *n > 0) {
            out.push(if n == 1 { "Leaked".into() } else { format!("Leaked, seen {n} times") });
        }
        match self.score {
            0 | 1 => out.push("Very weak".into()),
            2 => out.push("Weak".into()),
            _ => {}
        }
        if self.shared > 1 {
            out.push(format!("Used in {} logins", self.shared));
        }
        out.join(" · ")
    }
}

pub fn print(password: &str) -> Print {
    Sha1::digest(password.as_bytes()).into()
}

fn prints(items: &[Item]) -> Vec<(&Item, zeroize::Zeroizing<String>, Print)> {
    items.par_iter()
        .filter(|i| i.kind == Kind::Login && !i.trashed && i.can_view)
        .filter_map(|i| {
            let p = i.open().password;
            (!p.is_empty()).then(|| { let h = print(&p); (i, p, h) })
        })
        .collect()
}

pub fn check(items: &[Item], leaks: &HashMap<Print, u64>) -> HashMap<String, Health> {
    let all = prints(items);
    let mut count: HashMap<Print, usize> = HashMap::new();
    for (_, _, h) in &all {
        *count.entry(*h).or_default() += 1;
    }
    all.par_iter().map(|(i, p, h)| {
        // Long passwords gain nothing from a full analysis, which gets slow.
        let end = p.char_indices().nth(64).map_or(p.len(), |c| c.0);
        let score = u8::from(zxcvbn::zxcvbn(&p[..end], &[&i.name, &i.subtitle]).score());
        (i.id.clone(), Health { score, shared: count[h], leaked: leaks.get(h).copied() })
    }).collect()
}

/// Look up every password not already in `known`.
pub async fn leaks(items: Vec<Item>, known: HashMap<Print, u64>) -> Result<HashMap<Print, u64>, String> {
    let mut want: HashMap<String, HashSet<Print>> = HashMap::new();
    let all = tokio::task::spawn_blocking(move || prints(&items).into_iter().map(|x| x.2).collect::<HashSet<_>>()).await.map_err(|e| e.to_string())?;
    for h in all.into_iter().filter(|h| !known.contains_key(h)) {
        want.entry(hex(&h)[..5].to_owned()).or_default().insert(h);
    }
    let base = std::env::var("CRYPTARCH_LEAK_SERVICE").unwrap_or_else(|_| "https://api.pwnedpasswords.com".into());
    // A plain client: this service learns nothing about the Bitwarden account.
    let http = reqwest::Client::builder().user_agent(concat!("Cryptarch/", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(20)).build().map_err(|e| e.to_string())?;
    let (http, base) = (&http, &base);
    let mut replies = stream::iter(want).map(|(start, prints)| async move {
        // Padding hides how many results came back.
        let r = http.get(format!("{base}/range/{start}")).header("Add-Padding", "true").send().await?.error_for_status()?;
        Ok::<_, reqwest::Error>((start, prints, r.text().await?))
    }).buffer_unordered(8);
    let mut out = known;
    while let Some(r) = replies.next().await {
        let (start, prints, text) = r.map_err(|_| "Couldn't reach the leak service. Try again later.".to_string())?;
        let seen: HashMap<&str, u64> = text.lines().filter_map(|l| l.trim().split_once(':')).map(|(h, n)| (h, n.parse().unwrap_or(0))).collect();
        for p in prints {
            let n = seen.get(&hex(&p)[5..]).copied().unwrap_or(0);
            debug_assert!(hex(&p).starts_with(&start));
            out.insert(p, n);
        }
    }
    Ok(out)
}

fn hex(h: &Print) -> String {
    h.iter().map(|b| format!("{b:02X}")).collect()
}
