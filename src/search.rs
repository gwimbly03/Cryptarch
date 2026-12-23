//! Fuzzy search. Every word typed has to match somewhere in an item: its name,
//! username, websites, folder, contact details or visible custom fields.
//! Letters may be skipped ("jsmth" finds john.smith). If nothing matches at
//! all, a second pass forgives one typo per word ("jhon" finds john).

use crate::model::Item;
use std::borrow::Borrow;
use nucleo_matcher::{
    pattern::{Atom, AtomKind, CaseMatching, Normalization},
    Config, Matcher, Utf32Str,
};

pub const NAME: usize = 0;
pub const SUBTITLE: usize = 1;

pub struct Finder {
    matcher: Matcher,
    words: Vec<(String, Atom)>,
    typos: bool,
}

/// What to highlight in a result row: character positions in the name and in
/// the second line, which switches to whichever field matched.
#[derive(Default)]
pub struct Marks {
    pub name: Vec<u32>,
    pub label: Option<String>,
    pub line: Option<String>,
    pub line_at: Vec<u32>,
}

impl Default for Finder {
    fn default() -> Self {
        Finder { matcher: Matcher::new(Config::DEFAULT), words: vec![], typos: false }
    }
}

impl Finder {
    pub fn set(&mut self, query: &str) {
        self.typos = false;
        self.words = query.split_whitespace()
            .map(|w| (w.to_lowercase(), Atom::new(w, CaseMatching::Ignore, Normalization::Smart, AtomKind::Fuzzy, false)))
            .collect();
    }

    pub fn is_empty(&self) -> bool {
        self.words.is_empty()
    }

    /// Positions in `items` that match, best first.
    pub fn search<'a, T: Borrow<Item>>(&mut self, items: &'a [T], candidates: &[usize], folder: impl Fn(&Item) -> Option<&'a str>) -> Vec<usize> {
        for typos in [false, true] {
            self.typos = typos;
            let mut hits: Vec<(u32, usize)> = candidates.iter()
                .filter_map(|&n| Some((self.score(items[n].borrow(), folder(items[n].borrow()))?, n)))
                .collect();
            if !hits.is_empty() {
                // Equal scores stay in alphabetical order, which is the order of `items`.
                hits.sort_by_key(|&(s, n)| (std::cmp::Reverse(s), n));
                return hits.into_iter().map(|h| h.1).collect();
            }
        }
        vec![]
    }

    fn score(&mut self, item: &Item, folder: Option<&str>) -> Option<u32> {
        (0..self.words.len()).map(|w| self.best(w, item, folder).map(|b| b.0)).sum()
    }

    /// The strongest field for one word: (score, field). The folder comes last.
    fn best(&mut self, word: usize, item: &Item, folder: Option<&str>) -> Option<(u32, usize)> {
        let fields = item.search.iter().map(|f| f.1.as_str()).chain(folder);
        let mut top: Option<(u32, usize)> = None;
        for (n, text) in fields.enumerate() {
            if let Some(s) = self.field(word, text, n) {
                if top.is_none_or(|t| s > t.0) {
                    top = Some((s, n));
                }
            }
        }
        top
    }

    fn field(&mut self, word: usize, text: &str, n: usize) -> Option<u32> {
        let (raw, atom) = &self.words[word];
        let len = raw.chars().count() as u32;
        let bonus = match n { NAME => 24, SUBTITLE => 16, _ => 0 };
        if self.typos {
            return near(raw, text).then_some(len * 10 + bonus);
        }
        let mut buf = vec![];
        let s = atom.score(Utf32Str::new(text, &mut buf), &mut self.matcher)? as u32;
        // Letters scattered across a long address aren't a real match.
        let floor = if n <= SUBTITLE { 15 } else { 21 };
        (s >= len * floor).then_some(s + bonus)
    }

    pub fn marks(&mut self, item: &Item, folder: Option<&str>) -> Marks {
        let mut m = Marks::default();
        let mut buf = vec![];
        for w in 0..self.words.len() {
            let Some((_, n)) = self.best(w, item, folder) else { continue };
            if n == NAME {
                self.words[w].1.indices(Utf32Str::new(&item.name, &mut buf), &mut self.matcher, &mut m.name);
                continue;
            }
            let (label, text) = match item.search.get(n) {
                Some((l, t)) => (l.as_str(), t.as_str()),
                None => ("Folder", folder.unwrap_or("")),
            };
            if m.line.as_deref().is_some_and(|l| l != text) {
                continue;
            }
            m.line = Some(text.to_owned());
            m.label = (n > SUBTITLE).then(|| label.to_owned());
            self.words[w].1.indices(Utf32Str::new(text, &mut buf), &mut self.matcher, &mut m.line_at);
        }
        m.name.sort_unstable();
        m.line_at.sort_unstable();
        m
    }
}

/// True if a word in `text` starts with something one edit away from `word`:
/// a wrong, missing, extra or swapped letter.
fn near(word: &str, text: &str) -> bool {
    let w: Vec<char> = word.chars().collect();
    if w.len() < 4 {
        return false;
    }
    let text = text.to_lowercase();
    text.split(|c: char| !c.is_alphanumeric()).any(|t| {
        let t: Vec<char> = t.chars().take(w.len() + 1).collect();
        (w.len() - 1..=t.len()).any(|n| one_edit(&w, &t[..n]))
    })
}

fn one_edit(a: &[char], b: &[char]) -> bool {
    let start = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let (a, b) = (&a[start..], &b[start..]);
    match (a.len() as isize - b.len() as isize, a, b) {
        (0, [], []) => true,
        (0, [x, y, ra @ ..], [p, q, rb @ ..]) if x == q && y == p && ra == rb => true,
        (0, ..) => a[1..] == b[1..],
        (1, ..) => a[1..] == *b,
        (-1, ..) => *a == b[1..],
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{crypto::SymKey, model::Keys};
    use serde_json::json;

    fn vault(rows: &[(&str, &str, &str)]) -> Vec<Item> {
        let keys = Keys { user: SymKey::generate(), orgs: Default::default() };
        let e = |s: &str| keys.user.encrypt(s.as_bytes());
        rows.iter().map(|(n, u, w)| Item::from_raw(json!({"id": n, "type": 1, "name": e(n),
            "login": {"username": e(u), "password": e("hunter2secret"), "uris": [{"uri": e(w)}]},
            "fields": [{"type": 0, "name": e("Extension"), "value": e(&format!("x{}", n.len()))},
                       {"type": 1, "name": e("Pin"), "value": e("998877")}]}), &keys).unwrap()).collect()
    }
    fn find<'a>(items: &'a [Item], q: &str) -> Vec<&'a str> {
        let mut f = Finder::default();
        f.set(q);
        let all: Vec<usize> = (0..items.len()).collect();
        f.search(items, &all, |_| Some("Accounting")).into_iter().map(|n| items[n].name.as_str()).collect()
    }

    #[test]
    fn finds_people_sites_and_typos() {
        let v = vault(&[
            ("File server", "john.smith@northquay.example", "https://files.example"),
            ("Github", "dana", "https://github.example"),
            ("Mail admin", "jane.doe", "https://webmail.example"),
            ("Smithfield Market", "orders", "https://market.example"),
        ]);
        assert_eq!(find(&v, "jsmith"), ["File server"]);
        assert_eq!(find(&v, "john file"), ["File server"]);
        assert_eq!(find(&v, "smith")[0], "Smithfield Market");
        assert!(find(&v, "smith").contains(&"File server"));
        assert_eq!(find(&v, "ghub"), ["Github"]);
        assert_eq!(find(&v, "webmail"), ["Mail admin"]);
        assert_eq!(find(&v, "jhon"), ["File server"]);
        assert_eq!(find(&v, "accounting").len(), 4);
        assert!(find(&v, "zzzz").is_empty());
        assert!(find(&v, "hunter2secret").is_empty() && find(&v, "998877").is_empty(), "secrets aren't searchable");
    }

    #[test]
    fn stays_fast_on_a_big_vault() {
        let rows: Vec<(String, String, String)> = (0..5000).map(|n| (format!("Service number {n}"), format!("person{n}@company.example"), format!("https://site{n}.example/login"))).collect();
        let v = vault(&rows.iter().map(|r| (r.0.as_str(), r.1.as_str(), r.2.as_str())).collect::<Vec<_>>());
        let t = std::time::Instant::now();
        assert_eq!(find(&v, "person4321")[0], "Service number 4321");
        println!("5000 items searched in {:?}", t.elapsed());
    }
}
