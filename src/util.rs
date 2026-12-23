//! One-time codes and password generation.

use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, seq::SliceRandom, Rng};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub struct Totp {
    secret: Zeroizing<Vec<u8>>,
    digits: u32,
    period: u64,
    alg: Alg,
}
#[derive(PartialEq)]
enum Alg {
    Sha1,
    Sha256,
    Sha512,
}

impl Totp {
    /// Accepts a bare base32 secret or an `otpauth://` link.
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let mut t = Totp { secret: Zeroizing::new(vec![]), digits: 6, period: 30, alg: Alg::Sha1 };
        if s.to_ascii_lowercase().starts_with("otpauth://") {
            for kv in s.split_once('?')?.1.split('&') {
                let (k, v) = kv.split_once('=')?;
                match k.to_ascii_lowercase().as_str() {
                    "secret" => t.secret = base32(&v.replace("%3D", ""))?,
                    "digits" => t.digits = v.parse().ok().filter(|d| (1..=9).contains(d))?,
                    "period" => t.period = v.parse().ok().filter(|p| *p > 0)?,
                    "algorithm" => {
                        t.alg = match v.to_ascii_uppercase().as_str() {
                            "SHA1" => Alg::Sha1,
                            "SHA256" => Alg::Sha256,
                            "SHA512" => Alg::Sha512,
                            _ => return None,
                        }
                    }
                    _ => {}
                }
            }
        } else if s.contains("://") {
            return None;
        } else {
            t.secret = base32(s)?;
        }
        (!t.secret.is_empty()).then_some(t)
    }

    /// The code at `now` (unix seconds) and the seconds it stays valid.
    pub fn code(&self, now: u64) -> (String, u64) {
        let msg = (now / self.period).to_be_bytes();
        macro_rules! mac {
            ($h:ty) => {{
                let mut m = <Hmac<$h> as Mac>::new_from_slice(&self.secret).expect("any length");
                m.update(&msg);
                m.finalize().into_bytes().to_vec()
            }};
        }
        let h = match self.alg {
            Alg::Sha1 => mac!(sha1::Sha1),
            Alg::Sha256 => mac!(sha2::Sha256),
            Alg::Sha512 => mac!(sha2::Sha512),
        };
        let o = (h[h.len() - 1] & 15) as usize;
        let n = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]);
        let code = format!("{:0w$}", n % 10u32.pow(self.digits), w = self.digits as usize);
        (code, self.period - now % self.period)
    }

    pub fn period(&self) -> u64 {
        self.period
    }
}

fn base32(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    let (mut out, mut acc, mut bits) = (Zeroizing::new(vec![]), 0u32, 0);
    for c in s.bytes().filter(|c| !matches!(c, b' ' | b'-' | b'=')) {
        let v = match c.to_ascii_uppercase() {
            c @ b'A'..=b'Z' => c - b'A',
            c @ b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        acc = (acc << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// A server date as "Dec 3, 2026, 19 days ago".
pub fn when(iso: &str, now: u64) -> String {
    let Ok(t) = time::OffsetDateTime::parse(iso, &time::format_description::well_known::Rfc3339) else { return "Unknown date".into() };
    let ago = (now as i64 - t.unix_timestamp()).max(0);
    let many = |n: i64, unit: &str| if n == 1 { format!("1 {unit} ago") } else { format!("{n} {unit}s ago") };
    let rel = match ago {
        0..=59 => "just now".into(),
        60..=3599 => many(ago / 60, "minute"),
        3600..=86_399 => many(ago / 3600, "hour"),
        86_400..=5_183_999 => many(ago / 86_400, "day"),
        5_184_000..=63_071_999 => many(ago / 2_592_000, "month"),
        _ => many(ago / 31_536_000, "year"),
    };
    format!("{} {}, {}, {rel}", &t.month().to_string()[..3], t.day(), t.year())
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Style {
    /// Random letters, digits and symbols.
    Random,
    /// Several unrelated dictionary words, the way xkcd 936 suggests.
    Words,
    /// Made-up words that can be pronounced.
    Memorable,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Recipe {
    pub style: Style,
    pub length: usize,
    pub symbols: bool,
    pub words: usize,
    pub separator: String,
    pub capitals: bool,
    pub number: bool,
    pub parts: usize,
}

impl Default for Recipe {
    fn default() -> Self {
        Recipe { style: Style::Random, length: 20, symbols: true, words: 5, separator: "-".into(), capitals: true, number: true, parts: 3 }
    }
}

/// The EFF's long word list (CC BY 3.0 US, Electronic Frontier Foundation).
fn words() -> &'static [&'static str] {
    static LIST: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    LIST.get_or_init(|| include_str!("../assets/words.txt").lines().collect())
}
const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"!@#$%^&*-_=+?";
const CONSONANTS: &[u8] = b"bdfghjklmnprstvz";
const VOWELS: &[u8] = b"aeiou";
const SYLLABLES: usize = 3;

fn pick<T: Copy>(from: &[T]) -> T {
    from[OsRng.gen_range(0..from.len())]
}

impl Recipe {
    pub fn make(&self) -> Zeroizing<String> {
        let capital = |w: &str| match w.split_at_checked(1) {
            Some((a, b)) if self.capitals => format!("{}{b}", a.to_uppercase()),
            _ => w.to_owned(),
        };
        let mut parts: Vec<Zeroizing<String>> = match self.style {
            Style::Random => return self.random(),
            Style::Words => (0..self.words).map(|_| Zeroizing::new(capital(pick(words())))).collect(),
            Style::Memorable => (0..self.parts).map(|_| {
                let w: Zeroizing<String> = Zeroizing::new((0..SYLLABLES).flat_map(|_| [pick(CONSONANTS) as char, pick(VOWELS) as char]).collect());
                Zeroizing::new(capital(&w))
            }).collect(),
        };
        if self.number {
            parts.push(Zeroizing::new(OsRng.gen_range(10..100).to_string()));
        }
        let mut out = Zeroizing::new(String::with_capacity(128));
        for (n, p) in parts.iter().enumerate() {
            if n > 0 {
                out.push_str(&self.separator);
            }
            out.push_str(p);
        }
        out
    }

    /// At least one character from every chosen set. Look-alikes (I, l, 1, O, 0) are left out.
    fn random(&self) -> Zeroizing<String> {
        let mut sets: Vec<&[u8]> = vec![LOWER, UPPER, DIGITS];
        if self.symbols {
            sets.push(SYMBOLS);
        }
        let all = sets.concat();
        let mut out: Vec<u8> = sets.iter().map(|s| pick(s)).collect();
        while out.len() < self.length {
            out.push(pick(&all));
        }
        out.shuffle(&mut OsRng);
        Zeroizing::new(String::from_utf8(out).expect("ascii"))
    }

    /// Bits of randomness, assuming an attacker knows the recipe.
    pub fn bits(&self) -> f64 {
        let number = if self.number { 90f64.log2() } else { 0.0 };
        match self.style {
            Style::Random => {
                let n = LOWER.len() + UPPER.len() + DIGITS.len() + if self.symbols { SYMBOLS.len() } else { 0 };
                self.length as f64 * (n as f64).log2()
            }
            Style::Words => self.words as f64 * (words().len() as f64).log2() + number,
            Style::Memorable => (self.parts * SYLLABLES) as f64 * ((CONSONANTS.len() * VOWELS.len()) as f64).log2() + number,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc6238_vectors() {
        let t = Totp::parse("otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8").unwrap();
        assert_eq!(t.code(59).0, "94287082");
        assert_eq!(t.code(1111111109).0, "07081804");
        assert_eq!(t.code(59).1, 1);
        assert!(Totp::parse("not base32!").is_none());
    }
    #[test]
    fn dates_read_well() {
        let at = |s: &str| time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).unwrap().unix_timestamp() as u64;
        let now = at("2026-12-22T12:00:00Z");
        assert_eq!(when("2026-12-03T10:00:00.1234567Z", now), "Dec 3, 2026, 19 days ago");
        assert_eq!(when("2026-12-22T11:59:30Z", now), "Dec 22, 2026, just now");
        assert_eq!(when("2024-01-05T00:00:00Z", now), "Jan 5, 2024, 2 years ago");
        assert_eq!(when("", now), "Unknown date");
    }

    #[test]
    fn generators() {
        let r = Recipe { length: 12, ..Default::default() };
        for _ in 0..200 {
            let p = r.make();
            assert_eq!(p.len(), 12);
            assert!(p.bytes().any(|c| c.is_ascii_digit()) && p.bytes().any(|c| c.is_ascii_punctuation()));
        }
        assert_eq!(words().len(), 7776);
        let w = Recipe { style: Style::Words, words: 4, separator: " ".into(), capitals: false, number: false, ..r.clone() }.make();
        assert!(w.split(' ').count() == 4 && w.split(' ').all(|x| words().contains(&x)), "{}", *w);
        let m = Recipe { style: Style::Memorable, ..Default::default() };
        let p = m.make();
        assert_eq!(p.split('-').map(str::len).collect::<Vec<_>>(), [6, 6, 6, 2]);
        assert!((60.0..70.0).contains(&m.bits()) && Recipe { style: Style::Words, ..r }.bits() > 64.0);
    }
}
