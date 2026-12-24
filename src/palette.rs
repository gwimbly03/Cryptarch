//! The app's colours: its own dark and light sets, or a set made from the live
//! colours of the Serpantinum desktop shell. The shell keeps one small file up
//! to date, whether its colours come from the wallpaper or from a preset.

use serde_json::{json, Map, Value};
use std::{path::PathBuf, sync::RwLock, time::{Duration, SystemTime}};

macro_rules! palette {
    ($($name:ident $dark:literal $light:literal)*) => {
        #[derive(Clone, Copy, PartialEq, Debug)]
        pub struct Palette {
            pub light: bool,
            $(pub $name: u32,)*
            /// Item tiles: (background, letter).
            pub tiles: [(u32, u32); 7],
        }
        pub const DARK: Palette = Palette { light: false, $($name: $dark,)* tiles: TILES };
        pub const LIGHT: Palette = Palette { light: true, $($name: $light,)* tiles: PALE };
    };
}
palette! {
    base    0x14161B 0xFBF9F5
    panel   0x1B1E25 0xF1ECE3
    raised  0x272B35 0xE8E1D5
    edge    0x343A47 0xDCD3C3
    ink     0xECEEF2 0x26231F
    muted   0xA3AAB8 0x5C554B
    faint   0x7F8796 0x766E62
    well    0x0E1014 0xFFFFFF
    spark   0xFFB454 0x985700
    alert   0xFF8B7A 0xA93C22
    good    0x8FD39A 0x3F6B22
    symbol  0x7FD1E0 0x0B6470
    choice_fill 0x4D3A1A 0xF6D9AE
    shard   0xE3E6EC 0x3A352E
    shard2  0x8A92A1 0x8F8779
}
const TILES: [(u32, u32); 7] = [
    (0x4A3416, 0xFFC578), (0x1C4034, 0x8FE3BC), (0x1D3A5C, 0x9CCBFF), (0x522A31, 0xFFB0B4),
    (0x3A3160, 0xCDBDFF), (0x3F401B, 0xE3E08A), (0x17434C, 0x8FE2EE),
];
/// The same hues the other way round: pale tile, dark letter.
const PALE: [(u32, u32); 7] = {
    let mut out = TILES;
    let mut i = 0;
    while i < out.len() {
        out[i] = (mix(TILES[i].1, 0xFFFFFF, 45), TILES[i].0);
        i += 1;
    }
    out
};

static SHELL: RwLock<Option<Palette>> = RwLock::new(None);

/// The desktop shell's colours, when it runs here.
pub fn shell() -> Option<Palette> {
    *SHELL.read().unwrap()
}

#[cfg(target_os = "linux")]
mod linux;

/// Named palettes use the same contrast and browser conversion as the shell.
pub static PRESETS: std::sync::LazyLock<Vec<(&str, &str, Palette)>> = std::sync::LazyLock::new(|| {
    [
        ("mocha", "Catppuccin Mocha", "1e1e2e", "cdd6f4", "cba6f7", "a6e3a1", "f38ba8", "89dceb"),
        ("latte", "Catppuccin Latte", "eff1f5", "4c4f69", "8839ef", "40a02b", "d20f39", "1e66f5"),
        ("tokyo-night", "Tokyo Night", "1a1b26", "c0caf5", "7aa2f7", "9ece6a", "f7768e", "bb9af7"),
        ("gruvbox", "Gruvbox", "282828", "ebdbb2", "fabd2f", "b8bb26", "fb4934", "83a598"),
        ("dracula", "Dracula", "282a36", "f8f8f2", "bd93f9", "50fa7b", "ff5555", "ff79c6"),
        ("cyberpunk", "Cyberpunk", "100d26", "f2efff", "fcee09", "00ffc8", "ff3864", "00eaff"),
        ("nord", "Nord", "2e3440", "eceff4", "88c0d0", "a3be8c", "bf616a", "b48ead"),
        ("rose-pine", "Rosé Pine", "191724", "e0def4", "ebbcba", "9ccfd8", "eb6f92", "c4a7e7"),
        ("solarized", "Solarized Light", "fdf6e3", "586e75", "268bd2", "859900", "dc322f", "6c71c4"),
        ("one-dark", "One Dark", "282c34", "abb2bf", "61afef", "98c379", "e06c75", "c678dd"),
    ].into_iter().map(|(id, name, base, text, accent, green, red, symbol)| {
        let p = from_shell(&json!({
            "base": format!("#{base}"), "text": format!("#{text}"), "blue": format!("#{accent}"),
            "green": format!("#{green}"), "red": format!("#{red}"), "peach": format!("#{symbol}")
        })).expect("valid preset colors");
        (id, name, p)
    }).collect()
});

pub fn resolve(theme: &str) -> Option<Palette> {
    #[cfg(target_os = "linux")]
    linux::select(theme);
    match theme {
        "shell" => shell(),
        #[cfg(target_os = "linux")]
        "gtk" | "qt" => linux::get(theme),
        _ => PRESETS.iter().find(|p| p.0 == theme).map(|p| p.2),
    }
}

/// What the browser extension should look like: a theme's name, or colours.
pub fn for_browser(theme: &str) -> Value {
    let Some(p) = resolve(theme) else {
        return if matches!(theme, "shell" | "gtk" | "qt") { "system".into() } else { theme.into() };
    };
    let hex = |c: u32| format!("#{c:06x}");
    json!({
        "light": p.light, "base": hex(p.base), "panel": hex(p.panel), "raised": hex(p.raised), "edge": hex(p.edge),
        "text": hex(p.ink), "muted": hex(p.muted), "spark": hex(p.spark), "lift": hex(mix(p.spark, p.ink, 25)),
        "alert": hex(p.alert), "good": hex(p.good), "well": hex(p.well), "symbol": hex(p.symbol), "bar": hex(p.faint),
        "tiles": p.tiles.map(|(b, f)| [hex(b), hex(f)]),
    })
}

/// Read the shell's colours now, and again each time they change.
pub fn watch(changed: impl Fn() + Send + 'static) {
    let Some(path) = file() else { return };
    let stamp = |p: &PathBuf| std::fs::metadata(p).ok().map(|m| (m.modified().unwrap_or(SystemTime::UNIX_EPOCH), m.len()));
    let mut seen = stamp(&path);
    *SHELL.write().unwrap() = read(&path);
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(700));
        #[cfg(target_os = "linux")]
        if linux::refresh() { changed(); }
        let now = stamp(&path);
        if now == seen {
            continue;
        }
        seen = now;
        // Half-written or removed: keep the colours we have.
        let Some(p) = read(&path) else { continue };
        if SHELL.write().unwrap().replace(p) != Some(p) {
            changed();
        }
    });
}

/// Where the shell keeps its colours, found the way the shell itself does.
fn file() -> Option<PathBuf> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let var = |n: &str| std::env::var_os(n).filter(|v| !v.is_empty()).map(PathBuf::from);
    var("QS_COLORS_JSON").or_else(|| {
        let dir = var("QS_STATE_DIR").or_else(|| {
            var("XDG_STATE_HOME").or_else(|| Some(var("HOME")?.join(".local/state"))).map(|d| d.join("serpantinum"))
        })?;
        Some(dir.join("qs_colors.json"))
    })
}

fn read(path: &PathBuf) -> Option<Palette> {
    if std::fs::metadata(path).ok()?.len() > 64 * 1024 {
        return None;
    }
    from_shell(&serde_json::from_slice(&std::fs::read(path).ok()?).ok()?)
}

fn from_shell(v: &Value) -> Option<Palette> {
    let map: &Map<String, Value> = v.get("colors").unwrap_or(v).as_object()?;
    let get = |n: &str| {
        let h = map.get(n)?.as_str()?.strip_prefix('#')?;
        (h.len() == 6).then(|| u32::from_str_radix(h, 16).ok()).flatten()
    };
    let (base, text) = (get("base")?, get("text")?);
    let light = luminance(base) > luminance(text);
    let far = if light { 0x000000 } else { 0xFFFFFF };
    let panel = get("mantle").unwrap_or(mix(base, text, 4));
    let raised = get("surface0").unwrap_or(mix(base, text, 10));
    let backs = [base, panel, raised];
    let ink = readable(text, far, &backs, 7.0);
    // Some themes use one shade for every surface; borders must still show.
    let edge = [get("surface1"), get("surface2")].into_iter().flatten()
        .find(|c| contrast(*c, raised) >= 1.15 && contrast(*c, ink) >= 4.5).unwrap_or(mix(raised, ink, 14));
    let hue = |names: &[&str]| readable(names.iter().find_map(|n| get(n)).unwrap_or(ink), ink, &backs, 4.5);
    let (spark, good, symbol, alert) = (hue(&["blue", "mauve"]), hue(&["green", "teal"]), hue(&["peach", "teal"]), hue(&["red"]));
    let muted = readable(get("subtext0").unwrap_or(mix(ink, base, 30)), ink, &backs, 4.5);
    let tile = |c: u32| {
        let back = mix(base, c, 24);
        (back, readable(c, far, &[back], 4.5))
    };
    Some(Palette {
        light, base, panel, raised, edge, ink, muted,
        faint: readable(mix(muted, base, 22), ink, &[base, panel], 4.5),
        well: if light { mix(base, 0xFFFFFF, 60) } else { mix(base, 0x000000, 30) },
        spark, alert, good, symbol,
        choice_fill: (0..28).rev().map(|n| mix(base, spark, n)).find(|c| contrast(ink, *c) >= 4.5).unwrap_or(raised),
        shard: ink, shard2: muted,
        tiles: [spark, good, symbol, mix(spark, good, 50), mix(spark, symbol, 50), mix(good, symbol, 50), muted].map(tile),
    })
}

/// `a` with `percent` of `b` mixed in.
const fn mix(a: u32, b: u32, percent: u32) -> u32 {
    const fn part(a: u32, b: u32, shift: u32, p: u32) -> u32 {
        ((((a >> shift) & 255) * (100 - p) + ((b >> shift) & 255) * p + 50) / 100) << shift
    }
    part(a, b, 16, percent) | part(a, b, 8, percent) | part(a, b, 0, percent)
}

/// `c`, moved towards `goal` only as far as needed to be read on all of `backs`.
fn readable(c: u32, goal: u32, backs: &[u32], least: f32) -> u32 {
    (0..=20).map(|n| mix(c, goal, n * 5)).find(|c| backs.iter().all(|b| contrast(*c, *b) >= least)).unwrap_or(goal)
}

fn luminance(c: u32) -> f32 {
    let part = |shift: u32| {
        let v = ((c >> shift) & 255) as f32 / 255.0;
        if v <= 0.04045 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
    };
    0.2126 * part(16) + 0.7152 * part(8) + 0.0722 * part(0)
}

fn contrast(a: u32, b: u32) -> f32 {
    let (a, b) = (luminance(a), luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(name: &str, v: &Value) {
        let p = from_shell(v).unwrap_or_else(|| panic!("{name} not understood"));
        for (what, c) in [("ink", p.ink), ("muted", p.muted), ("spark", p.spark), ("alert", p.alert), ("good", p.good), ("symbol", p.symbol)] {
            for back in [p.base, p.panel, p.raised] {
                assert!(contrast(c, back) >= 4.45, "{name}: {what} is hard to read ({:.1})", contrast(c, back));
            }
        }
        assert!(contrast(p.ink, p.choice_fill) >= 4.45, "{name}: selected text");
        assert!(contrast(p.ink, p.edge) >= 4.45, "{name}: text on a hovered button");
        assert!(contrast(p.edge, p.raised) > 1.05, "{name}: borders vanish");
        assert!(p.tiles.iter().all(|(b, f)| contrast(*b, *f) >= 4.45), "{name}: tiles");
    }

    #[test]
    fn presets_reach_the_browser_and_keep_text_readable() {
        for &(id, name, p) in PRESETS.iter() {
            assert_eq!(for_browser(id)["base"], format!("#{:06x}", p.base));
            for bg in [p.base, p.panel, p.raised] {
                for fg in [p.ink, p.muted, p.spark, p.alert, p.good, p.symbol] {
                    assert!(contrast(fg, bg) >= 4.45, "{name}");
                }
            }
        }
    }

    #[test]
    fn shell_colours_stay_readable() {
        // Made from a wallpaper (dark), and two presets in the shell's other shape.
        check("wallpaper", &json!({"base": "#0b0e14", "mantle": "#191c22", "crust": "#101319", "text": "#e1e2ea", "subtext0": "#c3c6d0", "subtext1": "#8d9199",
            "surface0": "#1d2026", "surface1": "#272a31", "surface2": "#32353c", "blue": "#a8c8ff", "green": "#bdc7dc", "peach": "#dbbce1", "red": "#ffb4ab"}));
        check("light", &json!({"name": "x", "colors": {"base": "#fffcf0", "mantle": "#f2f0e5", "text": "#100f0f", "subtext0": "#706f6c", "surface0": "#f2f0e5",
            "surface1": "#e6e4d9", "surface2": "#dad8ce", "blue": "#205ea6", "peach": "#da702c", "green": "#668000", "red": "#af3029"}}));
        check("one grey", &json!({"colors": {"base": "#282a36", "mantle": "#1f202a", "text": "#f8f8f2", "subtext0": "#6272a4", "surface0": "#44475a",
            "surface1": "#44475a", "surface2": "#44475a", "blue": "#8be9fd", "peach": "#ffb86c", "green": "#50fa7b", "red": "#ff5555"}}));
        check("almost empty", &json!({"base": "#444444", "text": "#555555"}));
        assert!(from_shell(&json!({"base": "red; }", "text": "#fff"})).is_none());
        assert!(from_shell(&json!([])).is_none());
        // With a copy of the shell at hand, try every preset it ships.
        if let Some(dir) = std::env::var_os("SERPANTINUM_THEMES") {
            let mut n = 0;
            for f in std::fs::read_dir(dir).unwrap().flatten() {
                let v: Value = serde_json::from_slice(&std::fs::read(f.path()).unwrap()).unwrap();
                if v.get("colors").is_some() {
                    check(&f.file_name().to_string_lossy(), &v);
                    n += 1;
                }
            }
            println!("{n} presets checked");
        }
    }
}
