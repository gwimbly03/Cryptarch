use super::{from_shell, json, Palette};
use std::{path::Path, sync::RwLock};

use std::sync::atomic::{AtomicUsize, Ordering};

static SELECTED: AtomicUsize = AtomicUsize::new(0);
static COLORS: RwLock<[Option<Palette>; 2]> = RwLock::new([None; 2]);

pub(super) fn select(theme: &str) {
    SELECTED.store(
        match theme {
            "gtk" => 1,
            "qt" => 2,
            _ => 0,
        },
        Ordering::Relaxed,
    );
}

pub(super) fn get(theme: &str) -> Option<Palette> {
    COLORS.read().unwrap()[usize::from(theme == "qt")]
}

pub(super) fn refresh() -> bool {
    let selected = SELECTED.load(Ordering::Relaxed);
    if selected == 0 {
        return false;
    }
    let Some(root) = dirs::config_dir() else {
        return false;
    };
    let next = if selected == 1 { gtk(&root) } else { qt(&root) };
    std::mem::replace(&mut COLORS.write().unwrap()[selected - 1], next) != next
}

fn read(path: &Path) -> Option<String> {
    let meta = path.metadata().ok()?;
    if !meta.is_file() || meta.len() > 512 * 1024 {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

fn ini<'a>(data: &'a str, section: &str, key: &str) -> Option<&'a str> {
    let mut active = false;
    for line in data.lines().map(str::trim) {
        if line.starts_with('[') {
            active = line.strip_prefix('[')?.strip_suffix(']')? == section;
        } else if active {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim() == key {
                    return Some(v.trim().trim_matches('"'));
                }
            }
        }
    }
    None
}

fn colors(
    base: &str,
    text: &str,
    accent: Option<&str>,
    panel: Option<&str>,
    button: Option<&str>,
) -> Option<Palette> {
    if base.eq_ignore_ascii_case(text) {
        return None;
    }
    from_shell(
        &json!({"base":base,"text":text,"blue":accent,"mantle":panel,"surface0":button,
        "green":"#32995b","red":"#da4242","peach":"#338eae"}),
    )
}

fn css(data: &str) -> Option<Palette> {
    let mut defs = std::collections::HashMap::new();
    for stmt in data.split(';') {
        if let Some((_, rule)) = stmt.rsplit_once("@define-color") {
            let mut words = rule.split_whitespace();
            if let (Some(name), Some(value)) = (words.next(), words.next()) {
                defs.insert(name, value);
            }
        }
    }
    let lookup = |names: &[&str]| {
        names.iter().find_map(|name| {
            let mut value = *defs.get(name)?;
            for _ in 0..8 {
                if value.starts_with('#') {
                    return Some(value);
                }
                value = *defs.get(value.strip_prefix('@')?)?;
            }
            None
        })
    };
    colors(
        lookup(&["window_bg_color", "theme_bg_color", "view_bg_color"])?,
        lookup(&["window_fg_color", "theme_fg_color", "view_fg_color"])?,
        lookup(&["accent_bg_color", "accent_color", "theme_selected_bg_color"]),
        lookup(&["sidebar_bg_color"]),
        lookup(&["card_bg_color"]),
    )
}

fn gtk(root: &Path) -> Option<Palette> {
    for version in ["gtk-4.0", "gtk-3.0"] {
        let dir = root.join(version);
        let Some(data) = read(&dir.join("gtk.css")) else {
            continue;
        };
        let mut expanded = String::new();
        for line in data.lines() {
            if let Some(import) = line.trim().strip_prefix("@import ") {
                let name = import
                    .trim_end_matches(';')
                    .trim()
                    .trim_start_matches("url(")
                    .trim_end_matches(')')
                    .trim_matches(['"', '\'']);
                if name.ends_with(".css") && Path::new(name).file_name() == Some(name.as_ref()) {
                    if let Some(content) = read(&dir.join(name)) {
                        expanded.push_str(&content);
                    }
                }
            }
            expanded.push_str(line);
            expanded.push('\n');
        }
        if let Some(p) = css(&expanded) {
            return Some(p);
        }
    }
    None
}

fn kde(data: &str) -> Option<Palette> {
    let rgb = |section, key| {
        let mut parts = ini(data, section, key)?
            .split(',')
            .map(|s| s.trim().parse::<u8>().ok());
        Some(format!(
            "#{:02x}{:02x}{:02x}",
            parts.next()??,
            parts.next()??,
            parts.next()??
        ))
    };
    colors(
        &rgb("Colors:Window", "BackgroundNormal")?,
        &rgb("Colors:Window", "ForegroundNormal")?,
        rgb("Colors:Selection", "BackgroundNormal").as_deref(),
        None,
        rgb("Colors:Button", "BackgroundNormal").as_deref(),
    )
}

fn qtct(data: &str) -> Option<Palette> {
    // QPalette::ColorRole order, with alpha in the high byte.
    let roles: Vec<_> = ini(data, "ColorScheme", "active_colors")?
        .split(',')
        .map(str::trim)
        .collect();
    let role = |i: usize| {
        let s = roles.get(i)?.strip_prefix('#')?;
        let rgb = if s.len() == 8 { s.get(2..)? } else { s };
        Some(format!("#{rgb}"))
    };
    colors(
        &role(10)?,
        &role(0)?,
        role(12).as_deref(),
        None,
        role(1).as_deref(),
    )
}

fn qt(root: &Path) -> Option<Palette> {
    for tool in ["qt6ct", "qt5ct"] {
        let Some(data) = read(&root.join(tool).join(format!("{tool}.conf"))) else {
            continue;
        };
        let setting = |key| ini(&data, "Appearance", key);
        if setting("custom_palette") == Some("true") {
            if let Some(p) = setting("color_scheme_path")
                .map(Path::new)
                .filter(|p| p.is_absolute())
                .and_then(read)
                .and_then(|s| qtct(&s))
            {
                return Some(p);
            }
        }
        if setting("style").is_some_and(|s| s.to_ascii_lowercase().starts_with("kvantum")) {
            if let Some(p) = kvantum(&root.join("Kvantum")) {
                return Some(p);
            }
        }
    }
    kde(&read(&root.join("kdeglobals"))?)
}

fn kvantum(dir: &Path) -> Option<Palette> {
    let config = read(&dir.join("kvantum.kvconfig"))?;
    let name = ini(&config, "General", "theme")?;
    if Path::new(name).file_name()? != name {
        return None;
    }
    let data = read(&dir.join(name).join(format!("{name}.kvconfig")))?;
    let get = |key| ini(&data, "GeneralColors", key);
    colors(
        get("window.color")?,
        get("window.text.color")?,
        get("highlight.color"),
        get("base.color"),
        get("button.color"),
    )
}

#[test]
fn desktop_colors() {
    let gtk = css("@define-color bg #112233; @define-color window_bg_color @bg; @define-color window_fg_color #ffffff;").unwrap();
    assert_eq!(gtk.base, 0x112233);
    assert!(css("@define-color window_bg_color @window_bg_color;").is_none());
    assert!(
        kde("[Colors:Window]\nBackgroundNormal=255,250,245\nForegroundNormal=0,0,0")
            .unwrap()
            .light
    );
    assert_eq!(qtct("[ColorScheme]\nactive_colors=#ffffffff,#ff222222,0,0,0,0,0,0,0,0,#ff123456,0,#ffabcdef").unwrap().base,0x123456);
}

#[test]
#[ignore = "requires a configured desktop"]
fn local_palettes() {
    let dir = dirs::config_dir().unwrap();
    for p in [gtk(&dir), qt(&dir)] {
        let p = p.unwrap();
        println!("background #{:06x}, accent #{:06x}", p.base, p.spark);
    }
}
