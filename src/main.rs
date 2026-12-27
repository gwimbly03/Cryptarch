#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! Usage: cryptarch [--background | --quick]
//!
//! The app outlives its window: this thread opens a window when one is wanted
//! and waits in between, while the engine, tray and shortcut run on their own.
//!
//! Browsers start the same program to reach the app; see `relay`.

use cryptarch::{bridge, platform::{Hub, Signal}, relay, store::Store, ui::{App, Window}, update};
use eframe::egui;
use std::{cell::RefCell, rc::Rc};

struct Shell(Rc<RefCell<App>>);

impl eframe::App for Shell {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.0.borrow_mut().update(ctx);
    }
    fn clear_color(&self, _: &egui::Visuals) -> [f32; 4] {
        cryptarch::ui::backdrop()
    }
}

fn main() -> eframe::Result {
    if relay::wanted(std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned())) {
        relay::run();
        return Ok(());
    }
    let has = |flag: &str| std::env::args().skip(1).any(|a| a == flag);
    let (background, quick) = (has("--background"), has("--quick"));
    if has("--updated") {
        // The version before this one is on its way out.
        for _ in 0..100 {
            if !bridge::poke(Store::open().dir(), "ping") {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    // One copy at a time: hand the request to the one already running.
    if bridge::poke(Store::open().dir(), if quick { "quick" } else if background { "ping" } else { "show" }) {
        return Ok(());
    }
    update::tidy();
    bridge::mend(Store::open().dir());
    cryptarch::ui::watch_colors();
    let (hub, signals) = Hub::new();
    if !background {
        hub.send(if quick { Signal::Quick } else { Signal::Show });
    }
    let app = Rc::new(RefCell::new(App::new(hub, signals)));
    loop {
        let window = app.borrow_mut().next();
        let Some(window) = window else {
            let updated = app.borrow_mut().updated();
            drop(app);
            if let Some(exe) = updated {
                update::restart(&exe);
            }
            return Ok(());
        };
        let mut view = egui::ViewportBuilder::default().with_title("Cryptarch").with_app_id("cryptarch");
        if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../assets/cryptarch-small.png")) {
            view = view.with_icon(icon);
        }
        view = match window {
            Window::Main => view.with_inner_size([1040.0, 680.0]).with_min_inner_size([760.0, 460.0]),
            Window::Quick => view.with_inner_size([600.0, 420.0]).with_decorations(false).with_resizable(false).with_always_on_top().with_taskbar(false),
        };
        let shell = app.clone();
        eframe::run_native(
            "Cryptarch",
            eframe::NativeOptions {
                viewport: view,
                centered: window == Window::Quick,
                // Hyprland can withhold frame callbacks for covered windows.
                // Keep the event loop free to answer Wayland pings during swaps.
                vsync: !(cfg!(target_os = "linux")
                    && std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE").is_some()
                    && std::env::var_os("WAYLAND_DISPLAY").is_some()),
                ..Default::default()
            },
            Box::new(move |cc| {
                shell.borrow_mut().opened(&cc.egui_ctx);
                Ok(Box::new(Shell(shell)))
            }),
        )?;
        app.borrow_mut().closed();
    }
}
