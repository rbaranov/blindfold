//! The menu bar icon: how many requests wait for the owner, what happened last, and the way
//! into the window. The owner can hide it; the window stays reachable with `blindfold ui`.

use crate::broker::Broker;
use crate::lang::{self, Lang};
use crate::ui;
use std::time::{Duration, Instant};
use tao::event::{Event, StartCause};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
#[cfg(target_os = "macos")]
use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

pub enum UserEvent {
    Menu(String),
    /// The owner switched the icon on or off in the window.
    Tray(bool),
}

pub type Proxy = EventLoopProxy<UserEvent>;

/// What the menu shows; rebuilt only when this changes.
#[derive(PartialEq, Default, Clone)]
struct Snapshot {
    /// The menu is worded anew when the owner changes the language.
    lang: Lang,
    pending: Vec<(String, String)>,
    recent: Vec<String>,
    error: Option<String>,
}

fn shorten(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        format!("{}…", text.chars().take(max).collect::<String>())
    }
}

fn snapshot() -> Snapshot {
    let lang = lang::owner(&crate::store::home());
    let failed = |e: String| Snapshot {
        lang,
        error: Some(shorten(&lang.message(&e), 80)),
        ..Default::default()
    };
    let b = match Broker::open() {
        Ok(b) => b,
        Err(e) => return failed(e),
    };
    // The copies are caught up while the icon runs, whether or not the window is open.
    b.store.copy_out(false);
    let data = match b.store.read() {
        Ok(d) => d,
        Err(e) => return failed(e),
    };
    Snapshot {
        lang,
        pending: data
            .pending
            .iter()
            .map(|p| (p.id.clone(), shorten(&ui::present(&p.proposal, lang).0, 90)))
            .collect(),
        recent: ui::journal(b.audit.path(), 5)
            .iter()
            .map(|l| {
                let refs: Vec<&str> = l["refs"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                    .unwrap_or_default();
                shorten(
                    &format!(
                        "{}  {} · {} · {}",
                        crate::platform::local_hhmm(l["ts"].as_i64().unwrap_or(0)),
                        l["op"].as_str().unwrap_or(""),
                        lang.phrase(l["outcome"].as_str().unwrap_or("")),
                        refs.join(", ")
                    ),
                    90,
                )
            })
            .collect(),
        error: None,
    }
}

fn menu_for(s: &Snapshot) -> Menu {
    let menu = Menu::new();
    let lang = s.lang;
    let title = |text: &str| MenuItem::new(text, false, None);
    let item = |id: &str, text: String| MenuItem::with_id(id, text, true, None);
    if let Some(e) = &s.error {
        let _ = menu.append(&title(e));
    } else if s.pending.is_empty() {
        let _ = menu.append(&title(&lang.t("No requests", &[])));
    } else {
        let count = s.pending.len().to_string();
        let _ = menu.append(&title(
            &lang.t("Waiting for you: {count}", &[("count", &count)]),
        ));
        for (_, text) in s.pending.iter().take(6) {
            let _ = menu.append(&title(&format!("  {text}")));
        }
        let _ = menu.append(&item("requests", lang.t("Review and approve…", &[])));
    }
    let _ = menu.append(&PredefinedMenuItem::separator());
    if s.recent.is_empty() {
        let _ = menu.append(&title(&lang.t("The log is empty", &[])));
    }
    for line in &s.recent {
        let _ = menu.append(&title(line));
    }
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&item("open", lang.t("Open the window", &[])));
    let _ = menu.append(&item("hide", lang.t("Hide the icon", &[])));
    let _ = menu.append(&item("quit", lang.t("Quit", &[])));
    menu
}

/// A face with a band across the eyes, drawn as a template image: macOS colours it itself.
fn icon() -> Icon {
    const N: u32 = 36;
    let mut rgba = vec![0u8; (N * N * 4) as usize];
    let c = (N as f32 - 1.0) / 2.0;
    for y in 0..N {
        for x in 0..N {
            let (dx, dy) = (x as f32 - c, y as f32 - c);
            let d = (dx * dx + dy * dy).sqrt();
            let ring = (13.0..=15.5).contains(&d);
            let band = d < 15.5 && (dy + 2.0).abs() <= 3.5;
            let knot = (15.5..=17.5).contains(&dx) && (dy + 2.0).abs() <= 2.0;
            if ring || band || knot {
                rgba[((y * N + x) * 4 + 3) as usize] = 255;
            }
        }
    }
    Icon::from_rgba_with_scale(rgba, N, N, 2.0).expect("icon")
}

pub fn open_window(port: u16, token: &str) {
    crate::platform::open_url(&ui::url(port, token));
}

/// Runs the menu bar icon on the main thread and never returns. `start` receives the handle the
/// window's server uses to report a changed setting.
pub fn run(port: u16, token: String, start: impl FnOnce(Proxy)) -> ! {
    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    // No Dock icon and no app menu: Blindfold lives in the menu bar only.
    #[cfg(target_os = "macos")]
    event_loop.set_activation_policy(ActivationPolicy::Accessory);
    let proxy = event_loop.create_proxy();
    let menu_proxy = proxy.clone();
    MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |e: MenuEvent| {
        let _ = menu_proxy.send_event(UserEvent::Menu(e.id.0));
    })));
    start(proxy);
    let dir = crate::store::home();
    let mut tray: Option<TrayIcon> = None;
    let mut shown = Snapshot::default();
    let mut first = true;
    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::WaitUntil(Instant::now() + Duration::from_secs(2));
        let mut refresh = false;
        match event {
            Event::NewEvents(StartCause::Init) => {
                let builder = TrayIconBuilder::new();
                // A template image: macOS colours it for a light or a dark menu bar itself.
                #[cfg(target_os = "macos")]
                let builder = builder.with_icon_templated(icon());
                #[cfg(not(target_os = "macos"))]
                let builder = builder.with_icon(icon());
                let built = builder
                    .with_tooltip("Blindfold")
                    .with_menu(Box::new(menu_for(&shown)))
                    .build();
                if let Ok(t) = built {
                    let _ = t.set_visible(ui::tray_wanted(&dir));
                    tray = Some(t);
                }
                refresh = true;
            }
            Event::NewEvents(StartCause::ResumeTimeReached { .. }) => refresh = true,
            Event::UserEvent(UserEvent::Tray(on)) => {
                if let Some(t) = &tray {
                    let _ = t.set_visible(on);
                }
            }
            Event::UserEvent(UserEvent::Menu(id)) => match id.as_str() {
                "open" => open_window(port, &token),
                "hide" => {
                    let _ = ui::set_tray_wanted(&dir, false);
                    if let Some(t) = &tray {
                        let _ = t.set_visible(false);
                    }
                }
                "quit" => std::process::exit(0),
                // The menu shows a request in one short line. Approving happens in the window,
                // where the whole program path, the variables and the explanation are in view.
                "requests" => open_window(port, &token),
                _ => {}
            },
            _ => {}
        }
        if refresh {
            let now = snapshot();
            if first || now != shown {
                first = false;
                if let Some(t) = &tray {
                    t.set_menu(Some(Box::new(menu_for(&now))));
                    t.set_title(if now.pending.is_empty() {
                        None
                    } else {
                        Some(now.pending.len().to_string())
                    });
                }
                shown = now;
            }
        }
    })
}
