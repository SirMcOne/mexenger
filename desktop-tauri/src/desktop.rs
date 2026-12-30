//! Ventana, bandeja, avisos y enlaces.

use std::collections::{HashMap, HashSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Mutex;

use core_rs::{ContactState, Engine, Id32, IncomingMessage};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, DragDropEvent, Emitter, Manager, WebviewUrl, WebviewWindowBuilder, Window, WindowEvent};

use crate::fault::{Fault, Res};
use crate::files;
use crate::session::{lock, of};

const INVITE: &str = "mexenger://i#";
/// Muy por encima de una invitación real.
const MAX_LINK: usize = 32 << 10;

static QUITTING: AtomicBool = AtomicBool::new(false);

pub fn build(h: &AppHandle) -> tauri::Result<()> {
    WebviewWindowBuilder::new(h, "main", WebviewUrl::App("index.html".into()))
        .title("mexenger")
        .inner_size(1000.0, 700.0)
        .min_inner_size(640.0, 420.0)
        // La ventana solo puede mostrar la propia app.
        .on_navigation(|u| matches!((u.scheme(), u.host_str()), ("tauri", Some("localhost")) | ("http" | "https", Some("tauri.localhost"))))
        .build()?;
    // Falla con un pánico si falta la biblioteca de la bandeja. Sin ella, la
    // ventana vuelve al abrir la app otra vez.
    if !matches!(catch_unwind(AssertUnwindSafe(|| tray(h))), Ok(Ok(()))) {
        eprintln!("mexenger: no hay bandeja");
    }
    Ok(())
}

fn tray(h: &AppHandle) -> tauri::Result<()> {
    let open = MenuItem::with_id(h, "open", "Abrir mexenger", true, None::<&str>)?;
    let quit = MenuItem::with_id(h, "quit", "Salir", true, None::<&str>)?;
    let mut t = TrayIconBuilder::with_id("main")
        .tooltip("mexenger")
        .menu(&Menu::with_items(h, &[&open, &quit])?)
        .show_menu_on_left_click(false)
        .on_menu_event(|h, e| match e.id.as_ref() {
            "quit" => exit(h),
            _ => show(h),
        })
        .on_tray_icon_event(|t, e| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                show(t.app_handle());
            }
        });
    if let Some(i) = h.default_window_icon() {
        t = t.icon(i.clone());
    }
    t.build(h)?;
    Ok(())
}

pub fn show(h: &AppHandle) {
    if let Some(w) = h.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}
pub fn exit(h: &AppHandle) {
    QUITTING.store(true, Relaxed);
    h.exit(0);
}

pub fn on_window(w: &Window, e: &WindowEvent) {
    let h = w.app_handle();
    match e {
        WindowEvent::CloseRequested { api, .. } => {
            let s = of(h);
            let connected = s.engine().is_ok();
            let mut o = lock(&s.settings);
            if QUITTING.load(Relaxed) || !connected || !o.background {
                return;
            }
            api.prevent_close();
            let _ = w.hide();
            if !o.told {
                o.told = true;
                let _ = o.save(&s.dir);
                let body = "mexenger sigue conectado para avisarte de los mensajes. Para volver, ábrelo otra vez; para salir, usa Ajustes.";
                std::thread::spawn(move || toast("mexenger", body, None, None));
            }
        }
        WindowEvent::DragDrop(DragDropEvent::Drop { paths, .. }) => {
            let (h, paths) = (h.clone(), paths.clone());
            tauri::async_runtime::spawn_blocking(move || match files::offer(&h, paths) {
                Ok(v) => h.emit("dropped", v),
                Err(f) => h.emit("failed", f),
            });
        }
        _ => {}
    }
}

/// Invitación abierta desde el navegador u otra app. Nunca se acepta sola.
pub fn take_args(h: &AppHandle, args: &[String]) {
    if let Some(l) = args.iter().skip(1).find(|a| a.starts_with(INVITE) && a.len() <= MAX_LINK) {
        *lock(&of(h).link) = Some(l.clone());
        let _ = h.emit("request", ());
    }
}

/// Los enlaces de los mensajes solo se abren en el navegador.
pub fn open_link(url: &str) -> Res {
    let u = web(url).ok_or(Fault::invalid("el enlace"))?;
    open::that_detached(u.as_str()).map_err(|_| Fault::other("abrir el navegador"))
}
fn web(url: &str) -> Option<url::Url> {
    let u = url::Url::parse(url).ok()?;
    (matches!(u.scheme(), "http" | "https") && u.host().is_some() && u.username().is_empty() && u.password().is_none()).then_some(u)
}

// ---- Avisos ----

pub fn notify(h: &AppHandle, e: &Engine, incoming: &[IncomingMessage]) {
    let s = of(h);
    let mut ids: HashSet<Id32> = incoming.iter().map(|m| m.conv_id).collect();
    let focused = h.get_webview_window("main").is_some_and(|w| w.is_focused().unwrap_or(false));
    if focused {
        if let Some(c) = *lock(&s.visible) {
            ids.remove(&c);
        }
    }
    let preview = lock(&s.settings).preview;
    for c in e.conversations().unwrap_or_default() {
        if !ids.contains(&c.conv_id) || c.contact == ContactState::Blocked || c.unread == 0 {
            continue;
        }
        let last = c.last_text.clone().or(c.last_file.map(|f| format!("📎 {f}"))).unwrap_or_default();
        let text = match (c.contact, c.peer) {
            _ if !preview => "Mensaje nuevo".into(),
            // Lo que escribe un desconocido solo se ve al abrir la solicitud.
            (ContactState::Requested, None) => "Te han añadido a este grupo".into(),
            (ContactState::Requested, _) => "Quiere hablar contigo".into(),
            _ if c.unread > 1 => format!("{} mensajes nuevos", c.unread),
            (_, None) => {
                let author = e.messages(c.conv_id, None, 20).ok().and_then(|v| v.into_iter().find_map(|m| m.author));
                author.map_or(last.clone(), |a| format!("{}: {last}", a.name))
            }
            _ => last,
        };
        let title = if preview { c.peer_name } else { "mexenger".into() };
        let (h, id) = (h.clone(), c.conv_id);
        // Cada aviso espera a que se pulse o se cierre.
        std::thread::spawn(move || toast(&title, &text, Some(id), Some(h)));
    }
}

/// Identificador del aviso abierto de cada conversación, para sustituirlo.
static SHOWN: Mutex<Option<HashMap<Id32, u32>>> = Mutex::new(None);

fn toast(title: &str, body: &str, conv: Option<Id32>, h: Option<AppHandle>) {
    let mut n = notify_rust::Notification::new();
    n.appname("mexenger").summary(title);
    #[cfg(windows)]
    n.app_id("mexenger.desktop");
    #[cfg(target_os = "linux")]
    {
        // Algunos escritorios interpretan etiquetas en el texto.
        let markup = notify_rust::get_capabilities().is_ok_and(|c| c.iter().any(|c| c == "body-markup"));
        n.body(&if markup { escape(body) } else { body.into() }).icon("mexenger");
        n.hint(notify_rust::Hint::Category("im.received".into()));
        n.action("default", "Abrir");
        let old = conv.and_then(|c| lock(&SHOWN).as_ref().and_then(|m| m.get(&c).copied()));
        if let Some(id) = old {
            n.id(id);
        }
        let Ok(shown) = n.show() else { return };
        let (Some(c), Some(h)) = (conv, h) else { return };
        let id = shown.id();
        lock(&SHOWN).get_or_insert_default().insert(c, id);
        if old == Some(id) {
            return; // Ya hay quien espera a este aviso.
        }
        shown.wait_for_action(|a| {
            if a == "default" {
                *lock(&of(&h).open) = Some(c);
                show(&h);
                let _ = h.emit("request", ());
            }
        });
        if let Some(m) = lock(&SHOWN).as_mut() {
            m.remove(&c);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (conv, h, escape as fn(&str) -> String, &SHOWN);
        let _ = n.body(body).show();
    }
}
fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Carpeta de datos de este usuario.
pub fn data_dir(h: &AppHandle) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let d = h.path().app_local_data_dir()?;
    std::fs::create_dir_all(&d)?;
    #[cfg(unix)]
    std::fs::set_permissions(&d, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_web_links_open() {
        for ok in ["https://example.org/a?b#c", "http://example.org"] {
            assert!(web(ok).is_some(), "{ok}");
        }
        for bad in [
            "file:///etc/passwd", "javascript:alert(1)", "mexenger://i#x", "ms-msdt:/id", "https://banco.example@malo.example/",
            "smb://x/y", "data:text/html,x", "--help", "", "https://",
        ] {
            assert!(web(bad).is_none(), "{bad}");
        }
        assert_eq!(escape("<b>&"), "&lt;b&gt;&amp;");
    }
}
