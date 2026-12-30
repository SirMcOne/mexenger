//! Todo lo que la ventana puede pedir. No recibe claves ni rutas de archivos.

use core_rs::{Id16, Id32, MessageView, Person, Profile, Storage};
use serde::Deserialize;
use serde_json::{json, Value};
use tauri::ipc::Response;
use tauri::{AppHandle, Manager};

use crate::fault::{Fault, Res};
use crate::session::{blocking, lock, of, text, Secret, Shared};
use crate::settings::Settings;
use crate::{desktop, files};

#[derive(Deserialize, Clone, Copy)]
#[serde(try_from = "String")]
pub struct Long(Id32);
impl TryFrom<String> for Long {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Id32::from_hex(&s).map(Self).map_err(|_| "identificador")
    }
}
#[derive(Deserialize, Clone, Copy)]
#[serde(try_from = "String")]
pub struct Short(Id16);
impl TryFrom<String> for Short {
    type Error = &'static str;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Id16::from_hex(&s).map(Self).map_err(|_| "identificador")
    }
}
fn users(v: Vec<Long>) -> Vec<Id32> {
    v.into_iter().map(|u| u.0).collect()
}

// ---- Alta ----

#[tauri::command]
pub fn phase(app: Shared<'_>) -> Value {
    json!({ "phase": format!("{:?}", app.phase()), "device": host() })
}
/// Nombre de este equipo; se puede cambiar antes de vincularlo.
fn host() -> String {
    let n = if cfg!(windows) { std::env::var("COMPUTERNAME").ok() } else { std::fs::read_to_string("/proc/sys/kernel/hostname").ok() };
    n.map(|n| n.trim().to_owned()).filter(|n| !n.is_empty()).unwrap_or("Ordenador".into())
}
#[tauri::command]
pub async fn unlock(h: AppHandle, password: Secret) -> Res {
    blocking(move || of(&h).open(&h, Some(&password.0))).await
}
#[tauri::command]
pub fn new_phrase() -> String {
    core_rs::generate_phrase().to_string()
}
/// Mientras la frase está a la vista, impide capturarla donde el sistema sabe.
#[tauri::command]
pub fn secret_screen(h: AppHandle, on: bool) {
    if let Some(w) = h.get_webview_window("main") {
        let _ = w.set_content_protected(on);
    }
}
#[derive(Deserialize)]
pub struct Setup {
    #[serde(default)]
    name: String,
    #[serde(default)]
    device: String,
    relay: String,
    code: Option<String>,
    phrase: Option<Secret>,
    /// Solo si el sistema no tiene donde guardar la clave.
    password: Option<Secret>,
}
#[tauri::command]
pub async fn create(h: AppHandle, setup: Setup) -> Res {
    blocking(move || {
        let s = setup;
        let p = Profile { display_name: s.name, device_name: host(), relay_url: s.relay, access_code: s.code };
        of(&h).create(&h, p, text(&s.phrase).ok_or(Fault::invalid("la frase"))?, text(&s.password))
    }).await
}
#[tauri::command]
pub async fn link(h: AppHandle, setup: Setup) -> Res {
    blocking(move || {
        let s = setup;
        let p = Profile { display_name: s.name, device_name: s.device, relay_url: s.relay, access_code: s.code };
        of(&h).link(&h, p, text(&s.password))
    }).await
}
/// Código para el dispositivo principal, como texto y como filas de un QR.
#[tauri::command]
pub async fn link_code(app: Shared<'_>) -> Res<Value> {
    let uri = app.engine()?.link_uri().await?;
    let q = qrcodegen::QrCode::encode_text(&uri, qrcodegen::QrCodeEcc::Low).map_err(|_| Fault::kind("other"))?;
    let rows: Vec<String> = (0..q.size()).map(|y| (0..q.size()).map(|x| if q.get_module(x, y) { '1' } else { '0' }).collect()).collect();
    Ok(json!({ "uri": uri, "rows": rows }))
}
#[tauri::command]
pub async fn cancel_link(h: AppHandle, password: Option<Secret>) -> Res {
    blocking(move || of(&h).cancel_link(&h, text(&password))).await
}
#[tauri::command]
pub async fn set_aside(h: AppHandle) -> Res {
    blocking(move || of(&h).set_aside(&h)).await
}

// ---- Lectura ----

fn person(p: &Person) -> Value {
    json!({ "id": p.user_id.to_string(), "name": p.name })
}
#[tauri::command]
pub async fn chats(app: Shared<'_>) -> Res<Vec<Value>> {
    let v = app.db(|e| e.conversations()).await?;
    Ok(v.into_iter().map(|c| json!({
        "id": c.conv_id.to_string(), "peer": c.peer.map(|p| p.to_string()), "name": c.peer_name,
        "contact": format!("{:?}", c.contact), "verified": c.verified, "usable": c.usable, "rejoining": c.rejoining,
        "left": c.left, "text": c.last_text, "file": c.last_file, "unread": c.unread,
    })).collect())
}
fn message(h: &AppHandle, m: MessageView) -> Value {
    json!({
        "id": m.event_id.to_string(), "own": m.own, "author": m.author.as_ref().map(person), "text": m.text,
        "edited": m.edited, "status": format!("{:?}", m.status), "at": m.at,
        "file": m.file.map(|f| json!({
            "name": f.name, "size": f.size, "image": f.mime.starts_with("image/"), "state": format!("{:?}", f.state),
            "progress": f.progress, "stalled": f.stalled,
            "thumbnail": f.thumbnail.as_deref().and_then(|t| files::thumbnail(h, m.event_id, t)),
        })),
        "notice": m.notice.map(|n| json!({
            "kind": format!("{:?}", n.kind), "actor": n.actor.as_ref().map(person),
            "subject": n.subject.as_ref().map(person), "title": n.title,
        })),
    })
}
/// Del más reciente al más antiguo.
#[tauri::command]
pub async fn messages(h: AppHandle, conv: Long, limit: u32) -> Res<Vec<Value>> {
    let e = of(&h).engine()?;
    blocking(move || Ok(e.messages(conv.0, None, limit)?.into_iter().map(|m| message(&h, m)).collect())).await
}
#[tauri::command]
pub async fn group_info(app: Shared<'_>, conv: Long) -> Res<Value> {
    let g = app.db(move |e| e.group_info(conv.0)).await?;
    let members = g.members.into_iter().map(|m| json!({
        "id": m.user_id.to_string(), "name": m.name, "me": m.me, "admin": m.admin, "contact": m.contact,
        "verified": m.verified, "pending": m.pending,
    }));
    Ok(json!({ "title": g.title, "admin": g.admin, "broken": g.broken, "members": members.collect::<Vec<_>>() }))
}
#[tauri::command]
pub async fn receipts(app: Shared<'_>, id: Short) -> Res<Vec<Value>> {
    let v = app.db(move |e| e.message_receipts(id.0)).await?;
    Ok(v.iter().map(|r| json!({ "person": person(&r.person), "at": r.delivered_at, "read": r.read })).collect())
}
#[tauri::command]
pub async fn devices(app: Shared<'_>) -> Res<Value> {
    let (v, admin) = app.db(|e| Ok((e.devices()?, e.is_admin()?))).await?;
    let v: Vec<_> = v.into_iter().map(|d| json!({
        "id": d.device_id.to_string(), "name": d.name, "this": d.this, "synced": d.synced,
    })).collect();
    Ok(json!({ "admin": admin, "devices": v }))
}
#[tauri::command]
pub async fn backup_status(app: Shared<'_>) -> Res<Value> {
    let s = app.db(|e| e.archive_status()).await?;
    Ok(json!({
        "location": s.storage.map(|s| s.1), "last": s.last_upload_at, "pending": s.pending, "files": s.pending_files,
        "restoring": s.restoring, "missing": s.missing, "error": s.error,
    }))
}

// ---- Acciones locales ----

/// Órdenes que solo llaman al núcleo.
macro_rules! core {
    ($($name:ident($($a:ident: $t:ty),*) -> $r:ty = |$e:ident| $body:expr;)*) => {$(
        #[tauri::command]
        pub async fn $name(app: Shared<'_>, $($a: $t),*) -> Res<$r> {
            app.db(move |$e| $body).await
        }
    )*};
}
core! {
    my_id() -> String = |e| Ok(e.user_id()?.to_string());
    send_text(conv: Long, text: String) -> () = |e| e.send_text(conv.0, &text).map(drop);
    edit_message(conv: Long, id: Short, text: String) -> () = |e| e.edit_message(conv.0, id.0, &text);
    delete_message(conv: Long, id: Short) -> () = |e| e.delete_message(conv.0, id.0);
    resend(id: Short) -> () = |e| e.resend(id.0);
    mark_read(conv: Long) -> () = |e| e.mark_read(conv.0);
    accept_contact(conv: Long) -> () = |e| e.accept_contact(conv.0);
    block_contact(conv: Long) -> () = |e| e.block_contact(conv.0);
    safety_code(conv: Long) -> String = |e| e.safety_code(conv.0);
    mark_verified(conv: Long, on: bool) -> () = |e| e.mark_verified(conv.0, on);
    accept_invite(uri: String) -> String = |e| Ok(e.accept_invite(uri.trim())?.to_string());
    download_file(id: Short) -> () = |e| e.download_file(id.0);
    create_group(title: String, people: Vec<Long>) -> String = |e| Ok(e.create_group(&title, &users(people))?.to_string());
    add_members(conv: Long, people: Vec<Long>) -> () = |e| e.add_members(conv.0, &users(people));
    remove_member(conv: Long, user: Long) -> () = |e| e.remove_member(conv.0, user.0);
    set_group_admin(conv: Long, user: Long, on: bool) -> () = |e| e.set_group_admin(conv.0, user.0, on);
    rename_group(conv: Long, title: String) -> () = |e| e.rename_group(conv.0, &title);
    leave_group(conv: Long) -> () = |e| e.leave_group(conv.0);
    restart_group(conv: Long) -> () = |e| e.restart_group(conv.0);
    inspect_device(uri: String) -> String = |e| Ok(e.inspect_link(uri.trim())?.name);
    approve_device(uri: String) -> () = |e| e.approve_device(uri.trim());
    revoke_device(id: Short) -> () = |e| e.revoke_device(id.0);
    disable_backup() -> () = |e| e.disable_archive();
}

// ---- Red ----

#[tauri::command]
pub async fn create_invite(app: Shared<'_>) -> Res<String> {
    Ok(app.engine()?.create_invite().await?)
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Place {
    S3 { endpoint: String, region: String, bucket: String, prefix: String, key: String, secret: String },
    WebDav { url: String, user: String, password: String },
    /// La carpeta se elige aquí, no en la ventana.
    Folder,
}
/// Falso si se cancela. `phrase_needed` si allí ya hay una copia.
#[tauri::command]
pub async fn set_backup(h: AppHandle, place: Place, phrase: Option<Secret>) -> Res<bool> {
    let e = of(&h).engine()?;
    let storage = match place {
        Place::S3 { endpoint, region, bucket, prefix, key, secret } => {
            Storage::S3 { endpoint, region, bucket, prefix, access_key: key, secret_key: secret }
        }
        Place::WebDav { url, user, password } => Storage::WebDav { url, user, password },
        Place::Folder => match blocking(move || files::folder(&h)).await? {
            Some(path) => Storage::Folder { path },
            None => return Ok(false),
        },
    };
    e.set_archive(storage, text(&phrase)).await?;
    Ok(true)
}
#[tauri::command]
pub async fn backup_now(app: Shared<'_>) -> Res {
    Ok(app.engine()?.archive_now().await?)
}

// ---- Archivos ----

#[tauri::command]
pub async fn pick_files(h: AppHandle) -> Res<Vec<Value>> {
    blocking(move || files::pick(&h)).await
}
#[tauri::command]
pub fn discard_file(app: Shared<'_>, id: String) {
    lock(&app.picked).remove(&id);
}
#[tauri::command]
pub async fn send_file(h: AppHandle, conv: Long, id: String, clean: bool) -> Res {
    let e = of(&h).engine()?;
    blocking(move || files::send(&h, &e, conv.0, &id, clean)).await
}
#[tauri::command]
pub async fn save_file(h: AppHandle, id: Short) -> Res<bool> {
    let e = of(&h).engine()?;
    blocking(move || files::save(&h, &e, id.0)).await
}
#[tauri::command]
pub async fn view_image(app: Shared<'_>, id: Short) -> Res<Response> {
    let e = app.engine()?;
    Ok(Response::new(blocking(move || files::view(&e, id.0)).await?))
}

// ---- Escritorio ----

/// Conversación a la vista, o ninguna.
#[tauri::command]
pub fn visible(app: Shared<'_>, conv: Option<Long>) {
    *lock(&app.visible) = conv.map(|c| c.0);
}
/// Lo que se pidió desde un enlace o un aviso.
#[tauri::command]
pub fn take_request(app: Shared<'_>) -> Value {
    json!({ "invite": lock(&app.link).take(), "open": lock(&app.open).take().map(|c| c.to_string()) })
}
#[tauri::command]
pub fn open_link(url: String) -> Res {
    desktop::open_link(&url)
}
#[tauri::command]
pub fn settings(app: Shared<'_>) -> Settings {
    lock(&app.settings).clone()
}
#[tauri::command]
pub fn set_settings(app: Shared<'_>, background: bool, preview: bool) -> Res {
    let mut s = lock(&app.settings);
    (s.background, s.preview) = (background, preview);
    s.save(&app.dir)
}
#[tauri::command]
pub fn quit(h: AppHandle) {
    desktop::exit(&h);
}
