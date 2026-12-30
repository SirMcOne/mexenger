//! Archivos elegidos y recibidos. La ventana nunca da ni recibe rutas: elige
//! con el diálogo del sistema y usa un identificador de un solo uso.

use std::fs::File;
use std::io::{Cursor, Read, Seek, Write};
use std::path::{Path, PathBuf};

use core_rs::{Engine, FileReader, Id16, Id32, NewFile};
use serde_json::{json, Value};
use tauri::AppHandle;
use tauri_plugin_dialog::DialogExt;

use crate::fault::{Fault, Res};
use crate::images::{self, Photo};
use crate::session::{lock, of, INSECURE};

const MAX_FILE: u64 = 100 << 20;
const MAX_IMAGE: u64 = 64 << 20;
/// Más grande no se abre dentro de la app.
const MAX_VIEW: u64 = 30 << 20;
const MAX_PICKED: usize = 10;
const PART: usize = 1 << 20;

/// Abierto al elegirlo: cambiar la ruta después no cambia lo que se envía.
pub struct Picked {
    file: File,
    name: String,
    mime: &'static str,
    photo: Option<Photo>,
}

fn prepare(path: &Path) -> Res<(Picked, u64)> {
    let mut file = File::open(path)?;
    let m = file.metadata()?;
    if !m.is_file() {
        return Err(Fault::invalid("el archivo"));
    }
    if m.len() > MAX_FILE {
        return Err(Fault::kind("too_big"));
    }
    let mut head = vec![];
    (&file).take(64).read_to_end(&mut head)?;
    file.rewind()?;
    let mut photo = None;
    let mime = images::mime(&head);
    if mime.is_some() && m.len() <= MAX_IMAGE {
        let mut b = vec![];
        (&file).take(MAX_IMAGE).read_to_end(&mut b)?;
        file.rewind()?;
        photo = images::photo(&b);
    }
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let mime = mime.unwrap_or(if head.starts_with(b"%PDF-") { "application/pdf" } else { "application/octet-stream" });
    Ok((Picked { file, name, mime, photo }, m.len()))
}

/// Prepara archivos para enviarlos. Aún no se cifra ni se envía nada.
pub fn offer(h: &AppHandle, paths: Vec<PathBuf>) -> Res<Vec<Value>> {
    let s = of(h);
    // Lo que no se confirmó ya no se espera.
    lock(&s.picked).clear();
    paths.iter().take(MAX_PICKED).map(|p| {
        let (k, size) = prepare(p)?;
        let id = Id16::from_hex(&hex::encode(random()?))?.to_string();
        let v = json!({
            "id": id, "name": k.name, "size": size, "photo": k.photo.is_some(),
            "preview": k.photo.as_ref().and_then(|p| p.thumbnail.as_deref()).map(images::data_url),
        });
        lock(&s.picked).insert(id, k);
        Ok(v)
    }).collect()
}
fn random() -> Res<[u8; 16]> {
    let mut b = [0; 16];
    getrandom::fill(&mut b).map_err(|_| Fault::kind("other"))?;
    Ok(b)
}

/// Las pruebas no pueden manejar los diálogos del sistema.
fn scripted(var: &str) -> Option<PathBuf> {
    if INSECURE { std::env::var_os(var).map(Into::into) } else { None }
}

pub fn pick(h: &AppHandle) -> Res<Vec<Value>> {
    let paths = match scripted("MX_TEST_PICK") {
        Some(p) => vec![p],
        None => {
            let v = h.dialog().file().blocking_pick_files().unwrap_or_default();
            v.into_iter().filter_map(|p| p.into_path().ok()).collect()
        }
    };
    offer(h, paths)
}

/// Con `clean` se envía la foto rehecha, sin sus datos ocultos.
pub fn send(h: &AppHandle, e: &Engine, conv: Id32, id: &str, clean: bool) -> Res {
    let k = lock(&of(h).picked).remove(id).ok_or(Fault::kind("not_found"))?;
    let (jpeg, thumbnail) = k.photo.map_or((None, None), |p| (Some(p.jpeg), p.thumbnail));
    if clean {
        let jpeg = jpeg.ok_or(Fault::invalid("la foto"))?;
        // El nombre original también puede contar de más.
        let info = NewFile { name: format!("foto-{}.jpg", &id[..8]), mime: "image/jpeg".into(), thumbnail };
        e.send_file(conv, Cursor::new(jpeg), info)?;
    } else {
        e.send_file(conv, k.file, NewFile { name: k.name, mime: k.mime.into(), thumbnail })?;
    }
    Ok(())
}

fn copy(r: &mut FileReader, out: &mut impl Write) -> Res {
    let mut at = 0;
    loop {
        let b = r.read_at(at, PART)?;
        if b.is_empty() {
            return Ok(());
        }
        out.write_all(&b)?;
        at += b.len() as u64;
    }
}

/// Imagen completa, vuelta a crear. `not_viewable` si no se puede mostrar.
pub fn view(e: &Engine, id: Id16) -> Res<Vec<u8>> {
    let (mut r, v) = e.open_file(id)?;
    let mut b = vec![];
    if v.size <= MAX_VIEW {
        copy(&mut r, &mut b)?;
    }
    images::view(&b).ok_or(Fault::kind("not_viewable"))
}

/// Guarda una copia sin cifrar donde elija el usuario. Falso si cancela.
pub fn save(h: &AppHandle, e: &Engine, id: Id16) -> Res<bool> {
    let (mut r, v) = e.open_file(id)?;
    let path = match scripted("MX_TEST_SAVE") {
        Some(d) => Some(d.join(&v.name)),
        None => h.dialog().file().set_file_name(&v.name).blocking_save_file().and_then(|p| p.into_path().ok()),
    };
    let Some(path) = path else { return Ok(false) };
    let mut out = File::create(&path)?;
    if let Err(f) = copy(&mut r, &mut out).and_then(|()| Ok(out.sync_all()?)) {
        drop(out);
        let _ = std::fs::remove_file(&path);
        return Err(f);
    }
    // Windows pide confirmación antes de ejecutar algo que llegó de fuera.
    #[cfg(windows)]
    {
        let mut zone = path.into_os_string();
        zone.push(":Zone.Identifier");
        let _ = std::fs::write(zone, "[ZoneTransfer]\r\nZoneId=3\r\n");
    }
    Ok(true)
}

/// Solo se conservan miniaturas ya rehechas.
pub fn thumbnail(h: &AppHandle, id: Id16, jpeg: &[u8]) -> Option<String> {
    let s = of(h);
    if let Some(t) = lock(&s.thumbnails).get(&id) {
        return t.clone();
    }
    let t = images::thumbnail(jpeg);
    let mut all = lock(&s.thumbnails);
    if all.len() >= 500 {
        all.clear();
    }
    all.insert(id, t.clone());
    t
}


/// Carpeta para la copia de seguridad.
pub fn folder(h: &AppHandle) -> Res<Option<String>> {
    let d = scripted("MX_TEST_FOLDER").or_else(|| h.dialog().file().blocking_pick_folder().and_then(|p| p.into_path().ok()));
    d.map(|d| d.into_os_string().into_string().map_err(|_| Fault::invalid("la carpeta"))).transpose()
}
