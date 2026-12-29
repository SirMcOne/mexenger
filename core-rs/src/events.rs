//! Eventos, reloj híbrido y proyección a la vista de mensajes.

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::codec::{decode, encode, random, Id16, Id32};
use crate::error::{CoreError, Result};

pub const TEXT: &str = "message.text";
pub const MEDIA: &str = "message.media";
pub const EDIT: &str = "message.edit";
pub const DELETE: &str = "message.delete";
pub const ADDRESS: &str = "address.update";
pub const RECEIPT: &str = "receipt";
pub const RESEND: &str = "message.resend";
pub const SEQ_BASE: &str = "seq.base";
pub const MEDIA_REQUEST: &str = "media.request";
pub const LEAVE: &str = "conv.leave";
/// Efímero: quien lo necesita más tarde recibe otro.
pub const POOL: &str = "kp.pool";
// Solo entre dispositivos propios.
pub const SELF_CONTACTS: &str = "self.contacts";
pub const SELF_DEVICE: &str = "self.device";
pub const SELF_GROUPS: &str = "self.groups";
pub const SELF_KP: &str = "self.kp";
pub const SELF_ARCHIVE: &str = "self.archive";

pub const MAX_TEXT: usize = 32 << 10;
pub const MAX_FILE: u64 = 100 << 20;
const MAX_THUMBNAIL: usize = 16 << 10;
const MAX_DRIFT_MS: u64 = 5 * 60 * 1000;

#[derive(Clone, Serialize, Deserialize)]
pub struct Event {
    pub v: u8,
    pub event_id: Id16,
    pub conv_id: Id32,
    pub author_user: Id32,
    pub author_device: Id16,
    /// Empieza en 1, sin huecos. Es 0 en eventos efímeros, que no se guardan.
    pub device_seq: u64,
    pub hlc: u64,
    #[serde(rename = "type")]
    pub kind: String,
    /// Nulo si el autor ya borró el contenido.
    #[serde(with = "serde_bytes")]
    pub body: Option<Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
pub struct Text {
    pub text: String,
}
/// Un archivo cifrado por trozos (02 §7).
#[derive(Clone, Serialize, Deserialize)]
pub struct Media {
    pub file_id: Id16,
    pub key: Id32,
    pub size: u64,
    pub sha256: Id32,
    pub name: String,
    pub mime: String,
    #[serde(with = "serde_bytes")]
    pub thumbnail: Option<Vec<u8>>,
    pub relay_url: String,
    /// Identificador de cada trozo en el relay.
    pub chunks: Vec<Id32>,
}
impl Media {
    fn check(&self) -> Result<()> {
        if self.size > MAX_FILE
            || self.chunks.len() as u64 != crate::engine::chunk_count(self.size)
            || self.name.len() > 1024
            || self.mime.len() > 255
            || self.relay_url.len() > 256
            || self.thumbnail.as_ref().is_some_and(|t| t.len() > MAX_THUMBNAIL)
        {
            return Err(CoreError::Invalid("archivo"));
        }
        Ok(())
    }
}
/// Pide que vuelva a subirse un archivo que ya no está en el relay.
#[derive(Serialize, Deserialize)]
pub struct MediaRequest {
    pub target: Id16,
}
#[derive(Serialize, Deserialize)]
pub struct Edit {
    pub target: Id16,
    pub text: String,
}
#[derive(Serialize, Deserialize)]
pub struct Delete {
    pub target: Id16,
}
#[derive(Serialize, Deserialize)]
pub struct Receipt {
    pub event_ids: Vec<Id16>,
    pub state: u8,
}
#[derive(Serialize, Deserialize)]
pub struct Resend {
    pub seqs: Vec<u64>,
}

/// Respuesta a `Resend`: lo anterior a `from` no puede reenviarse, porque ese
/// dispositivo aún no era miembro.
#[derive(Serialize, Deserialize)]
pub struct SeqBase {
    pub from: u64,
}

pub fn is_ephemeral(kind: &str) -> bool {
    matches!(kind, RECEIPT | RESEND | SEQ_BASE | MEDIA_REQUEST | POOL)
}
/// Lo que alguien escribe, frente al control de la conversación.
pub fn is_content(kind: &str) -> bool {
    matches!(kind, TEXT | MEDIA | EDIT | DELETE | MEDIA_REQUEST)
}
/// Los que se ven como un mensaje.
pub fn is_shown(kind: &str) -> bool {
    matches!(kind, TEXT | MEDIA)
}

/// Solo JPEG: la miniatura se muestra sin que nadie la pida.
pub fn is_thumbnail(b: &[u8]) -> bool {
    b.len() <= MAX_THUMBNAIL && b.starts_with(&[0xff, 0xd8, 0xff])
}

/// Nombre que puede mostrarse y guardarse en cualquier sistema.
pub fn clean_name(s: &str) -> String {
    let hidden = |c: char| matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}');
    let s: String = s
        .chars()
        .filter(|c| !c.is_control() && !hidden(*c))
        .map(|c| if "/\\:*?\"<>|".contains(c) { '_' } else { c })
        .collect();
    let s = s.trim_matches(|c: char| c == '.' || c.is_whitespace());
    // Al acortar se conserva la extensión.
    let (stem, ext) = match s.rfind('.') {
        Some(i) if s.len() - i <= 16 => s.split_at(i),
        _ => (s, ""),
    };
    let mut end = stem.len().min(120);
    while !stem.is_char_boundary(end) {
        end -= 1;
    }
    let s = format!("{}{ext}", stem[..end].trim_end());
    if s.is_empty() { "archivo".into() } else { s }
}

pub fn clean_mime(s: &str) -> String {
    let s = s.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
    let part = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b));
    match s.split_once('/') {
        Some((a, b)) if s.len() <= 100 && part(a) && part(b) => s,
        _ => "application/octet-stream".into(),
    }
}

/// UUIDv7.
pub fn new_event_id(now_ms: i64) -> Id16 {
    let mut b: [u8; 16] = random();
    b[..6].copy_from_slice(&(now_ms as u64).to_be_bytes()[2..]);
    b[6] = b[6] & 0x0f | 0x70;
    b[8] = b[8] & 0x3f | 0x80;
    Id16(b)
}

fn hlc_text(h: u64) -> String {
    format!("{h:016x}")
}
/// Orden de un cambio local que no es un evento.
pub fn stamp(c: &Connection, now_ms: i64, device: &Id16) -> Result<String> {
    Ok(format!("{}:{device}", hlc_text(tick(c, now_ms)?)))
}
fn order_key(e: &Event) -> String {
    format!("{}:{}:{}", hlc_text(e.hlc), e.author_device, e.event_id)
}

fn last_hlc(c: &Connection) -> Result<u64> {
    let s: String = c.query_row("SELECT last_hlc FROM local_device", [], |r| r.get(0))?;
    u64::from_str_radix(&s, 16).map_err(|_| CoreError::Invalid("reloj"))
}

/// 48 bits de milisegundos y 16 de contador.
pub fn tick(c: &Connection, now_ms: i64) -> Result<u64> {
    let h = (last_hlc(c)? + 1).max((now_ms as u64) << 16);
    c.execute("UPDATE local_device SET last_hlc = ?", [hlc_text(h)])?;
    Ok(h)
}

/// Un reloj muy adelantado no arrastra al nuestro.
fn observe(c: &Connection, now_ms: i64, remote: u64) -> Result<()> {
    if remote >> 16 <= now_ms as u64 + MAX_DRIFT_MS && remote > last_hlc(c)? {
        c.execute("UPDATE local_device SET last_hlc = ?", [hlc_text(remote)])?;
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
pub enum Author {
    ThisDevice,
    /// Otro dispositivo del mismo usuario.
    Sibling,
    Peer,
    /// Leído del archivo: ni acusa ni busca huecos.
    Archived { own: bool, at: i64 },
}

#[derive(PartialEq, Debug)]
pub enum Ingest {
    New,
    /// Ya estaba. Se acusa de nuevo: el autor pudo no recibir el acuse.
    Duplicate,
}

/// Guarda un evento durable y actualiza la vista.
pub fn ingest(c: &Connection, e: &Event, by: Author, now_ms: i64) -> Result<Ingest> {
    if e.v != 1 || e.device_seq == 0 || e.device_seq > i64::MAX as u64 || e.kind.len() > 64 {
        return Err(CoreError::Invalid("evento"));
    }
    let known: Option<Id32> = c
        .query_row("SELECT author_user FROM events WHERE event_id = ?", [e.event_id], |r| r.get(0))
        .optional()?;
    if let Some(author) = known {
        return if author == e.author_user { Ok(Ingest::Duplicate) } else { Err(CoreError::Invalid("evento")) };
    }
    let seq_taken: bool = c.query_row(
        "SELECT EXISTS (SELECT 1 FROM events WHERE conv_id = ? AND author_device = ? AND device_seq = ?)",
        params![e.conv_id, e.author_device, e.device_seq as i64],
        |r| r.get(0),
    )?;
    if seq_taken {
        return Err(CoreError::Invalid("secuencia repetida"));
    }
    let mut media = None;
    let target = match (&*e.kind, &e.body) {
        (TEXT, Some(b)) => {
            check_text(&decode::<Text>(b)?.text)?;
            None
        }
        (MEDIA, Some(b)) => {
            let m: Media = decode(b)?;
            m.check()?;
            media = Some(m);
            None
        }
        (EDIT, Some(b)) => {
            let x: Edit = decode(b)?;
            check_text(&x.text)?;
            Some(x.target)
        }
        (DELETE, Some(b)) => Some(decode::<Delete>(b)?.target),
        _ => None,
    };
    match by {
        Author::ThisDevice => {}
        Author::Archived { .. } => {
            observe(c, now_ms, e.hlc)?;
            c.execute(
                "DELETE FROM gaps WHERE conv_id = ? AND device_id = ? AND seq = ?",
                params![e.conv_id, e.author_device, e.device_seq as i64],
            )?;
        }
        _ => {
            observe(c, now_ms, e.hlc)?;
            track_gap(c, e, now_ms)?;
        }
    }
    let now_ms = if let Author::Archived { at, .. } = by { at.clamp(0, now_ms) } else { now_ms };
    c.execute(
        "INSERT INTO events (event_id, conv_id, author_user, author_device, device_seq, hlc, order_key,
                             type, target_id, body, received_at)
         VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        params![
            e.event_id, e.conv_id, e.author_user, e.author_device, e.device_seq as i64, hlc_text(e.hlc),
            order_key(e), e.kind, target, e.body, now_ms
        ],
    )?;
    if is_shown(&e.kind) {
        let status = match by {
            Author::ThisDevice => "pending",
            Author::Sibling | Author::Archived { own: true, .. } => "sent",
            Author::Peer | Author::Archived { .. } => "received",
        };
        show(c, &e.event_id, status)?;
        if let Some(m) = media {
            put_media(c, &e.event_id, m)?;
        }
        project(c, &e.event_id)?;
    } else if let Some(t) = target {
        project(c, &t)?;
    }
    Ok(Ingest::New)
}

pub fn check_text(t: &str) -> Result<()> {
    if t.is_empty() || t.len() > MAX_TEXT {
        return Err(CoreError::Invalid("longitud del texto"));
    }
    Ok(())
}

fn show(c: &Connection, id: &Id16, status: &str) -> Result<()> {
    c.execute(
        "INSERT INTO messages (event_id, conv_id, author_user, order_key, status, at)
         SELECT event_id, conv_id, author_user, order_key, ?, received_at FROM events WHERE event_id = ?",
        params![status, id],
    )?;
    Ok(())
}

/// Lleva a la vista un archivo guardado como evento desconocido.
pub fn adopt(c: &Connection, id: &Id16, own: bool) -> Result<bool> {
    let body: Option<Vec<u8>> = c.query_row("SELECT body FROM events WHERE event_id = ?", [id], |r| r.get(0))?;
    let Some(Ok(m)) = body.map(|b| decode::<Media>(&b)) else { return Ok(false) };
    if m.check().is_err() {
        return Ok(false);
    }
    show(c, id, if own { "sent" } else { "received" })?;
    put_media(c, id, m)?;
    project(c, id)?;
    Ok(true)
}

fn put_media(c: &Connection, id: &Id16, m: Media) -> Result<()> {
    let ids: Vec<u8> = m.chunks.iter().flat_map(|i| i.0).collect();
    // Ya existe si lo envía este dispositivo.
    c.execute(
        "INSERT INTO media (event_id, conv_id, state, order_key, at, file_id, key, size, sha256, name, mime, thumbnail, relay_url, chunks)
         SELECT event_id, conv_id, 'remote', '', received_at, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10 FROM events WHERE event_id = ?1
         ON CONFLICT DO NOTHING",
        params![
            id, m.file_id, m.key, m.size as i64, m.sha256, clean_name(&m.name), clean_mime(&m.mime),
            m.thumbnail.filter(|t| is_thumbnail(t)), m.relay_url, ids
        ],
    )?;
    Ok(())
}

/// Olvida la clave y lo que describe el archivo, y encarga retirar las copias.
pub fn drop_media(c: &Connection, id: &Id16) -> Result<()> {
    c.execute(
        "UPDATE media SET state = 'dropped', job = 'drop', attempts = 0, next_at = 0, missing = 0, key = zeroblob(32),
             sha256 = zeroblob(32), size = 0, name = '', mime = '', thumbnail = NULL
         WHERE event_id = ? AND state <> 'dropped'",
        [id],
    )?;
    Ok(())
}

/// Recalcula un mensaje desde los eventos. El resultado no depende del orden
/// de llegada. Si el mensaje aún no llegó, no hace nada.
fn project(c: &Connection, id: &Id16) -> Result<()> {
    let base: Option<(Id32, Id32, Option<Vec<u8>>, bool)> = c
        .query_row(
            "SELECT author_user, conv_id, body, type = ?2 FROM events WHERE event_id = ?1 AND type IN (?2, ?3)",
            params![id, MEDIA, TEXT],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((author, conv, body, is_media)) = base else { return Ok(()) };
    let changes = "FROM events WHERE target_id = ? AND author_user = ? AND conv_id = ? AND type = ?";
    let deleted = body.is_none()
        || c.query_row(&format!("SELECT EXISTS (SELECT 1 {changes})"), params![id, author, conv, DELETE], |r| {
            r.get::<_, bool>(0)
        })?;
    if deleted {
        c.execute("UPDATE events SET body = NULL WHERE event_id = ?", [id])?;
        c.execute(
            &format!("UPDATE events SET body = NULL WHERE rowid IN (SELECT rowid {changes})"),
            params![id, author, conv, EDIT],
        )?;
        c.execute("UPDATE messages SET text = NULL, edited = 0, deleted = 1 WHERE event_id = ?", [id])?;
        if is_media {
            drop_media(c, id)?;
        }
        return Ok(());
    }
    if is_media {
        return Ok(()); // No admite ediciones.
    }
    let edit: Option<Vec<u8>> = c
        .query_row(
            &format!("SELECT body {changes} AND body IS NOT NULL ORDER BY order_key DESC LIMIT 1"),
            params![id, author, conv, EDIT],
            |r| r.get(0),
        )
        .optional()?;
    let (text, edited) = match edit {
        Some(b) => (decode::<Edit>(&b)?.text, true),
        None => (decode::<Text>(&body.unwrap_or_default())?.text, false),
    };
    c.execute("UPDATE messages SET text = ?, edited = ? WHERE event_id = ?", params![text, edited, id])?;
    Ok(())
}

/// Espera antes de pedir un hueco: lo normal es que llegue solo.
const GAP_WAIT_MS: i64 = 60_000;
const MAX_GAP: i64 = 1000;

fn track_gap(c: &Connection, e: &Event, now_ms: i64) -> Result<()> {
    let seq = e.device_seq as i64;
    c.execute(
        "DELETE FROM gaps WHERE conv_id = ? AND device_id = ? AND seq = ?",
        params![e.conv_id, e.author_device, seq],
    )?;
    let max: i64 = c.query_row(
        "SELECT coalesce(max(device_seq), 0) FROM events WHERE conv_id = ? AND author_device = ?",
        params![e.conv_id, e.author_device],
        |r| r.get(0),
    )?;
    for s in (max + 1).max(seq.saturating_sub(MAX_GAP))..seq {
        c.execute(
            "INSERT OR IGNORE INTO gaps (conv_id, device_id, seq, next_at) VALUES (?,?,?,?)",
            params![e.conv_id, e.author_device, s, now_ms + GAP_WAIT_MS],
        )?;
    }
    Ok(())
}

/// Recupera un evento propio para reenviarlo con su identidad original.
pub fn own_event(c: &Connection, conv: &Id32, device: &Id16, seq: u64) -> Result<Option<Event>> {
    Ok(c.query_row(
        "SELECT event_id, author_user, hlc, type, body FROM events
         WHERE conv_id = ? AND author_device = ? AND device_seq = ?",
        params![conv, device, seq as i64],
        |r| {
            Ok(Event {
                v: 1,
                event_id: r.get(0)?,
                conv_id: *conv,
                author_user: r.get(1)?,
                author_device: *device,
                device_seq: seq,
                hlc: u64::from_str_radix(&r.get::<_, String>(2)?, 16).unwrap_or_default(),
                kind: r.get(3)?,
                body: r.get(4)?,
            })
        },
    )
    .optional()?)
}

pub fn body<T: Serialize>(v: &T) -> Option<Vec<u8>> {
    Some(encode(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(include_str!("db/schema.sql")).unwrap();
        c.execute_batch(
            "INSERT INTO local_device VALUES (1,x'',x'',x'',x'',x'',NULL,x'','n','r',NULL,'0',0);",
        )
        .unwrap();
        c.execute("INSERT INTO conversations (conv_id, conv_type) VALUES (?, 'group')", [Id32([1; 32])]).unwrap();
        c
    }

    fn event(author: u8, seq: u64, hlc: u64, kind: &str, body: Option<Vec<u8>>) -> Event {
        Event {
            v: 1,
            event_id: Id16([author * 16 + seq as u8; 16]),
            conv_id: Id32([1; 32]),
            author_user: Id32([author; 32]),
            author_device: Id16([author; 16]),
            device_seq: seq,
            hlc,
            kind: kind.into(),
            body,
        }
    }

    fn permutations<T: Clone>(v: &[T]) -> Vec<Vec<T>> {
        if v.is_empty() {
            return vec![vec![]];
        }
        let mut out = vec![];
        for i in 0..v.len() {
            let mut rest = v.to_vec();
            let x = rest.remove(i);
            for mut p in permutations(&rest) {
                p.insert(0, x.clone());
                out.push(p);
            }
        }
        out
    }

    fn result(events: &[Event]) -> (Option<String>, bool, bool) {
        let c = conn();
        for e in events {
            assert_eq!(ingest(&c, e, Author::Peer, 1000).unwrap(), Ingest::New);
            assert_eq!(ingest(&c, e, Author::Peer, 1000).unwrap(), Ingest::Duplicate);
        }
        assert_eq!(c.query_row("SELECT count(*) FROM gaps", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
        c.query_row("SELECT text, edited, deleted FROM messages", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap()
    }

    #[test]
    fn projection_ignores_arrival_order() {
        let t = event(1, 1, 10, TEXT, body(&Text { text: "original".into() }));
        let id = t.event_id;
        let edit = |a, s, h, x: &str| event(a, s, h, EDIT, body(&Edit { target: id, text: x.into() }));
        let edits = [t.clone(), edit(1, 2, 30, "última"), edit(1, 3, 20, "anterior"), edit(2, 1, 99, "ajena")];
        for p in permutations(&edits) {
            assert_eq!(result(&p), (Some("última".into()), true, false));
        }
        let del = |a, s| event(a, s, 15, DELETE, body(&Delete { target: id }));
        for p in permutations(&[t.clone(), edit(1, 2, 30, "x"), del(1, 3), edit(1, 4, 40, "y")]) {
            assert_eq!(result(&p), (None, false, true));
        }
        for p in permutations(&[t, del(2, 1)]) {
            assert_eq!(result(&p).0.as_deref(), Some("original"), "solo borra el autor");
        }
    }

    #[test]
    fn hostile_names() {
        for (raw, want) in [
            ("../../etc/passwd", "_.._etc_passwd"),
            ("foto\u{202e}gpj.exe", "fotogpj.exe"),
            (" .oculto\n", "oculto"),
            ("a:b?.txt", "a_b_.txt"),
            ("\u{200b}..", "archivo"),
            ("", "archivo"),
        ] {
            assert_eq!(clean_name(raw), want, "{raw:?}");
        }
        let long = clean_name(&format!("{}.pdf", "ñ".repeat(500)));
        assert!(long.ends_with("ñ.pdf") && long.len() <= 140);
        assert_eq!(clean_mime("Image/JPEG; q=1"), "image/jpeg");
        for bad in ["", "text", "a/b/c", "a/\nb", "/x"] {
            assert_eq!(clean_mime(bad), "application/octet-stream");
        }
    }

    #[test]
    fn deletion_erases_content() {
        let c = conn();
        let t = event(1, 1, 10, TEXT, body(&Text { text: "secreto".into() }));
        ingest(&c, &t, Author::Peer, 0).unwrap();
        ingest(&c, &event(1, 2, 11, DELETE, body(&Delete { target: t.event_id })), Author::Peer, 0).unwrap();
        ingest(&c, &event(1, 3, 12, EDIT, body(&Edit { target: t.event_id, text: "secreto".into() })), Author::Peer, 0).unwrap();
        let n: i64 = c.query_row("SELECT count(*) FROM events WHERE instr(body, CAST('secreto' AS BLOB))", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn rejects_reused_sequence_and_limits_clock() {
        let c = conn();
        let text = |x: &str| body(&Text { text: x.into() });
        ingest(&c, &event(1, 5, 10 << 16, TEXT, text("a")), Author::Peer, 10).unwrap();
        assert_eq!(c.query_row("SELECT count(*) FROM gaps", [], |r| r.get::<_, i64>(0)).unwrap(), 4);
        let mut twin = event(1, 5, 11 << 16, TEXT, text("b"));
        twin.event_id = Id16([9; 16]);
        assert!(ingest(&c, &twin, Author::Peer, 10).is_err());
        ingest(&c, &event(1, 6, u64::MAX, TEXT, text("futuro")), Author::Peer, 10).unwrap();
        assert!(tick(&c, 11).unwrap() >> 16 < 1000, "un reloj ajeno absurdo no arrastra al nuestro");
        assert!(ingest(&c, &event(1, 7, 1, TEXT, text("")), Author::Peer, 10).is_err());
    }
}
