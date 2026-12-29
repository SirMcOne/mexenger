//! Adjuntos (02 §7): archivos cifrados por trozos.
//!
//! El mismo cifrado sirve en el relay, en el archivo del usuario y en este
//! dispositivo, junto a la base. Las transferencias avanzan trozo a trozo y
//! se reanudan tras un cierre. Van aparte de los mensajes, sin bloquearlos.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

use super::*;
use crate::storage::{Storage, Store};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use devices::own_list;
use events::Media;
use sha2::{Digest, Sha256};

pub(super) const CHUNK: u64 = 4 << 20;
const PAD: u64 = 64 << 10;
const OVERHEAD: u64 = 24 + 16;
/// Lo menor se descarga solo, si viene de un contacto aceptado.
const AUTO_MAX: u64 = 10 << 20;
/// Tiempo que el relay conserva un trozo.
const BLOB_TTL: i64 = 15 * DAY;
/// Tras estos fallos seguidos se deja de buscar un archivo.
const TRIES: i64 = 16;

/// Lo que se sabe de un archivo antes de enviarlo.
pub struct NewFile {
    pub name: String,
    pub mime: String,
    /// JPEG de hasta 16 KiB. Quien llama le quita los metadatos.
    pub thumbnail: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileState {
    /// Subiendo. El contacto aún no sabe nada.
    Uploading,
    /// Sin descargar.
    Remote,
    Downloading,
    /// Ya no estaba en el relay: se pidió de nuevo a su autor.
    Requested,
    /// No se encontró. Se puede volver a intentar.
    Missing,
    Ready,
}
/// `name` y `mime` los eligió el autor: ya no contienen nada peligroso, pero
/// tampoco tienen por qué ser ciertos.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileView {
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub thumbnail: Option<Vec<u8>>,
    pub state: FileState,
    /// De 0 a 100.
    pub progress: u8,
    /// Falló varias veces; se sigue intentando.
    pub stalled: bool,
}

/// Columnas de `FileView`, para una tabla llamada `f`.
pub(super) const VIEW: &str =
    "f.name, f.mime, f.size, f.thumbnail, f.state, f.job, f.done, length(f.chunks) / 32, f.missing, f.attempts";

pub(super) fn view(r: &Row, i: usize) -> rusqlite::Result<Option<FileView>> {
    let state: Option<String> = r.get(i + 4)?;
    let (Some(state), Some(name)) = (state.filter(|s| s != "dropped"), r.get(i)?) else { return Ok(None) };
    let (job, done, total): (Option<String>, i64, i64) = (r.get(i + 5)?, r.get(i + 6)?, r.get(i + 7)?);
    let missing: bool = r.get(i + 8)?;
    let state = match (&*state, job.is_some()) {
        ("new", _) => FileState::Uploading,
        ("ready", _) => FileState::Ready,
        (_, true) if missing => FileState::Requested,
        (_, true) => FileState::Downloading,
        _ if missing => FileState::Missing,
        _ => FileState::Remote,
    };
    Ok(Some(FileView {
        name,
        mime: r.get(i + 1)?,
        size: r.get::<_, i64>(i + 2)? as u64,
        thumbnail: r.get(i + 3)?,
        state,
        progress: (done * 100 / total.max(1)).clamp(0, 100) as u8,
        stalled: job.is_some() && r.get::<_, i64>(i + 9)? >= 3,
    }))
}

// ---- Cifrado ----

pub(crate) fn chunk_count(size: u64) -> u64 {
    size.div_ceil(CHUNK).max(1)
}
/// Contenido útil del trozo `i`.
fn chunk_len(size: u64, i: u64) -> u64 {
    (size - i * CHUNK).min(CHUNK)
}
fn sealed_len(size: u64, i: u64) -> u64 {
    chunk_len(size, i).max(1).next_multiple_of(PAD) + OVERHEAD
}
fn sealed_at(i: u64) -> u64 {
    i * (CHUNK + OVERHEAD)
}

/// Marcar el último, en lugar del total, permite cifrar sin saber el tamaño.
fn aad(file: &Id16, i: u64, last: bool) -> Vec<u8> {
    encode(&("mx/media/v1", file, i, last))
}

fn seal(key: &Id32, file: &Id16, i: u64, last: bool, plain: &[u8]) -> Vec<u8> {
    let nonce: [u8; 24] = random();
    let p = Payload { msg: plain, aad: &aad(file, i, last) };
    let ct = XChaCha20Poly1305::new((&key.0).into()).encrypt(&XNonce::from(nonce), p).expect("cifrar en memoria no falla");
    [&nonce[..], &ct].concat()
}

/// Descifra el trozo `i` y le quita el relleno.
fn unseal(key: &Id32, file: &Id16, size: u64, i: u64, b: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let bad = || CoreError::Invalid("archivo dañado");
    if i >= chunk_count(size) || b.len() as u64 != sealed_len(size, i) {
        return Err(bad());
    }
    let nonce: [u8; 24] = b[..24].try_into().map_err(|_| bad())?;
    let p = Payload { msg: &b[24..], aad: &aad(file, i, i + 1 == chunk_count(size)) };
    let plain = XChaCha20Poly1305::new((&key.0).into()).decrypt(&XNonce::from(nonce), p).map_err(|_| bad())?;
    let mut plain = Zeroizing::new(plain);
    plain.truncate(chunk_len(size, i) as usize);
    Ok(plain)
}

/// Lee hasta llenar `n` bytes o hasta el final.
fn read_up_to(src: &mut dyn Read, n: u64) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let mut b = Zeroizing::new(Vec::with_capacity(n as usize));
    src.take(n).read_to_end(&mut b)?;
    Ok(b)
}

fn read_sealed(f: &mut File, size: u64, i: u64) -> Result<Vec<u8>> {
    let mut b = vec![0; sealed_len(size, i) as usize];
    f.seek(SeekFrom::Start(sealed_at(i)))?;
    f.read_exact(&mut b)?;
    Ok(b)
}

/// Lector de un archivo ya descargado, sin escribirlo en claro en el disco.
pub struct FileReader {
    f: File,
    key: Id32,
    file: Id16,
    size: u64,
    chunk: Option<(u64, Zeroizing<Vec<u8>>)>,
}
impl FileReader {
    pub fn size(&self) -> u64 {
        self.size
    }
    /// Hasta `max` bytes desde `offset`. Vacío al final; puede dar menos.
    pub fn read_at(&mut self, offset: u64, max: usize) -> Result<Vec<u8>> {
        if offset >= self.size {
            return Ok(vec![]);
        }
        let i = offset / CHUNK;
        if self.chunk.as_ref().is_none_or(|c| c.0 != i) {
            let b = read_sealed(&mut self.f, self.size, i)?;
            self.chunk = Some((i, unseal(&self.key, &self.file, self.size, i, &b)?));
        }
        let c = self.chunk.as_ref().map(|c| &c.1[..]).unwrap_or_default();
        let from = (offset % CHUNK) as usize;
        Ok(c[from..c.len().min(from.saturating_add(max))].to_vec())
    }
}

// ---- Trabajos ----

struct Job {
    id: Id16,
    conv: Id32,
    state: String,
    kind: String,
    body: Media,
    token: Option<Id32>,
    done: u64,
    at: i64,
}
const JOB: &str = "event_id, conv_id, state, job, file_id, key, size, sha256, name, mime, thumbnail, relay_url, chunks,
                   delete_token, done, at";
fn job(r: &Row) -> rusqlite::Result<Job> {
    let ids: Vec<u8> = r.get(12)?;
    Ok(Job {
        id: r.get(0)?,
        conv: r.get(1)?,
        state: r.get(2)?,
        kind: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        body: Media {
            file_id: r.get(4)?,
            key: r.get(5)?,
            size: r.get::<_, i64>(6)? as u64,
            sha256: r.get(7)?,
            name: r.get(8)?,
            mime: r.get(9)?,
            thumbnail: r.get::<_, Option<Vec<u8>>>(10)?,
            relay_url: r.get(11)?,
            chunks: ids.as_chunks::<32>().0.iter().map(|c| Id32(*c)).collect(),
        },
        token: r.get(13)?,
        done: r.get::<_, i64>(14)? as u64,
        at: r.get(15)?,
    })
}

enum Got {
    Chunk(Vec<u8>),
    /// Ni el relay ni el archivo lo tienen.
    Gone,
}

/// Carpeta del archivo de un adjunto. Solo los dispositivos propios pueden
/// calcularla.
fn archive_dir(c: &Connection, base: &str, id: &Id16) -> Result<String> {
    let rk: Id32 = c.query_row("SELECT recovery_pub FROM local_device", [], |r| r.get(0))?;
    Ok(format!("{base}media/{}/", hash("mx/archive/media/v1", &[&rk.0[..], &id.0].concat())))
}
fn archive_name(i: u64) -> String {
    format!("{i:04}")
}

impl Engine {
    // ---- API ----

    /// Cifra el archivo y lo deja en cola. El contacto lo recibe cuando
    /// termina de subirse. Lee `src` entero antes de volver.
    pub fn send_file(&self, conv: Id32, mut src: impl Read, info: NewFile) -> Result<Id16> {
        if info.thumbnail.as_ref().is_some_and(|t| !events::is_thumbnail(t)) {
            return Err(CoreError::Invalid("miniatura"));
        }
        self.read(|c| can_send(c, &conv))?;
        let now = self.now();
        let (id, file, key) = (events::new_event_id(now), Id16::random(), Id32::random());
        let path = self.media_path(&id);
        let mut write = || -> Result<(u64, Id32)> {
            let mut out = File::create_new(&path)?;
            let (mut size, mut sum, mut i) = (0, Sha256::new(), 0);
            let mut cur = read_up_to(&mut src, CHUNK)?;
            loop {
                size += cur.len() as u64;
                sum.update(&*cur);
                let next = if cur.len() as u64 == CHUNK { read_up_to(&mut src, CHUNK)? } else { Default::default() };
                let last = next.is_empty();
                if size + next.len() as u64 > events::MAX_FILE {
                    return Err(CoreError::Invalid("tamaño del archivo"));
                }
                let full = (cur.len().max(1) as u64).next_multiple_of(PAD) as usize;
                // Copiar a un búfer nuevo evita que `resize` deje restos.
                let mut plain = Zeroizing::new(vec![0; full]);
                plain[..cur.len()].copy_from_slice(&cur);
                out.write_all(&seal(&key, &file, i, last, &plain))?;
                if last {
                    break;
                }
                (cur, i) = (next, i + 1);
            }
            out.sync_all()?;
            sync_dir(&self.media_dir)?;
            Ok((size, Id32(sum.finalize().into())))
        };
        let r = write().and_then(|(size, sha256)| {
            self.tx(|t| {
                let me = ready(t)?;
                can_send(t, &conv)?;
                let ids: Vec<u8> = (0..chunk_count(size)).flat_map(|_| Id32::random().0).collect();
                t.execute(
                    "INSERT INTO media (event_id, conv_id, state, order_key, at, file_id, key, size, sha256, name, mime,
                         thumbnail, relay_url, chunks, delete_token, job, next_at)
                     VALUES (?,?,'new',?,?,?,?,?,?,?,?,?,?,?,?,'up',?)",
                    params![
                        id, conv, events::stamp(t, now, &id)?, now, file, key, size as i64, sha256,
                        events::clean_name(&info.name), events::clean_mime(&info.mime), info.thumbnail,
                        me.relay_url, ids, Id32::random(), now
                    ],
                )?;
                Ok(())
            })
        });
        // Un fallo tras confirmar no debe borrar un archivo ya anotado.
        if let Err(e) = r {
            if !matches!(e, CoreError::Injected) {
                let _ = fs::remove_file(&path);
            }
            return Err(e);
        }
        self.changed(Change::Messages(conv));
        self.media_kick.notify_one();
        Ok(id)
    }

    /// Descarga un archivo que no se descargó solo, o vuelve a buscarlo.
    pub fn download_file(&self, id: Id16) -> Result<()> {
        let conv: Id32 = self.tx(|t| {
            let (conv, allowed): (Id32, bool) = t
                .query_row(
                    "SELECT f.conv_id, k.state = 'accepted' OR m.status <> 'received' FROM media f
                     JOIN messages m USING (event_id) JOIN conversations v ON v.conv_id = f.conv_id
                     JOIN contacts k ON k.user_id = v.peer_user WHERE f.event_id = ? AND f.state IN ('remote','ready')",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?
                .ok_or(CoreError::NotFound)?;
            if !allowed {
                return Err(CoreError::Invalid("contacto no aceptado"));
            }
            t.execute(
                "UPDATE media SET job = 'down', attempts = 0, next_at = ?, missing = 0 WHERE event_id = ? AND state = 'remote'",
                params![self.now(), id],
            )?;
            Ok(conv)
        })?;
        self.changed(Change::Messages(conv));
        self.media_kick.notify_one();
        Ok(())
    }

    /// `NotFound` si aún no está completo en este dispositivo.
    pub fn open_file(&self, id: Id16) -> Result<(FileReader, FileView)> {
        let (key, file, v) = self.read(|c| {
            let sql = format!("SELECT f.key, f.file_id, {VIEW} FROM media f WHERE f.event_id = ? AND f.state IN ('new','ready')");
            c.query_row(&sql, [id], |r| Ok((r.get(0)?, r.get(1)?, view(r, 2)?))).optional()?.ok_or(CoreError::NotFound)
        })?;
        let v = v.ok_or(CoreError::NotFound)?;
        let f = File::open(self.media_path(&id))?;
        Ok((FileReader { f, key, file, size: v.size, chunk: None }, v))
    }

    /// Anula un envío que aún no salió. Devuelve si lo era.
    pub(super) fn cancel_file(&self, conv: &Id32, id: &Id16) -> Result<bool> {
        let n = self.tx(|t| {
            let n = t.query_row(
                "SELECT count(*) FROM media WHERE event_id = ? AND conv_id = ? AND state = 'new'", params![id, conv], |r| r.get::<_, i64>(0),
            )?;
            if n > 0 {
                events::drop_media(t, id)?;
            }
            Ok(n)
        })?;
        if n > 0 {
            self.changed(Change::Messages(*conv));
            self.media_kick.notify_one();
        }
        Ok(n > 0)
    }

    /// Sube, descarga y borra lo que toque. `run` ya lo hace. Devuelve si
    /// quedaron mensajes por enviar con `sync_once`.
    pub async fn transfer_files(&self) -> Result<bool> {
        let mut net = self.media_net.lock().await;
        let mut published = false;
        while let Some(j) = self.next_job()? {
            // Un paso cada vez: un archivo grande no detiene a los demás.
            let r = match &*j.kind {
                "up" => self.upload_step(&mut net, &j).await.map(|p| published |= p),
                "down" => self.download_step(&net, &j).await,
                _ => self.drop_step(&net, &j).await,
            };
            match r {
                Ok(()) => {}
                Err(e) if is_soft(&e) || matches!(e, CoreError::Storage(_)) => {
                    let offline = matches!(e, CoreError::Network);
                    self.postpone(&j, if offline { MIN } else { 60 * MIN })?;
                    if offline {
                        break; // Lo demás fallaría igual.
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(published)
    }

    pub(super) async fn run_files(&self) -> Result<()> {
        loop {
            self.transfer_files().await?;
            let next: Option<i64> = self.read(|c| Ok(c.query_row("SELECT min(next_at) FROM media WHERE job IS NOT NULL", [], |r| r.get(0))?))?;
            // El mínimo evita insistir cuando no hay conexión.
            let wait = next.map_or(5 * MIN, |n| (n - self.now()).clamp(2000, 5 * MIN));
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(wait as u64)) => {}
                _ = self.media_kick.notified() => {}
            }
        }
    }

    // ---- Dentro ----

    fn media_path(&self, id: &Id16) -> PathBuf {
        self.media_dir.join(id.to_string())
    }
    fn part_path(&self, id: &Id16) -> PathBuf {
        self.media_dir.join(format!("{id}.part"))
    }

    /// Retira archivos sin fila: restos de un cierre antes de anotarlos.
    pub(super) fn tidy_media(&self) -> Result<()> {
        fs::create_dir_all(&self.media_dir)?;
        for f in fs::read_dir(&self.media_dir)? {
            let f = f?;
            let name = f.file_name().to_string_lossy().into_owned();
            let id = Id16::from_hex(name.trim_end_matches(".part"));
            let known = match id {
                Ok(id) => self.read(|c| {
                    Ok(c.query_row("SELECT EXISTS (SELECT 1 FROM media WHERE event_id = ?)", [id], |r| r.get::<_, bool>(0))?)
                })?,
                Err(_) => false,
            };
            if !known {
                let _ = fs::remove_file(f.path()); // Se repite en cada arranque.
            }
        }
        Ok(())
    }

    fn next_job(&self) -> Result<Option<Job>> {
        self.read(|c| {
            // Un dispositivo excluido ya no puede subir ni descargar nada.
            let only = if ready(c).is_ok() { "" } else { "AND job = 'drop'" };
            let sql = format!("SELECT {JOB} FROM media WHERE job IS NOT NULL AND next_at <= ? {only} ORDER BY next_at LIMIT 1");
            Ok(c.query_row(&sql, [self.now()], job).optional()?)
        })
    }

    fn postpone(&self, j: &Job, max: i64) -> Result<()> {
        self.tx(|t| {
            let n: i64 = t.query_row("SELECT attempts FROM media WHERE event_id = ?", [j.id], |r| r.get(0)).optional()?.unwrap_or(0);
            let mut wait = (5000i64 << n.min(12)).min(max);
            wait += random_below(wait as u64 / 4);
            // Volver a subir para otro, o borrar en el relay, no se intenta siempre.
            let tired = n >= TRIES && j.state != "new" && j.kind == "up" || j.kind == "drop" && self.now() - j.at > 2 * BLOB_TTL;
            if tired && j.kind == "drop" {
                return self.dropped(t, &j.id);
            }
            t.execute(
                "UPDATE media SET attempts = attempts + 1, next_at = ?, job = iif(?, NULL, job) WHERE event_id = ? AND job = ?",
                params![self.now() + wait, tired, j.id, j.kind],
            )?;
            Ok(())
        })?;
        self.changed(Change::Messages(j.conv));
        Ok(())
    }

    /// Anota un trozo más, si el trabajo sigue en pie.
    fn advance(&self, j: &Job, done: u64) -> Result<()> {
        self.tx(|t| {
            t.execute(
                "UPDATE media SET done = ?, attempts = 0, missing = 0, next_at = ? WHERE event_id = ? AND job = ?",
                params![done as i64, self.now(), j.id, j.kind],
            )?;
            Ok(())
        })?;
        self.changed(Change::Messages(j.conv));
        Ok(())
    }

    // ---- Subida ----

    async fn upload_step(&self, net: &mut Relay, j: &Job) -> Result<bool> {
        let m = &j.body;
        if j.done >= m.chunks.len() as u64 {
            return self.uploaded(j);
        }
        let mut f = match File::open(self.media_path(&j.id)) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Falta el archivo: no hay nada que enviar.
                self.tx(|t| {
                    if j.state == "new" {
                        return events::drop_media(t, &j.id);
                    }
                    t.execute("UPDATE media SET state = 'remote', job = NULL, done = 0 WHERE event_id = ? AND state = 'ready'", [j.id])?;
                    Ok(())
                })?;
                self.changed(Change::Messages(j.conv));
                return Ok(false);
            }
            Err(e) => return Err(e.into()),
        };
        let b = read_sealed(&mut f, m.size, j.done)?;
        // El relay carga la cuota a un buzón: siempre el más antiguo.
        let sql = "SELECT mailbox_id FROM own_mailboxes WHERE relay_url = ? AND registered = 1 ORDER BY rowid LIMIT 1";
        let mailbox: Option<Id32> = self.read(|c| Ok(c.query_row(sql, [&m.relay_url], |r| r.get(0)).optional()?))?;
        let mailbox = mailbox.ok_or(CoreError::Relay(404))?;
        let sess = self.session_with(net, &m.relay_url, Some(mailbox)).await?;
        let token = j.token.ok_or(CoreError::Invalid("archivo"))?;
        match net.put_blob(&m.relay_url, &sess, &mailbox, &m.chunks[j.done as usize], &token, b).await {
            Err(CoreError::Relay(401)) => {
                net.forget_session(&m.relay_url);
                Err(CoreError::Relay(401))
            }
            Err(e) => Err(e),
            Ok(()) => self.advance(j, j.done + 1).map(|_| false),
        }
    }

    /// Todo está en el relay: publica el mensaje. Devuelve si lo hizo.
    fn uploaded(&self, j: &Job) -> Result<bool> {
        if j.state != "new" {
            self.tx(|t| Ok(t.execute("UPDATE media SET job = NULL WHERE event_id = ? AND job = 'up'", [j.id])?))?;
            return Ok(false);
        }
        let sent = self.tx(|t| {
            let live: bool = t.query_row("SELECT EXISTS (SELECT 1 FROM media WHERE event_id = ? AND state = 'new')", [j.id], |r| r.get(0))?;
            if !live {
                return Ok(Some(false)); // Se anuló mientras tanto.
            }
            if can_send(t, &j.conv).is_err() || Group::active(t, &j.conv)?.is_none() {
                return Ok(None);
            }
            self.emit_as(t, &j.conv, j.id, events::MEDIA, events::body(&j.body), To::All)?;
            t.execute("UPDATE media SET state = 'ready', job = NULL, attempts = 0 WHERE event_id = ?", [j.id])?;
            Ok(Some(true))
        })?;
        match sent {
            // Bloqueado o sin grupo por ahora.
            None => self.postpone(j, 60 * MIN).map(|_| false),
            Some(sent) => {
                self.changed(Change::Messages(j.conv));
                self.kick.notify_one();
                self.archive_kick.notify_one();
                Ok(sent)
            }
        }
    }

    // ---- Descarga ----

    /// Tras recibir el evento. Lo pequeño se descarga sin preguntar.
    pub(super) fn auto_download(&self, t: &Connection, id: &Id16) -> Result<()> {
        t.execute(
            "UPDATE media SET job = 'down', next_at = ? WHERE event_id = ? AND state = 'remote' AND size <= ?",
            params![self.now(), id, AUTO_MAX as i64],
        )?;
        self.media_kick.notify_one();
        Ok(())
    }

    async fn download_step(&self, net: &Relay, j: &Job) -> Result<()> {
        let m = &j.body;
        let part = self.part_path(&j.id);
        let mut f = File::options().create(true).truncate(false).read(true).write(true).open(&part)?;
        // Tras un cierre puede faltar lo último que se anotó.
        let done = j.done.min(f.metadata()?.len() / (CHUNK + OVERHEAD));
        let n = m.chunks.len() as u64;
        if j.done >= n && (done == n || f.metadata()?.len() == sealed_at(n - 1) + sealed_len(m.size, n - 1)) {
            return self.downloaded(j, f).await;
        }
        if done != j.done {
            self.tx(|t| Ok(t.execute("UPDATE media SET done = ? WHERE event_id = ? AND job = 'down'", params![done as i64, j.id])?))?;
        }
        match self.fetch_chunk(net, j, done).await? {
            Got::Chunk(b) => {
                f.set_len(sealed_at(done))?;
                f.seek(SeekFrom::Start(sealed_at(done)))?;
                f.write_all(&b)?;
                self.advance(j, done + 1)
            }
            Got::Gone => self.not_found(j),
        }
    }

    /// Busca un trozo en el relay y en el archivo propio, y lo verifica.
    async fn fetch_chunk(&self, net: &Relay, j: &Job, i: u64) -> Result<Got> {
        let m = &j.body;
        let good = |b: &[u8]| unseal(&m.key, &m.file_id, m.size, i, b).is_ok();
        let store = self.read(|c| {
            let raw: Option<Vec<u8>> = c.query_row("SELECT storage FROM archive", [], |r| r.get(0))?;
            let Some(raw) = raw else { return Ok(None) };
            let dir = archive_dir(c, &archive::media_base(c)?, &j.id)?;
            Ok(Some((decode::<Storage>(&raw)?.open(self.transport.clone())?, format!("{dir}{}", archive_name(i)))))
        })?;
        // La dirección la eligió el autor: mismas reglas que para un relay.
        let relay = normalize_relay(&m.relay_url, self.allow_insecure).ok();
        let old = self.now() - j.at > BLOB_TTL;
        let mut failed = None;
        for from_store in if old { [true, false] } else { [false, true] } {
            let r = match (from_store, &store, &relay) {
                (true, Some((s, path)), _) => s.get(path).await,
                (false, _, Some(url)) => net.get_blob(url, &m.chunks[i as usize]).await,
                _ => continue,
            };
            match r {
                Ok(Some(b)) if good(&b) => return Ok(Got::Chunk(b)),
                Ok(_) => {}
                Err(e) => failed = Some(e),
            }
        }
        // Solo es definitivo si todos contestaron.
        failed.map_or(Ok(Got::Gone), Err)
    }

    /// Pide al autor que lo suba otra vez y sigue buscando un tiempo.
    fn not_found(&self, j: &Job) -> Result<()> {
        let now = self.now();
        self.tx(|t| {
            let row = t
                .query_row(
                    "SELECT f.attempts, f.requested_at, e.author_user FROM media f JOIN events e USING (event_id)
                     WHERE f.event_id = ? AND f.job = 'down'",
                    [j.id],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<i64>>(1)?, r.get::<_, Id32>(2)?)),
                )
                .optional()?;
            let Some((n, asked, author)) = row else { return Ok(()) };
            let mut wait = (MIN << n.min(9)).min(6 * 60 * MIN);
            wait += random_below(wait as u64 / 4);
            t.execute(
                "UPDATE media SET missing = 1, attempts = attempts + 1, next_at = ?, job = iif(attempts >= ?, NULL, job) WHERE event_id = ?",
                params![now + wait, TRIES, j.id],
            )?;
            if asked.is_none_or(|a| a <= now - DAY) && Group::active(t, &j.conv)?.is_some() {
                let to = if author == me(t)?.user_id { To::All } else { To::Contact };
                self.emit_to(t, &j.conv, events::MEDIA_REQUEST, events::body(&events::MediaRequest { target: j.id }), to)?;
                t.execute("UPDATE media SET requested_at = ? WHERE event_id = ?", params![now, j.id])?;
            }
            Ok(())
        })?;
        self.changed(Change::Messages(j.conv));
        self.kick.notify_one();
        Ok(())
    }

    /// Comprueba el conjunto antes de darlo por bueno.
    async fn downloaded(&self, j: &Job, mut f: File) -> Result<()> {
        let m = j.body.clone();
        let check = move || -> Result<bool> {
            let mut sum = Sha256::new();
            for i in 0..m.chunks.len() as u64 {
                match unseal(&m.key, &m.file_id, m.size, i, &read_sealed(&mut f, m.size, i)?) {
                    Ok(p) => sum.update(&*p),
                    Err(_) => return Ok(false),
                }
            }
            f.sync_all()?;
            Ok(sum.finalize()[..] == m.sha256.0)
        };
        let ok = tokio::task::spawn_blocking(check).await.map_err(|_| CoreError::Invalid("archivo dañado"))??;
        let part = self.part_path(&j.id);
        if ok {
            fs::rename(&part, self.media_path(&j.id))?;
            sync_dir(&self.media_dir)?;
        } else {
            fs::remove_file(&part)?;
        }
        // Si se eliminó mientras tanto, el borrado espera su turno tras esto.
        self.tx(|t| {
            let sql = if ok {
                "UPDATE media SET state = 'ready', job = NULL, attempts = 0, missing = 0 WHERE event_id = ? AND job = 'down'"
            } else {
                // Cada trozo es del autor, así que el error es suyo.
                "UPDATE media SET job = NULL, done = 0, missing = 1 WHERE event_id = ? AND job = 'down'"
            };
            Ok(t.execute(sql, [j.id])?)
        })?;
        self.changed(Change::Messages(j.conv));
        self.archive_kick.notify_one();
        Ok(())
    }

    /// Alguien no encontró un archivo nuestro: se vuelve a subir igual.
    pub(super) fn on_media_request(&self, t: &Connection, e: &Event, r: &events::MediaRequest) -> Result<()> {
        let (me, now) = (me(t)?, self.now());
        let author: Option<Id16> = t
            .query_row(
                "SELECT e.author_device FROM media f JOIN events e USING (event_id)
                 WHERE f.event_id = ? AND f.conv_id = ? AND e.author_user = ? AND f.state = 'ready' AND f.job IS NULL
                 AND coalesce(f.served_at, 0) <= ?",
                params![r.target, e.conv_id, me.user_id, now - 60 * MIN],
                |r| r.get(0),
            )
            .optional()?;
        let Some(author) = author else { return Ok(()) };
        // Responde el dispositivo que lo envió o, si ya no existe, cualquiera.
        if author != me.device_id && own_list(&me)?.devices.contains(&author) {
            return Ok(());
        }
        t.execute(
            "UPDATE media SET job = 'up', done = 0, attempts = 0, next_at = ?1, served_at = ?1, delete_token = coalesce(delete_token, ?2)
             WHERE event_id = ?3",
            params![now, Id32::random(), r.target],
        )?;
        self.media_kick.notify_one();
        Ok(())
    }

    // ---- Borrado ----

    async fn drop_step(&self, net: &Relay, j: &Job) -> Result<()> {
        for p in [self.media_path(&j.id), self.part_path(&j.id)] {
            match fs::remove_file(p) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        if let Some(token) = &j.token {
            for id in &j.body.chunks {
                match net.delete_blob(&j.body.relay_url, id, token).await {
                    Ok(()) | Err(CoreError::Relay(404)) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        self.tx(|t| self.dropped(t, &j.id))
    }

    /// Falta solo la copia del archivo, si lo hay: la retira su pasada.
    fn dropped(&self, t: &Connection, id: &Id16) -> Result<()> {
        t.execute("UPDATE media SET job = NULL WHERE event_id = ? AND state = 'dropped'", [id])?;
        forget_dropped(t)?;
        self.archive_kick.notify_one();
        Ok(())
    }

    // ---- Archivo del usuario ----

    /// Copia los adjuntos completos y retira los eliminados.
    pub(super) async fn archive_media(&self, store: &Store, base: &str, target: &Id32) -> Result<()> {
        let same = |c: &Connection| -> Result<bool> {
            Ok(c.query_row("SELECT target IS ? AND storage IS NOT NULL FROM archive", [target], |r| r.get(0))?)
        };
        for (id, n) in self.read(|c| {
            rows(c, "SELECT event_id, length(chunks) / 32 FROM media WHERE state = 'dropped' AND job IS NULL", [], |r| {
                Ok((r.get::<_, Id16>(0)?, r.get::<_, i64>(1)? as u64))
            })
        })? {
            let dir = self.read(|c| archive_dir(c, base, &id))?;
            for i in 0..n {
                store.delete(&format!("{dir}{}", archive_name(i))).await?;
            }
            self.tx(|t| {
                if same(t)? {
                    t.execute("DELETE FROM media WHERE event_id = ? AND state = 'dropped' AND job IS NULL", [id])?;
                }
                Ok(())
            })?;
        }
        loop {
            let sql = format!("SELECT {JOB}, archived FROM media WHERE state = 'ready' AND archived < length(chunks) / 32 ORDER BY at LIMIT 1");
            let next = self.read(|c| Ok(c.query_row(&sql, [], |r| Ok((job(r)?, r.get::<_, i64>(16)? as u64))).optional()?))?;
            let Some((j, from)) = next else { return Ok(()) };
            let dir = self.read(|c| archive_dir(c, base, &j.id))?;
            // Otro dispositivo propio pudo copiarlo ya: el cifrado es el mismo.
            let there: BTreeSet<String> = store.list(&dir).await?.into_iter().collect();
            for i in from..j.body.chunks.len() as u64 {
                if !there.contains(&archive_name(i)) {
                    let b = match File::open(self.media_path(&j.id)) {
                        Ok(mut f) => read_sealed(&mut f, j.body.size, i)?,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            // Se eliminó, o el sistema perdió el archivo.
                            self.tx(|t| {
                                t.execute("UPDATE media SET state = 'remote', done = 0, job = NULL WHERE event_id = ? AND state = 'ready'", [j.id])?;
                                Ok(())
                            })?;
                            break;
                        }
                        Err(e) => return Err(e.into()),
                    };
                    store.put(&format!("{dir}{}", archive_name(i)), b).await?;
                }
                let live = self.tx(|t| {
                    if !same(t)? {
                        return Err(CoreError::Storage("el lugar del archivo cambió"));
                    }
                    Ok(t.execute("UPDATE media SET archived = ? WHERE event_id = ? AND state = 'ready'", params![i as i64 + 1, j.id])? > 0)
                })?;
                if !live {
                    break; // Eliminado: la próxima pasada retira lo subido.
                }
            }
            self.changed(Change::Archive);
        }
    }

    /// Vuelve a copiar los adjuntos cuya carpeta desapareció.
    pub(super) async fn check_media(&self, store: &Store, base: &str) -> Result<()> {
        let there: BTreeSet<String> = store.list(&format!("{base}media/")).await?.into_iter().collect();
        self.tx(|t| {
            for id in rows(t, "SELECT event_id FROM media WHERE archived > 0", [], |r| r.get::<_, Id16>(0))? {
                let dir = archive_dir(t, "", &id)?;
                if !there.contains(dir.trim_start_matches("media/").trim_end_matches('/')) {
                    t.execute("UPDATE media SET archived = 0 WHERE event_id = ?", [id])?;
                }
            }
            Ok(())
        })
    }
}

/// Este dispositivo ya no puede transferir nada.
pub(super) fn stop_media(t: &Connection) -> Result<()> {
    for id in rows(t, "SELECT event_id FROM media WHERE state = 'new'", [], |r| r.get(0))? {
        events::drop_media(t, &id)?;
    }
    t.execute("UPDATE media SET job = NULL WHERE job <> 'drop'", [])?;
    Ok(())
}

/// Sin archivo no queda ninguna otra copia que retirar.
pub(super) fn forget_dropped(t: &Connection) -> Result<()> {
    t.execute(
        "DELETE FROM media WHERE state = 'dropped' AND job IS NULL AND (SELECT storage IS NULL FROM archive)",
        [],
    )?;
    Ok(())
}

fn sync_dir(p: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(p)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = p;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunks_are_bound_to_place_and_file() {
        let (k, f) = (Id32::random(), Id16::random());
        let size = CHUNK + 10;
        let a = seal(&k, &f, 0, false, &vec![1; CHUNK as usize]);
        let mut end = vec![0; PAD as usize];
        end[..10].fill(2);
        let b = seal(&k, &f, 1, true, &end);
        assert_eq!((a.len() as u64, b.len() as u64), (sealed_len(size, 0), sealed_len(size, 1)));
        assert_eq!(&**unseal(&k, &f, size, 1, &b).unwrap(), &[2; 10]);
        assert!(unseal(&k, &f, size, 0, &a).is_ok());
        // Cortado, cambiado de sitio, de otro archivo o alterado.
        assert!(unseal(&k, &f, CHUNK, 0, &a).is_err());
        assert!(unseal(&k, &f, 10, 0, &b).is_err());
        assert!(unseal(&k, &Id16::random(), size, 1, &b).is_err());
        assert!(unseal(&k, &f, size, 2, &b).is_err());
        let mut c = b.clone();
        c[100] ^= 1;
        assert!(unseal(&k, &f, size, 1, &c).is_err());
        assert_eq!((chunk_count(0), chunk_count(CHUNK), chunk_count(CHUNK + 1)), (1, 1, 2));
    }
}
