//! Archivo cifrado en el almacenamiento del usuario (02 §8).
//!
//! Cada dispositivo escribe solo en su carpeta, en segmentos inmutables. Lo
//! que contiene cada uno se anota en la base: para rehacer un segmento basta
//! con volver a dejar pendiente su contenido.

use super::*;
use crate::storage::{Storage, Store};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use devices::{is_admin, SharedContact};

const SEGMENT_SIZE: usize = 1 << 20;
const SEGMENT_ITEMS: u32 = 4000;
/// Un mensaje espera hasta este tiempo a otros que compartan segmento.
const BATCH_WAIT: i64 = 5 * MIN;
const BATCH_COUNT: i64 = 200;
/// Lo menos urgente: acuses, contactos y borrados.
const SLOW_WAIT: i64 = 60 * MIN;
const CHECK_EVERY: i64 = DAY;
const IMPORT_EVERY: i64 = 12 * 60 * MIN;
/// Los segmentos menores se funden cuando se acumulan.
const SMALL: i64 = 256 << 10;
const SMALL_MAX: usize = 32;
/// El relay conserva los depósitos 14 días; el resto es margen.
const REJOIN_TTL: i64 = 16 * DAY;
const REJOIN_TRIES: i64 = 8;

/// Debe coincidir con el índice `events_to_archive`.
const PENDING: &str = "archive_seq IS NULL AND type IN ('message.text','message.media','message.edit','message.delete')";
/// 1 entregado, 2 leído. En lo recibido solo cuenta que lo leímos nosotros.
const MARK: &str = "CASE m.status WHEN 'read' THEN 2 WHEN 'delivered' THEN 1 WHEN 'received' THEN
    2 * EXISTS (SELECT 1 FROM receipts r WHERE r.event_id = m.event_id AND r.state = 2
                AND r.user_id = (SELECT user_id FROM local_device)) ELSE 0 END";

#[derive(Clone, Debug, Default)]
pub struct ArchiveStatus {
    /// Tipo y lugar, sin credenciales. Nulo si no hay archivo.
    pub storage: Option<(&'static str, String)>,
    pub last_upload_at: Option<i64>,
    /// Mensajes que aún no están en el archivo.
    pub pending: u32,
    /// Adjuntos que aún no están en el archivo.
    pub pending_files: u32,
    /// Todavía no terminó de leer lo que ya había.
    pub restoring: bool,
    /// Partes del archivo que faltan o no se pueden leer.
    pub missing: u32,
    pub error: Option<String>,
}

// ---- Formatos ----

#[derive(Clone, Serialize, Deserialize)]
struct ArchiveKey {
    ak_id: Id16,
    ak: Id32,
    stamp: String,
}
#[derive(Serialize, Deserialize)]
struct Shared {
    v: u8,
    keys: Vec<ArchiveKey>,
    config: Option<Config>,
}
#[derive(Serialize, Deserialize)]
struct Config {
    stamp: String,
    /// Nulo: el archivo se desactivó.
    storage: Option<Storage>,
}
#[derive(Serialize, Deserialize)]
struct Segment {
    v: u8,
    /// Demás segmentos de la carpeta al crear este. Delata los que falten.
    live: Vec<u64>,
    /// Lista de dispositivos propia. La de una cuenta recuperada debe superarla.
    list: Signed,
    /// Incluye todos los contactos que necesitan estos mensajes.
    contacts: Vec<Contact>,
    events: Vec<Item>,
    marks: Vec<Mark>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    groups: Vec<groups::ArchivedGroup>,
}
#[derive(Serialize, Deserialize)]
struct Contact {
    at: i64,
    contact: SharedContact,
    peers: Vec<PeerAddress>,
}
#[derive(Serialize, Deserialize)]
struct Item {
    event: Event,
    at: i64,
    state: u8,
}
#[derive(Serialize, Deserialize)]
struct Mark {
    event_id: Id16,
    state: u8,
}

fn archive_id(c: &Connection) -> Result<Id32> {
    let rk: Id32 = c.query_row("SELECT recovery_pub FROM local_device", [], |r| r.get(0))?;
    Ok(hash("mx/archive/v1", &rk.0))
}
/// Nombre de la carpeta de un dispositivo. Solo los propios pueden calcularlo.
fn tag(c: &Connection, device: &Id16) -> Result<String> {
    let rk: Id32 = c.query_row("SELECT recovery_pub FROM local_device", [], |r| r.get(0))?;
    Ok(hash("mx/archive/tag/v1", &[&rk.0[..], &device.0].concat()).to_string())
}

fn aad(archive: &Id32, tag: &str, seq: u64, ak_id: &Id16) -> Vec<u8> {
    encode(&("mx/archive/seg/v1", archive, tag, seq, ak_id))
}
fn cipher(ak: &Id32) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new((&*Zeroizing::new(crate::codec::kdf::<32>("mx/archive/seg/v1", &ak.0))).into())
}
const SEGMENT_V: u8 = 1;
const HEADER: usize = 1 + 16 + 24;

fn seal(k: &ArchiveKey, archive: &Id32, tag: &str, seq: u64, s: &Segment) -> Vec<u8> {
    let mut plain = encode(s);
    plain.push(0x80);
    // Padmé: como mucho un 12 % de relleno, y el tamaño revela muy pocos bits.
    let e = plain.len().max(4096).ilog2();
    let mask = (1usize << (e - e.ilog2() - 1)) - 1;
    plain.resize(((plain.len() + mask) & !mask).max(4096), 0);
    let nonce: [u8; 24] = random();
    let p = Payload { msg: &plain, aad: &aad(archive, tag, seq, &k.ak_id) };
    let ct = cipher(&k.ak).encrypt(&XNonce::from(nonce), p).expect("cifrar en memoria no falla");
    [&[SEGMENT_V], &k.ak_id.0[..], &nonce, &ct].concat()
}

fn unseal(c: &Connection, archive: &Id32, tag: &str, seq: u64, b: &[u8]) -> Result<Segment> {
    let bad = || CoreError::Invalid("segmento");
    if b.len() < HEADER || b[0] != SEGMENT_V {
        return Err(bad());
    }
    let ak_id = Id16(b[1..17].try_into().map_err(|_| bad())?);
    let ak: Option<Id32> = c.query_row("SELECT ak FROM archive_keys WHERE ak_id = ?", [ak_id], |r| r.get(0)).optional()?;
    let nonce: [u8; 24] = b[17..HEADER].try_into().map_err(|_| bad())?;
    let p = Payload { msg: &b[HEADER..], aad: &aad(archive, tag, seq, &ak_id) };
    let plain = cipher(&ak.ok_or_else(bad)?).decrypt(&XNonce::from(nonce), p).map_err(|_| bad())?;
    let s: Segment = decode(&env::unpad(plain)?)?;
    if s.v == 1 { Ok(s) } else { Err(bad()) }
}

fn seg_name(seq: u64) -> String {
    format!("{seq:016}.seg")
}
fn seg_seq(name: &str) -> Option<u64> {
    let s: u64 = name.strip_suffix(".seg")?.parse().ok()?;
    (s > 0 && s < i64::MAX as u64 && seg_name(s) == name).then_some(s)
}

/// Fallo del almacenamiento o de la red, no de la base.
fn is_outside(e: &CoreError) -> bool {
    matches!(e, CoreError::Storage(_)) || is_soft(e)
}

/// Lo necesario para una pasada, leído de una vez.
struct Ctx {
    store: Store,
    target: Id32,
    archive: Id32,
    base: String,
    tag: String,
}
impl Ctx {
    fn dir(&self, tag: &str) -> String {
        format!("{}log/{tag}/", self.base)
    }
    fn segment(&self, tag: &str, seq: u64) -> String {
        format!("{}{}", self.dir(tag), seg_name(seq))
    }
}

impl Engine {
    // ---- API ----

    /// Activa el archivo en `storage`, tras comprobar que responde. Si allí
    /// ya hay un archivo de esta identidad con claves desconocidas, exige
    /// `phrase` (`PhraseNeeded`) y lo recupera en las siguientes pasadas.
    pub async fn set_archive(&self, storage: Storage, phrase: Option<&str>) -> Result<()> {
        let storage = storage.normalize(self.allow_insecure)?;
        let guard = self.archiving.lock().await;
        let (archive, ik) = self.read(|c| Ok((archive_id(c)?, own_ik(&ready(c)?)?)))?;
        let base = base(&archive);
        let store = storage.open(self.transport.clone())?;
        let mut unknown = Vec::new();
        for name in store.list(&format!("{base}keys/")).await? {
            let Ok(id) = Id16::from_hex(&name) else { continue };
            let known = self.read(|c| {
                Ok(c.query_row("SELECT EXISTS (SELECT 1 FROM archive_keys WHERE ak_id = ?)", [id], |r| r.get::<_, bool>(0))?)
            })?;
            if !known {
                unknown.push(id);
            }
        }
        let (mut found, mut tags) = (Vec::new(), Vec::new());
        if !unknown.is_empty() {
            let seed = Seed::parse(phrase.ok_or(CoreError::PhraseNeeded)?)?;
            if Id32(seed.identity_key().verifying_key().to_bytes()) != ik {
                return Err(CoreError::Invalid("frase de recuperación"));
            }
            let (rk, _) = env::keypair(&*seed.recovery_ikm())?;
            for id in unknown {
                let Some(b) = store.get(&format!("{base}keys/{id}")).await? else { continue };
                // Una que no se abre deja ilegibles sus segmentos, no el resto.
                let Ok(pl) = env::open(&rk, &archive, &b) else { continue };
                if let (env::ARCHIVE_KEY, Ok(k)) = (&*pl.kind, decode::<ArchiveKey>(&pl.body)) {
                    if k.ak_id == id && k.stamp.len() <= 60 {
                        found.push(k);
                    }
                }
            }
            tags = store.list(&format!("{base}log/")).await?;
            tags.retain(|t| Id32::from_hex(t).is_ok_and(|x| x.to_string() == *t));
        }
        // La primera escritura comprueba los permisos.
        // Una clave propia nueva deja sin uso la de un dispositivo perdido.
        let mut mine = self.read(|c| archive_keys(c, "ORDER BY stamp DESC LIMIT 1"))?;
        let new = match mine.pop() {
            Some(k) if found.is_empty() => k,
            _ => self.tx(|t| {
                let mut k = fresh_key(t, self.now())?;
                // Aunque el reloj del dispositivo perdido fuera adelantado.
                if let Some(m) = found.iter().map(|k: &ArchiveKey| &k.stamp).max().filter(|m| **m >= k.stamp) {
                    k.stamp = format!("{m}~");
                }
                // Antes de subirla: si no, tras un cierre parecería ajena.
                put_archive_key(t, &k)?;
                Ok(k)
            })?,
        };
        put_key(&store, &base, &archive, &self.recovery_pub()?, &new).await?;

        self.tx(|t| {
            let me = ready(t)?;
            use_storage(t, Some(&storage))?;
            t.execute("UPDATE archive SET stamp = ?", [events::stamp(t, self.now(), &me.device_id)?])?;
            for k in &found {
                put_archive_key(t, k)?;
            }
            let live = own_list(&me)?.devices.iter().map(|d| tag(t, d)).collect::<Result<Vec<_>>>()?;
            for x in tags.iter().filter(|x| !live.contains(x)) {
                t.execute("INSERT OR IGNORE INTO archive_sources (tag) VALUES (?)", [x])?;
            }
            self.share_archive(t)
        })?;
        drop(guard);
        self.changed(Change::Archive);
        self.kick.notify_one();
        self.archive_kick.notify_one();
        Ok(())
    }

    /// Deja de archivar, en todos los dispositivos. No borra lo ya subido.
    pub fn disable_archive(&self) -> Result<()> {
        self.tx(|t| {
            let me = ready(t)?;
            use_storage(t, None)?;
            t.execute("UPDATE archive SET stamp = ?", [events::stamp(t, self.now(), &me.device_id)?])?;
            self.share_archive(t)
        })?;
        self.changed(Change::Archive);
        self.kick.notify_one();
        Ok(())
    }

    pub fn archive_status(&self) -> Result<ArchiveStatus> {
        self.read(|c| {
            let (raw, last_upload_at, import_at, error): (Option<Vec<u8>>, _, i64, _) =
                c.query_row("SELECT storage, last_upload_at, import_at, error FROM archive", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?;
            let Some(raw) = raw else { return Ok(ArchiveStatus::default()) };
            let s: Storage = decode(&raw)?;
            let (pending, held): (u32, u32) = c.query_row(
                &format!(
                    "SELECT (SELECT count(*) FROM events WHERE {PENDING}),
                            (SELECT count(*) FROM events WHERE archive_seq IN (SELECT seq FROM archive_segments WHERE data IS NOT NULL))"
                ),
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            Ok(ArchiveStatus {
                storage: Some((s.kind(), s.location())),
                last_upload_at,
                pending: pending + held,
                pending_files: c.query_row(
                    "SELECT count(*) FROM media WHERE state = 'ready' AND archived < length(chunks) / 32", [], |r| r.get(0),
                )?,
                restoring: import_at == 0,
                missing: c.query_row("SELECT coalesce(sum(missing), 0) FROM archive_sources", [], |r| r.get(0))?,
                error,
            })
        })
    }

    /// Lee y sube ahora todo lo pendiente.
    pub async fn archive_now(&self) -> Result<()> {
        self.archive(true).await?;
        self.kick.notify_one();
        Ok(())
    }

    /// Lee y sube si toca. Va aparte de `sync_once` porque puede tardar; `run`
    /// ya lo hace. Los fallos del almacenamiento quedan en `archive_status`.
    pub async fn archive_if_due(&self) -> Result<()> {
        match self.archive(false).await {
            Err(e) if is_outside(&e) => Ok(()),
            r => r,
        }
    }

    pub(super) async fn run_archive(&self) -> Result<()> {
        loop {
            self.archive_if_due().await?;
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(60)) => {}
                _ = self.archive_kick.notified() => {}
            }
        }
    }

    // ---- Pasada ----

    /// Los fallos externos se anotan y se reintentan más tarde. Se puede
    /// cancelar en cualquier punto.
    pub(super) async fn archive(&self, force: bool) -> Result<()> {
        let _guard = self.archiving.lock().await;
        let now = self.now();
        let ctx = self.read(|c| {
            let (raw, target, retry): (Option<Vec<u8>>, Option<Id32>, i64) =
                c.query_row("SELECT storage, target, retry_at FROM archive", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            let (Some(raw), Some(target)) = (raw, target) else { return Ok(None) };
            if !force && retry > now || ready(c).is_err() {
                return Ok(None);
            }
            let archive = archive_id(c)?;
            let store = decode::<Storage>(&raw)?.open(self.transport.clone())?;
            Ok(Some(Ctx { store, target, base: base(&archive), tag: tag(c, &me(c)?.device_id)?, archive }))
        })?;
        let Some(ctx) = ctx else { return Ok(()) };
        let r = self.archive_pass(&ctx, force).await;
        let (error, wait) = match &r {
            Err(e) if is_outside(e) => {
                let n: i64 = self.read(|c| Ok(c.query_row("SELECT failures FROM archive", [], |r| r.get(0))?))?;
                (Some(e.to_string()), MIN << n.min(6))
            }
            Err(_) => return r,
            Ok(()) => (None, 0),
        };
        let changed = self.tx(|t| {
            let same = "target = ?1 AND (error IS NOT ?2 OR failures > 0 OR ?2 IS NOT NULL)";
            Ok(t.execute(
                &format!("UPDATE archive SET error = ?2, retry_at = ?3, failures = iif(?2 IS NULL, 0, failures + 1) WHERE {same}"),
                params![ctx.target, error, now + wait],
            )?)
        })?;
        if changed > 0 {
            self.changed(Change::Archive);
        }
        r
    }

    async fn archive_pass(&self, x: &Ctx, force: bool) -> Result<()> {
        let now = self.now();
        self.upload_keys(x).await?;
        let (import_at, check_at): (i64, i64) =
            self.read(|c| Ok(c.query_row("SELECT import_at, check_at FROM archive", [], |r| Ok((r.get(0)?, r.get(1)?)))?))?;
        if force || import_at <= now {
            self.import(x).await?;
        }
        if force || check_at <= now {
            self.check(x).await?;
        }
        if self.read(|c| due(c, now, force))? {
            self.compact()?;
            while self.tx(|t| self.build_segment(t, x))? {
                self.upload(x).await?; // Libera cada uno antes de preparar otro.
            }
        }
        self.upload(x).await?;
        self.clean(x).await?;
        self.archive_media(&x.store, &x.base, &x.target).await
    }

    fn current<T>(&self, x: &Ctx, f: impl FnOnce(&Transaction) -> Result<T>) -> Result<T> {
        // El usuario pudo cambiar de lugar mientras esperábamos a la red.
        self.tx(|t| {
            let same: bool = t.query_row("SELECT target IS ? AND storage IS NOT NULL FROM archive", [x.target], |r| r.get(0))?;
            if same { f(t) } else { Err(CoreError::Storage("el lugar del archivo cambió")) }
        })
    }

    // ---- Claves ----

    fn recovery_pub(&self) -> Result<Id32> {
        self.read(|c| Ok(c.query_row("SELECT recovery_pub FROM local_device", [], |r| r.get(0))?))
    }

    async fn upload_keys(&self, x: &Ctx) -> Result<()> {
        let rk = self.recovery_pub()?;
        let keys = self.read(|c| archive_keys(c, "WHERE uploaded = 0"))?;
        for k in keys {
            put_key(&x.store, &x.base, &x.archive, &rk, &k).await?;
            self.current(x, |t| Ok(t.execute("UPDATE archive_keys SET uploaded = 1 WHERE ak_id = ?", [k.ak_id])?))?;
        }
        Ok(())
    }

    /// Un dispositivo excluido no debe poder leer lo que se archive después.
    pub(super) fn rotate_archive_key(&self, t: &Connection) -> Result<()> {
        if archive_keys(t, "LIMIT 1")?.is_empty() || !is_admin(t)? {
            return Ok(());
        }
        put_archive_key(t, &fresh_key(t, self.now())?)?;
        self.share_archive(t)
    }

    /// El administrador conserva lo que solo estaba en la carpeta de `dev`.
    pub(super) fn adopt_archive(&self, t: &Connection, dev: &Id16) -> Result<()> {
        if archive_keys(t, "LIMIT 1")?.is_empty() {
            return Ok(());
        }
        t.execute("INSERT OR IGNORE INTO archive_sources (tag) VALUES (?)", [tag(t, dev)?])?;
        t.execute("UPDATE events SET archive_seq = NULL WHERE archive_seq = 0", [])?;
        t.execute("UPDATE archive SET import_at = min(import_at, 1)", [])?;
        self.archive_kick.notify_one();
        Ok(())
    }

    pub(super) fn forget_archive(&self, t: &Connection) -> Result<()> {
        use_storage(t, None)?;
        t.execute("DELETE FROM archive_keys", [])?;
        self.changed(Change::Archive);
        Ok(())
    }

    // ---- Entre dispositivos propios ----

    pub(super) fn share_archive(&self, t: &Connection) -> Result<()> {
        let (stamp, raw): (String, Option<Vec<u8>>) =
            t.query_row("SELECT stamp, storage FROM archive", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let storage = raw.map(|r| decode::<Storage>(&r)).transpose()?;
        let local = matches!(storage, Some(Storage::Folder { .. }));
        let config = (!stamp.is_empty() && !local).then_some(Config { stamp, storage });
        let keys = archive_keys(t, "")?;
        if keys.is_empty() && config.is_none() {
            return Ok(());
        }
        self.emit_self(t, events::SELF_ARCHIVE, &Shared { v: 1, keys, config })
    }

    pub(super) fn on_shared_archive(&self, t: &Connection, body: &[u8]) -> Result<()> {
        let s: Shared = decode(body)?;
        if s.v != 1 || s.keys.iter().any(|k| k.stamp.len() > 64) {
            return Err(CoreError::Invalid("archivo"));
        }
        for k in &s.keys {
            put_archive_key(t, k)?;
        }
        if let Some(c) = s.config {
            let storage = c.storage.map(|s| s.normalize(self.allow_insecure)).transpose()?;
            let (stamp, raw): (String, Option<Vec<u8>>) =
                t.query_row("SELECT stamp, storage FROM archive", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
            let mine = raw.map(|r| decode::<Storage>(&r)).transpose()?;
            // Una carpeta local es decisión de este equipo.
            let folder = matches!(mine, Some(Storage::Folder { .. })) || matches!(storage, Some(Storage::Folder { .. }));
            if c.stamp > stamp && !folder {
                use_storage(t, storage.as_ref())?;
                t.execute("UPDATE archive SET stamp = ?", [c.stamp])?;
            }
        }
        self.changed(Change::Archive);
        self.archive_kick.notify_one();
        Ok(())
    }

    // ---- Subida ----

    /// Prepara un segmento con lo pendiente y lo guarda. Al reintentar se
    /// suben los mismos bytes.
    fn build_segment(&self, t: &Connection, x: &Ctx) -> Result<bool> {
        let now = self.now();
        let mut keys = archive_keys(t, "ORDER BY stamp DESC, ak_id DESC LIMIT 1")?;
        let Some(key) = keys.pop() else { return Ok(false) }; // Aún no la compartieron.
        let seq: i64 = t.query_row("SELECT next_seq FROM archive", [], |r| r.get(0))?;
        let mut size = 0;
        let mut users = BTreeSet::new();
        let mut convs = BTreeSet::new();
        let mut events = Vec::new();
        let sql = format!(
            "SELECT e.event_id, e.conv_id, e.author_user, e.author_device, e.device_seq, e.hlc, e.type, e.body, e.received_at,
                    coalesce({MARK}, 0), v.peer_user
             FROM events e JOIN conversations v USING (conv_id) LEFT JOIN messages m USING (event_id)
             WHERE e.{PENDING} ORDER BY e.received_at LIMIT {SEGMENT_ITEMS}"
        )
        .replace("AND type IN", "AND e.type IN");
        for (event, at, state, peer) in rows(t, &sql, [], |r| {
            let event = Event {
                v: 1,
                event_id: r.get(0)?,
                conv_id: r.get(1)?,
                author_user: r.get(2)?,
                author_device: r.get(3)?,
                device_seq: r.get::<_, i64>(4)? as u64,
                hlc: u64::from_str_radix(&r.get::<_, String>(5)?, 16).unwrap_or_default(),
                kind: r.get(6)?,
                body: r.get(7)?,
            };
            Ok((event, r.get(8)?, r.get(9)?, r.get::<_, Option<Id32>>(10)?))
        })? {
            size += 250 + event.body.as_ref().map_or(0, Vec::len);
            if size > SEGMENT_SIZE {
                break;
            }
            t.execute(
                "UPDATE events SET archive_seq = ?, archive_body = ? WHERE event_id = ?",
                params![seq, event.body.is_some(), event.event_id],
            )?;
            t.execute("UPDATE messages SET mark_state = ?, mark_seq = ? WHERE event_id = ?", params![state, seq, event.event_id])?;
            users.extend(peer);
            convs.insert(event.conv_id);
            events.push(Item { event, at, state });
        }
        let mut contacts = Vec::new();
        for (user, old) in rows(t, "SELECT user_id, archive_hash FROM contacts", [], |r| {
            Ok((r.get::<_, Id32>(0)?, r.get::<_, Option<Id32>>(1)?))
        })? {
            let Some(mut c) = archived_contact(t, &user)? else { continue };
            let h = hash("mx/archive/contact/v1", &encode(&c));
            if old == Some(h) && !users.contains(&user) || contacts.len() >= 2000 {
                continue;
            }
            c.at = now;
            contacts.push(c);
            t.execute("UPDATE contacts SET archive_hash = ?, archive_seq = ? WHERE user_id = ?", params![h, seq, user])?;
        }
        let mut groups = Vec::new();
        for (conv, old) in rows(t, "SELECT conv_id, archive_hash FROM conversations WHERE conv_type = 'group'", [], |r| {
            Ok((r.get::<_, Id32>(0)?, r.get::<_, Option<Id32>>(1)?))
        })? {
            let mut g = self.archived_group(t, &conv)?;
            let h = hash("mx/archive/group/v1", &encode(&g));
            if old == Some(h) && !convs.contains(&conv) {
                continue;
            }
            g.at = now;
            groups.push(g);
            t.execute("UPDATE conversations SET archive_hash = ?, archive_seq = ? WHERE conv_id = ?", params![h, seq, conv])?;
        }
        // Acuses posteriores a la subida del mensaje.
        let sql = format!("SELECT event_id, s FROM (SELECT m.event_id, m.mark_state, {MARK} AS s FROM messages m) WHERE s > mark_state LIMIT 5000");
        let marks = rows(t, &sql, [], |r| Ok(Mark { event_id: r.get(0)?, state: r.get(1)? }))?;
        for m in &marks {
            t.execute("UPDATE messages SET mark_state = ?, mark_seq = ? WHERE event_id = ?", params![m.state, seq, m.event_id])?;
        }
        if events.is_empty() && contacts.is_empty() && marks.is_empty() && groups.is_empty() {
            return Ok(false);
        }
        let live = rows(t, "SELECT seq FROM archive_segments WHERE dropped = 0 ORDER BY seq", [], |r| Ok(r.get::<_, i64>(0)? as u64))?;
        let data = seal(&key, &x.archive, &x.tag, seq as u64, &Segment { v: 1, live, list: decode(&me(t)?.list)?, contacts, events, marks, groups });
        t.execute("INSERT INTO archive_segments (seq, data, size) VALUES (?,?,?)", params![seq, data, data.len() as i64])?;
        t.execute("UPDATE archive SET next_seq = next_seq + 1", [])?;
        Ok(true)
    }

    async fn upload(&self, x: &Ctx) -> Result<()> {
        loop {
            let next = self.read(|c| {
                Ok(c.query_row("SELECT seq, data FROM archive_segments WHERE data IS NOT NULL ORDER BY seq LIMIT 1", [], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))
                })
                .optional()?)
            })?;
            let Some((seq, data)) = next else { return Ok(()) };
            x.store.put(&x.segment(&x.tag, seq as u64), data).await?;
            self.current(x, |t| {
                t.execute("UPDATE archive_segments SET data = NULL WHERE seq = ?", [seq])?;
                Ok(t.execute("UPDATE archive SET last_upload_at = ?", [self.now()])?)
            })?;
            self.changed(Change::Archive);
        }
    }

    // ---- Mantenimiento ----

    /// Compara la carpeta propia con lo anotado: repone lo que falte.
    async fn check(&self, x: &Ctx) -> Result<()> {
        let there: BTreeSet<u64> = x.store.list(&x.dir(&x.tag)).await?.iter().filter_map(|n| seg_seq(n)).collect();
        let keys: BTreeSet<String> = x.store.list(&format!("{}keys/", x.base)).await?.into_iter().collect();
        let known = self.current(x, |t| {
            for k in archive_keys(t, "")?.iter().filter(|k| !keys.contains(&k.ak_id.to_string())) {
                t.execute("UPDATE archive_keys SET uploaded = 0 WHERE ak_id = ?", [k.ak_id])?;
            }
            let mine = rows(t, "SELECT seq, data IS NULL FROM archive_segments", [], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get::<_, bool>(1)?))
            })?;
            for (seq, _) in mine.iter().filter(|(s, uploaded)| *uploaded && !there.contains(s)) {
                requeue(t, *seq as i64)?;
                t.execute("DELETE FROM archive_segments WHERE seq = ?", [*seq as i64])?;
            }
            t.execute("UPDATE archive SET check_at = ?", [self.now() + CHECK_EVERY])?;
            Ok(mine.into_iter().map(|m| m.0).collect::<BTreeSet<_>>())
        })?;
        // Restos de un borrado interrumpido o de un uso anterior de este lugar.
        for seq in there.difference(&known) {
            x.store.delete(&x.segment(&x.tag, *seq)).await?;
        }
        self.check_media(&x.store, &x.base).await?;
        self.upload_keys(x).await
    }

    /// Rehace los segmentos con contenido ya eliminado y junta los pequeños.
    fn compact(&self) -> Result<()> {
        self.tx(|t| {
            let mut out = rows(t, "SELECT DISTINCT archive_seq FROM events WHERE archive_body = 1 AND body IS NULL AND archive_seq > 0", [], |r| {
                r.get::<_, i64>(0)
            })?;
            let small = rows(t, "SELECT seq FROM archive_segments WHERE size < ? AND dropped = 0", [SMALL], |r| r.get::<_, i64>(0))?;
            if small.len() >= SMALL_MAX {
                out.extend(small);
            }
            for seq in out.into_iter().collect::<BTreeSet<_>>() {
                requeue(t, seq)?;
                t.execute("UPDATE archive_segments SET dropped = 1 WHERE seq = ?", [seq])?;
            }
            Ok(())
        })
    }

    /// Borra lo sustituido, solo cuando todo está a salvo en otro sitio.
    async fn clean(&self, x: &Ctx) -> Result<()> {
        let safe = |c: &Connection| -> Result<bool> {
            Ok(c.query_row(
                &format!(
                    "SELECT NOT EXISTS (SELECT 1 FROM events WHERE {PENDING})
                     AND NOT EXISTS (SELECT 1 FROM archive_segments WHERE data IS NOT NULL)
                     AND EXISTS (SELECT 1 FROM archive_keys)"
                ),
                [],
                |r| r.get(0),
            )?)
        };
        if !self.read(safe)? {
            return Ok(());
        }
        for seq in self.read(|c| rows(c, "SELECT seq FROM archive_segments WHERE dropped = 1", [], |r| r.get::<_, i64>(0)))? {
            x.store.delete(&x.segment(&x.tag, seq as u64)).await?;
            self.current(x, |t| Ok(t.execute("DELETE FROM archive_segments WHERE seq = ? AND dropped = 1", [seq])?))?;
        }
        let ready = "SELECT tag FROM archive_sources WHERE missing = 0 AND (SELECT import_at FROM archive) > 1";
        for tag in self.read(|c| rows(c, ready, [], |r| r.get::<_, String>(0)))? {
            let names = x.store.list(&x.dir(&tag)).await?;
            let seqs: Vec<_> = names.iter().filter_map(|n| seg_seq(n)).collect();
            if seqs.len() != names.len() || !self.read(|c| seqs.iter().try_fold(true, |ok, s| Ok(ok && seen(c, &tag, *s)?)))? {
                self.current(x, |t| Ok(t.execute("UPDATE archive SET import_at = 1", [])?))?;
                continue; // Apareció algo nuevo: leerlo antes.
            }
            for s in seqs {
                x.store.delete(&x.segment(&tag, s)).await?;
            }
            self.current(x, |t| {
                t.execute("DELETE FROM archive_seen WHERE tag = ?", [&tag])?;
                Ok(t.execute("DELETE FROM archive_sources WHERE tag = ?", [&tag])?)
            })?;
        }
        Ok(())
    }

    // ---- Lectura ----

    /// Lee lo que otros dispositivos archivaron y este aún no vio.
    async fn import(&self, x: &Ctx) -> Result<()> {
        let (tags, joined) = self.read(|c| {
            let me = me(c)?;
            let mut v = rows(c, "SELECT tag, 1 FROM archive_sources", [], |r| Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?)))?;
            for d in own_list(&me)?.devices.iter().filter(|d| **d != me.device_id) {
                v.push((tag(c, d)?, false));
            }
            Ok((v, c.query_row("SELECT created_at FROM local_device", [], |r| r.get::<_, i64>(0))?))
        })?;
        for (tag, source) in tags {
            let there: BTreeSet<u64> = x.store.list(&x.dir(&tag)).await?.iter().filter_map(|n| seg_seq(n)).collect();
            let (mut bad, mut newest) = (0u32, None);
            for seq in &there {
                if self.read(|c| seen(c, &tag, *seq))? {
                    continue;
                }
                // Nulo si su dueño lo sustituyó mientras tanto.
                let Some(b) = x.store.get(&x.segment(&tag, *seq)).await? else { continue };
                match self.read(|c| unseal(c, &x.archive, &tag, *seq, &b)) {
                    Ok(s) => {
                        self.current(x, |t| self.absorb(t, &tag, *seq, &s, source))?;
                        newest = Some(s.live);
                        self.changed(Change::Archive);
                    }
                    Err(e) if is_content_error(&e) => bad += 1, // Quizá falte su clave: se reintenta.
                    Err(e) => return Err(e),
                }
            }
            if source {
                let gone = newest.as_ref().map(|l| l.iter().filter(|s| !there.contains(s)).count() as u32);
                self.current(x, |t| {
                    // Sin nada nuevo que leer, vale el último recuento de ausentes.
                    if gone.is_some() || bad > 0 {
                        let n = bad + gone.unwrap_or(0);
                        t.execute("UPDATE archive_sources SET missing = ? WHERE tag = ?", params![n, tag])?;
                    }
                    Ok(())
                })?;
            }
        }
        let now = self.now();
        // Un dispositivo nuevo puede estar aún entrando en las conversaciones.
        let wait = if now - joined < 60 * MIN { 10 * MIN } else { IMPORT_EVERY };
        self.current(x, |t| {
            t.execute("UPDATE archive SET import_at = ?", [now + wait])?;
            self.request_rejoins(t)
        })?;
        self.changed(Change::Archive);
        self.changed(Change::Conversations);
        self.kick.notify_one();
        Ok(())
    }

    /// Incorpora un segmento. Lo que no sea válido se omite sin afectar al resto.
    fn absorb(&self, t: &Connection, tag: &str, seq: u64, s: &Segment, source: bool) -> Result<()> {
        let me = me(t)?;
        let skip = |r: Result<()>| match r {
            Err(e) if is_content_error(&e) => Ok(()),
            r => r,
        };
        if source && is_admin(t)? {
            skip(self.surpass_list(t, &s.list))?;
        }
        for c in &s.contacts {
            skip(self.absorb_contact(t, c, source))?;
        }
        for g in &s.groups {
            skip(self.absorb_group(t, g, source && is_admin(t)?))?;
        }
        let mut convs = BTreeSet::new();
        for i in &s.events {
            let e = &i.event;
            let peer: Option<Option<Id32>> =
                t.query_row("SELECT peer_user FROM conversations WHERE conv_id = ?", [e.conv_id], |r| r.get(0)).optional()?;
            let own = e.author_user == me.user_id;
            if !matches!(&*e.kind, events::TEXT | events::MEDIA | events::EDIT | events::DELETE)
                || !peer.flatten().is_some_and(|p| own || p == e.author_user) && !groups::is_group(t, &e.conv_id)?
            {
                continue;
            }
            match events::ingest(t, e, Author::Archived { own, at: i.at }, self.now()) {
                // Lo de un dispositivo que ya no existe hay que volver a subirlo.
                Ok(Ingest::New) if !source => {
                    t.execute("UPDATE events SET archive_seq = 0 WHERE event_id = ?", [e.event_id])?;
                }
                Ok(_) => {}
                Err(e) if is_content_error(&e) => continue,
                Err(e) => return Err(e),
            }
            self.absorb_mark(t, &e.event_id, i.state, !source)?;
            convs.insert(e.conv_id);
        }
        for m in &s.marks {
            self.absorb_mark(t, &m.event_id, m.state, !source)?;
        }
        t.execute("INSERT OR IGNORE INTO archive_seen (tag, seq) VALUES (?,?)", params![tag, seq as i64])?;
        for c in convs {
            self.changed(Change::Messages(c));
        }
        Ok(())
    }

    fn absorb_mark(&self, t: &Connection, id: &Id16, state: u8, archived: bool) -> Result<()> {
        if !matches!(state, 1 | 2) {
            return Ok(());
        }
        let status: Option<String> =
            t.query_row("SELECT status FROM messages WHERE event_id = ?", [id], |r| r.get(0)).optional()?;
        match status.as_deref() {
            Some("received") if state == 2 => {
                let me = me(t)?;
                t.execute(
                    "INSERT INTO receipts (event_id, device_id, user_id, state, at) VALUES (?,?,?,2,?)
                     ON CONFLICT DO UPDATE SET state = 2",
                    params![id, me.device_id, me.user_id, self.now()],
                )?;
            }
            Some("pending" | "sent" | "expired" | "delivered") => {
                let to = if state == 2 { "read" } else { "delivered" };
                t.execute("UPDATE messages SET status = ? WHERE event_id = ?", params![to, id])?;
            }
            _ => return Ok(()),
        }
        if archived {
            t.execute("UPDATE messages SET mark_state = max(mark_state, ?) WHERE event_id = ?", params![state, id])?;
        }
        Ok(())
    }

    fn absorb_contact(&self, t: &Connection, c: &Contact, source: bool) -> Result<()> {
        for p in &c.peers {
            p.address.check(self.allow_insecure)?;
        }
        let user = identity::user_id(&c.contact.ik_pub);
        if c.peers.len() > identity::MAX_DEVICES || c.peers.iter().any(|p| p.user_id != user) {
            return Err(CoreError::Invalid("contacto"));
        }
        self.on_contact(t, c.contact.clone())?;
        let conv = direct_conv_id(&me(t)?.user_id, &user);
        let wanted = source && is_admin(t)? && Group::active(t, &conv)?.is_none();
        t.execute(
            "INSERT INTO routes (user_id, at, peers, wanted) VALUES (?1,?2,?3,?4)
             ON CONFLICT DO UPDATE SET at = ?2, peers = ?3, wanted = max(wanted, ?4) WHERE at < ?2",
            params![user, c.at, encode(&c.peers), wanted],
        )?;
        Ok(())
    }

    // ---- Vuelta a las conversaciones ----

    /// Pide a los contactos que incluyan a este dispositivo, recuperado desde
    /// la frase. Repite a los 2, 4, 8 y 14 días
    /// si no hay respuesta: el contacto pudo descartarlo.
    fn request_rejoins(&self, t: &Connection) -> Result<()> {
        let now = self.now();
        let me = me(t)?;
        let due = rows(
            t,
            "SELECT r.user_id, r.peers FROM routes r JOIN contacts k USING (user_id)
             JOIN conversations v ON v.peer_user = r.user_id
             WHERE r.wanted = 1 AND k.state = 'accepted' AND r.tries < ?
             AND coalesce(r.sent_at, 0) <= ? - min(1 << r.tries, 14) * ?
             AND NOT EXISTS (SELECT 1 FROM groups g WHERE g.conv_id = v.conv_id AND g.state = 'active')",
            params![REJOIN_TRIES, now, DAY],
            |r| Ok((r.get::<_, Id32>(0)?, r.get::<_, Vec<u8>>(1)?)),
        )?;
        for (user, peers) in due {
            for p in decode::<Vec<PeerAddress>>(&peers)? {
                let (s, _) = self.make_invite(t, &me, REJOIN_TTL)?;
                enqueue(t, &p.address, env::REJOIN, encode(&s), None, false, now)?;
            }
            t.execute("UPDATE routes SET sent_at = ?, tries = tries + 1 WHERE user_id = ?", params![now, user])?;
        }
        Ok(())
    }

    /// Un contacto recuperó su cuenta en otro dispositivo. Su identidad es la
    /// misma, así que se le vuelve a incluir sin preguntar, pero se avisa.
    pub(super) fn on_rejoin(&self, t: &Connection, g: &Group, body: &[u8]) -> Result<()> {
        let now = self.now();
        let s: Signed = decode(body)?;
        let inv: Invite = s.peek()?;
        if groups::is_group(t, &g.conv)? {
            return self.on_group_rejoin(t, g, &s, &inv);
        }
        let known: Option<(Id32, String)> = t
            .query_row(
                "SELECT k.ik_pub, k.state FROM conversations v JOIN contacts k ON k.user_id = v.peer_user WHERE v.conv_id = ?",
                [g.conv],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((ik, state)) = known else { return Err(CoreError::Invalid("rejoin")) };
        if ik != inv.ik_pub {
            return Err(CoreError::Invalid("rejoin"));
        }
        let new = t.execute("INSERT OR IGNORE INTO seen_rejoins (invite_id, at) VALUES (?,?)", params![inv.invite_id, now])?;
        if state != "accepted" || new == 0 {
            return Ok(());
        }
        let me = ready(t)?;
        if !self.join_invite(t, &me, &s, &inv)? {
            return Ok(()); // Otro de sus avisos ya abrió la conversación.
        }
        self.notice(t, &g.conv, "device_added", Some(&identity::user_id(&ik)), None, None)?;
        // Lo que el dispositivo perdido no confirmó haber recibido.
        let sql = "SELECT e.device_seq FROM events e JOIN messages m USING (event_id)
                   WHERE e.conv_id = ? AND e.author_device = ? AND m.status IN ('pending','sent') AND m.deleted = 0
                   ORDER BY e.device_seq LIMIT 500";
        for seq in rows(t, sql, params![g.conv, me.device_id], |r| r.get::<_, i64>(0))? {
            if let Some(e) = events::own_event(t, &g.conv, &me.device_id, seq as u64)? {
                self.encrypt_and_queue(t, &e, To::Contact)?;
            }
        }
        self.changed(Change::Conversations);
        self.changed(Change::Messages(g.conv));
        self.kick.notify_one();
        Ok(())
    }
}

// ---- Dentro de una transacción ----

/// Carpeta del archivo de esta identidad.
pub(super) fn media_base(c: &Connection) -> Result<String> {
    Ok(base(&archive_id(c)?))
}

fn base(archive: &Id32) -> String {
    format!("mexenger/v1/{archive}/")
}

async fn put_key(s: &Store, base: &str, archive: &Id32, rk: &Id32, k: &ArchiveKey) -> Result<()> {
    s.put(&format!("{base}keys/{}", k.ak_id), env::seal(rk, archive, env::ARCHIVE_KEY, encode(k))?).await
}

fn fresh_key(t: &Connection, now: i64) -> Result<ArchiveKey> {
    Ok(ArchiveKey { ak_id: Id16::random(), ak: Id32::random(), stamp: events::stamp(t, now, &me(t)?.device_id)? })
}

fn put_archive_key(t: &Connection, k: &ArchiveKey) -> Result<()> {
    t.execute("INSERT OR IGNORE INTO archive_keys (ak_id, ak, stamp) VALUES (?,?,?)", params![k.ak_id, k.ak, k.stamp])?;
    Ok(())
}

fn archive_keys(c: &Connection, tail: &str) -> Result<Vec<ArchiveKey>> {
    rows(c, &format!("SELECT ak_id, ak, stamp FROM archive_keys {tail}"), [], |r| {
        Ok(ArchiveKey { ak_id: r.get(0)?, ak: r.get(1)?, stamp: r.get(2)? })
    })
}

/// Cambia de almacenamiento. En un lugar nuevo hay que subirlo todo.
fn use_storage(t: &Connection, s: Option<&Storage>) -> Result<()> {
    let old: Option<Id32> = t.query_row("SELECT target FROM archive", [], |r| r.get(0))?;
    let new = s.map(Storage::target);
    if new.is_some() && new != old {
        t.execute("UPDATE events SET archive_seq = NULL, archive_body = 0 WHERE archive_seq IS NOT NULL", [])?;
        t.execute("UPDATE messages SET mark_state = 0, mark_seq = NULL", [])?;
        t.execute("UPDATE contacts SET archive_hash = NULL, archive_seq = NULL", [])?;
        t.execute("UPDATE conversations SET archive_hash = NULL, archive_seq = NULL", [])?;
        t.execute("UPDATE archive_keys SET uploaded = 0", [])?;
        t.execute("UPDATE media SET archived = 0", [])?;
        t.execute("UPDATE archive SET last_upload_at = NULL, target = ?", [new])?;
        for table in ["archive_segments", "archive_seen", "archive_sources"] {
            t.execute(&format!("DELETE FROM {table}"), [])?;
        }
    }
    t.execute(
        "UPDATE archive SET storage = ?, import_at = 0, check_at = 0, retry_at = 0, failures = 0, error = NULL",
        [s.map(encode)],
    )?;
    media::forget_dropped(t)
}

/// Deja pendiente todo lo que contenía un segmento propio.
fn requeue(t: &Connection, seq: i64) -> Result<()> {
    t.execute("UPDATE events SET archive_seq = NULL, archive_body = 0 WHERE archive_seq = ?", [seq])?;
    t.execute("UPDATE messages SET mark_state = 0, mark_seq = NULL WHERE mark_seq = ?", [seq])?;
    t.execute("UPDATE contacts SET archive_hash = NULL, archive_seq = NULL WHERE archive_seq = ?", [seq])?;
    t.execute("UPDATE conversations SET archive_hash = NULL, archive_seq = NULL WHERE archive_seq = ?", [seq])?;
    Ok(())
}

fn seen(c: &Connection, tag: &str, seq: u64) -> Result<bool> {
    Ok(c.query_row("SELECT EXISTS (SELECT 1 FROM archive_seen WHERE tag = ? AND seq = ?)", params![tag, seq as i64], |r| r.get(0))?)
}

/// Agrupa las subidas: cada una cuesta batería y revela un horario.
fn due(c: &Connection, now: i64, force: bool) -> Result<bool> {
    let (oldest, count, last): (Option<i64>, i64, Option<i64>) = c.query_row(
        &format!("SELECT min(received_at), count(*), (SELECT last_upload_at FROM archive) FROM events WHERE {PENDING}"),
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    Ok(force
        || count >= BATCH_COUNT
        || oldest.is_some_and(|o| o <= now - BATCH_WAIT || o > now)
        || last.is_none_or(|l| l <= now - SLOW_WAIT || l > now))
}

fn archived_contact(t: &Connection, user: &Id32) -> Result<Option<Contact>> {
    let Some(contact) = devices::shared_contact(t, user)? else { return Ok(None) };
    let conv = direct_conv_id(&me(t)?.user_id, user);
    let mut peers = Vec::new();
    if let Some(g) = Group::active(t, &conv)? {
        for (device_id, a) in rows(
            t,
            "SELECT device_id, address FROM peer_mailboxes WHERE group_id = ? AND user_id = ? ORDER BY device_id",
            params![g.id, user],
            |r| Ok((r.get(0)?, r.get::<_, Vec<u8>>(1)?)),
        )? {
            peers.push(PeerAddress { device_id, user_id: *user, address: decode(&a)? });
        }
    }
    if peers.is_empty() {
        // Recuperado y aún sin respuesta: conservar lo que se sabía.
        let old: Option<Vec<u8>> = t.query_row("SELECT peers FROM routes WHERE user_id = ?", [user], |r| r.get(0)).optional()?;
        peers = old.map(|o| decode(&o)).transpose()?.unwrap_or_default();
    }
    Ok(Some(Contact { at: 0, contact, peers }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(seg_seq("0000000000000012.seg"), Some(12));
        for bad in ["12.seg", "0000000000000000.seg", "0000000000000012", "+000000000000012.seg", "x"] {
            assert_eq!(seg_seq(bad), None, "{bad}");
        }
    }

    #[test]
    fn segments_are_bound_to_their_place() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE archive_keys (ak_id BLOB, ak BLOB, stamp TEXT)").unwrap();
        let k = ArchiveKey { ak_id: Id16::random(), ak: Id32::random(), stamp: String::new() };
        let a = Id32::random();
        let s = |n| Segment { v: 1, live: vec![1; n], list: Signed { body: vec![], sig: vec![] }, contacts: vec![], events: vec![], marks: vec![], groups: vec![] };
        let b = seal(&k, &a, "x", 3, &s(2));
        assert!(unseal(&c, &a, "x", 3, &b).is_err(), "sin la clave");
        c.execute("INSERT INTO archive_keys VALUES (?,?,'')", params![k.ak_id, k.ak]).unwrap();
        assert_eq!(unseal(&c, &a, "x", 3, &b).unwrap().live, [1, 1]);
        assert!(unseal(&c, &a, "x", 4, &b).is_err() && unseal(&c, &a, "y", 3, &b).is_err());
        assert!(unseal(&c, &Id32::random(), "x", 3, &b).is_err() && unseal(&c, &a, "x", 3, &b[..40]).is_err());
        // El tamaño solo toma unos pocos valores.
        let sizes: BTreeSet<_> = (0..9000).step_by(7).map(|n| seal(&k, &a, "x", 1, &s(n)).len()).collect();
        assert!(sizes.len() < 40, "{}", sizes.len());
        for n in [0, 5000, 9000] {
            assert_eq!(unseal(&c, &a, "x", 1, &seal(&k, &a, "x", 1, &s(n))).unwrap().live.len(), n);
        }
    }
}
