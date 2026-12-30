//! Fachada pública. Las lecturas y escrituras son locales; solo `sync_once`,
//! `create_invite` y `run` usan la red, y nunca con una transacción abierta.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::prelude::{Engine as _, BASE64_URL_SAFE_NO_PAD as B64};
use ed25519_dalek::SigningKey;
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, Mutex as AsyncMutex, Notify};
use zeroize::Zeroizing;

use crate::codec::{decode, encode, hash, random, Id16, Id32, Signed};
use crate::db::{self, Db};
use crate::envelope as env;
use crate::error::{CoreError, Result};
use crate::events::{self, Author, Event, Ingest};
use crate::identity::{self, check_name, direct_conv_id, normalize_relay, DeviceCert, DeviceList, MailboxAddress, PeerAddress, Seed};
use crate::mls::{self, Applied, Decrypted, Device, DeviceChange, GroupMeta, LogRef, Provider};
use crate::relay::{self, Frame, HttpTransport, Relay, Transport};

mod archive;
mod devices;
mod groups;
mod media;
mod pool;
pub use archive::ArchiveStatus;
pub(crate) use media::chunk_count;
pub use media::{FileReader, FileState, FileView, NewFile};
pub use groups::{GroupInfo, Member, Person, ReceiptView};
pub use devices::{DeviceInfo, DeviceStatus, LinkRequest};
use devices::{own_ik, own_list, ready, OwnInfo, Spare};

const MIN: i64 = 60_000;
const DAY: i64 = 24 * 60 * MIN;
const MESSAGE_TTL: i64 = 14 * DAY;
const INVITE_TTL: i64 = 7 * DAY;
const LOG_POLL: i64 = 15 * MIN;
/// Separación mínima entre lecturas del log provocadas por avisos.
const HINT_WAIT: i64 = 10_000;
const ROTATE_AFTER: i64 = 7 * DAY;
/// Los destinos de la pasarela caducan a los 60 días.
const PUSH_RENEW: i64 = 30 * DAY;
/// `wait_epoch` de lo que llega a una invitación antes que su Welcome.
const WAIT_WELCOME: i64 = i64::MAX;

const URI: &str = "mexenger://i#";
const INVITE: &str = "mx/invite/v1";

// ---- Tipos públicos ----

/// Momento de una transacción en el que las pruebas pueden simular un cierre.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxPoint {
    BeforeCommit,
    AfterCommit,
}
type Fault = Arc<dyn Fn(TxPoint) -> bool + Send + Sync>;
type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

pub struct Options {
    pub transport: Arc<dyn Transport>,
    /// Admite relays `http` en este mismo equipo. Solo para desarrollo.
    pub allow_insecure: bool,
    pub clock: Clock,
    #[doc(hidden)]
    pub fault: Option<Fault>,
}
impl Options {
    pub fn new() -> Result<Self> {
        let clock = || SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64);
        Ok(Self {
            transport: Arc::new(HttpTransport::new()?),
            allow_insecure: false,
            clock: Arc::new(clock),
            fault: None,
        })
    }
}

pub struct Profile {
    pub display_name: String,
    /// Nombre de este dispositivo. Solo lo ven los propios.
    pub device_name: String,
    pub relay_url: String,
    pub access_code: Option<String>,
}

/// Cómo despertar a este dispositivo. El aviso nunca lleva datos.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PushTarget {
    None,
    Gateway { url: String, token: String },
    UnifiedPush { url: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContactState {
    Requested,
    Accepted,
    Blocked,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Pending,
    Sent,
    Delivered,
    Read,
    Expired,
    Received,
}

#[derive(Clone, Debug)]
pub struct Conversation {
    pub conv_id: Id32,
    /// La otra persona. Nulo en un grupo.
    pub peer: Option<Id32>,
    /// Nombre del contacto o título del grupo.
    pub peer_name: String,
    /// En un grupo, `Requested` indica que falta aceptar haber sido añadido.
    pub contact: ContactState,
    pub verified: bool,
    /// Falso si no hay un grupo utilizable y hace falta otra invitación.
    pub usable: bool,
    /// Recuperada del archivo o ausente demasiado tiempo: espera a que
    /// alguien se conecte y vuelva a incluir a este dispositivo.
    pub rejoining: bool,
    /// Grupo del que salimos o nos quitaron.
    pub left: bool,
    pub last_text: Option<String>,
    /// Nombre del archivo, si es lo último.
    pub last_file: Option<String>,
    pub unread: u32,
}
#[derive(Clone, Debug)]
pub struct MessageView {
    pub event_id: Id16,
    pub own: bool,
    /// Autor de un mensaje recibido.
    pub author: Option<Person>,
    /// Nulo si es un archivo o si se eliminó.
    pub text: Option<String>,
    pub file: Option<FileView>,
    pub edited: bool,
    pub status: Status,
    /// Hora local de creación o recepción.
    pub at: i64,
    /// Para pedir la página anterior.
    pub cursor: String,
    /// Aviso del sistema en lugar de un mensaje.
    pub notice: Option<Notice>,
}
/// Algo que hizo `actor`, quizá a `subject`. Nulos si no se conocen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub kind: NoticeKind,
    pub actor: Option<Person>,
    pub subject: Option<Person>,
    /// Título nuevo del grupo.
    pub title: Option<String>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoticeKind {
    /// Cambió sus propios dispositivos.
    DeviceAdded,
    DeviceRemoved,
    GroupCreated,
    MemberAdded,
    MemberRemoved,
    MemberLeft,
    AdminAdded,
    AdminRemoved,
    GroupRenamed,
    GroupRestarted,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomingMessage {
    pub conv_id: Id32,
    pub event_id: Id16,
}
#[derive(Clone, Debug)]
pub enum Change {
    Conversations,
    Messages(Id32),
    Devices,
    Archive,
}
#[derive(Default, Debug)]
pub struct SyncSummary {
    pub incoming: Vec<IncomingMessage>,
    /// Algún relay no respondió o rechazó una petición.
    pub incomplete: bool,
    /// Sobres descartados por ser inválidos o repetidos.
    pub rejected: u32,
    /// Envíos que siguen en cola.
    pub queued: u32,
}

// ---- Formatos ----

#[derive(Serialize, Deserialize)]
struct Bundle {
    #[serde(with = "serde_bytes")]
    key_package: Vec<u8>,
    mailbox_address: MailboxAddress,
}
#[derive(Serialize, Deserialize)]
struct Invite {
    v: u8,
    invite_id: Id16,
    name: String,
    ik_pub: Id32,
    device_list: Signed,
    bundle: Bundle,
    expires_at: i64,
}
#[derive(Serialize, Deserialize)]
struct Welcome {
    v: u8,
    #[serde(with = "serde_bytes")]
    welcome: Vec<u8>,
    name: String,
    peers: Vec<PeerAddress>,
    /// Una por usuario del grupo.
    device_lists: Vec<Signed>,
    /// Solo cuando el destinatario es un dispositivo propio.
    own: Option<OwnInfo>,
    /// Solo en grupos.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    names: Vec<groups::Named>,
}
/// Buzón por el que llega un Welcome.
#[derive(Clone, Copy, PartialEq)]
enum Entry {
    /// Invitación de un solo uso.
    Invite,
    /// Entrada común para los dispositivos propios.
    Lobby,
    /// Entrada de la reserva.
    Door,
    /// Buzón que no los admite.
    Closed,
}
/// Lo que distingue a un grupo MLS nuevo.
struct NewGroup {
    kind: &'static str,
    admins: Vec<Id32>,
    title: Option<String>,
    replaces: Option<Id32>,
}

/// Miembros a los que se envía un evento.
#[derive(Clone, Copy)]
enum To<'a> {
    All,
    /// Sin los dispositivos propios.
    Contact,
    Devices(&'a [Id16]),
    /// Los dispositivos de alguien y, con `own`, los propios.
    User { user: &'a Id32, own: bool },
}

// ---- Motor ----

pub struct Engine {
    db: Mutex<Db>,
    clock: Clock,
    fault: Option<Fault>,
    allow_insecure: bool,
    changes: broadcast::Sender<Change>,
    kick: Notify,
    relay: AsyncMutex<Relay>,
    transport: Arc<dyn Transport>,
    /// Una sola pasada del archivo a la vez. No bloquea los mensajes.
    archiving: AsyncMutex<()>,
    archive_kick: Notify,
    /// Archivos cifrados, junto a la base.
    media_dir: PathBuf,
    media_net: AsyncMutex<Relay>,
    media_kick: Notify,
}

struct Me {
    user_id: Id32,
    device_id: Id16,
    dk_pub: Id32,
    cert: Vec<u8>,
    list: Vec<u8>,
    name: String,
    relay_url: String,
    revoked: bool,
}

struct Group {
    id: Id32,
    conv: Id32,
    log_url: String,
    log_id: Id32,
    read_token: Id32,
}
const GROUP: &str = "group_id, conv_id, log_relay_url, log_id, log_read_token";
impl Group {
    fn row(r: &Row) -> rusqlite::Result<Self> {
        Ok(Self { id: r.get(0)?, conv: r.get(1)?, log_url: r.get(2)?, log_id: r.get(3)?, read_token: r.get(4)? })
    }
    fn get(c: &Connection, id: &Id32) -> Result<Self> {
        Ok(c.query_row(&format!("SELECT {GROUP} FROM groups WHERE group_id = ?"), [id], Self::row)?)
    }
    /// Grupo por el que se envía.
    fn active(c: &Connection, conv: &Id32) -> Result<Option<Self>> {
        let sql = format!("SELECT {GROUP} FROM groups WHERE conv_id = ? AND state = 'active' ORDER BY group_id LIMIT 1");
        Ok(c.query_row(&sql, [conv], Self::row).optional()?)
    }
}

fn me(c: &Connection) -> Result<Me> {
    c.query_row(
        "SELECT user_id, device_id, dk_pub, device_cert, device_list, display_name, relay_url,
                revoked_at IS NOT NULL FROM local_device",
        [],
        |r| {
            Ok(Me {
                user_id: r.get(0)?,
                device_id: r.get(1)?,
                dk_pub: r.get(2)?,
                cert: r.get(3)?,
                list: r.get(4)?,
                name: r.get(5)?,
                relay_url: r.get(6)?,
                revoked: r.get(7)?,
            })
        },
    )
    .optional()?
    .ok_or(CoreError::NotFound)
}

fn rows<T, P: rusqlite::Params>(
    c: &Connection, sql: &str, p: P, f: impl FnMut(&Row) -> rusqlite::Result<T>,
) -> Result<Vec<T>> {
    let mut s = c.prepare_cached(sql)?;
    let v = s.query_map(p, f)?.collect::<rusqlite::Result<_>>()?;
    Ok(v)
}

fn random_below(n: u64) -> i64 {
    (u64::from_le_bytes(random()) % n.max(1)) as i64
}

/// Error debido al contenido recibido y no a nuestro almacenamiento.
fn is_content_error(e: &CoreError) -> bool {
    matches!(e, CoreError::Invalid(_))
}

impl Engine {
    /// Crea la identidad de este dispositivo. Devuelve la frase de
    /// recuperación, que no se guarda. Con `phrase` se reutiliza una identidad.
    pub fn create(
        path: &Path, key: &[u8; 32], profile: Profile, phrase: Option<&str>, o: Options,
    ) -> Result<(Arc<Self>, Zeroizing<String>)> {
        check_name(&profile.display_name)?;
        check_name(&profile.device_name)?;
        let relay_url = normalize_relay(&profile.relay_url, o.allow_insecure)?;
        let seed = phrase.map_or_else(|| Ok(Seed::generate()), Seed::parse)?;
        let e = Self::build(path, key, o)?;
        let now = e.now();
        e.tx(|t| {
            devices::check_unused(t)?;
            let ik = seed.identity_key();
            let ik_pub = Id32(ik.verifying_key().to_bytes());
            let device_id = Id16::random();
            let (_, dk_pub) = Device::generate(&Provider::new(t))?;
            let cert = encode(&DeviceCert::issue(&ik, device_id, dk_pub, now));
            // Los segundos Unix evitan repetir versión tras una recuperación.
            let list = encode(&DeviceList::issue(&ik, now as u64 / 1000, vec![device_id], None));
            let (_, recovery_pub) = env::keypair(&*seed.recovery_ikm())?;
            t.execute(
                "INSERT INTO local_device (singleton, user_id, device_id, dk_pub, device_cert, device_list, ik_priv,
                     recovery_pub, display_name, relay_url, access_code, last_hlc, created_at, device_name)
                 VALUES (1,?,?,?,?,?,?,?,?,?,?,'0',?,?)",
                params![
                    identity::user_id(&ik_pub), device_id, dk_pub, cert, list, &ik.to_bytes()[..], recovery_pub,
                    profile.display_name.trim(), relay_url, profile.access_code, now,
                    profile.device_name.trim()
                ],
            )?;
            t.execute(
                "INSERT INTO own_devices (device_id, name, added_at) VALUES (?,?,?)",
                params![device_id, profile.device_name.trim(), now],
            )?;
            Ok(())
        })?;
        Ok((e, seed.phrase()))
    }

    pub fn open(path: &Path, key: &[u8; 32], o: Options) -> Result<Arc<Self>> {
        if !path.exists() {
            return Err(CoreError::NotFound);
        }
        let e = Self::build(path, key, o)?;
        e.status()?; // `NotFound` si está vacía.
        Ok(e)
    }

    fn build(path: &Path, key: &[u8; 32], o: Options) -> Result<Arc<Self>> {
        let mut media_dir = path.as_os_str().to_owned();
        media_dir.push(".media");
        let e = Arc::new(Self {
            db: Mutex::new(db::open(path, key)?),
            clock: o.clock,
            fault: o.fault,
            allow_insecure: o.allow_insecure,
            changes: broadcast::channel(256).0,
            kick: Notify::new(),
            relay: AsyncMutex::new(Relay::new(o.transport.clone())),
            media_net: AsyncMutex::new(Relay::new(o.transport.clone())),
            media_dir: media_dir.into(),
            media_kick: Notify::new(),
            transport: o.transport,
            archiving: AsyncMutex::new(()),
            archive_kick: Notify::new(),
        });
        e.adopt_media()?;
        e.tidy_media()?;
        Ok(e)
    }

    fn now(&self) -> i64 {
        (self.clock)()
    }

    fn read<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        f(&self.db.lock().unwrap_or_else(|p| p.into_inner()).conn)
    }

    fn tx<T>(&self, f: impl FnOnce(&Transaction) -> Result<T>) -> Result<T> {
        let mut db = self.db.lock().unwrap_or_else(|p| p.into_inner());
        let t = db.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let v = f(&t)?;
        self.maybe_fail(TxPoint::BeforeCommit)?;
        t.commit()?;
        self.maybe_fail(TxPoint::AfterCommit)?;
        Ok(v)
    }

    fn maybe_fail(&self, p: TxPoint) -> Result<()> {
        match &self.fault {
            Some(f) if f(p) => Err(CoreError::Injected),
            _ => Ok(()),
        }
    }

    fn changed(&self, c: Change) {
        let _ = self.changes.send(c); // Sin suscriptores no es un error.
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Change> {
        self.changes.subscribe()
    }

    pub fn user_id(&self) -> Result<Id32> {
        self.read(|c| Ok(me(c)?.user_id))
    }

    // ---- Contactos ----

    fn new_mailbox(&self, t: &Connection, relay_url: &str, group: Option<&Id32>, kp_ref: Option<&[u8]>) -> Result<MailboxAddress> {
        let bk = SigningKey::from_bytes(&Zeroizing::new(random()));
        let (ek, ek_pub) = env::keypair(&*Zeroizing::new(random::<32>()))?;
        let a = MailboxAddress {
            relay_url: relay_url.into(),
            mailbox_id: hash("mx/box/v1", bk.verifying_key().as_bytes()),
            send_token: Id32::random(),
            ek_pub,
        };
        let retire = group.is_none().then(|| self.now() + INVITE_TTL);
        t.execute(
            "INSERT INTO own_mailboxes (mailbox_id, relay_url, group_id, kp_ref, bk_priv, ek_priv, ek_pub, send_token, retire_at)
             VALUES (?,?,?,?,?,?,?,?,?)",
            params![a.mailbox_id, a.relay_url, group, kp_ref, &bk.to_bytes()[..], *ek, ek_pub, a.send_token, retire],
        )?;
        Ok(a)
    }

    /// Crea una invitación de un solo uso, válida 7 días. Necesita conexión:
    /// una invitación cuyo buzón no existe no serviría.
    pub async fn create_invite(&self) -> Result<String> {
        let (uri, id) = self.tx(|t| {
            let me = ready(t)?;
            let (s, id) = self.make_invite(t, &me, INVITE_TTL)?;
            Ok((format!("{URI}{}", B64.encode(encode(&s))), id))
        })?;
        let mut net = self.relay.lock().await;
        self.register(&mut net).await?;
        let ready = self.read(|c| {
            Ok(c.query_row("SELECT registered FROM own_mailboxes WHERE mailbox_id = ?", [id], |r| r.get::<_, bool>(0))?)
        })?;
        self.kick.notify_one(); // La conexión en vivo debe incluir el buzón nuevo.
        if ready { Ok(uri) } else { Err(CoreError::Network) }
    }

    fn make_invite(&self, t: &Connection, me: &Me, ttl: i64) -> Result<(Signed, Id32)> {
        let now = self.now();
        let p = Provider::new(t);
        let d = Device::load(&p, &me.dk_pub, me.cert.clone())?;
        let (key_package, kp_ref) = mls::key_package(&p, &d, now, (ttl / DAY) as u64, false)?;
        let mailbox_address = self.new_mailbox(t, &me.relay_url, None, Some(&kp_ref))?;
        let id = mailbox_address.mailbox_id;
        t.execute("UPDATE own_mailboxes SET retire_at = ? WHERE mailbox_id = ?", params![now + ttl, id])?;
        let inv = Invite {
            v: 1,
            invite_id: Id16::random(),
            ik_pub: own_ik(me)?,
            name: me.name.clone(),
            device_list: decode(&me.list)?,
            bundle: Bundle { key_package, mailbox_address },
            expires_at: now + ttl,
        };
        Ok((d.sign(INVITE, &inv)?, id))
    }

    /// Acepta una invitación y crea la conversación. No usa la red.
    pub fn accept_invite(&self, uri: &str) -> Result<Id32> {
        let bad = || CoreError::Invalid("invitación");
        let raw = uri.trim().strip_prefix(URI).ok_or_else(bad)?;
        let s: Signed = decode(&B64.decode(raw).map_err(|_| bad())?)?;
        let inv: Invite = s.peek()?;
        let conv = self.tx(|t| {
            let me = ready(t)?;
            self.join_invite(t, &me, &s, &inv)?;
            Ok(direct_conv_id(&me.user_id, &identity::user_id(&inv.ik_pub)))
        })?;
        self.changed(Change::Conversations);
        self.kick.notify_one();
        Ok(conv)
    }

    /// Devuelve si hizo falta crear un grupo.
    fn join_invite(&self, t: &Connection, me: &Me, s: &Signed, inv: &Invite) -> Result<bool> {
        let now = self.now();
        if inv.v != 1 || inv.expires_at <= now {
            return Err(CoreError::Invalid("invitación caducada"));
        }
        check_name(&inv.name)?;
        inv.bundle.mailbox_address.check(self.allow_insecure)?;
        let p = Provider::new(t);
        let (kp, cert) = mls::parse_key_package(&p, &inv.bundle.key_package, now)?;
        s.check(&cert.dk_pub, INVITE)?;
        if cert.ik_pub != inv.ik_pub || cert.user_id == me.user_id || cert.device_id == me.device_id {
            return Err(CoreError::Invalid("invitación"));
        }
        let conv = direct_conv_id(&me.user_id, &cert.user_id);
        if upsert_contact(t, &conv, &cert, &inv.device_list, &inv.name, "accepted")? {
            self.touch_contact(t, &cert.user_id, "state_stamp")?;
        }
        if Group::active(t, &conv)?.is_some() {
            return Ok(false); // Ya podemos hablar: la invitación no hace falta.
        }
        let mut admins = vec![me.user_id, cert.user_id];
        admins.sort();
        let to = PeerAddress { device_id: cert.device_id, user_id: cert.user_id, address: inv.bundle.mailbox_address.clone() };
        // Los demás dispositivos propios entran desde el principio.
        let others: Vec<_> = own_list(me)?.devices.into_iter().filter(|d| *d != me.device_id).collect();
        let spares = self.take_spares(t, me, &others)?;
        let lists = vec![decode(&me.list)?, inv.device_list.clone()];
        let what = NewGroup { kind: "direct", admins, title: None, replaces: None };
        self.start_group(t, me, &conv, what, lists, spares, Some((to, kp)))?;
        Ok(true)
    }

    /// Crea un grupo MLS, su log y su buzón, y envía los Welcomes.
    #[allow(clippy::too_many_arguments)]
    fn start_group(
        &self, t: &Connection, me: &Me, conv: &Id32, what: NewGroup, lists: Vec<Signed>,
        siblings: Vec<Spare>, peer: Option<(PeerAddress, openmls::prelude::KeyPackage)>,
    ) -> Result<()> {
        let now = self.now();
        let p = Provider::new(t);
        let d = Device::load(&p, &me.dk_pub, me.cert.clone())?;
        let log = LogRef { relay_url: me.relay_url.clone(), log_id: Id32::random(), read_token: Id32::random() };
        let meta = GroupMeta { v: 1, conv_id: *conv, kind: what.kind.into(), admins: what.admins, log: log.clone(), title: what.title, replaces: what.replaces };
        let (mut to, mut kps): (Vec<_>, Vec<_>) = peer.into_iter().unzip();
        for s in siblings {
            t.execute("DELETE FROM sibling_kps WHERE id = ?", [s.id])?;
            to.push(s.to);
            kps.push(s.kp);
        }
        let made = mls::create_group(&p, &d, &meta, kps, now)?;
        let gid = mls::group_id(&made.group)?;
        let write_pk = Id32(mls::write_key(&p, &made.group)?.verifying_key().to_bytes());
        let init = relay::log_init(&log.log_id, made.group.epoch().as_u64(), &write_pk, &log.read_token);
        insert_group(t, &gid, conv, &log, Some(&init), now)?;
        for l in &lists {
            put_list(t, &gid, &l.peek::<DeviceList>()?.user_id, &encode(l))?;
        }
        self.new_mailbox(t, &me.relay_url, Some(&gid), None)?;
        let g = Group::get(t, &gid)?;
        for a in &to {
            put_peer(t, &g, a)?;
        }
        if what.kind == "group" {
            self.set_members(t, &g, &mls::Snapshot::of(&made.group)?)?;
        }
        match made.welcome {
            Some(w) => self.send_welcome(t, me, &g, &w, &to),
            None => Ok(()),
        }
    }

    fn send_welcome(&self, t: &Connection, me: &Me, g: &Group, welcome: &[u8], to: &[PeerAddress]) -> Result<()> {
        let mut peers = peers_of(t, &g.id)?;
        peers.push(PeerAddress { device_id: me.device_id, user_id: me.user_id, address: devices::group_address(t, &g.id)? });
        let device_lists: Vec<Signed> = lists(t, &g.id)?.into_values().collect();
        let names = if groups::is_group(t, &g.conv)? { self.names(t, &g.conv)? } else { vec![] };
        for a in to {
            let own = if a.user_id == me.user_id { Some(self.own_info(t, &g.conv)?) } else { None };
            let w = Welcome {
                v: 1,
                welcome: welcome.into(),
                name: me.name.clone(),
                peers: peers.clone(),
                device_lists: device_lists.clone(),
                own,
                names: names.clone(),
            };
            enqueue(t, &a.address, env::WELCOME, encode(&w), None, a.user_id == me.user_id, self.now())?;
        }
        Ok(())
    }

    /// Acepta una solicitud recibida. Sustituye el buzón de la invitación,
    /// cuya dirección pudo ver quien transportó el enlace.
    pub fn accept_contact(&self, conv: Id32) -> Result<()> {
        self.set_contact_state(conv, "accepted")
    }

    /// Deja de recibir de este contacto. No se le notifica.
    pub fn block_contact(&self, conv: Id32) -> Result<()> {
        self.set_contact_state(conv, "blocked")
    }

    fn set_contact_state(&self, conv: Id32, state: &str) -> Result<()> {
        self.tx(|t| {
            if groups::is_group(t, &conv)? {
                let pending = t.query_row("SELECT state = 'requested' FROM conversations WHERE conv_id = ?", [conv], |r| r.get(0))?;
                return match state {
                    "accepted" if pending => self.set_group_state(t, &conv, state),
                    "accepted" => Ok(()),
                    _ => Err(CoreError::Invalid("un grupo no se bloquea: sal de él")),
                };
            }
            let user: Option<Id32> = t
                .query_row(
                    "UPDATE contacts SET state = ?1 WHERE state <> ?1
                     AND user_id = (SELECT peer_user FROM conversations WHERE conv_id = ?2) RETURNING user_id",
                    params![state, conv],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(user) = user else { return Ok(()) };
            self.on_state(t, &conv, state)?;
            self.touch_contact(t, &user, "state_stamp")
        })?;
        self.changed(Change::Conversations);
        self.kick.notify_one();
        Ok(())
    }

    /// Código que ambas personas deben comparar por otro medio.
    pub fn safety_code(&self, conv: Id32) -> Result<String> {
        self.read(|c| {
            Ok(identity::safety_code(&own_ik(&me(c)?)?, &contact_key(c, &conv)?))
        })
    }

    pub fn mark_verified(&self, conv: Id32, verified: bool) -> Result<()> {
        let at = verified.then(|| self.now());
        self.tx(|t| {
            let user: Option<Id32> = t
                .query_row(
                    "UPDATE contacts SET verified_at = ?
                     WHERE user_id = (SELECT peer_user FROM conversations WHERE conv_id = ?) RETURNING user_id",
                    params![at, conv],
                    |r| r.get(0),
                )
                .optional()?;
            self.touch_contact(t, &user.ok_or(CoreError::NotFound)?, "verified_stamp")
        })?;
        self.changed(Change::Conversations);
        self.kick.notify_one();
        Ok(())
    }

    // ---- Mensajes ----

    pub fn conversations(&self) -> Result<Vec<Conversation>> {
        self.read(|c| {
            rows(
                c,
                "SELECT v.conv_id, coalesce(k.display_name, v.title, ''), coalesce(k.state, v.state), k.verified_at IS NOT NULL,
                        EXISTS (SELECT 1 FROM groups g WHERE g.conv_id = v.conv_id AND g.state = 'active'),
                        (SELECT text FROM messages m WHERE m.conv_id = v.conv_id ORDER BY order_key DESC LIMIT 1),
                        (SELECT count(*) FROM messages m WHERE m.conv_id = v.conv_id AND m.status = 'received'
                            AND NOT EXISTS (SELECT 1 FROM receipts r WHERE r.event_id = m.event_id AND r.state = 2)),
                        v.wanted OR EXISTS (SELECT 1 FROM routes r WHERE r.user_id = v.peer_user AND r.wanted = 1),
                        coalesce((SELECT max(at) FROM messages m WHERE m.conv_id = v.conv_id),
                                 (SELECT max(at) FROM notices m WHERE m.conv_id = v.conv_id AND v.conv_type = 'group')) AS last,
                        (SELECT (SELECT f.name FROM media f WHERE f.event_id = m.event_id AND f.state <> 'dropped')
                            FROM messages m WHERE m.conv_id = v.conv_id ORDER BY order_key DESC LIMIT 1),
                        v.peer_user
                 FROM conversations v LEFT JOIN contacts k ON k.user_id = v.peer_user WHERE v.conv_type <> 'self_sync'
                 ORDER BY last DESC NULLS LAST",
                [],
                |r| {
                    let state: String = r.get(2)?;
                    let left = matches!(&*state, "left" | "removed");
                    let usable = !left && r.get(4)?;
                    Ok(Conversation {
                        conv_id: r.get(0)?,
                        peer: r.get(10)?,
                        left,
                        peer_name: r.get(1)?,
                        contact: match &*state {
                            "requested" => ContactState::Requested,
                            "blocked" => ContactState::Blocked,
                            _ => ContactState::Accepted,
                        },
                        verified: r.get(3)?,
                        usable,
                        rejoining: !usable && !left && r.get(7)?,
                        last_text: r.get(5)?,
                        last_file: r.get(9)?,
                        unread: r.get(6)?,
                    })
                },
            )
        })
    }

    /// Del más reciente al más antiguo.
    pub fn messages(&self, conv: Id32, before: Option<&str>, limit: u32) -> Result<Vec<MessageView>> {
        self.read(|c| {
            let me = me(c)?;
            let person = |r: &Row, id: usize, name: usize| -> rusqlite::Result<Option<Person>> {
                let user_id: Option<Vec<u8>> = r.get(id)?;
                let Some(user_id) = user_id.and_then(|u| u.try_into().ok().map(Id32)) else { return Ok(None) };
                let name = if user_id == me.user_id { Some(me.name.clone()) } else { r.get(name)? };
                Ok(Some(Person { user_id, name: name.unwrap_or_else(|| user_id.to_string()[..8].into()) }))
            };
            rows(
                c,
                &format!(
                    "SELECT q.*, a.name, o.name, s.name, {} FROM (
                         SELECT * FROM (SELECT event_id, author_user, text, edited, status, at, order_key AS k, NULL AS kind, NULL AS actor, NULL AS subject, NULL AS title FROM messages
                             WHERE conv_id = ?1 AND order_key < ?2 ORDER BY order_key DESC LIMIT ?3)
                         UNION ALL
                         SELECT * FROM (SELECT notice_id, x'', NULL, 0, 'received', at, order_key, kind, actor, subject, title FROM notices
                             WHERE conv_id = ?1 AND order_key < ?2 ORDER BY order_key DESC LIMIT ?3)
                         UNION ALL
                         SELECT * FROM (SELECT event_id, ?4, NULL, 0, 'pending', at, order_key, NULL, NULL, NULL, NULL FROM media
                             WHERE conv_id = ?1 AND order_key < ?2 AND state = 'new' ORDER BY order_key DESC LIMIT ?3)
                     ) q LEFT JOIN media f ON f.event_id = q.event_id LEFT JOIN persons a ON a.user_id = q.author_user
                     LEFT JOIN persons o ON o.user_id = q.actor LEFT JOIN persons s ON s.user_id = q.subject ORDER BY q.k DESC LIMIT ?3",
                    media::VIEW
                ),
                params![conv, before.unwrap_or("~"), limit, me.user_id],
                |r| {
                    let own = r.get::<_, Vec<u8>>(1)? == me.user_id.0;
                    Ok(MessageView {
                        event_id: r.get(0)?,
                        own,
                        author: if own { None } else { person(r, 1, 11)? },
                        text: r.get(2)?,
                        file: media::view(r, 14)?,
                        edited: r.get(3)?,
                        status: match &*r.get::<_, String>(4)? {
                            "pending" => Status::Pending,
                            "sent" => Status::Sent,
                            "delivered" => Status::Delivered,
                            "read" => Status::Read,
                            "expired" => Status::Expired,
                            _ => Status::Received,
                        },
                        at: r.get(5)?,
                        cursor: r.get(6)?,
                        notice: match r.get::<_, Option<String>>(7)? {
                            Some(k) => Some(Notice {
                                kind: match &*k {
                                    "device_added" => NoticeKind::DeviceAdded,
                                    "device_removed" => NoticeKind::DeviceRemoved,
                                    "created" => NoticeKind::GroupCreated,
                                    "added" => NoticeKind::MemberAdded,
                                    "removed" => NoticeKind::MemberRemoved,
                                    "left" => NoticeKind::MemberLeft,
                                    "admin_added" => NoticeKind::AdminAdded,
                                    "admin_removed" => NoticeKind::AdminRemoved,
                                    "renamed" => NoticeKind::GroupRenamed,
                                    _ => NoticeKind::GroupRestarted,
                                },
                                actor: person(r, 8, 12)?,
                                subject: person(r, 9, 13)?,
                                title: r.get(10)?,
                            }),
                            None => None,
                        },
                    })
                },
            )
        })
    }

    pub fn send_text(&self, conv: Id32, text: &str) -> Result<Id16> {
        events::check_text(text)?;
        self.publish(conv, events::TEXT, events::body(&events::Text { text: text.into() }))
    }

    pub fn edit_message(&self, conv: Id32, target: Id16, text: &str) -> Result<()> {
        events::check_text(text)?;
        self.check_own(&conv, &target, "text IS NOT NULL")?;
        self.publish(conv, events::EDIT, events::body(&events::Edit { target, text: text.into() })).map(drop)
    }

    /// Pide borrar también en el otro extremo; no puede garantizarlo.
    pub fn delete_message(&self, conv: Id32, target: Id16) -> Result<()> {
        if self.cancel_file(&conv, &target)? {
            return Ok(());
        }
        self.check_own(&conv, &target, "TRUE")?;
        self.publish(conv, events::DELETE, events::body(&events::Delete { target }))?;
        self.media_kick.notify_one();
        Ok(())
    }

    fn check_own(&self, conv: &Id32, id: &Id16, and: &str) -> Result<()> {
        let ok = self.read(|c| {
            Ok(c.query_row(
                &format!("SELECT EXISTS (SELECT 1 FROM messages WHERE event_id = ? AND conv_id = ? AND status <> 'received' AND deleted = 0 AND {and})"),
                params![id, conv],
                |r| r.get(0),
            )?)
        })?;
        if ok { Ok(()) } else { Err(CoreError::NotFound) }
    }

    fn publish(&self, conv: Id32, kind: &str, body: Option<Vec<u8>>) -> Result<Id16> {
        let id = self.tx(|t| {
            can_send(t, &conv)?;
            self.emit(t, &conv, kind, body)
        })?;
        self.changed(Change::Messages(conv));
        self.kick.notify_one();
        Ok(id)
    }

    /// Marca como leído todo lo recibido.
    pub fn mark_read(&self, conv: Id32) -> Result<()> {
        let now = self.now();
        self.tx(|t| {
            let me = me(t)?;
            let new = "SELECT m.event_id FROM messages m JOIN chats k USING (conv_id)
                       WHERE m.conv_id = ? AND m.status = 'received' AND k.state = 'accepted' AND NOT EXISTS
                       (SELECT 1 FROM receipts r WHERE r.event_id = m.event_id AND r.user_id = ? AND r.state = 2)";
            for id in rows(t, new, params![conv, me.user_id], |r| r.get::<_, Id16>(0))? {
                t.execute(
                    "INSERT INTO receipts (event_id, device_id, user_id, state, at) VALUES (?,?,?,2,?)
                     ON CONFLICT DO UPDATE SET state = 2",
                    params![id, me.device_id, me.user_id, now],
                )?;
                queue_receipt(t, &conv, &id, 2)?;
            }
            Ok(())
        })?;
        self.changed(Change::Messages(conv));
        self.kick.notify_one();
        Ok(())
    }

    /// Vuelve a cifrar y enviar un mensaje caducado, con el mismo ID.
    pub fn resend(&self, id: Id16) -> Result<()> {
        let conv = self.tx(|t| {
            let me = me(t)?;
            let (conv, seq): (Id32, i64) = t
                .query_row(
                    "SELECT e.conv_id, e.device_seq FROM events e JOIN messages m USING (event_id)
                     WHERE e.event_id = ? AND m.status = 'expired'",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?
                .ok_or(CoreError::NotFound)?;
            // Solo su autor puede volver a cifrarlo.
            let e = events::own_event(t, &conv, &me.device_id, seq as u64)?
                .filter(|e| e.event_id == id)
                .ok_or(CoreError::Invalid("lo envió otro de tus dispositivos"))?;
            t.execute("UPDATE messages SET status = 'pending', at = ? WHERE event_id = ?", params![self.now(), id])?;
            self.encrypt_and_queue(t, &e, To::All)?;
            // Sus trozos caducaron con él.
            t.execute(
                "UPDATE media SET job = 'up', done = 0, attempts = 0, next_at = ? WHERE event_id = ? AND state = 'ready'
                 AND delete_token IS NOT NULL",
                params![self.now(), id],
            )?;
            self.media_kick.notify_one();
            Ok(conv)
        })?;
        self.changed(Change::Messages(conv));
        self.kick.notify_one();
        Ok(())
    }

    /// Crea un evento propio, lo guarda si es durable y encola su envío.
    fn emit(&self, t: &Connection, conv: &Id32, kind: &str, body: Option<Vec<u8>>) -> Result<Id16> {
        self.emit_to(t, conv, kind, body, To::All)
    }

    fn emit_to(&self, t: &Connection, conv: &Id32, kind: &str, body: Option<Vec<u8>>, to: To) -> Result<Id16> {
        self.emit_as(t, conv, events::new_event_id(self.now()), kind, body, to)
    }

    fn emit_as(&self, t: &Connection, conv: &Id32, event_id: Id16, kind: &str, body: Option<Vec<u8>>, to: To) -> Result<Id16> {
        let (me, now) = (me(t)?, self.now());
        let durable = !events::is_ephemeral(kind);
        let device_seq = if durable {
            t.query_row(
                "UPDATE conversations SET next_seq = next_seq + 1 WHERE conv_id = ? RETURNING next_seq - 1",
                [conv],
                |r| r.get::<_, i64>(0),
            )? as u64
        } else {
            0
        };
        let e = Event {
            v: 1,
            event_id,
            conv_id: *conv,
            author_user: me.user_id,
            author_device: me.device_id,
            device_seq,
            hlc: events::tick(t, now)?,
            kind: kind.into(),
            body,
        };
        if durable {
            events::ingest(t, &e, Author::ThisDevice, now)?;
        }
        self.encrypt_and_queue(t, &e, to)?;
        if events::is_shown(kind) {
            groups::note_recipients(t, conv, &e.event_id)?;
            // Sin nadie más en el grupo no hay nada que esperar.
            t.execute(
                "UPDATE messages SET status = 'sent' WHERE event_id = ?1 AND NOT EXISTS (SELECT 1 FROM outbox WHERE event_id = ?1)",
                [e.event_id],
            )?;
        }
        Ok(e.event_id)
    }

    fn encrypt_and_queue(&self, t: &Connection, e: &Event, to: To) -> Result<()> {
        let me = me(t)?;
        let g = Group::active(t, &e.conv_id)?.ok_or(CoreError::Invalid("la conversación necesita otra invitación"))?;
        let p = Provider::new(t);
        let d = Device::load(&p, &me.dk_pub, me.cert)?;
        let ct = mls::encrypt(&p, &d, &mut mls::load(&p, &g.id)?, &encode(e))?;
        // Quien pidió salir ya no recibe nada, aunque su baja no se haya publicado.
        let peers = rows(
            t,
            "SELECT device_id, user_id, address FROM peer_mailboxes p WHERE group_id = ?1 AND NOT EXISTS
             (SELECT 1 FROM members m WHERE m.conv_id = ?2 AND m.user_id = p.user_id AND m.leaving = 1)",
            params![g.id, g.conv],
            |r| Ok((r.get::<_, Id16>(0)?, r.get::<_, Id32>(1)?, r.get::<_, Vec<u8>>(2)?)),
        )?;
        // Un dispositivo ya excluido puede seguir en el grupo hasta el
        // próximo commit, pero no se le envía nada más.
        let mut lists = BTreeMap::from([(me.user_id, decode::<Signed>(&me.list)?.peek::<DeviceList>()?.devices)]);
        for (dev, user, addr) in peers {
            let own = user == me.user_id;
            let wanted = match to {
                To::All => true,
                To::Contact => !own,
                To::Devices(d) => d.contains(&dev),
                To::User { user: u, own: also } => user == *u || own && also,
            };
            if !wanted {
                continue;
            }
            if let std::collections::btree_map::Entry::Vacant(v) = lists.entry(user) {
                v.insert(groups::newest_list(t, &user)?.map(|l| l.devices).unwrap_or_default());
            }
            if !lists[&user].contains(&dev) {
                continue;
            }
            // Los dispositivos propios no se despiertan por lo que escribimos.
            let shown = events::is_shown(&e.kind) && !own;
            enqueue(t, &decode(&addr)?, env::MLS, ct.clone(), shown.then_some(&e.event_id), !shown, self.now())?;
        }
        Ok(())
    }

    /// Renueva las claves de este dispositivo en la conversación. Se publica
    /// en la próxima sincronización.
    pub fn rotate_keys(&self, conv: Id32) -> Result<()> {
        self.tx(|t| {
            let g = Group::active(t, &conv)?.ok_or(CoreError::NotFound)?;
            prepare_rotation(t, &g)
        })?;
        self.kick.notify_one();
        Ok(())
    }

    // ---- Sincronización ----

    /// Una pasada completa. Los fallos de red no son errores: se reintentan
    /// en la siguiente y quedan reflejados en `incomplete`.
    pub async fn sync_once(&self) -> Result<SyncSummary> {
        let mut net = self.relay.lock().await;
        self.pass(&mut net, true).await
    }

    async fn pass(&self, net: &mut Relay, fetch: bool) -> Result<SyncSummary> {
        let mut s = SyncSummary::default();
        self.sweep()?;
        self.ensure_pool()?;
        self.register(net).await?;
        s.soft(self.stock_pool(net).await)?;
        s.soft(self.take_packages(net).await)?;
        s.soft(self.create_logs(net).await)?;
        self.reconcile()?;
        self.schedule_rotations()?;
        s.soft(self.sync_logs(net).await)?;
        if fetch {
            s.soft(self.fetch(net).await)?;
        }
        self.process(&mut s)?;
        // Lo recibido puede exigir publicar o leer commits y desbloquear más mensajes.
        s.soft(self.take_packages(net).await)?;
        self.reconcile()?;
        s.soft(self.create_logs(net).await)?;
        s.soft(self.sync_logs(net).await)?;
        self.process(&mut s)?;
        self.register(net).await?;
        self.queue_control()?;
        s.soft(self.flush(net).await)?;
        s.soft(self.register_push(net).await)?;
        s.soft(self.retire(net).await)?;
        if self.reconcile()? {
            self.kick.notify_one(); // Otro commit se adelantó: repetir ya.
        }
        s.queued = self.read(|c| Ok(c.query_row("SELECT count(*) FROM outbox", [], |r| r.get(0))?))?;
        s.incomplete |= s.queued > 0
            || self.read(|c| {
                Ok(c.query_row("SELECT EXISTS (SELECT 1 FROM own_mailboxes WHERE registered = 0)", [], |r| r.get(0))?)
            })?;
        Ok(s)
    }

    /// Caducidades locales.
    fn sweep(&self) -> Result<()> {
        let now = self.now();
        let expired: Vec<Id32> = self.tx(|t| {
            t.execute("DELETE FROM outbox WHERE expires_at <= ?", [now])?;
            t.execute("DELETE FROM inbound_raw WHERE received_at <= ?", [now - 30 * DAY])?;
            t.execute("DELETE FROM seen_blobs WHERE at <= ?", [now - 30 * DAY])?;
            t.execute("DELETE FROM early_receipts WHERE at <= ?", [now - 30 * DAY])?;
            t.execute("DELETE FROM seen_rejoins WHERE at <= ?", [now - 30 * DAY])?;
            // Ya cumplieron su función y nadie los volverá a pedir.
            t.execute(
                "UPDATE events SET body = NULL WHERE body IS NOT NULL AND received_at <= ?
                 AND conv_id IN (SELECT conv_id FROM conversations WHERE conv_type = 'self_sync')",
                [now - MESSAGE_TTL],
            )?;
            let expired = rows(
                t,
                // En un grupo basta con que le haya llegado a alguien.
                "UPDATE messages SET status = 'expired' WHERE status IN ('pending','sent') AND at <= ?
                 AND NOT EXISTS (SELECT 1 FROM receipts r WHERE r.event_id = messages.event_id) RETURNING conv_id",
                [now - MESSAGE_TTL],
                |r| r.get(0),
            )?;
            self.prune_pool(t)?;
            Ok(expired)
        })?;
        for c in expired.into_iter().collect::<BTreeSet<_>>() {
            self.changed(Change::Messages(c));
        }
        Ok(())
    }

    fn mailbox_keys(&self, relay: &str) -> Result<Vec<(Id32, SigningKey)>> {
        self.read(|c| {
            rows(
                c,
                "SELECT mailbox_id, bk_priv FROM own_mailboxes WHERE relay_url = ? ORDER BY rowid DESC LIMIT 256",
                [relay],
                |r| Ok((r.get(0)?, SigningKey::from_bytes(&r.get::<_, Id32>(1)?.0))),
            )
        })
    }

    async fn session(&self, net: &mut Relay, relay: &str) -> Result<String> {
        self.session_with(net, relay, None).await
    }

    /// `also` es un buzón que debe quedar cubierto aunque haya muchos.
    async fn session_with(&self, net: &mut Relay, relay: &str, also: Option<Id32>) -> Result<String> {
        let mut keys = self.mailbox_keys(relay)?;
        if let Some(id) = also.filter(|a| keys.iter().all(|k| k.0 != *a)) {
            let k = self.read(|c| Ok(c.query_row("SELECT bk_priv FROM own_mailboxes WHERE mailbox_id = ?", [id], |r| r.get::<_, Id32>(0))?))?;
            keys.pop();
            keys.push((id, SigningKey::from_bytes(&k.0)));
        }
        if keys.is_empty() {
            return Err(CoreError::NotFound);
        }
        net.session(relay, &keys, self.now()).await
    }

    /// Da de alta los buzones nuevos. Un fallo de red solo lo aplaza.
    async fn register(&self, net: &mut Relay) -> Result<()> {
        let code = self.read(devices::home)?.1;
        let pending = self.read(|c| {
            rows(c, "SELECT mailbox_id, relay_url, send_token FROM own_mailboxes WHERE registered = 0", [], |r| {
                Ok((r.get::<_, Id32>(0)?, r.get::<_, String>(1)?, r.get::<_, Id32>(2)?))
            })
        })?;
        for (id, url, send) in pending {
            let done = match self.session(net, &url).await {
                Ok(sess) => net.put_box(&url, &sess, &id, &send, code.as_deref()).await,
                Err(e) => Err(e),
            };
            match done {
                Ok(()) => self.tx(|t| {
                    t.execute("UPDATE own_mailboxes SET registered = 1, push_version = 0 WHERE mailbox_id = ?", [id])?;
                    self.announce_mailbox(t, &id)
                })?,
                Err(e) if is_soft(&e) => {
                    if matches!(e, CoreError::Relay(401)) {
                        net.forget_session(&url);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Cambia el destino de los avisos. Se aplica en la próxima pasada.
    pub fn set_push(&self, target: PushTarget) -> Result<()> {
        let (kind, url, token) = match &target {
            PushTarget::None => ("none", String::new(), ""),
            PushTarget::Gateway { url, token } => ("gateway", normalize_relay(url, self.allow_insecure)?, &**token),
            PushTarget::UnifiedPush { url } => ("unifiedpush", url.clone(), ""),
        };
        self.tx(|t| {
            t.execute(
                "INSERT INTO push_config (singleton, kind, url, token, version) VALUES (1,?1,?2,?3,1)
                 ON CONFLICT (singleton) DO UPDATE SET kind = ?1, url = ?2, token = ?3, version = version + 1
                 WHERE kind <> ?1 OR url <> ?2 OR token <> ?3",
                params![kind, url, token],
            )?;
            Ok(())
        })?;
        self.kick.notify_one();
        Ok(())
    }

    /// Nulo si aún no se sabe; falso si el relay no admite el destino.
    pub fn push_accepted(&self) -> Result<Option<bool>> {
        self.read(|c| {
            Ok(c.query_row(
                "SELECT min(push_ok) FROM own_mailboxes, push_config
                 WHERE kind <> 'none' AND registered = 1 AND push_version = version",
                [],
                |r| r.get(0),
            )?)
        })
    }

    async fn register_push(&self, net: &mut Relay) -> Result<()> {
        let now = self.now();
        let cfg = self.read(|c| {
            Ok(c.query_row("SELECT kind, url, token, version FROM push_config", [], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?))
            })
            .optional()?)
        })?;
        let Some((kind, url, token, version)) = cfg else { return Ok(()) };
        let due = self.read(|c| {
            rows(
                c,
                "SELECT mailbox_id, relay_url FROM own_mailboxes WHERE registered = 1
                 AND (push_version <> ?1 OR ?2 AND push_renew_at <= ?3) LIMIT 256",
                params![version, kind != "none", now],
                |r| Ok((r.get::<_, Id32>(0)?, r.get::<_, String>(1)?)),
            )
        })?;
        if due.is_empty() {
            return Ok(());
        }
        let mut handles = match &*kind {
            "gateway" => net.push_handles(&url, &token, due.len()).await?,
            _ => vec![],
        };
        let mut last = Ok(());
        for (id, relay) in due {
            let target = match &*kind {
                "gateway" => Some(serde_json::json!({"type": kind, "url": url, "handle": handles.pop()})),
                "unifiedpush" => Some(serde_json::json!({"type": kind, "url": url})),
                _ => None,
            };
            let sess = match self.session(net, &relay).await {
                Ok(s) => s,
                Err(e) => {
                    last = Err(e);
                    continue;
                }
            };
            let (ok, renew) = match net.set_push(&relay, &sess, &id, target).await {
                Ok(()) => (true, PUSH_RENEW),
                // Este relay no lo admite: volver a preguntar otro día.
                Err(CoreError::Relay(400)) => (false, DAY),
                Err(e) => {
                    last = Err(self.note(net, &relay, e));
                    continue;
                }
            };
            self.tx(|t| {
                t.execute(
                    "UPDATE own_mailboxes SET push_version = ?, push_ok = ?, push_renew_at = ? WHERE mailbox_id = ?",
                    params![version, ok, now + renew, id],
                )?;
                Ok(())
            })?;
        }
        last
    }

    async fn create_logs(&self, net: &mut Relay) -> Result<()> {
        let code = self.read(devices::home)?.1;
        let pending = self.read(|c| {
            rows(c, "SELECT group_id, log_relay_url, log_init FROM groups WHERE log_init IS NOT NULL", [], |r| {
                Ok((r.get::<_, Id32>(0)?, r.get::<_, String>(1)?, r.get::<_, Vec<u8>>(2)?))
            })
        })?;
        let mut last = Ok(());
        for (gid, url, init) in pending {
            let sess = match self.session(net, &url).await {
                Ok(s) => s,
                Err(e) => {
                    last = Err(e);
                    continue;
                }
            };
            // 409: el alta llegó antes y el log ya avanzó.
            match net.create_log(&url, &sess, init, code.as_deref()).await {
                Ok(()) | Err(CoreError::Relay(409)) => self.tx(|t| {
                    t.execute("UPDATE groups SET log_init = NULL WHERE group_id = ?", [gid])?;
                    Ok(())
                })?,
                Err(e) => last = Err(self.note(net, &url, e)),
            }
        }
        last
    }

    /// Una sesión rechazada se olvida para abrir otra en la próxima pasada.
    fn note(&self, net: &mut Relay, url: &str, e: CoreError) -> CoreError {
        if matches!(e, CoreError::Relay(401 | 403)) {
            net.forget_session(url);
        }
        e
    }

    fn schedule_rotations(&self) -> Result<()> {
        let old = self.now() - ROTATE_AFTER;
        let due = self.read(|c| {
            rows(
                c,
                &format!(
                    "SELECT {GROUP} FROM groups g WHERE state = 'active' AND own_update_at <= ? AND log_init IS NULL
                     AND NOT EXISTS (SELECT 1 FROM pending_commits p WHERE p.group_id = g.group_id)
                     AND EXISTS (SELECT 1 FROM events e WHERE e.conv_id = g.conv_id AND e.received_at > g.own_update_at)"
                ),
                [old],
                Group::row,
            )
        })?;
        for g in due {
            self.tx(|t| prepare_rotation(t, &g))?;
        }
        Ok(())
    }

    /// Publica commits propios y aplica los ajenos.
    async fn sync_logs(&self, net: &mut Relay) -> Result<()> {
        let now = self.now();
        let mut last = Ok(());
        let due = self.read(|c| {
            rows(
                c,
                &format!(
                    "SELECT {GROUP}, (SELECT epoch FROM pending_commits p WHERE p.group_id = g.group_id),
                            (SELECT log_body FROM pending_commits p WHERE p.group_id = g.group_id)
                     FROM groups g WHERE state IN ('active','superseded') AND log_init IS NULL
                     AND (log_checked_at <= ? OR log_checked_at > ?
                          OR EXISTS (SELECT 1 FROM pending_commits p WHERE p.group_id = g.group_id))"
                ),
                [now - LOG_POLL, now],
                |r| Ok((Group::row(r)?, r.get::<_, Option<i64>>(5)?, r.get::<_, Option<Vec<u8>>>(6)?)),
            )
        })?;
        for (g, epoch, body) in due {
            if let (Some(epoch), Some(body)) = (epoch, body) {
                match net.append_log(&g.log_url, &g.log_id, epoch as u64, body).await {
                    Ok(200 | 201) => self.tx(|t| self.merge_own_commit(t, &g))?,
                    Ok(403 | 409) => {} // Otro commit ganó: se resuelve al leer.
                    Ok(404) => {
                        self.set_state(&g, "needs_rejoin")?;
                        continue;
                    }
                    Ok(s) => {
                        last = Err(CoreError::Relay(s));
                        continue;
                    }
                    Err(e) => {
                        last = Err(e);
                        continue;
                    }
                }
            }
            match self.pull_log(net, &g).await {
                Err(e) if is_soft(&e) => last = Err(e),
                r => r?,
            }
        }
        last
    }

    async fn pull_log(&self, net: &Relay, g: &Group) -> Result<()> {
        loop {
            let from = self.read(|c| Ok(mls::load(&Provider::new(c), &g.id)?.epoch().as_u64()))?;
            let page = match net.read_log(&g.log_url, &g.log_id, &g.read_token, from).await {
                Err(CoreError::Relay(404 | 410)) => return self.set_state(g, "needs_rejoin"),
                r => r?,
            };
            if page.entries.is_empty() {
                let now = self.now();
                return self.tx(|t| {
                    t.execute("UPDATE groups SET log_checked_at = ? WHERE group_id = ?", params![now, g.id])?;
                    Ok(())
                });
            }
            for (i, e) in page.entries.iter().enumerate() {
                if e.epoch != from + i as u64 || e.epoch >= page.epoch {
                    return Err(CoreError::Invalid("respuesta del relay"));
                }
                match self.tx(|t| self.apply(t, g, e)) {
                    // Todos los miembros la rechazan igual: el grupo no avanza.
                    Err(err) if is_content_error(&err) => return self.set_state(g, "broken"),
                    r => r?,
                }
                // Pudo dejarnos fuera.
                let out = "SELECT state NOT IN ('active','superseded') FROM groups WHERE group_id = ?";
                if self.read(|c| Ok(me(c)?.revoked || c.query_row(out, [g.id], |r| r.get(0))?))? {
                    return Ok(());
                }
            }
        }
    }

    fn apply(&self, t: &Connection, g: &Group, e: &relay::LogEntry) -> Result<()> {
        let own: Option<Vec<u8>> = t
            .query_row(
                "SELECT data FROM pending_commits WHERE group_id = ? AND epoch = ?",
                params![g.id, e.epoch as i64],
                |r| r.get(0),
            )
            .optional()?;
        if own.as_deref() == Some(&*e.data) {
            return self.merge_own_commit(t, g); // Se perdió la respuesta.
        }
        let p = Provider::new(t);
        let mut m = mls::load(&p, &g.id)?;
        if own.is_some() {
            mls::discard_own(&p, &mut m)?;
            t.execute("DELETE FROM pending_commits WHERE group_id = ?", [g.id])?;
            t.execute("UPDATE sibling_kps SET reserved_by = NULL WHERE reserved_by = ?", [g.id])?;
        }
        match mls::apply_entry(&p, &mut m, &g.log_id, &e.data, &e.next_write_pk, &lists(t, &g.id)?)? {
            Applied::Keys => Ok(()),
            Applied::Devices(a) => self.on_devices_changed(t, g, &a),
            Applied::Members { author, change } if !m.is_active() => self.on_removed(t, g, &author, &change),
            Applied::Members { author, change } => self.on_members_changed(t, g, &author, &change),
        }
    }

    fn merge_own_commit(&self, t: &Connection, g: &Group) -> Result<()> {
        let (p, now) = (Provider::new(t), self.now());
        mls::merge_own(&p, &mut mls::load(&p, &g.id)?)?;
        let (change, welcome, members): (Option<Vec<u8>>, Option<Vec<u8>>, bool) = t.query_row(
            "DELETE FROM pending_commits WHERE group_id = ? RETURNING change, welcome, members",
            [g.id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        t.execute("UPDATE groups SET own_update_at = ? WHERE group_id = ?", params![now, g.id])?;
        // Antes de los efectos: los nuevos miembros no necesitan este aviso.
        for a in rows(t, "SELECT address FROM peer_mailboxes WHERE group_id = ?", [g.id], |r| r.get::<_, Vec<u8>>(0))? {
            enqueue(t, &decode(&a)?, env::LOG_HINT, vec![], None, true, now)?;
        }
        match change {
            Some(c) if members => self.after_own_members(t, g, &c, welcome),
            Some(c) => self.after_own_commit(t, g, &c, welcome),
            None => Ok(()),
        }
    }

    fn set_state(&self, g: &Group, state: &str) -> Result<()> {
        self.tx(|t| {
            t.execute("UPDATE groups SET state = ? WHERE group_id = ?", params![state, g.id])?;
            if state == "needs_rejoin" {
                // Estuvimos ausentes más de lo que dura el log: que nos incluyan.
                t.execute(
                    "UPDATE conversations SET wanted = 1, tries = 0, sent_at = NULL WHERE conv_id = ? AND conv_type = 'group' AND last_group = ?",
                    params![g.conv, g.id],
                )?;
            }
            Ok(())
        })?;
        self.changed(Change::Conversations);
        Ok(())
    }

    async fn fetch(&self, net: &mut Relay) -> Result<()> {
        let boxes = self.read(|c| {
            rows(c, "SELECT mailbox_id, relay_url FROM own_mailboxes WHERE registered = 1", [], |r| {
                Ok((r.get::<_, Id32>(0)?, r.get::<_, String>(1)?))
            })
        })?;
        let mut last = Ok(());
        for (id, url) in boxes {
            loop {
                let got = match self.session(net, &url).await {
                    Ok(sess) => net.fetch(&url, &sess, &id).await.map(|m| (sess, m)),
                    Err(e) => Err(e),
                };
                let (sess, msgs) = match got {
                    Ok(v) => v,
                    Err(CoreError::Relay(404)) => {
                        // El relay lo olvidó: se vuelve a dar de alta.
                        self.tx(|t| {
                            t.execute("UPDATE own_mailboxes SET registered = 0 WHERE mailbox_id = ?", [id])?;
                            Ok(())
                        })?;
                        break;
                    }
                    Err(e) => {
                        last = Err(self.note(net, &url, e));
                        break;
                    }
                };
                if msgs.is_empty() {
                    break;
                }
                let blobs = self.store_inbound(&id, &msgs)?;
                // Solo ahora es seguro que el relay lo borre.
                if let Err(e) = net.ack(&url, &sess, &id, &blobs).await {
                    last = Err(self.note(net, &url, e));
                    break;
                }
            }
        }
        last
    }

    fn store_inbound(&self, mailbox: &Id32, msgs: &[relay::Deposited]) -> Result<Vec<Id16>> {
        let now = self.now();
        self.tx(|t| {
            let mut ids = Vec::new();
            for m in msgs {
                let id = Id16(m.blob_id[..].try_into().map_err(|_| CoreError::Invalid("respuesta del relay"))?);
                ids.push(id);
                let new = t.execute(
                    "INSERT OR IGNORE INTO seen_blobs (mailbox_id, blob_id, at) VALUES (?,?,?)",
                    params![mailbox, id, now],
                )?;
                if new == 1 {
                    t.execute(
                        "INSERT INTO inbound_raw (mailbox_id, envelope, received_at) VALUES (?,?,?)",
                        params![mailbox, m.data, now],
                    )?;
                }
            }
            Ok(ids)
        })
    }

    /// Descifra lo recibido. Cada sobre usa su propia transacción, así que
    /// uno inválido no afecta a los demás.
    fn process(&self, s: &mut SyncSummary) -> Result<()> {
        let mut after = 0;
        loop {
            let next: Option<i64> = self.read(|c| {
                Ok(c.query_row(
                    "SELECT id FROM inbound_raw WHERE id > ? AND wait_epoch IS NULL ORDER BY id LIMIT 1",
                    [after],
                    |r| r.get(0),
                )
                .optional()?)
            })?;
            let Some(id) = next else {
                // Un Welcome o un commit pueden haber liberado mensajes previos.
                if self.release_waiting()? {
                    after = 0;
                    continue;
                }
                return Ok(());
            };
            after = id;
            match self.tx(|t| self.process_one(t, id)) {
                Ok(Some(m)) => {
                    self.changed(Change::Messages(m.conv_id));
                    s.incoming.push(m);
                }
                Ok(None) => {}
                Err(e) if is_content_error(&e) => {
                    s.rejected += 1;
                    self.tx(|t| Ok(t.execute("DELETE FROM inbound_raw WHERE id = ?", [id])?))?;
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn release_waiting(&self) -> Result<bool> {
        let waiting = self.read(|c| {
            rows(
                c,
                "SELECT i.id, i.wait_epoch, g.group_id FROM inbound_raw i JOIN own_mailboxes b USING (mailbox_id)
                 JOIN groups g ON g.group_id = coalesce(b.group_id, i.wait_group) WHERE i.wait_epoch IS NOT NULL",
                [],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, Id32>(2)?)),
            )
        })?;
        let mut ready = Vec::new();
        for (id, epoch, gid) in waiting {
            let have = self.read(|c| Ok(mls::load(&Provider::new(c), &gid)?.epoch().as_u64()))?;
            if epoch == WAIT_WELCOME || epoch <= have as i64 {
                ready.push(id);
            }
        }
        if ready.is_empty() {
            return Ok(false);
        }
        self.tx(|t| {
            for id in &ready {
                t.execute("UPDATE inbound_raw SET wait_epoch = NULL WHERE id = ?", [id])?;
            }
            Ok(true)
        })
    }

    fn process_one(&self, t: &Connection, id: i64) -> Result<Option<IncomingMessage>> {
        let (mailbox, sealed, ek, mut gid, entry): (Id32, Vec<u8>, Vec<u8>, Option<Id32>, i64) = t.query_row(
            "SELECT b.mailbox_id, i.envelope, b.ek_priv, b.group_id, iif(b.lobby, 3, b.pool)
             FROM inbound_raw i JOIN own_mailboxes b USING (mailbox_id) WHERE i.id = ?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
        let pl = env::open(&Zeroizing::new(ek), &mailbox, &sealed)?;
        let mut incoming = None;
        let entry = [Entry::Invite, Entry::Closed, Entry::Door, Entry::Lobby][entry as usize & 3];
        let lobby = entry == Entry::Lobby;
        if (lobby || entry == Entry::Door) && pl.kind == env::MLS {
            // Hasta conocer su buzón definitivo, los demás escriben aquí.
            let g = mls::message_group(&pl.body)?;
            t.execute("UPDATE inbound_raw SET wait_group = ? WHERE id = ?", params![g, id])?;
            gid = t.query_row("SELECT group_id FROM groups WHERE group_id = ?", [g], |r| r.get(0)).optional()?;
        }
        match (&*pl.kind, gid) {
            (env::WELCOME, None) => self.on_welcome(t, &mailbox, entry, &pl.body)?,
            (env::REJOIN, Some(gid)) => self.on_rejoin(t, &Group::get(t, &gid)?, &pl.body)?,
            (env::LINK, None) if lobby => self.on_link(t, &pl.body)?,
            (env::MLS, None) if entry != Entry::Closed => {
                t.execute("UPDATE inbound_raw SET wait_epoch = ? WHERE id = ?", params![WAIT_WELCOME, id])?;
                return Ok(None);
            }
            (env::LOG_HINT, gid) if gid.is_some() || lobby || entry == Entry::Door => {
                // Sin autenticar: provoca como mucho una lectura inmediata y
                // otra diez segundos después de la anterior.
                let now = self.now();
                t.execute(
                    "UPDATE groups SET log_checked_at = CASE WHEN log_checked_at <= ?2 THEN 0 ELSE log_checked_at - ?3 END
                     WHERE group_id = coalesce(?1, group_id)",
                    params![gid, now - HINT_WAIT, LOG_POLL - HINT_WAIT],
                )?;
            }
            (env::MLS, Some(gid)) => {
                let p = Provider::new(t);
                match mls::decrypt(&p, &mut mls::load(&p, &gid)?, &pl.body)? {
                    Decrypted::Future(epoch) => {
                        let epoch = i64::try_from(epoch).ok().filter(|e| *e != WAIT_WELCOME);
                        let epoch = epoch.ok_or(CoreError::Invalid("epoch"))?;
                        t.execute("UPDATE inbound_raw SET wait_epoch = ? WHERE id = ?", params![epoch, id])?;
                        t.execute("UPDATE groups SET log_checked_at = 0 WHERE group_id = ?", [gid])?;
                        return Ok(None);
                    }
                    Decrypted::Message { from, body } => {
                        incoming = self.on_event(t, &Group::get(t, &gid)?, &from, decode(&body)?)?;
                    }
                }
            }
            _ => return Err(CoreError::Invalid("sobre")),
        }
        t.execute("DELETE FROM inbound_raw WHERE id = ?", [id])?;
        Ok(incoming)
    }

    fn on_welcome(&self, t: &Connection, mailbox: &Id32, entry: Entry, body: &[u8]) -> Result<()> {
        let bad = || CoreError::Invalid("welcome");
        let w: Welcome = decode(body)?;
        check_name(&w.name)?;
        let me = ready(t)?;
        let p = Provider::new(t);
        let (g, sender) = mls::join(&p, &w.welcome)?;
        let meta = mls::meta(&g)?;
        let from_sibling = sender.user_id == me.user_id;
        if w.v != 1 || (entry == Entry::Lobby) != from_sibling || normalize_relay(&meta.log.relay_url, self.allow_insecure)? != meta.log.relay_url {
            return Err(bad());
        }
        // Cada hoja debe figurar en la lista de su usuario, y cada
        // dispositivo salvo este debe tener una dirección.
        let mut keys = BTreeMap::new();
        let mut members = BTreeMap::new();
        for c in mls::members(&g)? {
            keys.insert(c.user_id, c.ik_pub);
            if c.device_id != me.device_id && members.insert(c.device_id, c.user_id).is_some() {
                return Err(bad());
            }
        }
        let mut lists = BTreeMap::new();
        for l in &w.device_lists {
            let user = l.peek::<DeviceList>()?.user_id;
            let list = DeviceList::verify(l, keys.get(&user).ok_or_else(bad)?)?;
            if lists.insert(user, (l, list)).is_some() {
                return Err(bad());
            }
        }
        if lists.len() != keys.len() || members.iter().any(|(d, u)| !lists[u].1.devices.contains(d)) {
            return Err(bad());
        }
        let peers: BTreeMap<_, _> =
            w.peers.iter().filter(|a| a.device_id != me.device_id).map(|a| (a.device_id, a.user_id)).collect();
        if peers != members || w.peers.len() > members.len() + 1 {
            return Err(bad());
        }
        for a in &w.peers {
            a.address.check(self.allow_insecure)?;
        }

        let mut users: Vec<_> = keys.keys().copied().collect();
        users.sort();
        let peer = users.iter().find(|u| **u != me.user_id).copied();
        let gid = mls::group_id(&g)?;
        if meta.kind == "group" {
            let snap = mls::Snapshot::of(&g)?;
            meta.check(&snap.users())?;
            let own = if from_sibling { w.own } else { None };
            let shared = match own {
                Some(o) => Some(self.on_own_group_info(t, o, lists[&me.user_id].0)?),
                None if from_sibling => return Err(bad()),
                None => None,
            };
            self.admit(t, &gid, &snap, &sender, shared, &w.names)?;
            for (user, (l, _)) in &lists {
                groups::learn(t, &keys[user], None, Some(l))?;
            }
            // Puede que ya estuviéramos en él.
            for table in ["group_lists", "peer_mailboxes", "pending_commits"] {
                t.execute(&format!("DELETE FROM {table} WHERE group_id = ?"), [gid])?;
            }
            self.enter_group(t, &me, &gid, &meta, &lists, &w.peers, mailbox, entry)?;
            return self.set_members(t, &Group::get(t, &gid)?, &snap);
        }
        let conv = match (&*meta.kind, peer) {
            ("direct", Some(u)) if users.len() == 2 && entry != Entry::Door => direct_conv_id(&me.user_id, &u),
            ("self_sync", None) => identity::self_conv_id(&me.user_id),
            _ => return Err(bad()),
        };
        if meta.conv_id != conv || meta.admins != users || !users.contains(&me.user_id) {
            return Err(bad());
        }
        if from_sibling {
            self.on_own_info(t, w.own.ok_or_else(bad)?, lists[&me.user_id].0, peer.as_ref())?;
        } else {
            let state = "requested";
            if upsert_contact(t, &conv, &sender, lists[&sender.user_id].0, &w.name, state)? {
                self.touch_contact(t, &sender.user_id, "state_stamp")?;
            }
        }
        if peer.is_none() {
            t.execute("INSERT OR IGNORE INTO conversations (conv_id, conv_type) VALUES (?, 'self_sync')", [conv])?;
        }
        self.enter_group(t, &me, &gid, &meta, &lists, &w.peers, mailbox, entry)
    }

    /// Registra un grupo en el que acabamos de entrar.
    #[allow(clippy::too_many_arguments)]
    fn enter_group(
        &self, t: &Connection, me: &Me, gid: &Id32, meta: &GroupMeta, lists: &BTreeMap<Id32, (&Signed, DeviceList)>,
        peers: &[PeerAddress], mailbox: &Id32, entry: Entry,
    ) -> Result<()> {
        insert_group(t, gid, &meta.conv_id, &meta.log, None, self.now())?;
        for (user, (l, _)) in lists {
            put_list(t, gid, user, &encode(*l))?;
        }
        let group = Group::get(t, gid)?;
        for a in peers.iter().filter(|a| a.device_id != me.device_id) {
            put_peer(t, &group, a)?;
        }
        if entry != Entry::Invite {
            devices::forget_used_spares(t)?;
            self.pool_used(t)?;
            self.replace_mailbox(t, gid)?;
            if meta.kind == "self_sync" {
                self.introduce(t, me)?;
            }
        } else {
            // El buzón de la invitación pasa a ser el de la conversación.
            t.execute(
                "UPDATE own_mailboxes SET group_id = ?, kp_ref = NULL, retire_at = NULL, from_invite = 1 WHERE mailbox_id = ?",
                params![gid, mailbox],
            )?;
        }
        self.changed(Change::Conversations);
        self.changed(Change::Devices);
        Ok(())
    }

    fn on_event(&self, t: &Connection, g: &Group, from: &DeviceCert, e: Event) -> Result<Option<IncomingMessage>> {
        // El autor declarado debe ser quien cifró el mensaje.
        if e.author_user != from.user_id || e.author_device != from.device_id || e.conv_id != g.conv {
            return Err(CoreError::Invalid("autor"));
        }
        let own = from.user_id == me(t)?.user_id;
        // Nulo en `self_sync`, que no tiene contacto.
        let chat: Option<(String, String)> =
            t.query_row("SELECT state, conv_type FROM chats WHERE conv_id = ?", [g.conv], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
        let state = chat.as_ref().map(|c| &*c.0);
        let in_group = chat.as_ref().is_some_and(|c| c.1 == "group");
        if matches!(state, Some("blocked" | "left" | "removed")) && !own {
            return Ok(None);
        }
        if in_group && !own && events::is_content(&e.kind) {
            let sql = "SELECT EXISTS (SELECT 1 FROM contacts WHERE user_id = ? AND state = 'blocked')";
            if t.query_row(sql, [e.author_user], |r| r.get(0))? {
                return Ok(None); // Bloqueado: en el grupo tampoco se ve lo que escribe.
            }
        }
        let now = self.now();
        if events::is_ephemeral(&e.kind) {
            if e.device_seq != 0 {
                return Err(CoreError::Invalid("evento"));
            }
            let body = e.body.as_deref().unwrap_or_default();
            match &*e.kind {
                events::RECEIPT => self.on_receipt(t, &e, &decode(body)?)?,
                events::RESEND => self.on_resend(t, g, &e, decode(body)?)?,
                events::MEDIA_REQUEST if own || state == Some("accepted") => self.on_media_request(t, &e, &decode(body)?)?,
                events::MEDIA_REQUEST => {}
                events::POOL if !own => self.on_pool(t, &e)?,
                events::POOL => {}
                _ => {
                    let from = i64::try_from(decode::<events::SeqBase>(body)?.from).map_err(|_| CoreError::Invalid("evento"))?;
                    t.execute(
                        "DELETE FROM gaps WHERE conv_id = ? AND device_id = ? AND seq < ?",
                        params![g.conv, e.author_device, from],
                    )?;
                }
            }
            return Ok(None);
        }
        let new = events::ingest(t, &e, if own { Author::Sibling } else { Author::Peer }, now)? == Ingest::New;
        if state.is_none() {
            if new {
                self.on_self_event(t, &e)?;
            }
            return Ok(None);
        }
        if new {
            self.changed(Change::Messages(g.conv));
        }
        if e.kind == events::ADDRESS && new {
            let a: MailboxAddress = decode(e.body.as_deref().unwrap_or_default())?;
            a.check(self.allow_insecure)?;
            let key: String = t.query_row("SELECT order_key FROM events WHERE event_id = ?", [e.event_id], |r| r.get(0))?;
            t.execute(
                "UPDATE peer_mailboxes SET address = ?1, order_key = ?2 WHERE group_id = ?3 AND device_id = ?4 AND order_key < ?2",
                params![encode(&a), key, g.id, e.author_device],
            )?;
        }
        if e.kind == events::LEAVE && new && in_group && !own {
            self.on_leave(t, &e)?;
        }
        if e.kind == events::DELETE && new {
            self.media_kick.notify_one();
        }
        if !events::is_shown(&e.kind) {
            return Ok(None);
        }
        let accepted = state == Some("accepted");
        if new {
            self.on_shown(t, &g.conv, &e.event_id, own || accepted)?;
        }
        if own {
            groups::note_recipients(t, &g.conv, &e.event_id)?;
            return Ok(None); // Lo escribimos nosotros en otro dispositivo.
        }
        if accepted {
            queue_receipt(t, &g.conv, &e.event_id, 1)?;
        }
        Ok(new.then_some(IncomingMessage { conv_id: g.conv, event_id: e.event_id }))
    }

    /// Un mensaje acaba de entrar en la vista.
    fn on_shown(&self, t: &Connection, conv: &Id32, id: &Id16, trusted: bool) -> Result<()> {
        if trusted {
            self.auto_download(t, id)?;
        }
        // Acuses que se adelantaron a este mensaje.
        let sql = "DELETE FROM early_receipts WHERE event_id = ? AND conv_id = ? RETURNING device_id, user_id, state";
        let early = rows(t, sql, params![id, conv], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        for (device, user, state) in early {
            self.apply_receipt(t, conv, id, &device, &user, state)?;
        }
        Ok(())
    }

    /// Muestra los archivos recibidos por una versión que no los conocía.
    fn adopt_media(&self) -> Result<()> {
        let sql = "SELECT e.event_id, e.conv_id, e.author_user = (SELECT user_id FROM local_device), k.state = 'accepted'
                   FROM events e JOIN chats k USING (conv_id)
                   WHERE e.type = 'message.media' AND NOT EXISTS (SELECT 1 FROM messages m WHERE m.event_id = e.event_id)";
        let find = |c: &Connection| rows(c, sql, [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)));
        let found: Vec<(Id16, Id32, bool, bool)> = self.read(find)?;
        if found.is_empty() {
            return Ok(());
        }
        self.tx(|t| {
            for (id, conv, own, accepted) in &found {
                if !events::adopt(t, id, *own)? {
                    continue; // Mal formado: sigue sin mostrarse.
                }
                self.on_shown(t, conv, id, *own || *accepted)?;
                if !own && *accepted {
                    queue_receipt(t, conv, id, 1)?;
                }
            }
            Ok(())
        })
    }

    fn on_receipt(&self, t: &Connection, e: &Event, r: &events::Receipt) -> Result<()> {
        if !matches!(r.state, 1 | 2) || r.event_ids.len() > 1000 {
            return Err(CoreError::Invalid("acuse"));
        }
        for id in &r.event_ids {
            self.apply_receipt(t, &e.conv_id, id, &e.author_device, &e.author_user, r.state)?;
        }
        self.changed(Change::Messages(e.conv_id));
        Ok(())
    }

    fn apply_receipt(&self, t: &Connection, conv: &Id32, id: &Id16, device: &Id16, user: &Id32, state: u8) -> Result<()> {
        let now = self.now();
        let status: Option<String> = t
            .query_row("SELECT status FROM messages WHERE event_id = ? AND conv_id = ?", params![id, conv], |r| r.get(0))
            .optional()?;
        let Some(status) = status else {
            t.execute(
                "INSERT INTO early_receipts (event_id, device_id, conv_id, user_id, state, at) VALUES (?,?,?,?,?,?)
                 ON CONFLICT DO UPDATE SET state = max(state, excluded.state)",
                params![id, device, conv, user, state, now],
            )?;
            return Ok(());
        };
        // Un hermano solo informa de que ya se leyó algo recibido; el
        // contacto, de lo que hizo con algo nuestro.
        let own = *user == me(t)?.user_id;
        if own != (status == "received") || own && state != 2 {
            return Ok(());
        }
        t.execute(
            "INSERT INTO receipts (event_id, device_id, user_id, state, at) VALUES (?,?,?,?,?)
             ON CONFLICT DO UPDATE SET state = max(state, excluded.state)",
            params![id, device, user, state, now],
        )?;
        if !own && groups::is_group(t, conv)? {
            groups::settle(t, conv, id)?;
        } else if !own {
            let below = if state == 2 { "'pending','sent','expired','delivered'" } else { "'pending','sent','expired'" };
            t.execute(
                &format!("UPDATE messages SET status = ? WHERE event_id = ? AND status IN ({below})"),
                params![if state == 2 { "read" } else { "delivered" }, id],
            )?;
        }
        Ok(())
    }

    fn on_resend(&self, t: &Connection, g: &Group, e: &Event, r: events::Resend) -> Result<()> {
        if r.seqs.len() > 100 {
            return Err(CoreError::Invalid("petición de reenvío"));
        }
        let me = me(t)?;
        // NO se reenvía lo anterior a la incorporación de ese dispositivo.
        let sql = "SELECT from_seq FROM peer_mailboxes WHERE group_id = ? AND device_id = ?";
        let from: Option<i64> = t.query_row(sql, params![g.id, e.author_device], |r| r.get(0)).optional()?;
        let Some(from) = from.map(|f| f as u64) else { return Ok(()) };
        if r.seqs.iter().any(|s| *s < from) {
            let b = events::body(&events::SeqBase { from });
            self.emit_to(t, &e.conv_id, events::SEQ_BASE, b, To::Devices(&[e.author_device]))?;
        }
        for seq in r.seqs.into_iter().filter(|s| *s >= from).collect::<BTreeSet<_>>() {
            if let Some(own) = events::own_event(t, &e.conv_id, &me.device_id, seq)? {
                self.encrypt_and_queue(t, &own, To::Devices(&[e.author_device]))?;
            }
        }
        Ok(())
    }

    /// Convierte acuses y huecos pendientes en eventos efímeros.
    fn queue_control(&self) -> Result<()> {
        let now = self.now();
        self.tx(|t| {
            let groups = rows(
                t,
                "SELECT DISTINCT r.conv_id, r.state, e.author_user FROM pending_receipts r JOIN events e USING (event_id) WHERE EXISTS
                 (SELECT 1 FROM groups g WHERE g.conv_id = r.conv_id AND g.state = 'active')",
                [],
                |r| Ok((r.get::<_, Id32>(0)?, r.get::<_, u8>(1)?, r.get::<_, Id32>(2)?)),
            )?;
            for (conv, state, author) in groups {
                let sql = "SELECT r.event_id FROM pending_receipts r JOIN events e USING (event_id)
                           WHERE r.conv_id = ? AND r.state = ? AND e.author_user = ?";
                let ids = rows(t, sql, params![conv, state, author], |r| r.get::<_, Id16>(0))?;
                for part in ids.chunks(1000) {
                    let b = events::body(&events::Receipt { event_ids: part.to_vec(), state });
                    // Solo a su autor. A los dispositivos propios solo les importa lo leído.
                    self.emit_to(t, &conv, events::RECEIPT, b, To::User { user: &author, own: state == 2 })?;
                    for id in part {
                        t.execute("DELETE FROM pending_receipts WHERE conv_id = ? AND event_id = ?", params![conv, id])?;
                    }
                }
            }
            let gaps = rows(
                t,
                "SELECT DISTINCT conv_id, device_id FROM gaps r WHERE next_at <= ? AND EXISTS
                 (SELECT 1 FROM groups g WHERE g.conv_id = r.conv_id AND g.state = 'active')",
                [now],
                |r| Ok((r.get::<_, Id32>(0)?, r.get::<_, Id16>(1)?)),
            )?;
            for (conv, dev) in gaps {
                let sql = "SELECT seq FROM gaps WHERE conv_id = ? AND device_id = ? AND next_at <= ? ORDER BY seq LIMIT 100";
                let seqs = rows(t, sql, params![conv, dev, now], |r| r.get::<_, i64>(0))?;
                for s in &seqs {
                    // 1 h, 2 h, 4 h… y se abandona tras 5 intentos.
                    t.execute(
                        "UPDATE gaps SET tries = tries + 1, next_at = ? + (3600000 << tries)
                         WHERE conv_id = ? AND device_id = ? AND seq = ?",
                        params![now, conv, dev, s],
                    )?;
                }
                let seqs = seqs.into_iter().map(|s| s as u64).collect();
                self.emit_to(t, &conv, events::RESEND, events::body(&events::Resend { seqs }), To::Devices(&[dev]))?;
            }
            t.execute("DELETE FROM gaps WHERE tries >= 5 AND next_at <= ?", [now])?;
            self.request_group_rejoins(t)?;
            self.tell_pool(t)?;
            self.replenish(t)
        })
    }

    /// Envía lo que toca de la cola. Si un relay no responde, se deja para
    /// otra pasada sin castigar al resto.
    async fn flush(&self, net: &mut Relay) -> Result<()> {
        struct Item {
            id: i64,
            url: String,
            mailbox: Id32,
            send: Id32,
            blob: Id16,
            sealed: Vec<u8>,
            quiet: bool,
            attempts: u32,
        }
        let start = self.now();
        let mut down: BTreeSet<String> = BTreeSet::new();
        let mut after = 0;
        loop {
            let item = self.read(|c| {
                Ok(c.query_row(
                    "SELECT outbox_id, relay_url, mailbox_id, send_token, blob_id, envelope, quiet, attempts
                     FROM outbox WHERE outbox_id > ? AND next_retry_at <= ? ORDER BY outbox_id LIMIT 1",
                    [after, start],
                    |r| {
                        Ok(Item {
                            id: r.get(0)?,
                            url: r.get(1)?,
                            mailbox: r.get(2)?,
                            send: r.get(3)?,
                            blob: r.get(4)?,
                            sealed: r.get(5)?,
                            quiet: r.get(6)?,
                            attempts: r.get(7)?,
                        })
                    },
                )
                .optional()?)
            })?;
            let Some(i) = item else { break };
            after = i.id;
            if down.contains(&i.url) {
                continue;
            }
            let r = net.deposit(&i.url, &i.mailbox, &i.send, &i.blob, i.sealed, i.quiet).await;
            let base = 2000i64 << i.attempts.min(9);
            let mut wait = base.min(15 * MIN);
            wait += random_below(wait as u64 / 4);
            match r {
                Ok(r) if matches!(r.status, 200 | 201) => {
                    if let Some(conv) = self.tx(|t| sent(t, i.id))? {
                        self.changed(Change::Messages(conv));
                    }
                    continue;
                }
                // El mismo blob_id con otro contenido: solo por colisión.
                Ok(r) if r.status == 409 => self.tx(|t| {
                    t.execute("UPDATE outbox SET blob_id = ? WHERE outbox_id = ?", params![Id16::random(), i.id])?;
                    Ok(())
                })?,
                Ok(r) => {
                    if let Some(s) = r.retry_after {
                        wait = wait.max(s.min(3600) as i64 * 1000);
                    }
                    if r.status == 429 {
                        down.insert(i.url.clone());
                    }
                }
                Err(CoreError::Network) => {
                    down.insert(i.url.clone());
                }
                Err(e) => return Err(e),
            }
            self.tx(|t| {
                t.execute(
                    "UPDATE outbox SET attempts = attempts + 1, next_retry_at = ? WHERE outbox_id = ?",
                    params![self.now() + wait, i.id],
                )?;
                Ok(())
            })?;
        }
        if down.is_empty() { Ok(()) } else { Err(CoreError::Network) }
    }

    /// Elimina buzones sustituidos e invitaciones caducadas.
    async fn retire(&self, net: &mut Relay) -> Result<()> {
        let due = self.read(|c| {
            rows(
                c,
                "SELECT mailbox_id, relay_url, kp_ref, registered FROM own_mailboxes WHERE retire_at <= ?",
                [self.now()],
                |r| Ok((r.get::<_, Id32>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<Vec<u8>>>(2)?, r.get::<_, bool>(3)?)),
            )
        })?;
        for (id, url, kp, registered) in due {
            if registered {
                let sess = self.session(net, &url).await?;
                match net.delete_box(&url, &sess, &id).await {
                    Ok(()) | Err(CoreError::Relay(404)) => {}
                    Err(e) => return Err(self.note(net, &url, e)),
                }
            }
            self.tx(|t| {
                if let Some(k) = &kp {
                    mls::delete_key_package(&Provider::new(t), k)?;
                }
                t.execute("DELETE FROM own_mailboxes WHERE mailbox_id = ?", [id])?;
                Ok(())
            })?;
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn epoch(&self, conv: Id32) -> Result<u64> {
        self.read(|c| {
            let g = Group::active(c, &conv)?.ok_or(CoreError::NotFound)?;
            Ok(mls::load(&Provider::new(c), &g.id)?.epoch().as_u64())
        })
    }

    // ---- Tiempo real ----

    /// Mantiene la conexión y sincroniza hasta que se cancele el futuro.
    /// Cancelarlo es seguro en cualquier punto.
    pub async fn run(&self, on_sync: impl FnMut(SyncSummary) + Send) -> Result<()> {
        tokio::select! {
            r = self.run_messages(on_sync) => r,
            r = self.run_archive() => r,
            r = self.run_files() => r,
        }
    }

    async fn run_messages(&self, mut on_sync: impl FnMut(SyncSummary) + Send) -> Result<()> {
        let mut wait = 1u64;
        loop {
            let started = tokio::time::Instant::now();
            match self.listen(&mut on_sync).await {
                Err(e) if !is_soft(&e) => return Err(e),
                _ => {}
            }
            if started.elapsed() > Duration::from_secs(60) {
                wait = 1;
            }
            let pause = Duration::from_millis(wait * 1000 + random_below(1000) as u64);
            tokio::select! {
                _ = tokio::time::sleep(pause) => {}
                _ = self.kick.notified() => {}
            }
            wait = (wait * 2).min(60);
        }
    }

    async fn listen(&self, on_sync: &mut (impl FnMut(SyncSummary) + Send)) -> Result<()> {
        let url = self.read(devices::home)?.0;
        let first = self.sync_once().await?;
        let offline = first.incomplete;
        on_sync(first);
        let (mut ws, mut boxes) = {
            let mut net = self.relay.lock().await;
            let boxes = self.registered(&url)?;
            if boxes == 0 {
                drop(net);
                // Nada que escuchar todavía: esperar a la primera invitación.
                tokio::select! {
                    _ = self.kick.notified() => {}
                    _ = tokio::time::sleep(Duration::from_secs(if offline { 5 } else { 60 })) => {}
                }
                return Ok(());
            }
            let sess = self.session(&mut net, &url).await?;
            (net.listen(&url, &sess).await?, boxes)
        };
        // El relay cierra la sesión a los 15 minutos; reconectar antes.
        let renew = tokio::time::sleep(Duration::from_secs(9 * 60));
        tokio::pin!(renew);
        let mut next = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            tokio::select! {
                _ = &mut renew => return Ok(()),
                _ = self.kick.notified() => {}
                _ = tokio::time::sleep_until(next) => {}
                b = ws.recv() => {
                    let f: Frame = relay::parse(&b.map_err(|_| CoreError::Network)?)?;
                    if f.kind == "msg" {
                        let bad = || CoreError::Invalid("respuesta del relay");
                        let id = Id32(f.mailbox_id[..].try_into().map_err(|_| bad())?);
                        let blobs = self.store_inbound(&id, &[relay::Deposited { seq: f.seq, blob_id: f.blob_id, data: f.data }])?;
                        let blob_ids = blobs.iter().map(|b| serde_bytes::ByteBuf::from(b.0)).collect();
                        let ack = Frame { kind: "ack".into(), mailbox_id: f.mailbox_id, blob_ids, ..Default::default() };
                        ws.send(encode(&ack)).await.map_err(|_| CoreError::Network)?;
                        // Agrupa ráfagas en una sola pasada.
                        next = next.min(tokio::time::Instant::now() + Duration::from_millis(50));
                    }
                    continue;
                }
            }
            let mut net = self.relay.lock().await;
            on_sync(self.pass(&mut net, false).await?);
            next = tokio::time::Instant::now() + Duration::from_secs(30);
            // Un buzón nuevo exige ampliar la suscripción.
            let now = self.registered(&url)?;
            if now == 0 {
                return Ok(()); // Otro dispositivo quitó a este: no queda nada que escuchar.
            }
            if now != boxes {
                boxes = now;
                let sess = self.session(&mut net, &url).await?;
                let auth = Frame { kind: "auth".into(), session: sess, ..Default::default() };
                ws.send(encode(&auth)).await.map_err(|_| CoreError::Network)?;
            }
        }
    }

    fn registered(&self, url: &str) -> Result<i64> {
        self.read(|c| {
            // El mayor rowid cambia aunque se quite un buzón y se añada otro.
            Ok(c.query_row(
                "SELECT coalesce(max(rowid), 0) FROM own_mailboxes WHERE registered = 1 AND relay_url = ?",
                [url],
                |r| r.get(0),
            )?)
        })
    }
}

impl SyncSummary {
    /// Absorbe los fallos de red; propaga el resto.
    fn soft(&mut self, r: Result<()>) -> Result<()> {
        match r {
            Err(e) if is_soft(&e) => {
                self.incomplete = true;
                Ok(())
            }
            r => r,
        }
    }
}

/// Fallos ajenos al estado local: se reintenta más tarde.
fn is_soft(e: &CoreError) -> bool {
    matches!(e, CoreError::Network | CoreError::Relay(_) | CoreError::Invalid("respuesta del relay"))
}

// ---- Operaciones dentro de una transacción ----

/// Exige un contacto aceptado y que este dispositivo siga en la cuenta.
fn can_send(c: &Connection, conv: &Id32) -> Result<()> {
    ready(c)?;
    match c.query_row("SELECT state FROM chats WHERE conv_id = ?", [conv], |r| r.get::<_, String>(0)).optional()?.as_deref() {
        Some("accepted") => Ok(()),
        Some("left" | "removed") => Err(CoreError::Invalid("ya no estás en el grupo")),
        Some(_) => Err(CoreError::Invalid("contacto no aceptado")),
        None => Err(CoreError::NotFound),
    }
}

fn contact_key(c: &Connection, conv: &Id32) -> Result<Id32> {
    c.query_row(
        "SELECT k.ik_pub FROM conversations v JOIN contacts k ON k.user_id = v.peer_user WHERE v.conv_id = ?",
        [conv],
        |r| r.get(0),
    )
    .optional()?
    .ok_or(CoreError::NotFound)
}

/// Crea o actualiza el contacto y su conversación, y devuelve si cambió su
/// estado. Se retiran los grupos en los que ya no queda ningún dispositivo
/// suyo autorizado: ocurre cuando recupera su identidad desde la frase.
fn upsert_contact(t: &Connection, conv: &Id32, cert: &DeviceCert, list: &Signed, name: &str, state: &str) -> Result<bool> {
    let l = DeviceList::verify(list, &cert.ik_pub)?;
    if !l.devices.contains(&cert.device_id) {
        return Err(CoreError::Invalid("dispositivo no autorizado"));
    }
    let raw = encode(list);
    let old: Option<(i64, Vec<u8>, String)> = t
        .query_row(
            "SELECT device_list_version, device_list, state FROM contacts WHERE user_id = ?",
            [cert.user_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let version = i64::try_from(l.version).map_err(|_| CoreError::Invalid("lista de dispositivos"))?;
    match old {
        None => {
            t.execute(
                "INSERT INTO contacts (user_id, ik_pub, display_name, state, device_list, device_list_version)
                 VALUES (?,?,?,?,?,?)",
                params![cert.user_id, cert.ik_pub, name.trim(), state, raw, version],
            )?;
            t.execute(
                "INSERT INTO conversations (conv_id, conv_type, peer_user) VALUES (?, 'direct', ?)",
                params![conv, cert.user_id],
            )?;
            Ok(true)
        }
        Some((v, prev, was)) => {
            if version < v || version == v && raw != prev {
                return Err(CoreError::Invalid("lista de dispositivos"));
            }
            if was == "blocked" && state == "requested" {
                return Err(CoreError::Invalid("contacto bloqueado"));
            }
            // Aceptar su invitación acepta al contacto; recibirla no.
            if state == "accepted" {
                t.execute("UPDATE contacts SET state = 'accepted' WHERE user_id = ?", [cert.user_id])?;
            }
            t.execute(
                "UPDATE contacts SET device_list = ?, device_list_version = ? WHERE user_id = ?",
                params![raw, version, cert.user_id],
            )?;
            retire_dead_groups(t, conv, &cert.user_id, &l)?;
            Ok(state == "accepted" && was != "accepted")
        }
    }
}

/// Deja de enviar por los grupos en los que no queda ningún dispositivo
/// autorizado del contacto.
fn retire_dead_groups(t: &Connection, conv: &Id32, user: &Id32, l: &DeviceList) -> Result<()> {
    let used = rows(
        t,
        "SELECT p.group_id, p.device_id FROM peer_mailboxes p JOIN groups g USING (group_id)
         WHERE g.conv_id = ? AND p.user_id = ?",
        params![conv, user],
        |r| Ok((r.get::<_, Id32>(0)?, r.get::<_, Id16>(1)?)),
    )?;
    let live: BTreeSet<_> = used.iter().filter(|(_, d)| l.devices.contains(d)).map(|(g, _)| *g).collect();
    for (g, _) in used.iter().filter(|(g, _)| !live.contains(g)) {
        t.execute("UPDATE groups SET state = 'superseded' WHERE group_id = ? AND state = 'active'", [g])?;
    }
    Ok(())
}

fn put_list(t: &Connection, g: &Id32, user: &Id32, list: &[u8]) -> Result<()> {
    t.execute(
        "INSERT INTO group_lists (group_id, user_id, device_list) VALUES (?,?,?)
         ON CONFLICT DO UPDATE SET device_list = excluded.device_list",
        params![g, user, list],
    )?;
    Ok(())
}

fn lists(c: &Connection, g: &Id32) -> Result<BTreeMap<Id32, Signed>> {
    rows(c, "SELECT user_id, device_list FROM group_lists WHERE group_id = ?", [g], |r| Ok((r.get(0)?, r.get::<_, Vec<u8>>(1)?)))?
        .into_iter()
        .map(|(u, l)| Ok((u, decode(&l)?)))
        .collect()
}

fn insert_group(t: &Connection, id: &Id32, conv: &Id32, log: &LogRef, init: Option<&[u8]>, now: i64) -> Result<()> {
    t.execute(
        "INSERT INTO groups (group_id, conv_id, log_relay_url, log_id, log_read_token, log_init, log_checked_at, own_update_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?7)
         ON CONFLICT DO UPDATE SET state = 'active', log_relay_url = ?3, log_id = ?4, log_read_token = ?5, log_init = ?6,
             log_checked_at = ?7, own_update_at = ?7",
        params![id, conv, log.relay_url, log.log_id, log.read_token, init, now],
    )?;
    Ok(())
}

fn peers_of(c: &Connection, g: &Id32) -> Result<Vec<PeerAddress>> {
    rows(c, "SELECT device_id, user_id, address FROM peer_mailboxes WHERE group_id = ? ORDER BY device_id", [g], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get::<_, Vec<u8>>(2)?))
    })?
    .into_iter()
    .map(|(device_id, user_id, a)| Ok(PeerAddress { device_id, user_id, address: decode(&a)? }))
    .collect()
}

/// Añade un miembro al grupo. Podrá pedir reenvíos desde este momento o desde
/// que entró en otro grupo de la misma conversación.
fn put_peer(t: &Connection, g: &Group, a: &PeerAddress) -> Result<()> {
    t.execute(
        "INSERT INTO peer_mailboxes (group_id, device_id, user_id, address, from_seq)
         SELECT ?1, ?2, ?3, ?4, coalesce(
             (SELECT min(from_seq) FROM peer_mailboxes JOIN groups USING (group_id) WHERE conv_id = ?5 AND device_id = ?2),
             (SELECT next_seq FROM conversations WHERE conv_id = ?5))",
        params![g.id, a.device_id, a.user_id, encode(&a.address), g.conv],
    )?;
    Ok(())
}

fn enqueue(
    t: &Connection, to: &MailboxAddress, kind: &str, body: Vec<u8>, event: Option<&Id16>, quiet: bool, now: i64,
) -> Result<()> {
    let sealed = env::seal(&to.ek_pub, &to.mailbox_id, kind, body)?;
    t.execute(
        "INSERT INTO outbox (event_id, relay_url, mailbox_id, send_token, blob_id, envelope, quiet, next_retry_at, expires_at)
         VALUES (?,?,?,?,?,?,?,?,?)",
        params![event, to.relay_url, to.mailbox_id, to.send_token, Id16::random(), sealed, quiet, now, now + MESSAGE_TTL],
    )?;
    Ok(())
}

/// Devuelve la conversación si con esto el mensaje queda enviado.
fn sent(t: &Connection, id: i64) -> Result<Option<Id32>> {
    let event: Option<Id16> =
        t.query_row("DELETE FROM outbox WHERE outbox_id = ? RETURNING event_id", [id], |r| r.get(0))?;
    let Some(e) = event else { return Ok(None) };
    let sql = "UPDATE messages SET status = 'sent' WHERE event_id = ?1 AND status = 'pending'
               AND NOT EXISTS (SELECT 1 FROM outbox WHERE event_id = ?1) RETURNING conv_id";
    Ok(t.query_row(sql, [e], |r| r.get(0)).optional()?)
}

fn queue_receipt(t: &Connection, conv: &Id32, id: &Id16, state: u8) -> Result<()> {
    t.execute(
        "INSERT INTO pending_receipts (conv_id, event_id, state) VALUES (?,?,?)
         ON CONFLICT DO UPDATE SET state = max(state, excluded.state)",
        params![conv, id, state],
    )?;
    Ok(())
}

fn prepare_rotation(t: &Connection, g: &Group) -> Result<()> {
    let busy: bool =
        t.query_row("SELECT EXISTS (SELECT 1 FROM pending_commits WHERE group_id = ?)", [g.id], |r| r.get(0))?;
    if busy {
        return Ok(());
    }
    let me = me(t)?;
    let p = Provider::new(t);
    let d = Device::load(&p, &me.dk_pub, me.cert)?;
    let c = mls::prepare_commit(&p, &d, &mut mls::load(&p, &g.id)?, &g.log_id, mls::Plan::default())?;
    save_commit(t, g, &c, None, false)
}

fn save_commit(t: &Connection, g: &Group, c: &mls::Prepared, change: Option<Vec<u8>>, members: bool) -> Result<()> {
    let body = relay::log_body(&g.log_url, &g.log_id, c.epoch, &c.data, &c.write_key, &c.next_write_pk)?;
    t.execute(
        "INSERT INTO pending_commits (group_id, epoch, data, log_body, change, welcome, members) VALUES (?,?,?,?,?,?,?)",
        params![g.id, c.epoch as i64, c.data, body, change, c.welcome, members],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Un miembro no puede firmar eventos en nombre de otro.
    #[test]
    fn author_must_match_sender() {
        let dir = tempfile::tempdir().unwrap();
        let p = Profile { display_name: "a".into(), device_name: "d".into(), relay_url: "https://r.example".into(), access_code: None };
        let (e, _) = Engine::create(&dir.path().join("db"), &[1; 32], p, None, Options::new().unwrap()).unwrap();
        let from = DeviceCert {
            v: 1, user_id: Id32([1; 32]), ik_pub: Id32([0; 32]), device_id: Id16([1; 16]), dk_pub: Id32([0; 32]), created_at: 0,
        };
        let g = Group { id: Id32([3; 32]), conv: Id32([2; 32]), log_url: String::new(), log_id: Id32([0; 32]), read_token: Id32([0; 32]) };
        let ev = |u: u8, d: u8, c: u8| Event {
            v: 1, event_id: Id16::random(), conv_id: Id32([c; 32]), author_user: Id32([u; 32]), author_device: Id16([d; 16]),
            device_seq: 1, hlc: 1, kind: events::TEXT.into(), body: events::body(&events::Text { text: "x".into() }),
        };
        let run = |x| e.tx(|t| e.on_event(t, &g, &from, x));
        for forged in [ev(9, 1, 2), ev(1, 9, 2), ev(1, 1, 9)] {
            assert!(matches!(run(forged), Err(CoreError::Invalid("autor"))));
        }
        // Con el autor correcto se supera la comprobación (y falta el contacto).
        assert!(matches!(run(ev(1, 1, 2)), Err(CoreError::Db(_))));
    }
}
