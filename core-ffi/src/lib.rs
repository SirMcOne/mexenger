//! API de `core-rs` para Kotlin. Los identificadores viajan en hexadecimal.
//!
//! Las funciones síncronas acceden a disco: no llamarlas en el hilo de UI.

use std::path::Path;
use std::sync::Arc;

use core_rs::{CoreError, Engine, Id16, Id32, Options};
use tokio::sync::{broadcast, Mutex};
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MxException {
    #[error("La clave no abre la base de datos")]
    WrongKey,
    #[error("La base de datos ya está abierta")]
    Locked,
    #[error("No existe")]
    NotFound,
    #[error("Sin conexión con el relay")]
    Network,
    #[error("Dato no válido: {what}")]
    Invalid { what: String },
    #[error("Copia de seguridad: {what}")]
    Storage { what: String },
    /// Allí ya hay una copia de esta identidad: hace falta la frase.
    #[error("Hace falta la frase de recuperación")]
    PhraseNeeded,
    #[error("El relay respondió {status}")]
    Relay { status: u16 },
    #[error("Error interno: {what}")]
    Internal { what: String },
}
type Result<T> = std::result::Result<T, MxException>;

impl From<CoreError> for MxException {
    fn from(e: CoreError) -> Self {
        match e {
            CoreError::WrongKey => Self::WrongKey,
            CoreError::Locked => Self::Locked,
            CoreError::NotFound => Self::NotFound,
            CoreError::Network => Self::Network,
            CoreError::Invalid(w) => Self::Invalid { what: w.into() },
            CoreError::Storage(w) => Self::Storage { what: w.into() },
            CoreError::PhraseNeeded => Self::PhraseNeeded,
            CoreError::Relay(status) => Self::Relay { status },
            e => Self::Internal { what: e.to_string() },
        }
    }
}

#[derive(uniffi::Enum)]
pub enum ContactState {
    Requested,
    Accepted,
    Blocked,
}
#[derive(uniffi::Enum)]
pub enum Status {
    Pending,
    Sent,
    Delivered,
    Read,
    Expired,
    Received,
}
#[derive(uniffi::Record)]
pub struct Conversation {
    pub conv_id: String,
    /// Identificador del contacto. Nulo en un grupo.
    pub peer: Option<String>,
    /// Nombre del contacto o título del grupo.
    pub peer_name: String,
    pub contact: ContactState,
    pub verified: bool,
    pub usable: bool,
    /// Recuperada: espera a que alguien se conecte.
    pub rejoining: bool,
    /// Grupo del que salimos o nos quitaron.
    pub left: bool,
    pub last_text: Option<String>,
    /// Nombre del archivo, si es lo último.
    pub last_file: Option<String>,
    pub unread: u32,
}
#[derive(uniffi::Record)]
pub struct Message {
    pub event_id: String,
    pub own: bool,
    /// Autor de un mensaje recibido.
    pub author: Option<Person>,
    /// Nulo si es un archivo o si se eliminó.
    pub text: Option<String>,
    pub file: Option<FileInfo>,
    pub edited: bool,
    pub status: Status,
    pub at: i64,
    pub cursor: String,
    /// Aviso del sistema en lugar de un mensaje.
    pub notice: Option<Notice>,
}
#[derive(uniffi::Enum)]
pub enum FileState {
    Uploading,
    /// Sin descargar.
    Remote,
    Downloading,
    /// Se pidió de nuevo a su autor.
    Requested,
    /// No se encontró. Se puede volver a intentar.
    Missing,
    Ready,
}
/// `name` y `mime` los eligió el autor: no tienen por qué ser ciertos.
#[derive(uniffi::Record)]
pub struct FileInfo {
    pub name: String,
    pub mime: String,
    pub size: u64,
    /// JPEG.
    pub thumbnail: Option<Vec<u8>>,
    pub state: FileState,
    /// De 0 a 100.
    pub progress: u8,
    /// Falló varias veces; se sigue intentando.
    pub stalled: bool,
}
impl From<core_rs::FileView> for FileInfo {
    fn from(f: core_rs::FileView) -> Self {
        Self {
            name: f.name,
            mime: f.mime,
            size: f.size,
            thumbnail: f.thumbnail,
            state: match f.state {
                core_rs::FileState::Uploading => FileState::Uploading,
                core_rs::FileState::Remote => FileState::Remote,
                core_rs::FileState::Downloading => FileState::Downloading,
                core_rs::FileState::Requested => FileState::Requested,
                core_rs::FileState::Missing => FileState::Missing,
                core_rs::FileState::Ready => FileState::Ready,
            },
            progress: f.progress,
            stalled: f.stalled,
        }
    }
}
/// Contenido que se va a enviar.
#[uniffi::export(with_foreign)]
pub trait FileSource: Send + Sync {
    /// Hasta `max` bytes; vacío al final y nulo si falla la lectura.
    fn read(&self, max: u32) -> Option<Vec<u8>>;
}
struct Source(Arc<dyn FileSource>, Vec<u8>, usize);
impl std::io::Read for Source {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        if self.2 == self.1.len() {
            self.1 = self.0.read(256 << 10).ok_or_else(|| std::io::Error::other("lectura"))?;
            self.2 = 0;
        }
        let n = b.len().min(self.1.len() - self.2);
        b[..n].copy_from_slice(&self.1[self.2..self.2 + n]);
        self.2 += n;
        Ok(n)
    }
}
/// Contenido descifrado de un archivo, por partes.
#[derive(uniffi::Object)]
pub struct FileReader(std::sync::Mutex<core_rs::FileReader>);
#[uniffi::export]
impl FileReader {
    /// Hasta `max` bytes desde `offset`. Vacío al final; puede dar menos.
    pub fn read_at(&self, offset: u64, max: u32) -> Result<Vec<u8>> {
        Ok(self.0.lock().unwrap_or_else(|p| p.into_inner()).read_at(offset, max as usize)?)
    }
}
/// `name` lo eligió otra persona.
#[derive(uniffi::Record)]
pub struct Person {
    pub user_id: String,
    pub name: String,
}
impl From<core_rs::Person> for Person {
    fn from(p: core_rs::Person) -> Self {
        Self { user_id: p.user_id.to_string(), name: p.name }
    }
}
/// Algo que hizo `actor`, quizá a `subject`. Nulos si no se conocen.
#[derive(uniffi::Record)]
pub struct Notice {
    pub kind: NoticeKind,
    pub actor: Option<Person>,
    pub subject: Option<Person>,
    /// Título nuevo del grupo.
    pub title: Option<String>,
}
#[derive(uniffi::Enum)]
pub enum NoticeKind {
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
impl From<core_rs::Notice> for Notice {
    fn from(n: core_rs::Notice) -> Self {
        use core_rs::NoticeKind as K;
        Self {
            kind: match n.kind {
                K::DeviceAdded => NoticeKind::DeviceAdded,
                K::DeviceRemoved => NoticeKind::DeviceRemoved,
                K::GroupCreated => NoticeKind::GroupCreated,
                K::MemberAdded => NoticeKind::MemberAdded,
                K::MemberRemoved => NoticeKind::MemberRemoved,
                K::MemberLeft => NoticeKind::MemberLeft,
                K::AdminAdded => NoticeKind::AdminAdded,
                K::AdminRemoved => NoticeKind::AdminRemoved,
                K::GroupRenamed => NoticeKind::GroupRenamed,
                K::GroupRestarted => NoticeKind::GroupRestarted,
            },
            actor: n.actor.map(Into::into),
            subject: n.subject.map(Into::into),
            title: n.title,
        }
    }
}
#[derive(uniffi::Record)]
pub struct Member {
    pub user_id: String,
    pub name: String,
    pub me: bool,
    pub admin: bool,
    /// Lo aceptamos como contacto. Si no, el nombre lo eligió otro miembro.
    pub contact: bool,
    pub verified: bool,
    /// Alta aún sin publicar.
    pub pending: bool,
}
#[derive(uniffi::Record)]
pub struct GroupInfo {
    pub title: String,
    /// Podemos cambiar miembros y título.
    pub admin: bool,
    pub members: Vec<Member>,
    /// Dejó de funcionar: un administrador puede reiniciarlo.
    pub broken: bool,
}
#[derive(uniffi::Record)]
pub struct Receipt {
    pub person: Person,
    /// Nulo si aún no le llegó.
    pub delivered_at: Option<i64>,
    pub read: bool,
}
#[derive(uniffi::Enum)]
pub enum DeviceStatus {
    /// Espera a que otro dispositivo lo apruebe.
    Linking,
    Ready,
    /// Otro dispositivo lo quitó.
    Revoked,
}
#[derive(uniffi::Record)]
pub struct Device {
    pub device_id: String,
    pub name: String,
    pub this_device: bool,
    /// Falso si aún no completó el alta.
    pub synced: bool,
}
#[derive(uniffi::Record)]
pub struct Incoming {
    pub conv_id: String,
    pub event_id: String,
}
#[derive(uniffi::Record)]
pub struct SyncSummary {
    pub incoming: Vec<Incoming>,
    pub incomplete: bool,
}
#[derive(uniffi::Enum)]
pub enum Change {
    Conversations,
    Messages { conv_id: String },
    /// Dispositivos propios o estado de este.
    Devices,
    /// Estado de la copia de seguridad.
    Archive,
    /// Se perdieron avisos: hay que releerlo todo.
    All,
}
#[derive(uniffi::Enum)]
pub enum PushTarget {
    None,
    Gateway { url: String, token: String },
    UnifiedPush { url: String },
}
/// Lugar de la copia de seguridad, con sus credenciales.
#[derive(uniffi::Enum)]
pub enum Storage {
    S3 { endpoint: String, region: String, bucket: String, prefix: String, access_key: String, secret_key: String },
    WebDav { url: String, user: String, password: String },
}
#[derive(uniffi::Record)]
pub struct ArchiveStatus {
    /// Nulo si no hay copia de seguridad.
    pub location: Option<String>,
    pub last_upload_at: Option<i64>,
    pub pending: u32,
    pub pending_files: u32,
    /// Aún no terminó de leer lo que había guardado.
    pub restoring: bool,
    /// Partes que faltan o no se pueden leer.
    pub missing: u32,
    pub error: Option<String>,
}
/// Recibe el resultado de cada sincronización de `Core.run`.
#[uniffi::export(with_foreign)]
pub trait SyncListener: Send + Sync {
    fn on_sync(&self, summary: SyncSummary);
}

impl From<core_rs::SyncSummary> for SyncSummary {
    fn from(s: core_rs::SyncSummary) -> Self {
        let incoming = s.incoming.into_iter();
        Self {
            incoming: incoming
                .map(|m| Incoming { conv_id: m.conv_id.to_string(), event_id: m.event_id.to_string() })
                .collect(),
            incomplete: s.incomplete,
        }
    }
}

fn id32(s: &str) -> Result<Id32> {
    Ok(Id32::from_hex(s)?)
}
fn ids(v: Vec<String>) -> Result<Vec<Id32>> {
    v.iter().map(|s| id32(s)).collect()
}
fn id16(s: &str) -> Result<Id16> {
    Ok(Id16::from_hex(s)?)
}
fn key32(key: Vec<u8>) -> Result<Zeroizing<[u8; 32]>> {
    let key = Zeroizing::new(key);
    let k = key[..].try_into().map_err(|_| MxException::Invalid { what: "clave".into() })?;
    Ok(Zeroizing::new(k))
}
fn options(allow_insecure: bool) -> Result<Options> {
    let mut o = Options::new()?;
    o.allow_insecure = allow_insecure;
    Ok(o)
}

/// Frase de recuperación nueva. No se guarda en ningún sitio.
#[uniffi::export]
pub fn generate_phrase() -> String {
    core_rs::generate_phrase().to_string()
}

/// Crea la identidad de `phrase` en este dispositivo.
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn create_core(
    path: String, key: Vec<u8>, name: String, device_name: String, relay_url: String, access_code: Option<String>,
    phrase: String, allow_insecure: bool,
) -> Result<Arc<Core>> {
    let phrase = Zeroizing::new(phrase);
    let profile = core_rs::Profile { display_name: name, device_name, relay_url, access_code };
    let key = key32(key)?;
    let (e, _) = Engine::create(Path::new(&path), &key, profile, Some(phrase.as_str()), options(allow_insecure)?)?;
    Ok(Arc::new(Core(e)))
}

/// Prepara este dispositivo para unirse a una identidad que ya existe en otro.
#[uniffi::export]
pub fn link_core(
    path: String, key: Vec<u8>, device_name: String, relay_url: String, access_code: Option<String>, allow_insecure: bool,
) -> Result<Arc<Core>> {
    let key = key32(key)?;
    Ok(Arc::new(Core(Engine::link(Path::new(&path), &key, &device_name, &relay_url, access_code, options(allow_insecure)?)?)))
}

/// `NotFound` si aún no se creó una identidad.
#[uniffi::export]
pub fn open_core(path: String, key: Vec<u8>, allow_insecure: bool) -> Result<Arc<Core>> {
    let key = key32(key)?;
    Ok(Arc::new(Core(Engine::open(Path::new(&path), &key, options(allow_insecure)?)?)))
}

#[derive(uniffi::Object)]
pub struct Core(Arc<Engine>);

#[uniffi::export]
impl Core {
    pub fn user_id(&self) -> Result<String> {
        Ok(self.0.user_id()?.to_string())
    }
    pub fn status(&self) -> Result<DeviceStatus> {
        Ok(match self.0.status()? {
            core_rs::DeviceStatus::Linking => DeviceStatus::Linking,
            core_rs::DeviceStatus::Ready => DeviceStatus::Ready,
            core_rs::DeviceStatus::Revoked => DeviceStatus::Revoked,
        })
    }
    /// Nombre del dispositivo que pide acceso. No lo aprueba.
    pub fn inspect_link(&self, uri: String) -> Result<String> {
        Ok(self.0.inspect_link(&uri)?.name)
    }
    /// Da a ese dispositivo acceso a la cuenta. Pedir antes confirmación.
    pub fn approve_device(&self, uri: String) -> Result<()> {
        Ok(self.0.approve_device(&uri)?)
    }
    /// Solo el dispositivo principal puede añadir y quitar otros.
    pub fn is_admin(&self) -> Result<bool> {
        Ok(self.0.is_admin()?)
    }
    pub fn devices(&self) -> Result<Vec<Device>> {
        let v = self.0.devices()?.into_iter();
        Ok(v.map(|d| Device { device_id: d.device_id.to_string(), name: d.name, this_device: d.this, synced: d.synced }).collect())
    }
    pub fn revoke_device(&self, device_id: String) -> Result<()> {
        Ok(self.0.revoke_device(id16(&device_id)?)?)
    }
    pub fn accept_invite(&self, uri: String) -> Result<String> {
        Ok(self.0.accept_invite(&uri)?.to_string())
    }
    pub fn accept_contact(&self, conv_id: String) -> Result<()> {
        Ok(self.0.accept_contact(id32(&conv_id)?)?)
    }
    pub fn block_contact(&self, conv_id: String) -> Result<()> {
        Ok(self.0.block_contact(id32(&conv_id)?)?)
    }
    pub fn safety_code(&self, conv_id: String) -> Result<String> {
        Ok(self.0.safety_code(id32(&conv_id)?)?)
    }
    pub fn mark_verified(&self, conv_id: String, verified: bool) -> Result<()> {
        Ok(self.0.mark_verified(id32(&conv_id)?, verified)?)
    }
    pub fn conversations(&self) -> Result<Vec<Conversation>> {
        let v = self.0.conversations()?.into_iter();
        Ok(v.map(|c| Conversation {
            conv_id: c.conv_id.to_string(),
            peer: c.peer.map(|p| p.to_string()),
            left: c.left,
            peer_name: c.peer_name,
            contact: match c.contact {
                core_rs::ContactState::Requested => ContactState::Requested,
                core_rs::ContactState::Accepted => ContactState::Accepted,
                core_rs::ContactState::Blocked => ContactState::Blocked,
            },
            verified: c.verified,
            usable: c.usable,
            rejoining: c.rejoining,
            last_text: c.last_text,
            last_file: c.last_file,
            unread: c.unread,
        })
        .collect())
    }
    /// Del más reciente al más antiguo.
    pub fn messages(&self, conv_id: String, before: Option<String>, limit: u32) -> Result<Vec<Message>> {
        let v = self.0.messages(id32(&conv_id)?, before.as_deref(), limit)?.into_iter();
        Ok(v.map(|m| Message {
            event_id: m.event_id.to_string(),
            own: m.own,
            author: m.author.map(Into::into),
            text: m.text,
            file: m.file.map(Into::into),
            edited: m.edited,
            status: match m.status {
                core_rs::Status::Pending => Status::Pending,
                core_rs::Status::Sent => Status::Sent,
                core_rs::Status::Delivered => Status::Delivered,
                core_rs::Status::Read => Status::Read,
                core_rs::Status::Expired => Status::Expired,
                core_rs::Status::Received => Status::Received,
            },
            at: m.at,
            cursor: m.cursor,
            notice: m.notice.map(Into::into),
        })
        .collect())
    }
    /// Crea un grupo con contactos aceptados. No necesita conexión.
    pub fn create_group(&self, title: String, users: Vec<String>) -> Result<String> {
        Ok(self.0.create_group(&title, &ids(users)?)?.to_string())
    }
    pub fn group_info(&self, conv_id: String) -> Result<GroupInfo> {
        let g = self.0.group_info(id32(&conv_id)?)?;
        let members = g.members.into_iter().map(|m| Member {
            user_id: m.user_id.to_string(),
            name: m.name,
            me: m.me,
            admin: m.admin,
            contact: m.contact,
            verified: m.verified,
            pending: m.pending,
        });
        Ok(GroupInfo { title: g.title, admin: g.admin, members: members.collect(), broken: g.broken })
    }
    pub fn add_members(&self, conv_id: String, users: Vec<String>) -> Result<()> {
        Ok(self.0.add_members(id32(&conv_id)?, &ids(users)?)?)
    }
    /// También cancela un alta pendiente.
    pub fn remove_member(&self, conv_id: String, user: String) -> Result<()> {
        Ok(self.0.remove_member(id32(&conv_id)?, id32(&user)?)?)
    }
    pub fn set_group_admin(&self, conv_id: String, user: String, admin: bool) -> Result<()> {
        Ok(self.0.set_group_admin(id32(&conv_id)?, id32(&user)?, admin)?)
    }
    pub fn rename_group(&self, conv_id: String, title: String) -> Result<()> {
        Ok(self.0.rename_group(id32(&conv_id)?, &title)?)
    }
    /// Sale del grupo, o rechaza haber sido añadido.
    pub fn leave_group(&self, conv_id: String) -> Result<()> {
        Ok(self.0.leave_group(id32(&conv_id)?)?)
    }
    pub fn restart_group(&self, conv_id: String) -> Result<()> {
        Ok(self.0.restart_group(id32(&conv_id)?)?)
    }
    /// A quién le llegó un mensaje propio de grupo.
    pub fn message_receipts(&self, event_id: String) -> Result<Vec<Receipt>> {
        let v = self.0.message_receipts(id16(&event_id)?)?.into_iter();
        Ok(v.map(|r| Receipt { person: r.person.into(), delivered_at: r.delivered_at, read: r.read }).collect())
    }
    pub fn send_text(&self, conv_id: String, text: String) -> Result<String> {
        Ok(self.0.send_text(id32(&conv_id)?, &text)?.to_string())
    }
    /// Lee y cifra `source` entero antes de volver. Quien llama quita antes los
    /// metadatos de la imagen y de la miniatura.
    pub fn send_file(
        &self, conv_id: String, source: Arc<dyn FileSource>, name: String, mime: String, thumbnail: Option<Vec<u8>>,
    ) -> Result<String> {
        let info = core_rs::NewFile { name, mime, thumbnail };
        Ok(self.0.send_file(id32(&conv_id)?, Source(source, vec![], 0), info)?.to_string())
    }
    /// Descarga lo que no se descargó solo, o vuelve a buscarlo.
    pub fn download_file(&self, event_id: String) -> Result<()> {
        Ok(self.0.download_file(id16(&event_id)?)?)
    }
    /// `NotFound` si aún no está completo en este dispositivo.
    pub fn open_file(&self, event_id: String) -> Result<Arc<FileReader>> {
        Ok(Arc::new(FileReader(std::sync::Mutex::new(self.0.open_file(id16(&event_id)?)?.0))))
    }
    /// Datos de un archivo que ya está completo.
    pub fn file_info(&self, event_id: String) -> Result<FileInfo> {
        Ok(self.0.open_file(id16(&event_id)?)?.1.into())
    }
    pub fn edit_message(&self, conv_id: String, event_id: String, text: String) -> Result<()> {
        Ok(self.0.edit_message(id32(&conv_id)?, id16(&event_id)?, &text)?)
    }
    pub fn delete_message(&self, conv_id: String, event_id: String) -> Result<()> {
        Ok(self.0.delete_message(id32(&conv_id)?, id16(&event_id)?)?)
    }
    pub fn resend(&self, event_id: String) -> Result<()> {
        Ok(self.0.resend(id16(&event_id)?)?)
    }
    pub fn mark_read(&self, conv_id: String) -> Result<()> {
        Ok(self.0.mark_read(id32(&conv_id)?)?)
    }
    pub fn set_push(&self, target: PushTarget) -> Result<()> {
        Ok(self.0.set_push(match target {
            PushTarget::None => core_rs::PushTarget::None,
            PushTarget::Gateway { url, token } => core_rs::PushTarget::Gateway { url, token },
            PushTarget::UnifiedPush { url } => core_rs::PushTarget::UnifiedPush { url },
        })?)
    }
    pub fn archive_status(&self) -> Result<ArchiveStatus> {
        let s = self.0.archive_status()?;
        Ok(ArchiveStatus {
            location: s.storage.map(|s| s.1),
            last_upload_at: s.last_upload_at,
            pending: s.pending,
            pending_files: s.pending_files,
            restoring: s.restoring,
            missing: s.missing,
            error: s.error,
        })
    }
    /// Deja de guardar copias en todos los dispositivos. No borra lo subido.
    pub fn disable_archive(&self) -> Result<()> {
        Ok(self.0.disable_archive()?)
    }
    /// Nulo si aún no se sabe; falso si el relay no admite el destino.
    pub fn push_accepted(&self) -> Result<Option<bool>> {
        Ok(self.0.push_accepted()?)
    }
    /// Los cambios anteriores a esta llamada no se entregan.
    pub fn changes(&self) -> Arc<Changes> {
        Arc::new(Changes(Mutex::new(self.0.subscribe())))
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl Core {
    pub async fn create_invite(&self) -> Result<String> {
        Ok(self.0.create_invite().await?)
    }
    /// Código que debe leer el dispositivo principal. Vale una hora.
    pub async fn link_uri(&self) -> Result<String> {
        Ok(self.0.link_uri().await?)
    }
    pub async fn sync_once(&self) -> Result<SyncSummary> {
        Ok(self.0.sync_once().await?.into())
    }
    /// Sube y descarga archivos. Llamar tras `sync_once` en segundo plano;
    /// `run` ya lo hace. Si devuelve verdadero, falta otro `sync_once`.
    pub async fn transfer_files(&self) -> Result<bool> {
        Ok(self.0.transfer_files().await?)
    }
    /// Comprueba el lugar y activa la copia. `PhraseNeeded` si ya hay una de
    /// esta identidad: con la frase, se recupera.
    pub async fn set_archive(&self, storage: Storage, phrase: Option<String>) -> Result<()> {
        let phrase = phrase.map(Zeroizing::new);
        let storage = match storage {
            Storage::S3 { endpoint, region, bucket, prefix, access_key, secret_key } => {
                core_rs::Storage::S3 { endpoint, region, bucket, prefix, access_key, secret_key }
            }
            Storage::WebDav { url, user, password } => core_rs::Storage::WebDav { url, user, password },
        };
        Ok(self.0.set_archive(storage, phrase.as_ref().map(|p| p.as_str())).await?)
    }
    pub async fn archive_now(&self) -> Result<()> {
        Ok(self.0.archive_now().await?)
    }
    /// Llamar tras `sync_once` en segundo plano; `run` ya lo hace.
    pub async fn archive_if_due(&self) -> Result<()> {
        Ok(self.0.archive_if_due().await?)
    }
    /// Conexión en vivo. Solo termina si falla el almacenamiento o si se
    /// cancela la corrutina.
    pub async fn run(&self, listener: Arc<dyn SyncListener>) -> Result<()> {
        Ok(self.0.run(move |s| listener.on_sync(s.into())).await?)
    }
}

#[derive(uniffi::Object)]
pub struct Changes(Mutex<broadcast::Receiver<core_rs::Change>>);

#[uniffi::export(async_runtime = "tokio")]
impl Changes {
    /// Nulo cuando el núcleo se cerró.
    pub async fn next(&self) -> Option<Change> {
        match self.0.lock().await.recv().await {
            Ok(core_rs::Change::Conversations) => Some(Change::Conversations),
            Ok(core_rs::Change::Devices) => Some(Change::Devices),
            Ok(core_rs::Change::Archive) => Some(Change::Archive),
            Ok(core_rs::Change::Messages(c)) => Some(Change::Messages { conv_id: c.to_string() }),
            Err(broadcast::error::RecvError::Lagged(_)) => Some(Change::All),
            Err(broadcast::error::RecvError::Closed) => None,
        }
    }
}
