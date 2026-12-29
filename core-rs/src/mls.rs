//! Grupos MLS y log de commits.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::XChaCha20Poly1305;
use ed25519_dalek::SigningKey;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::RustCrypto;
use openmls_sqlite_storage::{Codec, SqliteStorageProvider};
use openmls_traits::signatures::Signer as _;
use openmls_traits::storage::StorageProvider as _;
use rusqlite::Connection;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use zeroize::Zeroizing;

use std::collections::{BTreeMap, BTreeSet};

use crate::codec::{decode, encode, labelled, random, Id16, Id32, Signed};
use crate::envelope::{pad, unpad};
use crate::error::{mls, CoreError, Result};
use crate::identity::{DeviceCert, DeviceList, PeerAddress};

pub const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
/// Rango privado de RFC 9420 §17.
const META_EXT: u16 = 0xF0A1;
const DAY: u64 = 86_400;

#[derive(Default)]
pub struct MlsCodec;
impl Codec for MlsCodec {
    type Error = serde_json::Error;
    fn to_vec<T: Serialize>(v: &T) -> std::result::Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(v)
    }
    fn from_slice<T: DeserializeOwned>(s: &[u8]) -> std::result::Result<T, Self::Error> {
        serde_json::from_slice(s)
    }
}

/// Proveedor sobre una transacción abierta: el estado MLS se confirma o se
/// descarta junto con los datos de la aplicación.
pub struct Provider<'a> {
    crypto: RustCrypto,
    storage: SqliteStorageProvider<MlsCodec, &'a Connection>,
}
impl<'a> Provider<'a> {
    pub fn new(conn: &'a Connection) -> Self {
        Self { crypto: RustCrypto::default(), storage: SqliteStorageProvider::new(conn) }
    }
}
impl<'a> OpenMlsProvider for Provider<'a> {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = SqliteStorageProvider<MlsCodec, &'a Connection>;
    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }
    fn crypto(&self) -> &RustCrypto {
        &self.crypto
    }
    fn rand(&self) -> &RustCrypto {
        &self.crypto
    }
}

/// Firma con la clave del dispositivo, guardada en el almacén de OpenMLS.
pub struct Device {
    pub keys: SignatureKeyPair,
    pub cert: Vec<u8>,
}
impl Device {
    pub fn generate(p: &Provider) -> Result<(SignatureKeyPair, Id32)> {
        let k = SignatureKeyPair::new(SUITE.signature_algorithm()).map_err(mls)?;
        k.store(p.storage()).map_err(mls)?;
        let public = k.public().try_into().map_err(|_| CoreError::Invalid("clave"))?;
        Ok((k, Id32(public)))
    }
    pub fn load(p: &Provider, dk_pub: &Id32, cert: Vec<u8>) -> Result<Self> {
        let keys = SignatureKeyPair::read(p.storage(), &dk_pub.0, SUITE.signature_algorithm())
            .ok_or(CoreError::Invalid("falta la clave del dispositivo"))?;
        Ok(Self { keys, cert })
    }
    /// Firma una estructura propia, con separación de dominio.
    pub fn sign<T: Serialize>(&self, label: &str, v: &T) -> Result<Signed> {
        let body = encode(v);
        let sig = self.keys.sign(&labelled(label, &body)).map_err(|_| CoreError::Invalid("firma"))?;
        Ok(Signed { body, sig })
    }
    fn credential(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.cert.clone()).into(),
            signature_key: self.keys.to_public_vec().into(),
        }
    }
}

/// Metadatos autenticados por MLS.
#[derive(Clone, Serialize, Deserialize)]
pub struct GroupMeta {
    pub v: u8,
    pub conv_id: Id32,
    #[serde(rename = "type")]
    pub kind: String,
    pub admins: Vec<Id32>,
    pub log: LogRef,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct LogRef {
    pub relay_url: String,
    pub log_id: Id32,
    pub read_token: Id32,
}

fn capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[SUITE]),
        Some(&[ExtensionType::Unknown(META_EXT)]),
        None,
        Some(&[CredentialType::Basic]),
    )
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(5)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(64, 2000))
        .build()
}

/// Margen de dos días para tolerar relojes atrasados.
fn lifetime(now_ms: i64, days: u64) -> Lifetime {
    let now = now_ms as u64 / 1000;
    Lifetime::init(now.saturating_sub(2 * DAY), now + (days + 2) * DAY)
}

/// Devuelve el KeyPackage y la referencia con la que borrar su clave privada.
pub fn key_package(p: &Provider, d: &Device, now_ms: i64, days: u64) -> Result<(Vec<u8>, Vec<u8>)> {
    let b = KeyPackage::builder()
        .key_package_lifetime(lifetime(now_ms, days))
        .leaf_node_capabilities(capabilities())
        .build(SUITE, p, &d.keys, d.credential())
        .map_err(mls)?;
    let kp = b.key_package();
    let r = kp.hash_ref(p.crypto()).map_err(mls)?;
    Ok((kp.tls_serialize_detached().map_err(mls)?, serde_json::to_vec(&r).map_err(mls)?))
}

pub fn delete_key_package(p: &Provider, r: &[u8]) -> Result<()> {
    let r: KeyPackageRef = serde_json::from_slice(r).map_err(mls)?;
    p.storage().delete_key_package(&r).map_err(mls)
}

/// Falso si un Welcome ya lo gastó.
pub fn has_key_package(p: &Provider, r: &[u8]) -> Result<bool> {
    let r: KeyPackageRef = serde_json::from_slice(r).map_err(mls)?;
    Ok(p.storage().key_package::<_, KeyPackageBundle>(&r).map_err(mls)?.is_some())
}

pub fn parse_key_package(p: &Provider, b: &[u8], now_ms: i64) -> Result<(KeyPackage, DeviceCert)> {
    let kp = KeyPackageIn::tls_deserialize_exact(b)
        .map_err(|_| CoreError::Invalid("KeyPackage"))?
        .validate_with_lifetime_policy(
            p.crypto(),
            ProtocolVersion::Mls10,
            LeafNodeLifetimePolicy::VerifyAt(now_ms as u64 / 1000),
        )
        .map_err(|_| CoreError::Invalid("KeyPackage"))?;
    if kp.ciphersuite() != SUITE {
        return Err(CoreError::Invalid("suite"));
    }
    let leaf = kp.leaf_node();
    let cert = check_leaf(leaf.credential(), leaf.signature_key().as_slice())?;
    Ok((kp, cert))
}

/// La credencial debe ser un certificado válido para la clave de la hoja.
pub fn check_leaf(cred: &Credential, sig_key: &[u8]) -> Result<DeviceCert> {
    let basic = BasicCredential::try_from(cred.clone()).map_err(|_| CoreError::Invalid("credencial"))?;
    let cert = DeviceCert::verify(&decode::<Signed>(basic.identity())?)?;
    if cert.dk_pub.0 != sig_key {
        return Err(CoreError::Invalid("credencial"));
    }
    Ok(cert)
}

pub struct Created {
    pub group: MlsGroup,
    pub welcome: Vec<u8>,
}

/// Crea el grupo y añade a `peers`. El primer commit no pasa por el log porque
/// nadie más puede competir con él; el log empieza en el epoch resultante.
pub fn create_group(p: &Provider, d: &Device, meta: &GroupMeta, peers: Vec<KeyPackage>, now_ms: i64) -> Result<Created> {
    let ext = Extensions::single(Extension::Unknown(META_EXT, UnknownExtension(encode(meta)))).map_err(mls)?;
    let cfg = MlsGroupCreateConfig::builder()
        .ciphersuite(SUITE)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(5)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(64, 2000))
        .capabilities(capabilities())
        .lifetime(lifetime(now_ms, 60))
        .with_group_context_extensions(ext)
        .build();
    let id = GroupId::from_slice(&random::<32>());
    let mut group = MlsGroup::new_with_group_id(p, &d.keys, &cfg, id, d.credential()).map_err(mls)?;
    let bundle = group
        .commit_builder()
        .propose_adds(peers)
        .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::VerifyAt(now_ms as u64 / 1000))
        .load_psks(p.storage())
        .map_err(mls)?
        .build(p.rand(), p.crypto(), &d.keys, |_| true)
        .map_err(mls)?
        .stage_commit(p)
        .map_err(mls)?;
    let welcome = bundle.to_welcome_msg().ok_or(CoreError::Invalid("welcome"))?.to_bytes().map_err(mls)?;
    group.merge_pending_commit(p).map_err(mls)?;
    Ok(Created { group, welcome })
}

/// Devuelve también quién nos añadió, autenticado por MLS.
pub fn join(p: &Provider, welcome: &[u8]) -> Result<(MlsGroup, DeviceCert)> {
    let bad = || CoreError::Invalid("welcome");
    let msg = MlsMessageIn::tls_deserialize_exact(welcome).map_err(|_| bad())?;
    let MlsMessageBodyIn::Welcome(w) = msg.extract() else { return Err(bad()) };
    // Un grupo puede ser más antiguo que la vigencia inicial de sus hojas.
    let fail = |e: WelcomeError<_>| match e {
        WelcomeError::StorageError(_) => mls(e), // Fallo nuestro: no descartar el sobre.
        _ => bad(),
    };
    let staged = StagedWelcome::build_from_welcome(p, &join_config(), w)
        .map_err(fail)?
        .skip_lifetime_validation()
        .build()
        .map_err(fail)?;
    let sender = staged.welcome_sender().map_err(|_| bad())?;
    let sender = check_leaf(sender.credential(), sender.signature_key().as_slice())?;
    Ok((staged.into_group(p).map_err(mls)?, sender))
}

pub fn load(p: &Provider, id: &Id32) -> Result<MlsGroup> {
    MlsGroup::load(p.storage(), &GroupId::from_slice(&id.0)).map_err(mls)?.ok_or(CoreError::NotFound)
}

pub fn group_id(g: &MlsGroup) -> Result<Id32> {
    Ok(Id32(g.group_id().as_slice().try_into().map_err(|_| CoreError::Invalid("grupo"))?))
}

pub fn meta(g: &MlsGroup) -> Result<GroupMeta> {
    let e = g.extensions().unknown(META_EXT).ok_or(CoreError::Invalid("metadatos del grupo"))?;
    let m: GroupMeta = decode(&e.0)?;
    if m.v != 1 {
        return Err(CoreError::Invalid("metadatos del grupo"));
    }
    Ok(m)
}

pub fn members(g: &MlsGroup) -> Result<Vec<DeviceCert>> {
    g.members().map(|m| check_leaf(&m.credential, &m.signature_key)).collect()
}

pub fn encrypt(p: &Provider, d: &Device, g: &mut MlsGroup, body: &[u8]) -> Result<Vec<u8>> {
    g.create_message(p, &d.keys, body).map_err(mls)?.to_bytes().map_err(mls)
}

/// Distingue un mensaje inválido, que se descarta, de un fallo de nuestro
/// almacenamiento, que debe conservarlo.
fn content_or_local<E: std::fmt::Display>(e: ProcessMessageError<E>, what: &'static str) -> CoreError {
    match e {
        ProcessMessageError::StorageError(_) => mls(e),
        _ => CoreError::Invalid(what),
    }
}

/// Grupo al que dice pertenecer un mensaje. Sin autenticar.
pub fn message_group(b: &[u8]) -> Result<Id32> {
    let bad = || CoreError::Invalid("mensaje MLS");
    let m = MlsMessageIn::tls_deserialize_exact(b).map_err(|_| bad())?;
    let m = m.try_into_protocol_message().map_err(|_| bad())?;
    Ok(Id32(m.group_id().as_slice().try_into().map_err(|_| bad())?))
}

pub enum Decrypted {
    Message { from: DeviceCert, body: Vec<u8> },
    /// Pertenece a un epoch que aún no conocemos.
    Future(u64),
}

pub fn decrypt(p: &Provider, g: &mut MlsGroup, b: &[u8]) -> Result<Decrypted> {
    let bad = |_| CoreError::Invalid("mensaje MLS");
    let msg = MlsMessageIn::tls_deserialize_exact(b)
        .map_err(bad)?
        .try_into_protocol_message()
        .map_err(|_| CoreError::Invalid("mensaje MLS"))?;
    if msg.group_id() != g.group_id() || msg.content_type() != ContentType::Application {
        return Err(CoreError::Invalid("mensaje MLS")); // Los commits solo llegan por el log.
    }
    if msg.epoch() > g.epoch() {
        return Ok(Decrypted::Future(msg.epoch().as_u64()));
    }
    let m = g.process_message(p, msg).map_err(|e| content_or_local(e, "mensaje MLS"))?;
    // El mensaje puede ser de un epoch anterior: la credencial que da MLS es
    // la de ese epoch, y su certificado contiene la clave de la hoja.
    let basic = BasicCredential::try_from(m.credential().clone()).map_err(|_| CoreError::Invalid("credencial"))?;
    let from = DeviceCert::verify(&decode::<Signed>(basic.identity())?)?;
    match m.into_content() {
        ProcessedMessageContent::ApplicationMessage(a) => Ok(Decrypted::Message { from, body: a.into_bytes() }),
        _ => Err(CoreError::Invalid("mensaje MLS")),
    }
}

// ---- Log de commits ----

const LOG_ENC: &str = "mx/log-enc/v1";
const LOG_WRITE: &str = "mx/log-write/v1";
const LOG_OVERHEAD: usize = 1 + 24 + 16;

type Secret = Zeroizing<[u8; 32]>;

fn secret(v: impl AsRef<[u8]>) -> Result<Secret> {
    Ok(Zeroizing::new(v.as_ref().try_into().map_err(|_| CoreError::Invalid("exportador"))?))
}
fn exported(p: &Provider, g: &MlsGroup, label: &str) -> Result<Secret> {
    secret(g.export_secret(p.crypto(), label, &[], 32).map_err(mls)?)
}

/// Clave que autoriza la siguiente entrada del log en el epoch actual.
pub fn write_key(p: &Provider, g: &MlsGroup) -> Result<SigningKey> {
    Ok(SigningKey::from_bytes(&*exported(p, g, LOG_WRITE)?))
}

pub struct Prepared {
    pub epoch: u64,
    pub data: Vec<u8>,
    pub write_key: SigningKey,
    pub next_write_pk: Id32,
    pub welcome: Option<Vec<u8>>,
}

/// Datos autenticados de un commit que cambia los dispositivos de su autor.
#[derive(Clone, Serialize, Deserialize)]
pub struct DeviceChange {
    pub v: u8,
    pub list: Signed,
    pub added: Vec<PeerAddress>,
}

fn log_aad(log_id: &Id32, epoch: u64) -> Vec<u8> {
    encode(&(log_id, epoch))
}

/// Prepara un commit que renueva las claves propias y, con `change`, añade y
/// quita dispositivos propios. Queda pendiente: aplicarlo exige que el relay
/// lo acepte.
pub fn prepare_commit(
    p: &Provider, d: &Device, g: &mut MlsGroup, log_id: &Id32, change: Option<&DeviceChange>, adds: Vec<KeyPackage>,
    remove: &[Id16],
) -> Result<Prepared> {
    let epoch = g.epoch().as_u64();
    let key = exported(p, g, LOG_ENC)?;
    let write_key = write_key(p, g)?;
    let mut gone = Vec::new();
    for m in g.members() {
        if remove.contains(&check_leaf(&m.credential, &m.signature_key)?.device_id) {
            gone.push(m.index);
        }
    }
    let bundle = g
        .commit_builder()
        .with_aad(change.map(encode).unwrap_or_default())
        .force_self_update(true)
        .propose_adds(adds)
        .propose_removals(gone)
        .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::Skip) // Ya se comprobó al elegirlos.
        .load_psks(p.storage())
        .map_err(mls)?
        .build(p.rand(), p.crypto(), &d.keys, |_| true)
        .map_err(mls)?
        .stage_commit(p)
        .map_err(mls)?;
    let welcome = bundle.to_welcome_msg().map(|w| w.to_bytes()).transpose().map_err(mls)?;
    let plain = pad(bundle.into_commit().to_bytes().map_err(mls)?, LOG_OVERHEAD)?;
    let next = g.pending_commit().ok_or(CoreError::Invalid("commit"))?;
    let next = secret(next.export_secret(p.crypto(), LOG_WRITE, &[], 32).map_err(mls)?)?;
    let nonce: [u8; 24] = random();
    let ct = XChaCha20Poly1305::new(&(*key).into())
        .encrypt(&nonce.into(), Payload { msg: &plain, aad: &log_aad(log_id, epoch) })
        .map_err(|_| CoreError::Invalid("cifrado"))?;
    Ok(Prepared {
        epoch,
        data: [&[1u8][..], &nonce, &ct].concat(),
        write_key,
        next_write_pk: Id32(SigningKey::from_bytes(&next).verifying_key().to_bytes()),
        welcome,
    })
}

pub fn merge_own(p: &Provider, g: &mut MlsGroup) -> Result<()> {
    g.merge_pending_commit(p).map_err(mls)
}
pub fn discard_own(p: &Provider, g: &mut MlsGroup) -> Result<()> {
    g.clear_pending_commit(p.storage()).map_err(mls)
}

/// Cambio de dispositivos de `author` ya aplicado al grupo.
pub struct Applied {
    pub author: Id32,
    pub change: DeviceChange,
    pub removed: Vec<Id16>,
}

/// Aplica una entrada ajena. Todos los miembros deben decidir lo mismo, así
/// que solo depende del estado del grupo, de la entrada y de `lists`, las
/// últimas listas de dispositivos aceptadas en este mismo grupo.
pub fn apply_entry(
    p: &Provider, g: &mut MlsGroup, log_id: &Id32, data: &[u8], next_pk: &[u8], lists: &BTreeMap<Id32, Signed>,
) -> Result<Option<Applied>> {
    let bad = || CoreError::Invalid("entrada del log");
    if data.len() < LOG_OVERHEAD || data[0] != 1 {
        return Err(bad());
    }
    let nonce: [u8; 24] = data[1..25].try_into().map_err(|_| bad())?;
    let key = exported(p, g, LOG_ENC)?;
    let plain = XChaCha20Poly1305::new(&(*key).into())
        .decrypt(&nonce.into(), Payload { msg: &data[25..], aad: &log_aad(log_id, g.epoch().as_u64()) })
        .map_err(|_| bad())?;
    let msg = MlsMessageIn::tls_deserialize_exact(&unpad(plain)?)
        .map_err(|_| bad())?
        .try_into_protocol_message()
        .map_err(|_| bad())?;
    if msg.group_id() != g.group_id() || msg.epoch() != g.epoch() || msg.content_type() != ContentType::Commit {
        return Err(bad());
    }
    // La vigencia de los KeyPackages la comprobó quien los añade. Mirarla aquí
    // haría que el resultado dependiera del reloj de cada miembro.
    let m = g
        .process_message_with_lifetime_policy(p, msg, LeafNodeLifetimePolicy::Skip)
        .map_err(|e| content_or_local(e, "entrada del log"))?;
    let credential = m.credential().clone();
    let aad = m.aad().to_vec();
    let sender = m.sender().clone();
    let ProcessedMessageContent::StagedCommitMessage(c) = m.into_content() else { return Err(bad()) };
    // El autor renueva sus claves sin cambiar de identidad.
    let leaf = c.update_path_leaf_node().filter(|l| *l.credential() == credential).ok_or_else(bad)?;
    let author = check_leaf(leaf.credential(), leaf.signature_key().as_slice())?;
    if c.group_context().extensions() != g.extensions() {
        return Err(bad());
    }

    let mut devices = BTreeSet::new(); // Hojas del autor tras el cambio.
    let mut others = BTreeSet::new();
    let mut leaves = BTreeMap::new();
    for m in g.members() {
        let cert = check_leaf(&m.credential, &m.signature_key)?;
        if cert.user_id == author.user_id {
            devices.insert(cert.device_id);
        } else {
            others.insert(cert.device_id);
        }
        leaves.insert(m.index, cert);
    }
    let (mut added, mut removed) = (Vec::new(), Vec::new());
    for q in c.queued_proposals() {
        if *q.sender() != sender {
            return Err(bad());
        }
        match q.proposal() {
            Proposal::Remove(r) => {
                let cert = leaves.get(&r.removed()).filter(|c| c.user_id == author.user_id).ok_or_else(bad)?;
                devices.remove(&cert.device_id);
                removed.push(cert.device_id);
            }
            Proposal::Add(a) => {
                let l = a.key_package().leaf_node();
                let cert = check_leaf(l.credential(), l.signature_key().as_slice())?;
                if cert.user_id != author.user_id || a.key_package().ciphersuite() != SUITE {
                    return Err(bad());
                }
                added.push(cert.device_id);
            }
            _ => return Err(bad()),
        }
    }
    for d in &added {
        // Un identificador repetido permitiría ocupar la secuencia de otro.
        if others.contains(d) || !devices.insert(*d) {
            return Err(bad());
        }
    }
    let change = if added.is_empty() && removed.is_empty() {
        if !aad.is_empty() {
            return Err(bad());
        }
        None
    } else {
        let ch: DeviceChange = decode(&aad)?;
        let list = DeviceList::verify(&ch.list, &author.ik_pub)?;
        if let Some(old) = lists.get(&author.user_id) {
            let v = DeviceList::verify(old, &author.ik_pub)?.version;
            if list.version < v || list.version == v && old.body != ch.list.body {
                return Err(bad());
            }
        }
        let mut told: Vec<_> = ch.added.iter().map(|a| a.device_id).collect();
        told.sort();
        added.sort();
        if ch.v != 1
            || told != added
            || ch.added.iter().any(|a| a.user_id != author.user_id)
            || devices.iter().any(|d| !list.devices.contains(d))
            || removed.iter().any(|d| list.devices.contains(d))
        {
            return Err(bad());
        }
        Some(Applied { author: author.user_id, change: ch, removed })
    };
    // Quien es eliminado no puede derivar la clave siguiente.
    if !c.self_removed() {
        let next = secret(c.export_secret(p.crypto(), LOG_WRITE, &[], 32).map_err(mls)?)?;
        if SigningKey::from_bytes(&next).verifying_key().as_bytes() != next_pk {
            return Err(bad());
        }
    }
    g.merge_staged_commit(p, *c).map_err(mls)?;
    Ok(change)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::Id16;
    use crate::identity::Seed;

    const NOW: i64 = 1_800_000_000_000;

    struct Peer {
        c: Connection,
        d: Device,
        ik: SigningKey,
        id: Id16,
    }
    fn peer() -> Peer {
        device(Seed::generate().identity_key())
    }
    fn device(ik: SigningKey) -> Peer {
        let mut c = Connection::open_in_memory().unwrap();
        SqliteStorageProvider::<MlsCodec, _>::new(&mut c).run_migrations().unwrap();
        let (keys, pk) = Device::generate(&Provider::new(&c)).unwrap();
        let id = Id16::random();
        let cert = encode(&DeviceCert::issue(&ik, id, pk, NOW));
        Peer { c, d: Device { keys, cert }, ik, id }
    }
    fn pair() -> (Peer, Peer, Id32, Id32) {
        let (a, b) = (peer(), peer());
        let (pa, pb) = (Provider::new(&a.c), Provider::new(&b.c));
        let log = LogRef { relay_url: "https://r".into(), log_id: Id32([5; 32]), read_token: Id32([6; 32]) };
        let meta = GroupMeta { v: 1, conv_id: Id32([1; 32]), kind: "direct".into(), admins: vec![], log };
        let (kp, _) = key_package(&pb, &b.d, NOW, 7).unwrap();
        let (kp, _) = parse_key_package(&pa, &kp, NOW).unwrap();
        let made = create_group(&pa, &a.d, &meta, vec![kp], NOW).unwrap();
        let (g, from) = join(&pb, &made.welcome).unwrap();
        assert_eq!(&from.dk_pub.0[..], a.d.keys.public());
        assert!(join(&pb, &made.welcome).is_err(), "el KeyPackage es de un solo uso");
        let id = group_id(&g).unwrap();
        drop((pa, pb));
        (a, b, id, Id32([5; 32]))
    }

    #[test]
    fn expired_key_package() {
        let a = peer();
        let p = Provider::new(&a.c);
        let (kp, _) = key_package(&p, &a.d, NOW, 7).unwrap();
        assert!(parse_key_package(&p, &kp, NOW + 30 * 86_400_000).is_err());
    }

    #[test]
    fn log_entries_are_validated() {
        let (a, b, id, log) = pair();
        let (pa, pb) = (Provider::new(&a.c), Provider::new(&b.c));
        let c = prepare_commit(&pa, &a.d, &mut load(&pa, &id).unwrap(), &log, None, vec![], &[]).unwrap();
        // El receptor obtiene la misma clave de escritura vigente.
        assert_eq!(write_key(&pb, &load(&pb, &id).unwrap()).unwrap(), c.write_key);

        // Cada intento parte del estado guardado, como tras un rollback.
        let try_apply = |log: &Id32, data: &[u8], next: &[u8]| {
            b.c.execute_batch("SAVEPOINT s").unwrap();
            let r = apply_entry(&pb, &mut load(&pb, &id).unwrap(), log, data, next, &BTreeMap::new()).map(drop);
            b.c.execute_batch("ROLLBACK TO s; RELEASE s").unwrap();
            r
        };
        let next = c.next_write_pk.0;
        let mut bad = c.data.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(try_apply(&log, &bad, &next).is_err());
        assert!(try_apply(&Id32([9; 32]), &c.data, &next).is_err(), "ligada a su log");
        assert!(try_apply(&log, &c.data, &[0; 32]).is_err(), "clave siguiente falsa");
        assert!(try_apply(&log, &c.data[..30], &next).is_err());
        assert!(try_apply(&log, &c.data, &next).is_ok());

        apply_entry(&pb, &mut load(&pb, &id).unwrap(), &log, &c.data, &next, &BTreeMap::new()).unwrap();
        merge_own(&pa, &mut load(&pa, &id).unwrap()).unwrap();
        let ct = encrypt(&pa, &a.d, &mut load(&pa, &id).unwrap(), b"hola").unwrap();
        let Decrypted::Message { body, from } = decrypt(&pb, &mut load(&pb, &id).unwrap(), &ct).unwrap() else { panic!() };
        assert_eq!((&body[..], &from.dk_pub.0[..]), (&b"hola"[..], a.d.keys.public()));
        assert!(decrypt(&pb, &mut load(&pb, &id).unwrap(), &ct).is_err(), "no se descifra dos veces");
    }

    /// Un miembro no puede colar a un tercero en una conversación directa.
    #[test]
    fn membership_changes_are_rejected() {
        let (a, b, id, log) = pair();
        let z = peer();
        let (pa, pb) = (Provider::new(&a.c), Provider::new(&b.c));
        let (kp, _) = key_package(&Provider::new(&z.c), &z.d, NOW, 7).unwrap();
        let (kp, _) = parse_key_package(&pa, &kp, NOW).unwrap();
        let mut g = load(&pa, &id).unwrap();
        let key = exported(&pa, &g, LOG_ENC).unwrap();
        let bundle = g
            .commit_builder()
            .propose_adds([kp])
            .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::VerifyAt(NOW as u64 / 1000))
            .load_psks(pa.storage())
            .unwrap()
            .build(pa.rand(), pa.crypto(), &a.d.keys, |_| true)
            .unwrap()
            .stage_commit(&pa)
            .unwrap();
        let plain = pad(bundle.into_commit().to_bytes().unwrap(), LOG_OVERHEAD).unwrap();
        let next = secret(g.pending_commit().unwrap().export_secret(pa.crypto(), LOG_WRITE, &[], 32).unwrap()).unwrap();
        let next = SigningKey::from_bytes(&next).verifying_key().to_bytes();
        let ct = XChaCha20Poly1305::new(&(*key).into())
            .encrypt(&[0; 24].into(), Payload { msg: &plain, aad: &log_aad(&log, 1) })
            .unwrap();
        let data = [&[1u8][..], &[0; 24], &ct].concat();
        let r = apply_entry(&pb, &mut load(&pb, &id).unwrap(), &log, &data, &next, &BTreeMap::new());
        assert!(matches!(r, Err(CoreError::Invalid("entrada del log"))));
    }

    /// Un miembro solo cambia sus propios dispositivos y según su lista.
    #[test]
    fn device_changes_follow_the_signed_list() {
        let (a, b, id, log) = pair();
        let (pa, pb) = (Provider::new(&a.c), Provider::new(&b.c));
        let a2 = device(a.ik.clone());
        let z = peer();
        let user = |p: &Peer| DeviceCert::verify(&decode(&p.d.cert).unwrap()).unwrap().user_id;
        let list = |k: &SigningKey, v, d: &[Id16]| DeviceList::issue(k, v, d.to_vec(), None);
        let known = BTreeMap::from([(user(&a), list(&a.ik, 5, &[a.id])), (user(&b), list(&b.ik, 5, &[b.id]))]);
        let addr = |p: &Peer| PeerAddress {
            device_id: p.id,
            user_id: user(p),
            address: crate::identity::MailboxAddress {
                relay_url: "https://r".into(), mailbox_id: Id32([1; 32]), send_token: Id32([2; 32]), ek_pub: Id32([3; 32]),
            },
        };
        // Cada intento parte del mismo estado; "b" aplica 200 días después.
        let attempt = |l: &Signed, told: Vec<PeerAddress>, add: &[&Peer], remove: &[Id16]| {
            for c in [&a.c, &b.c] {
                c.execute_batch("SAVEPOINT s").unwrap();
            }
            let kps = add
                .iter()
                .map(|p| {
                    let kp = key_package(&Provider::new(&p.c), &p.d, NOW - 200 * 86_400_000, 7).unwrap().0;
                    parse_key_package(&pa, &kp, NOW - 200 * 86_400_000).unwrap().0
                })
                .collect();
            let ch = DeviceChange { v: 1, list: l.clone(), added: told };
            let c = prepare_commit(&pa, &a.d, &mut load(&pa, &id).unwrap(), &log, Some(&ch), kps, remove).unwrap();
            let r = apply_entry(&pb, &mut load(&pb, &id).unwrap(), &log, &c.data, &c.next_write_pk.0, &known);
            for c in [&a.c, &b.c] {
                c.execute_batch("ROLLBACK TO s; RELEASE s").unwrap();
            }
            r.map(|x| x.unwrap())
        };
        let both = [a.id, a2.id];
        let ok = attempt(&list(&a.ik, 6, &both), vec![addr(&a2)], &[&a2], &[]).unwrap();
        assert_eq!((ok.author, ok.change.added.len(), ok.removed.len()), (user(&a), 1, 0));

        let bad = |what: &str, r: Result<Applied>| assert!(matches!(r, Err(CoreError::Invalid(_))), "{what}");
        bad("lista de otra identidad", attempt(&list(&z.ik, 6, &both), vec![addr(&a2)], &[&a2], &[]));
        bad("dispositivo fuera de la lista", attempt(&list(&a.ik, 6, &[a.id]), vec![addr(&a2)], &[&a2], &[]));
        bad("lista antigua", attempt(&list(&a.ik, 4, &both), vec![addr(&a2)], &[&a2], &[]));
        bad("misma versión y otro contenido", attempt(&list(&a.ik, 5, &both), vec![addr(&a2)], &[&a2], &[]));
        bad("sin dirección", attempt(&list(&a.ik, 6, &both), vec![], &[&a2], &[]));
        bad("dirección de otro", attempt(&list(&a.ik, 6, &both), vec![addr(&z)], &[&a2], &[]));
        bad("un tercero", attempt(&list(&a.ik, 6, &[a.id, z.id]), vec![addr(&z)], &[&z], &[]));
        bad("expulsar al contacto", attempt(&list(&a.ik, 6, &[a.id]), vec![], &[], &[b.id]));

        // Con el segundo dentro, quitarlo exige una lista que lo excluya.
        let kp = key_package(&Provider::new(&a2.c), &a2.d, NOW, 7).unwrap().0;
        let kp = parse_key_package(&pa, &kp, NOW).unwrap().0;
        let ch = DeviceChange { v: 1, list: list(&a.ik, 6, &both), added: vec![addr(&a2)] };
        let c = prepare_commit(&pa, &a.d, &mut load(&pa, &id).unwrap(), &log, Some(&ch), vec![kp], &[]).unwrap();
        apply_entry(&pb, &mut load(&pb, &id).unwrap(), &log, &c.data, &c.next_write_pk.0, &known).unwrap();
        merge_own(&pa, &mut load(&pa, &id).unwrap()).unwrap();
        bad("quitar uno autorizado", attempt(&list(&a.ik, 7, &both), vec![], &[], &[a2.id]));
        assert_eq!(attempt(&list(&a.ik, 7, &[a.id]), vec![], &[], &[a2.id]).unwrap().removed, [a2.id]);
    }
}
