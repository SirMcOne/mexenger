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

use crate::codec::{decode, encode, labelled, random, Id32, Signed};
use crate::envelope::{pad, unpad};
use crate::error::{mls, CoreError, Result};
use crate::identity::DeviceCert;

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

/// Crea el grupo y añade a `peer`. El primer commit no pasa por el log porque
/// nadie más puede competir con él; el log empieza en el epoch resultante.
pub fn create_group(p: &Provider, d: &Device, meta: &GroupMeta, peer: KeyPackage, now_ms: i64) -> Result<Created> {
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
        .propose_adds([peer])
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

pub fn join(p: &Provider, welcome: &[u8]) -> Result<MlsGroup> {
    let bad = || CoreError::Invalid("welcome");
    let msg = MlsMessageIn::tls_deserialize_exact(welcome).map_err(|_| bad())?;
    let MlsMessageBodyIn::Welcome(w) = msg.extract() else { return Err(bad()) };
    // Un grupo puede ser más antiguo que la vigencia inicial de sus hojas.
    let fail = |e: WelcomeError<_>| match e {
        WelcomeError::StorageError(_) => mls(e), // Fallo nuestro: no descartar el sobre.
        _ => bad(),
    };
    StagedWelcome::build_from_welcome(p, &join_config(), w)
        .map_err(fail)?
        .skip_lifetime_validation()
        .build()
        .map_err(fail)?
        .into_group(p)
        .map_err(mls)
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
}

fn log_aad(log_id: &Id32, epoch: u64) -> Vec<u8> {
    encode(&(log_id, epoch))
}

/// Prepara una renovación de claves. Queda pendiente: aplicarla exige que el
/// relay la acepte.
pub fn prepare_update(p: &Provider, d: &Device, g: &mut MlsGroup, log_id: &Id32) -> Result<Prepared> {
    let epoch = g.epoch().as_u64();
    let key = exported(p, g, LOG_ENC)?;
    let write_key = write_key(p, g)?;
    let bundle = g
        .commit_builder()
        .force_self_update(true)
        .load_psks(p.storage())
        .map_err(mls)?
        .build(p.rand(), p.crypto(), &d.keys, |_| true)
        .map_err(mls)?
        .stage_commit(p)
        .map_err(mls)?;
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
    })
}

pub fn merge_own(p: &Provider, g: &mut MlsGroup) -> Result<()> {
    g.merge_pending_commit(p).map_err(mls)
}
pub fn discard_own(p: &Provider, g: &mut MlsGroup) -> Result<()> {
    g.clear_pending_commit(p.storage()).map_err(mls)
}

/// Aplica una entrada ajena. Todos los miembros deben decidir lo mismo, así
/// que solo depende del estado del grupo y de la entrada.
pub fn apply_entry(p: &Provider, g: &mut MlsGroup, log_id: &Id32, data: &[u8], next_pk: &[u8]) -> Result<()> {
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
    let m = g.process_message(p, msg).map_err(|e| content_or_local(e, "entrada del log"))?;
    let author = m.credential().clone();
    let ProcessedMessageContent::StagedCommitMessage(c) = m.into_content() else { return Err(bad()) };
    // Por ahora solo se admite renovar las claves propias, sin cambiar de
    // identidad. Añadir dispositivos o miembros amplía esta regla.
    let same_author = c.update_path_leaf_node().is_some_and(|l| {
        *l.credential() == author && check_leaf(l.credential(), l.signature_key().as_slice()).is_ok()
    });
    if c.queued_proposals().next().is_some() || !same_author || c.group_context().extensions() != g.extensions() {
        return Err(bad());
    }
    let next = secret(c.export_secret(p.crypto(), LOG_WRITE, &[], 32).map_err(mls)?)?;
    if SigningKey::from_bytes(&next).verifying_key().as_bytes() != next_pk {
        return Err(bad());
    }
    g.merge_staged_commit(p, *c).map_err(mls)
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
    }
    fn peer() -> Peer {
        let mut c = Connection::open_in_memory().unwrap();
        SqliteStorageProvider::<MlsCodec, _>::new(&mut c).run_migrations().unwrap();
        let (keys, pk) = Device::generate(&Provider::new(&c)).unwrap();
        let cert = encode(&DeviceCert::issue(&Seed::generate().identity_key(), Id16::random(), pk, NOW));
        Peer { c, d: Device { keys, cert } }
    }
    fn pair() -> (Peer, Peer, Id32, Id32) {
        let (a, b) = (peer(), peer());
        let (pa, pb) = (Provider::new(&a.c), Provider::new(&b.c));
        let log = LogRef { relay_url: "https://r".into(), log_id: Id32([5; 32]), read_token: Id32([6; 32]) };
        let meta = GroupMeta { v: 1, conv_id: Id32([1; 32]), kind: "direct".into(), admins: vec![], log };
        let (kp, _) = key_package(&pb, &b.d, NOW, 7).unwrap();
        let (kp, _) = parse_key_package(&pa, &kp, NOW).unwrap();
        let made = create_group(&pa, &a.d, &meta, kp, NOW).unwrap();
        let g = join(&pb, &made.welcome).unwrap();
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
        let c = prepare_update(&pa, &a.d, &mut load(&pa, &id).unwrap(), &log).unwrap();
        // El receptor obtiene la misma clave de escritura vigente.
        assert_eq!(write_key(&pb, &load(&pb, &id).unwrap()).unwrap(), c.write_key);

        // Cada intento parte del estado guardado, como tras un rollback.
        let try_apply = |log: &Id32, data: &[u8], next: &[u8]| {
            b.c.execute_batch("SAVEPOINT s").unwrap();
            let r = apply_entry(&pb, &mut load(&pb, &id).unwrap(), log, data, next);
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

        apply_entry(&pb, &mut load(&pb, &id).unwrap(), &log, &c.data, &next).unwrap();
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
        let r = apply_entry(&pb, &mut load(&pb, &id).unwrap(), &log, &data, &next);
        assert!(matches!(r, Err(CoreError::Invalid("entrada del log"))));
    }
}
