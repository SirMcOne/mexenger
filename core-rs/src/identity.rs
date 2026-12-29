//! Identidad de usuario, certificados de dispositivo y direcciones.

use bip39::Mnemonic;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::codec::{hash, kdf, random, Id16, Id32, Signed};
use crate::error::{CoreError, Result};

const CERT: &str = "mx/device-cert/v1";
const LIST: &str = "mx/device-list/v1";

pub const MAX_DEVICES: usize = 5;

/// Semilla de 256 bits. Solo existe durante el alta o la recuperación.
pub struct Seed(Zeroizing<[u8; 32]>);

impl Seed {
    pub fn generate() -> Self {
        Self(Zeroizing::new(random()))
    }
    pub fn parse(phrase: &str) -> Result<Self> {
        let bad = || CoreError::Invalid("frase de recuperación");
        let m: Mnemonic = phrase.trim().to_lowercase().parse().map_err(|_| bad())?;
        let e = Zeroizing::new(m.to_entropy());
        Ok(Self(Zeroizing::new(e.as_slice().try_into().map_err(|_| bad())?)))
    }
    pub fn phrase(&self) -> Zeroizing<String> {
        Zeroizing::new(Mnemonic::from_entropy(&*self.0).expect("256 bits es válido").to_string())
    }
    pub fn identity_key(&self) -> SigningKey {
        SigningKey::from_bytes(&Zeroizing::new(kdf("mx/identity/v1", &*self.0)))
    }
    /// Material para derivar el par X25519 de recuperación.
    pub fn recovery_ikm(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(kdf("mx/recovery/v1", &*self.0))
    }
}

pub fn user_id(ik_pub: &Id32) -> Id32 {
    hash("mx/user/v1", &ik_pub.0)
}

pub fn direct_conv_id(a: &Id32, b: &Id32) -> Id32 {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    hash("mx/direct/v1", &[lo.0, hi.0].concat())
}

pub fn self_conv_id(user: &Id32) -> Id32 {
    hash("mx/self/v1", &user.0)
}

/// 12 grupos de 5 dígitos, iguales en ambos lados.
pub fn safety_code(a: &Id32, b: &Id32) -> String {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    let out: [u8; 60] = kdf("mx/safety/v1", &[lo.0, hi.0].concat());
    out.chunks(5)
        .map(|c| c.iter().fold(0u64, |n, b| n << 8 | *b as u64) % 100_000)
        .map(|n| format!("{n:05}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Nombres de personas, dispositivos y grupos.
pub fn check_name(n: &str) -> Result<()> {
    if n.trim().is_empty() || n.len() > 128 || n.chars().any(char::is_control) {
        return Err(CoreError::Invalid("nombre"));
    }
    Ok(())
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DeviceCert {
    pub v: u8,
    pub user_id: Id32,
    pub ik_pub: Id32,
    pub device_id: Id16,
    pub dk_pub: Id32,
    pub created_at: i64,
}

impl DeviceCert {
    pub fn issue(ik: &SigningKey, device_id: Id16, dk_pub: Id32, now: i64) -> Signed {
        let ik_pub = Id32(ik.verifying_key().to_bytes());
        let c = Self { v: 1, user_id: user_id(&ik_pub), ik_pub, device_id, dk_pub, created_at: now };
        Signed::new(ik, CERT, &c)
    }
    pub fn verify(s: &Signed) -> Result<Self> {
        let c: Self = s.peek()?;
        s.check(&c.ik_pub, CERT)?;
        if c.v != 1 || c.user_id != user_id(&c.ik_pub) {
            return Err(CoreError::Invalid("certificado"));
        }
        Ok(c)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DeviceList {
    pub v: u8,
    pub user_id: Id32,
    pub version: u64,
    pub devices: Vec<Id16>,
    pub prev_hash: Option<Id32>,
}

impl DeviceList {
    pub fn issue(ik: &SigningKey, version: u64, devices: Vec<Id16>, prev: Option<Id32>) -> Signed {
        let user_id = user_id(&Id32(ik.verifying_key().to_bytes()));
        Signed::new(ik, LIST, &Self { v: 1, user_id, version, devices, prev_hash: prev })
    }
    pub fn verify(s: &Signed, ik_pub: &Id32) -> Result<Self> {
        s.check(ik_pub, LIST)?;
        let l: Self = s.peek()?;
        if l.v != 1 || l.user_id != user_id(ik_pub) || l.devices.is_empty() || l.devices.len() > MAX_DEVICES {
            return Err(CoreError::Invalid("lista de dispositivos"));
        }
        Ok(l)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct MailboxAddress {
    pub relay_url: String,
    pub mailbox_id: Id32,
    pub send_token: Id32,
    pub ek_pub: Id32,
}

impl MailboxAddress {
    pub fn check(&self, allow_insecure: bool) -> Result<()> {
        if normalize_relay(&self.relay_url, allow_insecure)? != self.relay_url {
            return Err(CoreError::Invalid("dirección de relay"));
        }
        // Una clave degenerada haría fallar todos los envíos posteriores.
        crate::envelope::seal(&self.ek_pub, &self.mailbox_id, crate::envelope::LOG_HINT, vec![]).map(drop)
    }
}

/// Buzón con el que se escribe a un dispositivo en un grupo.
#[derive(Clone, Serialize, Deserialize)]
pub struct PeerAddress {
    pub device_id: Id16,
    pub user_id: Id32,
    pub address: MailboxAddress,
}

/// Acepta solo `https://host[:puerto]`. HTTP se limita al propio equipo y a
/// desarrollo: si no, un contacto podría dirigirnos a servicios locales.
pub fn normalize_relay(s: &str, allow_insecure: bool) -> Result<String> {
    let bad = CoreError::Invalid("dirección de relay");
    let Ok(u) = Url::parse(s) else { return Err(bad) };
    let loopback = match u.host() {
        Some(Host::Ipv4(a)) => a.is_loopback(),
        Some(Host::Ipv6(a)) => a.is_loopback(),
        Some(Host::Domain(d)) => d == "localhost",
        None => return Err(bad),
    };
    let scheme_ok = u.scheme() == "https" || u.scheme() == "http" && loopback && allow_insecure;
    if !scheme_ok
        || !u.username().is_empty()
        || u.password().is_some()
        || !matches!(u.path(), "" | "/")
        || u.query().is_some()
        || u.fragment().is_some()
        || s.len() > 256
    {
        return Err(bad);
    }
    Ok(format!("{}://{}", u.scheme(), relay_host(&u)))
}

fn relay_host(u: &Url) -> String {
    let h = u.host_str().unwrap_or_default();
    u.port().map_or(h.to_string(), |p| format!("{h}:{p}"))
}

/// Nombre incluido en las firmas dirigidas al relay (`-host` en el servidor).
pub fn host_of(relay_url: &str) -> Result<String> {
    Url::parse(relay_url).map(|u| relay_host(&u)).map_err(|_| CoreError::Invalid("dirección de relay"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_roundtrip() {
        let s = Seed::generate();
        let p = s.phrase();
        assert_eq!(p.split(' ').count(), 24);
        assert_eq!(Seed::parse(&p.to_uppercase()).unwrap().identity_key(), s.identity_key());
        assert!(Seed::parse("abandon abandon").is_err());
        // 12 palabras válidas en BIP-39, pero con menos entropía de la exigida.
        assert!(Seed::parse(&format!("{}about", "abandon ".repeat(11))).is_err());
    }

    #[test]
    fn symmetric_ids() {
        let (a, b) = (Id32([1; 32]), Id32([2; 32]));
        assert_eq!(direct_conv_id(&a, &b), direct_conv_id(&b, &a));
        assert_eq!(safety_code(&a, &b), safety_code(&b, &a));
        assert_eq!(safety_code(&a, &b).len(), 12 * 5 + 11);
    }

    #[test]
    fn relay_urls() {
        let n = |s, dev| normalize_relay(s, dev).ok();
        assert_eq!(n("https://R.example.org/", false).as_deref(), Some("https://r.example.org"));
        assert_eq!(n("https://r.example.org:444", false).as_deref(), Some("https://r.example.org:444"));
        assert_eq!(n("http://127.0.0.1:80", false), None);
        assert!(n("http://127.0.0.1:8080", true).is_some());
        for bad in ["http://example.org", "https://a@b.c", "https://b.c/x", "file:///x", "https://b.c?x"] {
            assert_eq!(n(bad, true), None, "{bad}");
        }
    }

    #[test]
    fn forged_certificates() {
        let (a, b) = (Seed::generate().identity_key(), Seed::generate().identity_key());
        let good = DeviceCert::issue(&a, Id16::random(), Id32::random(), 1);
        assert!(DeviceCert::verify(&good).is_ok());
        let other = DeviceCert::issue(&b, Id16::random(), Id32::random(), 1);
        assert!(DeviceCert::verify(&Signed { body: good.body, sig: other.sig }).is_err());
        let list = DeviceList::issue(&a, 1, vec![Id16::random()], None);
        assert!(DeviceList::verify(&list, &Id32(b.verifying_key().to_bytes())).is_err());
    }
}
