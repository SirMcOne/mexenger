//! Clave de la base. La guarda el almacén del sistema (Secret Service o
//! Credential Manager); si no hay, la cifra una contraseña. En disco solo queda
//! `mx.key`, que dice cuál de los dos se usó.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::fault::{Fault, Res};

pub type Key = Zeroizing<[u8; 32]>;

const SERVICE: &str = "mexenger";
const AAD: &[u8] = b"mexenger/desktop/key/v1";
/// Los atacantes prueban contraseñas sin conexión: no se admiten muy cortas.
pub const MIN_PASSWORD: usize = 8;
/// Topes al leer: un archivo alterado no debe agotar la memoria.
const MAX_MIB: u32 = 1024;
const MAX_PASSES: u32 = 32;

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum Stored {
    Keyring {
        /// Entrada del almacén. Cada base usa la suya: ninguna pisa a otra.
        id: String,
    },
    Password {
        mib: u32,
        passes: u32,
        #[serde(with = "hex::serde")]
        salt: [u8; 16],
        #[serde(with = "hex::serde")]
        nonce: [u8; 24],
        #[serde(with = "hex::serde")]
        sealed: Vec<u8>,
    },
}

pub struct KeyFile(PathBuf);

fn random<const N: usize>() -> Res<[u8; N]> {
    let mut b = [0; N];
    getrandom::fill(&mut b).map_err(|_| Fault::other("aleatoriedad"))?;
    Ok(b)
}

fn wrap(password: &str, salt: &[u8; 16], mib: u32, passes: u32) -> Res<XChaCha20Poly1305> {
    let mut k = Zeroizing::new([0; 32]);
    let bad = |_| Fault::other("archivo de clave");
    let p = Params::new(mib * 1024, passes, 1, Some(32)).map_err(bad)?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, p).hash_password_into(password.as_bytes(), salt, &mut *k).map_err(bad)?;
    Ok(XChaCha20Poly1305::new((&*k).into()))
}

impl KeyFile {
    pub fn new(dir: &Path) -> Self {
        Self(dir.join("mx.key"))
    }
    fn read(&self) -> Res<Stored> {
        serde_json::from_slice(&fs::read(&self.0)?).map_err(|_| Fault::other("archivo de clave"))
    }
    pub fn exists(&self) -> bool {
        self.0.exists()
    }
    #[cfg(test)]
    pub fn needs_password(&self) -> bool {
        matches!(self.read(), Ok(Stored::Password { .. }))
    }

    pub fn load(&self, password: Option<&str>) -> Res<Key> {
        match self.read()? {
            Stored::Keyring { id } => {
                let b = Zeroizing::new(entry(&id)?.get_secret().map_err(|_| Fault::other("almacén de claves"))?);
                Ok(Zeroizing::new(b[..].try_into().map_err(|_| Fault::other("almacén de claves"))?))
            }
            Stored::Password { mib, passes, salt, nonce, sealed } => {
                let password = password.ok_or(Fault::kind("password_needed"))?;
                if mib > MAX_MIB || passes > MAX_PASSES {
                    return Err(Fault::other("archivo de clave"));
                }
                let open = wrap(password, &salt, mib, passes)?.decrypt(&XNonce::from(nonce), Payload { msg: &sealed, aad: AAD });
                let b = Zeroizing::new(open.map_err(|_| Fault::kind("wrong_password"))?);
                Ok(Zeroizing::new(b[..].try_into().map_err(|_| Fault::other("archivo de clave"))?))
            }
        }
    }

    /// Clave nueva. Sin contraseña, `password_needed` si el almacén no funciona.
    pub fn create(&self, password: Option<&str>) -> Res<Key> {
        let key: Key = Zeroizing::new(random()?);
        let stored = match password {
            Some(p) => {
                if p.chars().count() < MIN_PASSWORD {
                    return Err(Fault::invalid("la contraseña"));
                }
                let (salt, nonce, mib, passes) = (random()?, random()?, 64, 3);
                let sealed = wrap(p, &salt, mib, passes)?.encrypt(&XNonce::from(nonce), Payload { msg: &key[..], aad: AAD });
                Stored::Password { mib, passes, salt, nonce, sealed: sealed.map_err(|_| Fault::other("cifrado"))? }
            }
            None => {
                let id = hex::encode(random::<8>()?);
                let kept = || -> Option<bool> {
                    let e = entry(&id).ok()?;
                    e.set_secret(&key[..]).ok()?;
                    // Hay almacenes que aceptan y no guardan.
                    Some(Zeroizing::new(e.get_secret().ok()?)[..] == key[..])
                };
                if kept() != Some(true) {
                    return Err(Fault::kind("password_needed"));
                }
                Stored::Keyring { id }
            }
        };
        // Se escribe aparte y se renombra: nunca queda un archivo a medias.
        let tmp = self.0.with_extension("key.tmp");
        let mut o = OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut f = o.open(&tmp)?;
        f.write_all(&serde_json::to_vec(&stored).map_err(|_| Fault::other("archivo de clave"))?)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &self.0)?;
        #[cfg(unix)]
        if let Some(d) = self.0.parent() {
            fs::File::open(d)?.sync_all()?;
        }
        Ok(key)
    }

    /// Aparta la clave junto con su base; el almacén conserva la suya.
    pub fn set_aside(&self, suffix: &str) -> Res<()> {
        if self.exists() {
            let mut to = self.0.clone().into_os_string();
            to.push(suffix);
            fs::rename(&self.0, to)?;
        }
        Ok(())
    }
}

fn entry(id: &str) -> Res<keyring::v1::Entry> {
    keyring::v1::Entry::new(SERVICE, &format!("db-{id}")).map_err(|_| Fault::other("almacén de claves"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_protects_the_key() {
        let d = tempfile::tempdir().unwrap();
        let f = KeyFile::new(d.path());
        assert_eq!(f.create(Some("corta")).unwrap_err().kind, "invalid");
        assert!(!f.exists());
        let key = f.create(Some("una contraseña larga")).unwrap();
        assert!(f.needs_password());
        assert_eq!(*f.load(Some("una contraseña larga")).unwrap(), *key);
        assert_eq!(f.load(Some("otra contraseña larga")).unwrap_err().kind, "wrong_password");
        assert_eq!(f.load(None).unwrap_err().kind, "password_needed");
        let raw = fs::read(d.path().join("mx.key")).unwrap();
        assert!(!raw.windows(32).any(|w| w == &key[..]));
        assert!(!String::from_utf8(raw).unwrap().contains(&hex::encode(*key)));
        f.set_aside(".old").unwrap();
        assert!(!f.exists() && d.path().join("mx.key.old").exists());
    }

    #[test]
    fn altered_file_is_rejected() {
        let d = tempfile::tempdir().unwrap();
        let f = KeyFile::new(d.path());
        f.create(Some("una contraseña larga")).unwrap();
        let p = d.path().join("mx.key");
        let s = fs::read_to_string(&p).unwrap();
        fs::write(&p, s.replace("\"mib\":64", "\"mib\":4000000")).unwrap();
        assert_eq!(f.load(Some("una contraseña larga")).unwrap_err().kind, "other");
        fs::write(&p, "{}").unwrap();
        assert_eq!(f.load(None).unwrap_err().kind, "other");
    }
}
