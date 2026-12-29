//! Sobre HPKE por destinatario, con relleno a tamaños fijos.

use openmls_rust_crypto::RustCrypto;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::{HpkeAeadType, HpkeCiphertext, HpkeConfig, HpkeKdfType, HpkeKemType};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::codec::{decode, encode, Id32};
use crate::error::{CoreError, Result};

const VERSION: u8 = 1;
const INFO: &[u8] = b"mx/env/v1";
const SIZES: [usize; 5] = [1 << 10, 4 << 10, 16 << 10, 64 << 10, 256 << 10];
const OVERHEAD: usize = 1 + 32 + 16;
const HPKE: HpkeConfig =
    HpkeConfig(HpkeKemType::DhKem25519, HpkeKdfType::HkdfSha256, HpkeAeadType::ChaCha20Poly1305);

#[derive(Serialize, Deserialize)]
pub struct Payload {
    pub kind: String,
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
}

pub const MLS: &str = "mls";
pub const WELCOME: &str = "welcome";
pub const LINK: &str = "link";
pub const REJOIN: &str = "rejoin";
/// Clave del archivo sellada a la de recuperación; no viaja por el relay.
pub const ARCHIVE_KEY: &str = "archive-key";
pub const LOG_HINT: &str = "log-hint";

/// Rellena para que `len + overhead` sea exactamente uno de los tamaños.
pub fn pad(mut b: Vec<u8>, overhead: usize) -> Result<Vec<u8>> {
    b.push(0x80);
    let size = SIZES.iter().find(|s| b.len() + overhead <= **s).ok_or(CoreError::Invalid("demasiado grande"))?;
    b.resize(size - overhead, 0);
    Ok(b)
}

pub fn unpad(mut b: Vec<u8>) -> Result<Vec<u8>> {
    let end = b.iter().rposition(|x| *x != 0).filter(|i| b[*i] == 0x80);
    b.truncate(end.ok_or(CoreError::Invalid("relleno"))?);
    Ok(b)
}

/// Devuelve `(privada, pública)`.
pub fn keypair(ikm: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Id32)> {
    let kp = RustCrypto::default().derive_hpke_keypair(HPKE, ikm).map_err(crate::error::mls)?;
    let public = kp.public.as_slice().try_into().map_err(|_| CoreError::Invalid("clave"))?;
    Ok((Zeroizing::new(kp.private.to_vec()), Id32(public)))
}

pub fn seal(ek_pub: &Id32, mailbox: &Id32, kind: &str, body: Vec<u8>) -> Result<Vec<u8>> {
    let plain = pad(encode(&Payload { kind: kind.into(), body }), OVERHEAD)?;
    let ct = RustCrypto::default()
        .hpke_seal(HPKE, &ek_pub.0, INFO, &mailbox.0, &plain)
        .map_err(|_| CoreError::Invalid("clave de buzón"))?;
    Ok([&[VERSION], ct.kem_output.as_slice(), ct.ciphertext.as_slice()].concat())
}

pub fn open(ek_priv: &[u8], mailbox: &Id32, env: &[u8]) -> Result<Payload> {
    if env.len() < OVERHEAD || env[0] != VERSION {
        return Err(CoreError::Invalid("sobre"));
    }
    let ct = HpkeCiphertext { kem_output: env[1..33].to_vec().into(), ciphertext: env[33..].to_vec().into() };
    let plain = RustCrypto::default()
        .hpke_open(HPKE, &ct, ek_priv, INFO, &mailbox.0)
        .map_err(|_| CoreError::Invalid("sobre"))?;
    decode(&unpad(plain)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_and_binding() {
        let (sk, pk) = keypair(&[3; 32]).unwrap();
        let (m, other) = (Id32([1; 32]), Id32([2; 32]));
        for n in [0, 1, 900, 960, 1000, 5000, 200_000] {
            let env = seal(&pk, &m, MLS, vec![0x80; n]).unwrap();
            assert!(SIZES.contains(&env.len()), "{n}: {}", env.len());
            assert_eq!(open(&sk, &m, &env).unwrap().body, vec![0x80; n]);
            assert!(open(&sk, &other, &env).is_err());
        }
        assert!(seal(&pk, &m, MLS, vec![0; 256 << 10]).is_err());
        assert!(seal(&Id32([0; 32]), &m, MLS, vec![]).is_err(), "clave degenerada");
        assert!(open(&sk, &m, &[1; 10]).is_err());
        assert!(unpad(vec![0; 5]).is_err() && unpad(vec![]).is_err());
    }
}
