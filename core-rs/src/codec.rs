//! CBOR determinista, identificadores, firmas y derivación de claves.

use ciborium::Value;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ToSql, ToSqlOutput, ValueRef};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};

macro_rules! id {
    ($name:ident, $n:literal) => {
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        pub struct $name(#[serde(with = "serde_bytes")] pub [u8; $n]);

        impl $name {
            pub fn random() -> Self {
                Self(random())
            }
            pub fn from_hex(s: &str) -> Result<Self> {
                let mut b = [0; $n];
                hex::decode_to_slice(s, &mut b).map_err(|_| CoreError::Invalid("identificador"))?;
                Ok(Self(b))
            }
        }
        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&hex::encode(self.0))
            }
        }
        // Puede contener tokens: Debug no muestra el valor.
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($name), "(…)"))
            }
        }
        impl ToSql for $name {
            fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
                Ok(ToSqlOutput::Borrowed(ValueRef::Blob(&self.0)))
            }
        }
        impl FromSql for $name {
            fn column_result(v: ValueRef<'_>) -> FromSqlResult<Self> {
                Ok(Self(v.as_blob()?.try_into().map_err(|_| FromSqlError::InvalidType)?))
            }
        }
    };
}
id!(Id16, 16);
id!(Id32, 32);

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    getrandom::fill(&mut b).expect("el sistema no ofrece aleatoriedad");
    b
}

fn sort(v: &mut Value) {
    match v {
        Value::Array(a) => a.iter_mut().for_each(sort),
        Value::Map(m) => {
            m.iter_mut().for_each(|(_, v)| sort(v));
            m.sort_by_cached_key(|(k, _)| write(k));
        }
        _ => {}
    }
}

fn write(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out).expect("escribir en memoria no falla");
    out
}

/// RFC 8949 §4.2: longitudes definidas y claves ordenadas por sus bytes.
pub fn encode<T: Serialize>(v: &T) -> Vec<u8> {
    let mut v = Value::serialized(v).expect("los tipos del protocolo son codificables");
    sort(&mut v);
    write(&v)
}

/// Rechaza lo que no sea la única codificación válida, incluidos los campos
/// desconocidos y los bytes sobrantes.
pub fn decode<T: Serialize + DeserializeOwned>(b: &[u8]) -> Result<T> {
    let v: T = ciborium::from_reader(b).map_err(|_| CoreError::Invalid("cbor"))?;
    if encode(&v) != b {
        return Err(CoreError::Invalid("cbor no canónico"));
    }
    Ok(v)
}

pub fn labelled(label: &str, body: &[u8]) -> Vec<u8> {
    [label.as_bytes(), &[0], body].concat()
}

pub fn hash(label: &str, body: &[u8]) -> Id32 {
    sha256(&labelled(label, body))
}

pub fn sha256(b: &[u8]) -> Id32 {
    Id32(Sha256::digest(b).into())
}

/// HKDF-SHA-256 sin sal, con la etiqueta como `info`.
pub fn kdf<const N: usize>(label: &str, ikm: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    hkdf::Hkdf::<Sha256>::new(None, ikm)
        .expand(label.as_bytes(), &mut out)
        .expect("longitud válida");
    out
}

pub fn sign(key: &SigningKey, label: &str, body: &[u8]) -> Vec<u8> {
    key.sign(&labelled(label, body)).to_bytes().to_vec()
}

pub fn verify(pk: &Id32, label: &str, body: &[u8], sig: &[u8]) -> Result<()> {
    let bad = CoreError::Invalid("firma");
    let Ok(pk) = VerifyingKey::from_bytes(&pk.0) else { return Err(bad) };
    let Ok(sig) = Signature::from_slice(sig) else { return Err(bad) };
    pk.verify_strict(&labelled(label, body), &sig).map_err(|_| bad)
}

/// Conserva los bytes firmados para no depender de volver a codificarlos.
#[derive(Clone, Serialize, Deserialize)]
pub struct Signed {
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub sig: Vec<u8>,
}

impl Signed {
    pub fn new<T: Serialize>(key: &SigningKey, label: &str, v: &T) -> Self {
        let body = encode(v);
        Self { sig: sign(key, label, &body), body }
    }
    /// Lee sin verificar, para obtener la clave que debe comprobar la firma.
    pub fn peek<T: Serialize + DeserializeOwned>(&self) -> Result<T> {
        decode(&self.body)
    }
    pub fn check(&self, pk: &Id32, label: &str) -> Result<()> {
        verify(pk, label, &self.body, &self.sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct T {
        zz: u32,
        b: Id16,
        a: String,
    }

    #[test]
    fn canonical() {
        let t = T { zz: 1, b: Id16([7; 16]), a: "x".into() };
        let b = encode(&t);
        // Claves por longitud y bytes: "a", "b", "zz".
        assert_eq!(hex::encode(&b), format!("a361616178616250{}627a7a01", "07".repeat(16)));
        assert_eq!(decode::<T>(&b).unwrap(), t);
        assert!(decode::<T>(&[&b[..], &[0]].concat()).is_err(), "bytes sobrantes");
        let extra = encode(&serde_json::json!({"a": "x"}));
        assert!(decode::<T>(&extra).is_err());
        let mut long = b.clone();
        *long.last_mut().unwrap() = 0x18; // Entero de forma no mínima: 0x18 0x01
        long.push(1);
        assert!(decode::<T>(&long).is_err());
    }

    #[test]
    fn signatures_are_domain_separated() {
        let k = SigningKey::from_bytes(&[1; 32]);
        let pk = Id32(k.verifying_key().to_bytes());
        let s = sign(&k, "a", b"x");
        assert!(verify(&pk, "a", b"x", &s).is_ok());
        assert!(verify(&pk, "b", b"x", &s).is_err());
    }
}
