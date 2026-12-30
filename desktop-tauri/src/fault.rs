//! Errores que ve la interfaz. Nunca llevan claves, rutas ni contenido.

use core_rs::CoreError;
use serde::Serialize;

pub type Res<T = ()> = Result<T, Fault>;

#[derive(Clone, Debug, Serialize)]
pub struct Fault {
    pub kind: &'static str,
    pub what: String,
}
impl Fault {
    pub fn kind(kind: &'static str) -> Self {
        Self { kind, what: String::new() }
    }
    pub fn invalid(what: &str) -> Self {
        Self { kind: "invalid", what: what.into() }
    }
    pub fn other(what: &str) -> Self {
        Self { kind: "other", what: what.into() }
    }
}
impl From<CoreError> for Fault {
    fn from(e: CoreError) -> Self {
        match e {
            CoreError::Network => Self::kind("network"),
            CoreError::Invalid(w) => Self::invalid(w),
            CoreError::Storage(w) => Self { kind: "storage", what: w.into() },
            CoreError::PhraseNeeded => Self::kind("phrase_needed"),
            CoreError::Relay(s) => Self { kind: "relay", what: s.to_string() },
            CoreError::NotFound => Self::kind("not_found"),
            CoreError::Locked => Self::kind("busy"),
            // El detalle puede nombrar archivos: solo va al registro.
            e => {
                eprintln!("mexenger: {e}");
                Self::kind("other")
            }
        }
    }
}
impl From<std::io::Error> for Fault {
    fn from(e: std::io::Error) -> Self {
        eprintln!("mexenger: {e}");
        Self::other("no se pudo leer o escribir")
    }
}
