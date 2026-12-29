pub type Result<T> = std::result::Result<T, CoreError>;

/// Los mensajes nunca incluyen claves, identificadores ni contenido.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("error de base de datos: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("la clave no abre la base de datos")]
    WrongKey,
    #[error("la base de datos ya está abierta por otro proceso")]
    Locked,
    #[error("error de archivo: {0}")]
    Io(#[from] std::io::Error),
    #[error("error MLS: {0}")]
    Mls(String),
    #[error("dato no válido: {0}")]
    Invalid(&'static str),
    #[error("no existe")]
    NotFound,
    #[error("sin conexión con el relay")]
    Network,
    #[error("el relay respondió {0}")]
    Relay(u16),
    #[error("{0}")]
    Storage(&'static str),
    /// El archivo ya existe y solo la frase puede abrirlo.
    #[error("hace falta la frase de recuperación")]
    PhraseNeeded,
    /// Fallo simulado en las pruebas.
    #[error("fallo inyectado")]
    Injected,
}

pub(crate) fn mls<E: std::fmt::Display>(e: E) -> CoreError {
    CoreError::Mls(e.to_string())
}
