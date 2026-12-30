use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::fault::{Fault, Res};

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Sigue conectado al cerrar la ventana.
    pub background: bool,
    /// Los avisos muestran quién escribe y qué.
    pub preview: bool,
    /// Ya se explicó que cerrar la ventana no sale de la app.
    pub told: bool,
}
impl Default for Settings {
    fn default() -> Self {
        Self { background: true, preview: false, told: false }
    }
}
impl Settings {
    pub fn load(dir: &Path) -> Self {
        fs::read(dir.join("settings.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }
    pub fn save(&self, dir: &Path) -> Res {
        let tmp = dir.join("settings.tmp");
        fs::write(&tmp, serde_json::to_vec(self).map_err(|_| Fault::kind("other"))?)?;
        Ok(fs::rename(tmp, dir.join("settings.json"))?)
    }
}
