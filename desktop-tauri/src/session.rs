//! Abre el núcleo, lo mantiene conectado y avisa a la ventana de los cambios.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use core_rs::{Change, CoreError, DeviceStatus, Engine, Id16, Id32, Options, Profile};
use serde_json::{json, Value};
use tauri::async_runtime::JoinHandle;
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::sync::broadcast::error::RecvError;
use zeroize::Zeroizing;

use crate::desktop;
use crate::fault::{Fault, Res};
use crate::files::Picked;
use crate::key::{Key, KeyFile};
use crate::settings::Settings;

pub type Shared<'a> = State<'a, Arc<Session>>;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Phase {
    Loading,
    /// Sin identidad todavía.
    New,
    /// La clave está protegida con contraseña.
    Locked,
    /// Espera a que otro dispositivo lo apruebe.
    Linking,
    Ready,
    /// Otro dispositivo lo quitó: solo lectura.
    Revoked,
    Unreadable,
}

struct Inner {
    phase: Phase,
    engine: Option<Arc<Engine>>,
    live: Vec<JoinHandle<()>>,
    /// Contraseña correcta de un alta interrumpida, para no pedirla otra vez.
    spare: Option<Key>,
}

pub struct Session {
    pub dir: PathBuf,
    inner: Mutex<Inner>,
    /// Abrir, crear y apartar la base van de uno en uno.
    changing: Mutex<()>,
    pub settings: Mutex<Settings>,
    /// Conversación a la vista: sus mensajes no generan avisos.
    pub visible: Mutex<Option<Id32>>,
    /// Invitación abierta desde fuera, aún sin mostrar.
    pub link: Mutex<Option<String>>,
    /// Conversación elegida en un aviso, aún sin mostrar.
    pub open: Mutex<Option<Id32>>,
    pub picked: Mutex<HashMap<String, Picked>>,
    pub thumbnails: Mutex<HashMap<Id16, Option<String>>>,
}

/// Un hilo que falló no deja nada a medias en estos datos.
pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Los relays `http` de este mismo equipo solo sirven para desarrollar.
pub const INSECURE: bool = cfg!(debug_assertions);

fn options() -> Res<Options> {
    let mut o = Options::new()?;
    o.allow_insecure = INSECURE;
    Ok(o)
}

/// Ejecuta algo que accede a disco fuera del hilo de la ventana.
pub async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Res<T> + Send + 'static) -> Res<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|_| Fault::kind("other"))?
}

impl Session {
    pub fn new(dir: PathBuf) -> Self {
        let settings = Settings::load(&dir);
        Self {
            dir,
            inner: Mutex::new(Inner { phase: Phase::Loading, engine: None, live: vec![], spare: None }),
            changing: Mutex::default(),
            settings: Mutex::new(settings),
            visible: Mutex::default(),
            link: Mutex::default(),
            open: Mutex::default(),
            picked: Mutex::default(),
            thumbnails: Mutex::default(),
        }
    }

    pub fn engine(&self) -> Res<Arc<Engine>> {
        lock(&self.inner).engine.clone().ok_or(Fault::kind("not_found"))
    }
    pub async fn db<T: Send + 'static>(&self, f: impl FnOnce(&Engine) -> core_rs::Result<T> + Send + 'static) -> Res<T> {
        let e = self.engine()?;
        blocking(move || Ok(f(&e)?)).await
    }
    pub fn phase(&self) -> Phase {
        lock(&self.inner).phase
    }
    fn set_phase(&self, h: &AppHandle, p: Phase) {
        let mut i = lock(&self.inner);
        if i.phase != p {
            i.phase = p;
            drop(i);
            let _ = h.emit("phase", format!("{p:?}"));
        }
    }
    fn db_path(&self) -> PathBuf {
        self.dir.join("mx.db")
    }
    fn key(&self) -> KeyFile {
        KeyFile::new(&self.dir)
    }

    // ---- Abrir y crear ----

    /// Al arrancar, o con la contraseña que escribió el usuario.
    pub fn open(self: &Arc<Self>, h: &AppHandle, password: Option<&str>) -> Res {
        let _one = lock(&self.changing);
        if lock(&self.inner).engine.is_some() {
            return Ok(());
        }
        if !self.db_path().exists() {
            self.set_phase(h, Phase::New);
            return Ok(());
        }
        let key = match self.key().load(password) {
            Ok(k) => k,
            Err(f) if f.kind == "password_needed" => {
                self.set_phase(h, Phase::Locked);
                return Ok(());
            }
            Err(f) if f.kind == "wrong_password" => return Err(f),
            Err(_) => {
                self.set_phase(h, Phase::Unreadable); // Nunca se borra nada por su cuenta.
                return Ok(());
            }
        };
        match Engine::open(&self.db_path(), &key, options()?) {
            Ok(e) => self.attach(h, e)?,
            Err(CoreError::NotFound) => {
                // El alta se interrumpió antes de terminar.
                lock(&self.inner).spare = Some(key);
                self.set_phase(h, Phase::New);
            }
            Err(_) => self.set_phase(h, Phase::Unreadable),
        }
        Ok(())
    }

    /// Clave para un alta: la de un intento anterior o una nueva.
    fn key_for_setup(&self, password: Option<&str>) -> Res<Key> {
        if let Some(k) = &lock(&self.inner).spare {
            return Ok(k.clone());
        }
        // Sin base, una clave anterior ya no abre nada; aun así, no se pisa.
        self.key().set_aside(&suffix())?;
        let k = self.key().create(password)?;
        lock(&self.inner).spare = Some(k.clone());
        Ok(k)
    }

    pub fn create(self: &Arc<Self>, h: &AppHandle, p: Profile, phrase: &str, password: Option<&str>) -> Res {
        self.setup(h, password, |db, key| Ok(Engine::create(db, key, p, Some(phrase), options()?)?.0))
    }
    pub fn link(self: &Arc<Self>, h: &AppHandle, p: Profile, password: Option<&str>) -> Res {
        self.setup(h, password, |db, key| Ok(Engine::link(db, key, &p.device_name, &p.relay_url, p.access_code, options()?)?))
    }
    fn setup(
        self: &Arc<Self>, h: &AppHandle, password: Option<&str>, f: impl FnOnce(&Path, &[u8; 32]) -> Res<Arc<Engine>>,
    ) -> Res {
        let _one = lock(&self.changing);
        if self.phase() != Phase::New {
            return Err(Fault::kind("busy"));
        }
        let key = self.key_for_setup(password)?;
        let e = f(&self.db_path(), &key)?;
        self.attach(h, e)
    }

    fn attach(self: &Arc<Self>, h: &AppHandle, e: Arc<Engine>) -> Res {
        let phase = phase_of(&e)?;
        let mut i = lock(&self.inner);
        i.live = vec![
            tauri::async_runtime::spawn(stay_connected(h.clone(), e.clone())),
            tauri::async_runtime::spawn(watch(h.clone(), self.clone(), e.clone())),
        ];
        i.engine = Some(e);
        i.spare = None;
        drop(i);
        self.set_phase(h, phase);
        Ok(())
    }

    /// Abandona un alta sin aprobar. La base aún no contiene ningún mensaje.
    pub fn cancel_link(self: &Arc<Self>, h: &AppHandle, password: Option<&str>) -> Res {
        let _one = lock(&self.changing);
        let e = self.engine()?;
        if e.status()? != DeviceStatus::Linking {
            return Ok(());
        }
        // Se comprueba antes de cerrar: después haría falta para seguir.
        let key = self.key().load(password)?;
        let live = {
            let mut i = lock(&self.inner);
            i.engine = None;
            std::mem::take(&mut i.live)
        };
        for t in live {
            t.abort();
            let _ = tauri::async_runtime::block_on(t);
        }
        drop(e);
        // Apartar el archivo antes de que se cierre dañaría la base siguiente.
        for _ in 0..100 {
            match Engine::open(&self.db_path(), &key, options()?) {
                Err(CoreError::Locked) => std::thread::sleep(Duration::from_millis(100)),
                // La aprobación pudo llegar mientras se cerraba.
                Ok(e) if e.status()? != DeviceStatus::Linking => return self.attach(h, e),
                Ok(e) => {
                    drop(e);
                    return self.move_away(h);
                }
                Err(_) => break,
            }
        }
        self.set_phase(h, Phase::Unreadable);
        Ok(())
    }

    /// Aparta una base ilegible, sin borrarla, para poder empezar otra.
    pub fn set_aside(&self, h: &AppHandle) -> Res {
        let _one = lock(&self.changing);
        if !matches!(self.phase(), Phase::Unreadable | Phase::Locked) {
            return Err(Fault::kind("busy"));
        }
        self.move_away(h)
    }
    fn move_away(&self, h: &AppHandle) -> Res {
        let suffix = suffix();
        for s in [".media", "-wal", "-shm", ""] {
            let from = self.dir.join(format!("mx.db{s}"));
            if from.exists() {
                fs::rename(&from, self.dir.join(format!("mx.db{suffix}{s}")))?;
            }
        }
        self.key().set_aside(&suffix)?;
        lock(&self.inner).spare = None;
        self.set_phase(h, Phase::New);
        Ok(())
    }
}

fn suffix() -> String {
    let t = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_millis());
    format!(".old-{t}")
}

fn phase_of(e: &Engine) -> Res<Phase> {
    Ok(match e.status()? {
        DeviceStatus::Linking => Phase::Linking,
        DeviceStatus::Ready => Phase::Ready,
        DeviceStatus::Revoked => Phase::Revoked,
    })
}

// ---- En vivo ----

async fn stay_connected(h: AppHandle, e: Arc<Engine>) {
    loop {
        let on_sync = |s: core_rs::SyncSummary| {
            if !s.incoming.is_empty() {
                let (h, e) = (h.clone(), e.clone());
                tauri::async_runtime::spawn_blocking(move || desktop::notify(&h, &e, &s.incoming));
            }
        };
        tokio::select! {
            r = e.run(on_sync) => {
                if let Err(f) = r {
                    eprintln!("mexenger: la conexión se detuvo: {f}");
                }
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
            // Tras una suspensión la conexión parece viva, pero no lo está.
            _ = woke_up() => {}
        }
    }
}

/// Termina cuando el reloj avanza mucho más de lo que se durmió.
async fn woke_up() {
    loop {
        let before = SystemTime::now();
        tokio::time::sleep(Duration::from_secs(5)).await;
        if before.elapsed().is_ok_and(|d| d > Duration::from_secs(25)) {
            return;
        }
    }
}

async fn watch(h: AppHandle, s: Arc<Session>, e: Arc<Engine>) {
    let mut rx = e.subscribe();
    // Algo pudo cambiar antes de suscribirse.
    let mut all = true;
    loop {
        let what: Value = if std::mem::take(&mut all) {
            json!({ "kind": "All" })
        } else {
            match rx.recv().await {
                Ok(Change::Messages(c)) => json!({ "kind": "Messages", "conv": c.to_string() }),
                Ok(c) => json!({ "kind": format!("{c:?}") }),
                Err(RecvError::Lagged(_)) => json!({ "kind": "All" }),
                Err(RecvError::Closed) => return,
            }
        };
        if matches!(what["kind"].as_str(), Some("Devices" | "All")) {
            let e = e.clone();
            // El alta y la revocación llegan por la red.
            if let Ok(p) = blocking(move || phase_of(&e)).await {
                s.set_phase(&h, p);
            }
        }
        let _ = h.emit("change", what);
    }
}

pub fn of(h: &AppHandle) -> Arc<Session> {
    h.state::<Arc<Session>>().inner().clone()
}

/// La frase y las contraseñas llegan de la ventana: aquí no quedan restos.
#[derive(serde::Deserialize)]
#[serde(from = "String")]
pub struct Secret(pub Zeroizing<String>);
impl From<String> for Secret {
    fn from(s: String) -> Self {
        Self(Zeroizing::new(s))
    }
}
pub fn text(s: &Option<Secret>) -> Option<&str> {
    s.as_ref().map(|s| s.0.as_str())
}
