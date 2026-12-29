//! Varios núcleos contra un relay real, con red, reloj y cierres controlados.
//! Necesita Go para compilar el relay.
#![allow(dead_code)] // Cada prueba usa una parte.

use std::collections::{BTreeMap, BTreeSet};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use core_rs::*;

pub const MIN: i64 = 60_000;
pub const DAY: i64 = 24 * 60 * MIN;

// ---- Entorno ----

pub struct RelayProc {
    pub child: Child,
    pub url: String,
    pub _dir: tempfile::TempDir,
}
impl Drop for RelayProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn relay() -> RelayProc {
    relay_with(&[])
}

pub fn relay_with(extra: &[&str]) -> RelayProc {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    let bin = BIN.get_or_init(|| {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../relay-go");
        let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("relay");
        let ok = Command::new("go").args(["build", "-o"]).arg(&out).arg("./cmd/relay").current_dir(root).status();
        assert!(ok.expect("hace falta Go").success());
        out
    });
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let host = format!("127.0.0.1:{port}");
    let dir = tempfile::tempdir().unwrap();
    let child = Command::new(bin)
        .args(["-insecure-no-limits", "-internal", "", "-host", &host, "-listen", &host, "-data"])
        .arg(dir.path())
        .args(extra)
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let proc = RelayProc { child, url: format!("http://{host}"), _dir: dir };
    for _ in 0..200 {
        if std::net::TcpStream::connect(&host).is_ok() {
            return proc;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("el relay no arrancó");
}

/// Red defectuosa y reproducible. Las probabilidades son en tanto por ciento.
#[derive(Default)]
pub struct Net {
    pub rng: AtomicU64,
    pub lose_request: AtomicU64,
    pub lose_response: AtomicU64,
    pub duplicate: AtomicU64,
    /// Contesta 201 a los depósitos sin entregarlos: pérdida silenciosa.
    pub swallow: AtomicBool,
    /// Lo que guarda `https://dav.test`, compartible entre nodos.
    pub dav: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    pub dav_down: AtomicBool,
    /// El relay olvidó los adjuntos; volver a subirlos no basta mientras siga activo.
    pub blobs_gone: AtomicBool,
    /// Altera los trozos que se descargan.
    pub tamper: AtomicBool,
    /// El relay no admite más adjuntos.
    pub blobs_full: AtomicBool,
    /// Logs que ha consultado, y los que el relay dice no tener ya.
    pub logs: Mutex<BTreeSet<String>>,
    pub logs_gone: Mutex<BTreeSet<String>>,
    /// Peticiones de adjuntos por método.
    pub blob_puts: AtomicU64,
    pub blob_gets: AtomicU64,
}

/// WebDAV mínimo en memoria. Las carpetas existen siempre.
fn dav(files: &Mutex<BTreeMap<String, Vec<u8>>>, r: Request) -> Response {
    let path = r.url.strip_prefix("https://dav.test").unwrap().to_string();
    let mut f = files.lock().unwrap();
    let (status, body) = match &*r.method {
        "PUT" => (f.insert(path, r.body).map_or(201, |_| 204), vec![]),
        "GET" => f.get(&path).map_or((404, vec![]), |b| (200, b.clone())),
        "DELETE" => (if f.remove(&path).is_some() { 204 } else { 404 }, vec![]),
        "MKCOL" => (201, vec![]),
        "PROPFIND" => {
            let mut hrefs = BTreeSet::from([path.clone()]);
            for k in f.keys().filter(|k| k.starts_with(&path) && **k != path) {
                let rest = &k[path.len()..];
                hrefs.insert(format!("{path}{}", rest.split_inclusive('/').next().unwrap()));
            }
            let item = |h: &String| {
                let kind = if h.ends_with('/') { "<D:collection/>" } else { "" };
                let len = f.get(h).map_or(0, Vec::len);
                format!(
                    "<D:response><D:href>{h}</D:href><D:propstat><D:prop><D:resourcetype>{kind}</D:resourcetype>\
                     <D:getcontentlength>{len}</D:getcontentlength><D:getlastmodified>Fri, 01 May 2026 22:39:47 GMT</D:getlastmodified>\
                     </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
                )
            };
            let x: String = hrefs.iter().map(item).collect();
            (207, format!("<?xml version=\"1.0\"?><D:multistatus xmlns:D=\"DAV:\">{x}</D:multistatus>").into_bytes())
        }
        m => panic!("WebDAV: {m}"),
    };
    Response { status, body, ..Default::default() }
}
impl Net {
    pub fn roll(&self, pct: &AtomicU64) -> bool {
        let x = self.rng.fetch_add(0x9E3779B97F4A7C15, SeqCst);
        let x = (x ^ x >> 30).wrapping_mul(0xBF58476D1CE4E5B9);
        let x = (x ^ x >> 27).wrapping_mul(0x94D049BB133111EB);
        (x ^ x >> 31) % 100 < pct.load(SeqCst)
    }
}
pub struct Faulty(HttpTransport, Arc<Net>);

#[async_trait]
impl Transport for Faulty {
    async fn send(&self, r: Request) -> std::result::Result<Response, NetError> {
        let n = &self.1;
        if r.url.starts_with("https://dav.test") {
            if n.dav_down.load(SeqCst) || n.roll(&n.lose_request) {
                return Err(NetError);
            }
            let resp = dav(&n.dav, r);
            return if n.roll(&n.lose_response) { Err(NetError) } else { Ok(resp) };
        }
        let deposit = r.method == "PUT" && r.url.contains("/msg/");
        if deposit && n.swallow.load(SeqCst) {
            return Ok(Response { status: 201, ..Default::default() });
        }
        if n.roll(&n.lose_request) {
            return Err(NetError);
        }
        if deposit && n.roll(&n.duplicate) {
            // Otro blob_id: el relay no puede reconocer la copia.
            let mut url = r.url.clone();
            let c = if url.ends_with('A') { "Q" } else { "A" };
            url.replace_range(url.len() - 1.., c);
            let copy = Request { method: r.method.clone(), url, bearer: r.bearer.clone(), headers: vec![], body: r.body.clone() };
            self.0.send(copy).await?;
        }
        if let Some(log) = r.url.split_once("/v1/log/").map(|x| x.1.split(['/', '?']).next().unwrap().to_string()) {
            n.logs.lock().unwrap().insert(log.clone());
            if n.logs_gone.lock().unwrap().contains(&log) {
                return Ok(Response { status: 410, ..Default::default() });
            }
        }
        let (blob, put) = (r.url.contains("/v1/blob/"), r.method == "PUT");
        if blob {
            if put && n.blobs_full.load(SeqCst) {
                return Ok(Response { status: 507, ..Default::default() });
            }
            if r.method == "GET" && n.blobs_gone.load(SeqCst) {
                return Ok(Response { status: 404, ..Default::default() });
            }
            (if put { &n.blob_puts } else { &n.blob_gets }).fetch_add(1, SeqCst);
        }
        let mut resp = self.0.send(r).await?;
        if blob && !put && resp.status == 200 && n.tamper.load(SeqCst) {
            let i = resp.body.len() / 2;
            resp.body[i] ^= 1;
        }
        if n.roll(&n.lose_response) { Err(NetError) } else { Ok(resp) }
    }
    async fn connect(&self, url: &str) -> std::result::Result<Box<dyn WsStream>, NetError> {
        self.0.connect(url).await
    }
}

/// Cierra el proceso simulado en la n-ésima frontera de transacción.
#[derive(Default)]
pub struct Crash {
    pub count: AtomicI64,
    pub at: AtomicI64,
}

pub struct Node {
    pub e: Option<Arc<Engine>>,
    pub dir: tempfile::TempDir,
    pub clock: Arc<AtomicI64>,
    pub skew: i64,
    pub net: Arc<Net>,
    pub crash: Arc<Crash>,
    pub phrase: String,
}

impl std::ops::Deref for Node {
    type Target = Engine;
    fn deref(&self) -> &Engine {
        self.e.as_ref().unwrap()
    }
}

pub fn new_clock() -> Arc<AtomicI64> {
    Arc::new(AtomicI64::new(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64))
}

impl Node {
    pub fn options(&self) -> Options {
        let (clock, skew, crash) = (self.clock.clone(), self.skew, self.crash.clone());
        let mut o = Options::new().unwrap();
        o.allow_insecure = true;
        o.transport = Arc::new(Faulty(HttpTransport::new().unwrap(), self.net.clone()));
        // Avanza 1 ms por lectura para que el tiempo nunca se detenga.
        o.clock = Arc::new(move || clock.fetch_add(1, SeqCst) + skew);
        o.fault = Some(Arc::new(move |_| crash.count.fetch_add(1, SeqCst) + 1 == crash.at.load(SeqCst)));
        o
    }
    pub fn empty(clock: &Arc<AtomicI64>, skew: i64) -> Self {
        Node {
            e: None,
            dir: tempfile::tempdir().unwrap(),
            clock: clock.clone(),
            skew,
            net: Arc::default(),
            crash: Arc::default(),
            phrase: String::new(),
        }
    }
    pub fn create(name: &str, relay: &str, clock: &Arc<AtomicI64>, skew: i64, phrase: Option<&str>) -> Self {
        let mut n = Node::empty(clock, skew);
        let p = Profile { display_name: name.into(), device_name: "Principal".into(), relay_url: relay.into(), access_code: None };
        let (e, phrase) = Engine::create(&n.dir.path().join("db"), &[7; 32], p, phrase, n.options()).unwrap();
        n.e = Some(e);
        n.phrase = phrase.to_string();
        n
    }
    pub fn restart(&mut self) {
        self.e = None;
        // Lanzar un proceso a la vez (otro relay) hereda el cerrojo un instante.
        for _ in 0..100 {
            match Engine::open(&self.dir.path().join("db"), &[7; 32], self.options()) {
                Err(CoreError::Locked) => std::thread::sleep(Duration::from_millis(20)),
                e => return self.e = Some(e.unwrap()),
            }
        }
        panic!("la base sigue abierta");
    }
    /// Repite una operación idempotente, reabriendo tras un cierre simulado.
    pub async fn sync(&mut self) -> SyncSummary {
        loop {
            let r = async {
                let mut s = self.sync_once().await?;
                if self.transfer_files().await? {
                    let more = self.sync_once().await?;
                    s.incoming.extend(more.incoming);
                }
                self.archive_if_due().await.map(|_| s)
            };
            match r.await {
                Ok(s) => return s,
                Err(CoreError::Injected) => self.restart(),
                Err(e) => panic!("{e}"),
            }
        }
    }
    pub fn attempt<T>(&mut self, f: impl Fn(&Engine) -> Result<T>) -> T {
        loop {
            match f(self) {
                Ok(v) => return v,
                Err(CoreError::Injected) => self.restart(),
                Err(e) => panic!("{e}"),
            }
        }
    }
    /// Envía una sola vez aunque el cierre ocurra tras confirmar.
    pub fn say(&mut self, c: Id32, text: &str) {
        loop {
            match self.send_text(c, text) {
                Ok(_) => return,
                Err(CoreError::Injected) => {
                    self.restart();
                    if self.texts(c).iter().any(|t| t == text) {
                        return;
                    }
                }
                Err(e) => panic!("{e}"),
            }
        }
    }
    /// Del más antiguo al más reciente.
    pub fn view(&self, c: Id32) -> Vec<MessageView> {
        let mut m = self.messages(c, None, 10_000).unwrap();
        m.reverse();
        m
    }
    pub fn texts(&self, c: Id32) -> Vec<String> {
        self.view(c).into_iter().map(|m| m.text.unwrap_or("∅".into())).collect()
    }
}

pub async fn settle(a: &mut Node, b: &mut Node) {
    for _ in 0..4 {
        a.sync().await;
        b.sync().await;
    }
}

/// Conversación aceptada por ambos.
pub async fn pair(url: &str, skew: (i64, i64)) -> (Node, Node, Id32) {
    let clock = new_clock();
    let mut a = Node::create("Alicia", url, &clock, skew.0, None);
    let mut b = Node::create("Bruno", url, &clock, skew.1, None);
    let inv = a.create_invite().await.unwrap();
    let c = b.accept_invite(&inv).unwrap();
    settle(&mut a, &mut b).await;
    a.accept_contact(c).unwrap();
    settle(&mut a, &mut b).await;
    (a, b, c)
}

// ---- Varios dispositivos ----

pub fn blank(name: &str, url: &str, clock: &Arc<AtomicI64>, skew: i64) -> Node {
    let mut n = Node::empty(clock, skew);
    n.e = Some(Engine::link(&n.dir.path().join("db"), &[7; 32], name, url, None, n.options()).unwrap());
    n
}

pub async fn link_uri(n: &mut Node) -> String {
    loop {
        match n.link_uri().await {
            Ok(u) => return u,
            Err(CoreError::Injected) => n.restart(),
            Err(CoreError::Network) => {}
            Err(e) => panic!("{e}"),
        }
    }
}

pub async fn rounds(n: usize, nodes: &mut [&mut Node]) {
    for _ in 0..n {
        for x in nodes.iter_mut() {
            x.sync().await;
        }
    }
}

/// Vincula un dispositivo nuevo a la cuenta de `admin`.
pub async fn add_device(admin: &mut Node, name: &str, url: &str) -> Node {
    let mut n = blank(name, url, &admin.clock.clone(), 0);
    assert_eq!(n.status().unwrap(), DeviceStatus::Linking);
    let uri = link_uri(&mut n).await;
    assert_eq!(admin.inspect_link(&uri).unwrap().name, name);
    admin.approve_device(&uri).unwrap();
    rounds(4, &mut [admin, &mut n]).await;
    assert_eq!(n.status().unwrap(), DeviceStatus::Ready);
    n
}
