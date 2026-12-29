//! Varios núcleos contra un relay real, con red, reloj y cierres controlados.
//! Necesita Go para compilar el relay.

use std::collections::HashMap;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use core_rs::*;

const MIN: i64 = 60_000;
const DAY: i64 = 24 * 60 * MIN;

// ---- Entorno ----

struct RelayProc {
    child: Child,
    url: String,
    _dir: tempfile::TempDir,
}
impl Drop for RelayProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn relay() -> RelayProc {
    relay_with(&[])
}

fn relay_with(extra: &[&str]) -> RelayProc {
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
struct Net {
    rng: AtomicU64,
    lose_request: AtomicU64,
    lose_response: AtomicU64,
    duplicate: AtomicU64,
    /// Contesta 201 a los depósitos sin entregarlos: pérdida silenciosa.
    swallow: AtomicBool,
}
impl Net {
    fn roll(&self, pct: &AtomicU64) -> bool {
        let x = self.rng.fetch_add(0x9E3779B97F4A7C15, SeqCst);
        let x = (x ^ x >> 30).wrapping_mul(0xBF58476D1CE4E5B9);
        let x = (x ^ x >> 27).wrapping_mul(0x94D049BB133111EB);
        (x ^ x >> 31) % 100 < pct.load(SeqCst)
    }
}
struct Faulty(HttpTransport, Arc<Net>);

#[async_trait]
impl Transport for Faulty {
    async fn send(&self, r: Request) -> std::result::Result<Response, NetError> {
        let n = &self.1;
        let deposit = r.method == "PUT" && r.url.contains("/msg/");
        if deposit && n.swallow.load(SeqCst) {
            return Ok(Response { status: 201, retry_after: None, body: vec![] });
        }
        if n.roll(&n.lose_request) {
            return Err(NetError);
        }
        if deposit && n.roll(&n.duplicate) {
            // Otro blob_id: el relay no puede reconocer la copia.
            let mut url = r.url.clone();
            let c = if url.ends_with('A') { "Q" } else { "A" };
            url.replace_range(url.len() - 1.., c);
            let copy = Request { method: r.method, url, bearer: r.bearer.clone(), headers: vec![], body: r.body.clone() };
            self.0.send(copy).await?;
        }
        let resp = self.0.send(r).await?;
        if n.roll(&n.lose_response) { Err(NetError) } else { Ok(resp) }
    }
    async fn connect(&self, url: &str) -> std::result::Result<Box<dyn WsStream>, NetError> {
        self.0.connect(url).await
    }
}

/// Cierra el proceso simulado en la n-ésima frontera de transacción.
#[derive(Default)]
struct Crash {
    count: AtomicI64,
    at: AtomicI64,
}

struct Node {
    e: Option<Arc<Engine>>,
    dir: tempfile::TempDir,
    clock: Arc<AtomicI64>,
    skew: i64,
    net: Arc<Net>,
    crash: Arc<Crash>,
    phrase: String,
}

impl std::ops::Deref for Node {
    type Target = Engine;
    fn deref(&self) -> &Engine {
        self.e.as_ref().unwrap()
    }
}

fn new_clock() -> Arc<AtomicI64> {
    Arc::new(AtomicI64::new(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64))
}

impl Node {
    fn options(&self) -> Options {
        let (clock, skew, crash) = (self.clock.clone(), self.skew, self.crash.clone());
        let mut o = Options::new().unwrap();
        o.allow_insecure = true;
        o.transport = Arc::new(Faulty(HttpTransport::new().unwrap(), self.net.clone()));
        // Avanza 1 ms por lectura para que el tiempo nunca se detenga.
        o.clock = Arc::new(move || clock.fetch_add(1, SeqCst) + skew);
        o.fault = Some(Arc::new(move |_| crash.count.fetch_add(1, SeqCst) + 1 == crash.at.load(SeqCst)));
        o
    }
    fn create(name: &str, relay: &str, clock: &Arc<AtomicI64>, skew: i64, phrase: Option<&str>) -> Self {
        let mut n = Node {
            e: None,
            dir: tempfile::tempdir().unwrap(),
            clock: clock.clone(),
            skew,
            net: Arc::default(),
            crash: Arc::default(),
            phrase: String::new(),
        };
        let p = Profile { display_name: name.into(), relay_url: relay.into(), access_code: None };
        let (e, phrase) = Engine::create(&n.dir.path().join("db"), &[7; 32], p, phrase, n.options()).unwrap();
        n.e = Some(e);
        n.phrase = phrase.to_string();
        n
    }
    fn restart(&mut self) {
        self.e = None;
        self.e = Some(Engine::open(&self.dir.path().join("db"), &[7; 32], self.options()).unwrap());
    }
    /// Repite una operación idempotente, reabriendo tras un cierre simulado.
    async fn sync(&mut self) -> SyncSummary {
        loop {
            match self.sync_once().await {
                Ok(s) => return s,
                Err(CoreError::Injected) => self.restart(),
                Err(e) => panic!("{e}"),
            }
        }
    }
    fn attempt<T>(&mut self, f: impl Fn(&Engine) -> Result<T>) -> T {
        loop {
            match f(self) {
                Ok(v) => return v,
                Err(CoreError::Injected) => self.restart(),
                Err(e) => panic!("{e}"),
            }
        }
    }
    /// Envía una sola vez aunque el cierre ocurra tras confirmar.
    fn say(&mut self, c: Id32, text: &str) {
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
    fn view(&self, c: Id32) -> Vec<MessageView> {
        let mut m = self.messages(c, None, 10_000).unwrap();
        m.reverse();
        m
    }
    fn texts(&self, c: Id32) -> Vec<String> {
        self.view(c).into_iter().map(|m| m.text.unwrap_or("∅".into())).collect()
    }
}

async fn settle(a: &mut Node, b: &mut Node) {
    for _ in 0..4 {
        a.sync().await;
        b.sync().await;
    }
}

/// Conversación aceptada por ambos.
async fn pair(url: &str, skew: (i64, i64)) -> (Node, Node, Id32) {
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

// ---- Pruebas ----

#[tokio::test]
async fn conversation() {
    let r = relay();
    let clock = new_clock();
    let mut a = Node::create("Alicia", &r.url, &clock, 0, None);
    let mut b = Node::create("Bruno", &r.url, &clock, 0, None);
    let inv = a.create_invite().await.unwrap();
    println!("invitación: {} caracteres", inv.len());
    assert!(a.accept_invite(&inv).is_err(), "no puede aceptarse a sí misma");
    let c = b.accept_invite(&inv).unwrap();
    b.send_text(c, "hola, soy Bruno").unwrap();
    assert_eq!(b.view(c)[0].status, Status::Pending);
    b.sync().await;
    assert_eq!(b.view(c)[0].status, Status::Sent);

    let s = a.sync().await;
    assert_eq!(s.incoming.len(), 1);
    let conv = &a.conversations().unwrap()[0];
    assert_eq!((conv.conv_id, &*conv.peer_name, conv.contact, conv.unread), (c, "Bruno", ContactState::Requested, 1));
    assert!(a.send_text(c, "x").is_err(), "primero hay que aceptar la solicitud");
    settle(&mut a, &mut b).await;
    assert_eq!(b.view(c)[0].status, Status::Sent, "una solicitud no se acusa");

    a.accept_contact(c).unwrap();
    settle(&mut a, &mut b).await;
    assert_eq!(b.view(c)[0].status, Status::Delivered);
    a.mark_read(c).unwrap();
    a.send_text(c, "¡hola!").unwrap();
    settle(&mut a, &mut b).await;
    assert_eq!(b.view(c)[0].status, Status::Read);
    assert_eq!(a.conversations().unwrap()[0].unread, 0);
    assert_eq!(a.texts(c), ["hola, soy Bruno", "¡hola!"]);
    assert_eq!(a.texts(c), b.texts(c));
    assert_eq!(a.safety_code(c).unwrap(), b.safety_code(c).unwrap());

    let m = a.view(c)[1].event_id;
    a.edit_message(c, m, "¡hola, Bruno!").unwrap();
    assert!(b.edit_message(c, m, "falso").is_err());
    settle(&mut a, &mut b).await;
    assert_eq!(b.texts(c)[1], "¡hola, Bruno!");
    assert!(b.view(c)[1].edited);
    a.delete_message(c, m).unwrap();
    settle(&mut a, &mut b).await;
    assert_eq!(b.view(c)[1].text, None);

    // Paginación.
    let p1 = b.messages(c, None, 1).unwrap();
    let p2 = b.messages(c, Some(&p1[0].cursor), 1).unwrap();
    assert_eq!(p2[0].text.as_deref(), Some("hola, soy Bruno"));

    // La invitación usada ya no crea nada nuevo.
    let mut z = Node::create("Zoe", &r.url, &clock, 0, None);
    if let Ok(cz) = z.accept_invite(&inv) {
        z.send_text(cz, "intrusa").unwrap();
        z.sync().await;
    }
    a.sync().await;
    assert_eq!(a.conversations().unwrap().len(), 1);

    b.block_contact(c).unwrap();
    a.send_text(c, "¿sigues ahí?").unwrap();
    settle(&mut a, &mut b).await;
    assert_eq!(b.view(c).len(), 2);
    assert_eq!(a.view(c).last().unwrap().status, Status::Sent);
}

/// Cierra el proceso en cada frontera de transacción del guion completo.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn crash_at_every_transaction() {
    async fn script(url: &str, crash_a: i64, crash_b: i64) -> (i64, i64) {
        let clock = new_clock();
        let mut a = Node::create("A", url, &clock, 0, None);
        let mut b = Node::create("B", url, &clock, 0, None);
        for (n, at) in [(&a, crash_a), (&b, crash_b)] {
            n.crash.count.store(0, SeqCst);
            n.crash.at.store(at, SeqCst);
        }
        let inv = loop {
            match a.create_invite().await {
                Ok(i) => break i,
                Err(CoreError::Injected) => a.restart(),
                Err(e) => panic!("{e}"),
            }
        };
        let c = b.attempt(|e| e.accept_invite(&inv));
        b.say(c, "b0");
        settle(&mut a, &mut b).await;
        a.attempt(|e| e.accept_contact(c));
        a.say(c, "a0");
        settle(&mut a, &mut b).await;
        a.attempt(|e| e.rotate_keys(c));
        b.attempt(|e| e.rotate_keys(c));
        a.say(c, "a1");
        b.say(c, "b1");
        a.attempt(|e| e.mark_read(c));
        settle(&mut a, &mut b).await;
        b.say(c, "b2");
        settle(&mut a, &mut b).await;
        clock.fetch_add(30 * MIN, SeqCst); // Vence cualquier espera.
        settle(&mut a, &mut b).await;

        let tag = format!("cierre en a={crash_a} b={crash_b}");
        let mut got = a.texts(c);
        assert_eq!(got, b.texts(c), "{tag}");
        got.sort();
        assert_eq!(got, ["a0", "a1", "b0", "b1", "b2"], "{tag}");
        for n in [&a, &b] {
            for m in n.view(c).iter().filter(|m| m.own) {
                assert!(matches!(m.status, Status::Delivered | Status::Read), "{tag}: {:?}", m.status);
            }
        }
        assert_eq!(a.epoch(c).unwrap(), b.epoch(c).unwrap(), "{tag}");
        (a.crash.count.load(SeqCst), b.crash.count.load(SeqCst))
    }
    let r = relay();
    let (na, nb) = script(&r.url, 0, 0).await;
    println!("fronteras: {na} + {nb}");
    assert!(na > 40 && nb > 40);
    let mut set = tokio::task::JoinSet::new();
    let gate = Arc::new(tokio::sync::Semaphore::new(16));
    let url: Arc<str> = r.url.clone().into();
    for (x, y) in (1..=na).map(|i| (i, 0)).chain((1..=nb).map(|i| (0, i))) {
        let (gate, url) = (gate.clone(), url.clone());
        set.spawn(async move {
            let _p = gate.acquire_owned().await.unwrap();
            script(&url, x, y).await;
        });
    }
    while let Some(r) = set.join_next().await {
        r.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreliable_network() {
    let r = relay();
    let url: Arc<str> = r.url.clone().into();
    let mut set = tokio::task::JoinSet::new();
    for seed in 0..6u64 {
        let url = url.clone();
        set.spawn(async move {
            let (mut a, mut b, c) = pair(&url, (0, 0)).await;
            for (i, n) in [&a, &b].into_iter().enumerate() {
                n.net.rng.store(seed * 1000 + i as u64, SeqCst);
                n.net.lose_request.store(20, SeqCst);
                n.net.lose_response.store(20, SeqCst);
                n.net.duplicate.store(20, SeqCst);
            }
            for i in 0..20 {
                a.say(c, &format!("a{i}"));
                if i % 3 != 0 {
                    b.say(c, &format!("b{i}"));
                }
                if i % 7 == 0 {
                    a.rotate_keys(c).unwrap();
                    b.rotate_keys(c).unwrap();
                }
                a.sync().await;
                b.sync().await;
                a.clock.fetch_add(20_000, SeqCst);
            }
            for _ in 0..60 {
                a.clock.fetch_add(16 * MIN, SeqCst);
                a.sync().await;
                b.sync().await;
            }
            assert_eq!(a.texts(c), b.texts(c), "semilla {seed}");
            assert_eq!(a.texts(c).len(), 33, "semilla {seed}");
            assert_eq!(a.epoch(c).unwrap(), b.epoch(c).unwrap());
            for n in [&a, &b] {
                assert!(n.view(c).iter().filter(|m| m.own).all(|m| m.status == Status::Delivered), "semilla {seed}");
            }
        });
    }
    while let Some(r) = set.join_next().await {
        r.unwrap();
    }
}

#[tokio::test]
async fn concurrent_commits_do_not_fork() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    let start = a.epoch(c).unwrap();
    for i in 0..5 {
        a.rotate_keys(c).unwrap();
        b.rotate_keys(c).unwrap();
        a.say(c, &format!("a{i}"));
        b.say(c, &format!("b{i}"));
        let (x, y) = tokio::join!(a.sync_once(), b.sync_once());
        x.unwrap();
        y.unwrap();
        a.clock.fetch_add(16 * MIN, SeqCst);
        settle(&mut a, &mut b).await;
        assert_eq!(a.epoch(c).unwrap(), b.epoch(c).unwrap());
    }
    assert!(a.epoch(c).unwrap() >= start + 5);
    // Perder una carrera no impide renovar después.
    for first in [true, false] {
        let before = a.epoch(c).unwrap();
        (if first { &a } else { &b }).rotate_keys(c).unwrap();
        settle(&mut a, &mut b).await;
        a.clock.fetch_add(16 * MIN, SeqCst);
        settle(&mut a, &mut b).await;
        assert_eq!((a.epoch(c).unwrap(), b.epoch(c).unwrap()), (before + 1, before + 1));
    }
    assert_eq!(a.texts(c).len(), 10);
    assert_eq!(a.texts(c), b.texts(c));
}

/// Los avisos de commit se limitan a uno por minuto; un mensaje de un epoch
/// futuro debe bastar para leer el log sin esperar.
#[tokio::test]
async fn future_epoch_unblocks_at_once() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    for i in 0..3 {
        a.rotate_keys(c).unwrap();
        a.sync().await;
        a.say(c, &format!("m{i}"));
        a.sync().await;
        b.sync().await;
        assert_eq!(b.texts(c).len(), i + 1);
    }
}

#[tokio::test]
async fn clocks_a_day_apart() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (DAY, -DAY)).await;
    for i in 0..4 {
        a.say(c, &format!("a{i}"));
        b.say(c, &format!("b{i}"));
        settle(&mut a, &mut b).await;
    }
    assert_eq!(a.texts(c).len(), 8);
    assert_eq!(a.texts(c), b.texts(c), "ambos ordenan igual");
}

#[tokio::test]
async fn silent_loss_is_repaired() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    a.net.swallow.store(true, SeqCst);
    a.say(c, "perdido 1");
    a.say(c, "perdido 2");
    a.sync().await;
    a.net.swallow.store(false, SeqCst);
    a.say(c, "llega");
    settle(&mut a, &mut b).await;
    assert_eq!(b.texts(c), ["llega"]);
    a.clock.fetch_add(2 * MIN, SeqCst);
    b.sync().await;
    settle(&mut a, &mut b).await;
    assert_eq!(b.texts(c), ["perdido 1", "perdido 2", "llega"]);
    assert!(a.view(c).iter().all(|m| m.status == Status::Delivered));
}

#[tokio::test]
async fn expired_message_can_be_resent() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    a.net.swallow.store(true, SeqCst);
    a.say(c, "último");
    a.sync().await;
    a.net.swallow.store(false, SeqCst);
    a.clock.fetch_add(15 * DAY, SeqCst);
    a.sync().await;
    let m = a.view(c)[0].clone();
    assert_eq!(m.status, Status::Expired);
    a.resend(m.event_id).unwrap();
    settle(&mut a, &mut b).await;
    assert_eq!(b.view(c)[0].event_id, m.event_id);
    assert_eq!(a.view(c)[0].status, Status::Delivered);
}

#[tokio::test]
async fn simultaneous_invitations() {
    let r = relay();
    let clock = new_clock();
    let mut a = Node::create("A", &r.url, &clock, 0, None);
    let mut b = Node::create("B", &r.url, &clock, 0, None);
    let (ia, ib) = (a.create_invite().await.unwrap(), b.create_invite().await.unwrap());
    let c = a.accept_invite(&ib).unwrap();
    assert_eq!(b.accept_invite(&ia).unwrap(), c, "misma conversación");
    a.say(c, "a0");
    b.say(c, "b0");
    settle(&mut a, &mut b).await;
    a.say(c, "a1");
    b.say(c, "b1");
    settle(&mut a, &mut b).await;
    assert_eq!(a.conversations().unwrap().len(), 1);
    assert_eq!(a.texts(c), b.texts(c));
    assert_eq!(a.texts(c).len(), 4);
    assert_eq!(a.epoch(c).unwrap(), b.epoch(c).unwrap());
}

#[tokio::test]
async fn identity_restored_from_phrase() {
    let r = relay();
    let (a, mut b, c) = pair(&r.url, (0, 0)).await;
    let code = b.safety_code(c).unwrap();
    let a2 = Node::create("Alicia", &r.url, &a.clock, 0, Some(&a.phrase));
    assert_eq!(a.user_id().unwrap(), a2.user_id().unwrap());
    a2.clock.fetch_add(2000, SeqCst);
    let mut a3 = Node::create("Alicia", &r.url, &a.clock, 0, Some(&a.phrase));
    drop((a, a2));
    let inv = a3.create_invite().await.unwrap();
    assert_eq!(b.accept_invite(&inv).unwrap(), c, "es el mismo contacto");
    b.say(c, "bienvenida");
    settle(&mut a3, &mut b).await;
    a3.accept_contact(c).unwrap();
    a3.say(c, "he vuelto");
    settle(&mut a3, &mut b).await;
    assert_eq!(a3.texts(c), ["bienvenida", "he vuelto"]);
    assert_eq!(b.texts(c), ["bienvenida", "he vuelto"]);
    assert_eq!(b.safety_code(c).unwrap(), code);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_over_websocket() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    settle(&mut a, &mut b).await;
    let (ea, eb) = (a.e.clone().unwrap(), b.e.clone().unwrap());
    let tasks: Vec<_> = [ea.clone(), eb.clone()]
        .into_iter()
        .map(|e| tokio::spawn(async move { e.run(|_| {}).await.unwrap() }))
        .collect();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let start = std::time::Instant::now();
    for i in 0..20 {
        ea.send_text(c, &format!("a{i}")).unwrap();
        eb.send_text(c, &format!("b{i}")).unwrap();
    }
    // Un buzón creado con la conexión abierta también debe recibir.
    let inv = tokio::time::timeout(Duration::from_secs(5), ea.create_invite()).await.unwrap().unwrap();
    let mut z = Node::create("Zoe", &r.url, &a.clock, 0, None);
    let cz = z.accept_invite(&inv).unwrap();
    z.say(cz, "hola");
    z.sync().await;
    let done = |e: &Engine, n: usize| {
        let m = e.messages(c, None, 100).unwrap();
        m.len() == n && m.iter().filter(|m| m.own).all(|m| m.status == Status::Delivered)
    };
    while !(done(&ea, 40) && done(&eb, 40) && ea.conversations().unwrap().len() == 2) {
        assert!(start.elapsed() < Duration::from_secs(10), "la entrega en vivo tarda demasiado");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    println!("40 mensajes con acuse en {:?}", start.elapsed());
    tasks.iter().for_each(|t| t.abort());
}

#[tokio::test]
async fn relay_restart_and_lost_mailboxes() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    a.say(c, "antes");
    a.sync().await;
    let url = r.url.clone();
    drop(r);
    b.say(c, "sin relay");
    assert!(b.sync().await.incomplete);
    assert_eq!(b.view(c).last().unwrap().status, Status::Pending);
    // Un relay vacío en la misma dirección: los buzones se recrean solos.
    let host = url.trim_start_matches("http://").to_string();
    let dir = tempfile::tempdir().unwrap();
    let bin = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("relay");
    let child = Command::new(bin)
        .args(["-insecure-no-limits", "-internal", "", "-host", &host, "-listen", &host, "-data"])
        .arg(dir.path())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let _r = RelayProc { child, url, _dir: dir };
    tokio::time::sleep(Duration::from_millis(700)).await;
    for _ in 0..4 {
        a.clock.fetch_add(MIN, SeqCst);
        settle(&mut a, &mut b).await;
    }
    let seen: HashMap<_, _> = a.view(c).into_iter().map(|m| (m.text.unwrap(), m.status)).collect();
    assert!(seen.contains_key("sin relay"), "{seen:?}");
}

/// Pasarela mínima: entrega handles y anota los avisos.
fn fake_gateway() -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{Read, Write};
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let log = Arc::new(std::sync::Mutex::new(vec![]));
    let out = log.clone();
    std::thread::spawn(move || {
        let mut n = 0;
        for s in l.incoming() {
            let mut s = s.unwrap();
            let (mut b, mut buf) = (vec![], [0; 4096]);
            let body = loop {
                let k = s.read(&mut buf).unwrap();
                b.extend_from_slice(&buf[..k]);
                let t = String::from_utf8_lossy(&b).to_lowercase();
                let Some(h) = t.find("\r\n\r\n") else { continue };
                let len: usize = t[..h].split("content-length: ").nth(1).unwrap().lines().next().unwrap().parse().unwrap();
                if b.len() >= h + 4 + len {
                    break String::from_utf8(b[h + 4..].to_vec()).unwrap();
                }
            };
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            let reply = if let Some(c) = v["count"].as_u64() {
                let hs: Vec<_> = (0..c).map(|_| { n += 1; format!("{}-{n}", v["token"].as_str().unwrap()) }).collect();
                serde_json::json!({ "handles": hs }).to_string()
            } else {
                out.lock().unwrap().push(v["handle"].as_str().unwrap().into());
                "{}".into()
            };
            write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len()).unwrap();
        }
    });
    (url, log)
}

#[tokio::test]
async fn push_wakes_only_for_messages() {
    let (gw, log) = fake_gateway();
    let r = relay_with(&["-push-gateways", &gw]);
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    let target = |t: &str| PushTarget::Gateway { url: gw.clone(), token: t.into() };
    let pings = || std::mem::take(&mut *log.lock().unwrap());
    assert_eq!(b.push_accepted().unwrap(), None);
    b.set_push(target("tok")).unwrap();
    assert!(!b.sync().await.incomplete);
    assert_eq!(b.push_accepted().unwrap(), Some(true));

    a.say(c, "despierta");
    a.sync().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let got = pings();
    assert!(got.len() == 1 && got[0].starts_with("tok-"), "{got:?}");

    // Acuses y claves nuevas no despiertan a nadie.
    a.set_push(target("ana")).unwrap();
    a.sync().await;
    b.sync().await;
    b.mark_read(c).unwrap();
    b.rotate_keys(c).unwrap();
    b.sync().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(pings(), Vec::<String>::new());

    // Un token nuevo sustituye al anterior; quitarlo silencia.
    b.set_push(target("nuevo")).unwrap();
    b.sync().await;
    tokio::time::sleep(Duration::from_secs(10)).await; // Intervalo del relay.
    a.say(c, "otra vez");
    a.sync().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let got = pings();
    assert!(got.len() == 1 && got[0].starts_with("nuevo-"), "{got:?}");

    b.set_push(PushTarget::None).unwrap();
    b.sync().await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    a.say(c, "en silencio");
    a.sync().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(pings(), Vec::<String>::new());
    b.sync().await;
    assert_eq!(b.texts(c).len(), 3);
}

#[tokio::test]
async fn push_rejected_by_relay() {
    let (gw, _) = fake_gateway();
    let r = relay();
    let (_a, mut b, _c) = pair(&r.url, (0, 0)).await;
    b.set_push(PushTarget::Gateway { url: gw, token: "t".into() }).unwrap();
    assert!(!b.sync().await.incomplete, "no debe reintentarse sin fin");
    assert_eq!(b.push_accepted().unwrap(), Some(false));
}

/// Con la app recién instalada no hay buzones: la primera invitación debe
/// abrir la conexión en vivo sin esperar a la siguiente pasada.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_invitation_goes_live() {
    let r = relay();
    let clock = new_clock();
    let a = Node::create("A", &r.url, &clock, 0, None);
    let mut b = Node::create("B", &r.url, &clock, 0, None);
    let ea = a.e.clone().unwrap();
    let run = ea.clone();
    let task = tokio::spawn(async move { run.run(|_| {}).await.unwrap() });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let inv = ea.create_invite().await.unwrap();
    let c = b.accept_invite(&inv).unwrap();
    b.say(c, "hola");
    b.sync().await;
    let start = std::time::Instant::now();
    while ea.conversations().unwrap().is_empty() {
        assert!(start.elapsed() < Duration::from_secs(5), "no llega en vivo");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    task.abort();
}
