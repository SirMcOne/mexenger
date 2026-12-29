//! Adjuntos: envío, reanudación, borrado, caducidad y archivo.

mod common;

use std::path::Path;
use std::sync::atomic::Ordering::SeqCst;

use common::*;
use core_rs::*;

const CHUNK: usize = 4 << 20;
const JPEG: [u8; 4] = [0xff, 0xd8, 0xff, 0xe0];

fn content(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i ^ i >> 8 ^ i >> 16) as u8).collect()
}
fn info(name: &str) -> NewFile {
    NewFile { name: name.into(), mime: "image/jpeg".into(), thumbnail: Some(JPEG.into()) }
}
fn read(n: &Node, id: Id16) -> Vec<u8> {
    let (mut r, v) = n.open_file(id).unwrap();
    let (mut out, step) = (vec![], 700_001);
    loop {
        let b = r.read_at(out.len() as u64, step).unwrap();
        if b.is_empty() {
            assert_eq!(out.len() as u64, v.size);
            return out;
        }
        out.extend(b);
    }
}
fn last(n: &Node, c: Id32) -> (Id16, FileView) {
    let m = n.view(c).pop().unwrap();
    (m.event_id, m.file.expect("no es un archivo"))
}
/// Archivos en disco de la carpeta de adjuntos.
fn on_disk(n: &Node) -> usize {
    std::fs::read_dir(n.dir.path().join("db.media")).unwrap().count()
}
fn blobs(r: &RelayProc) -> usize {
    fn count(p: &Path) -> usize {
        std::fs::read_dir(p).unwrap().map(|e| e.unwrap().path()).map(|p| if p.is_dir() { count(&p) } else { 1 }).sum()
    }
    count(&r._dir.path().join("blobs"))
}
fn later(n: &Node, ms: i64) {
    n.clock.fetch_add(ms, SeqCst);
}

#[tokio::test(flavor = "multi_thread")]
async fn send_and_receive() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    let data = content(CHUNK + 12_345);
    let id = a.send_file(c, &data[..], info("../foto\u{202e}.jpg")).unwrap();
    let (vid, v) = last(&a, c);
    assert_eq!((vid, v.state, v.progress, &*v.name), (id, FileState::Uploading, 0, "_foto.jpg"));
    assert!(b.view(c).is_empty());
    assert_eq!(read(&a, id), data);

    settle(&mut a, &mut b).await;
    assert_eq!(a.view(c).len(), 1, "ocupa el mismo lugar que el envío");
    assert_eq!(a.view(c)[0].status, Status::Delivered);
    let (bid, v) = last(&b, c);
    assert_eq!((bid, v.state, v.size as usize), (id, FileState::Ready, data.len()));
    assert_eq!(v.thumbnail.as_deref(), Some(&JPEG[..]));
    assert_eq!(read(&b, id), data);
    let k = &b.conversations().unwrap()[0];
    assert_eq!((k.last_text.as_deref(), k.last_file.as_deref(), k.unread), (None, Some("_foto.jpg"), 1));
    b.mark_read(c).unwrap();
    settle(&mut a, &mut b).await;
    assert_eq!(a.view(c)[0].status, Status::Read);
    assert!(a.edit_message(c, id, "x").is_err(), "un archivo no se edita");

    // Ni el nombre ni el contenido quedan en claro.
    for f in std::fs::read_dir(b.dir.path().join("db.media")).unwrap() {
        let raw = std::fs::read(f.unwrap().path()).unwrap();
        assert!(!raw.windows(64).any(|w| w == &data[4096..4160]));
        assert_eq!((raw.len() - 80) % (64 << 10), 0, "el tamaño queda redondeado");
    }

    // Borrar retira todas las copias.
    assert_eq!(blobs(&r), 2);
    a.delete_message(c, id).unwrap();
    settle(&mut a, &mut b).await;
    for n in [&a, &b] {
        let m = n.view(c).pop().unwrap();
        assert!(m.text.is_none() && m.file.is_none());
        assert_eq!(on_disk(n), 0);
        assert!(matches!(n.open_file(id), Err(CoreError::NotFound)));
    }
    assert_eq!(blobs(&r), 0);
}

/// Lo que recibió una versión sin adjuntos aparece al actualizar.
#[tokio::test(flavor = "multi_thread")]
async fn received_before_updating() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    let id = a.send_file(c, &b"hola"[..], info("a.jpg")).unwrap();
    a.sync().await;
    b.sync_once().await.unwrap();
    b.e = None;
    {
        // Así lo dejaba la versión anterior: el evento, sin vista ni acuse.
        let db = rusqlite::Connection::open(b.dir.path().join("db")).unwrap();
        db.execute_batch(&format!("PRAGMA key = \"x'{}'\";", "07".repeat(32))).unwrap();
        for t in ["media", "messages", "pending_receipts"] {
            db.execute_batch(&format!("DELETE FROM {t}")).unwrap();
        }
    }
    b.restart();
    assert_eq!(last(&b, c).0, id);
    settle(&mut a, &mut b).await;
    assert_eq!(read(&b, id), b"hola");
    assert_eq!(a.view(c).pop().unwrap().status, Status::Delivered);
    b.restart();
    assert_eq!(b.view(c).len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn sizes_and_limits() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    for n in [0, 1, 65_536, 65_537, CHUNK] {
        let data = content(n);
        a.send_file(c, &data[..], NewFile { name: "x".into(), mime: "??".into(), thumbnail: None }).unwrap();
        settle(&mut a, &mut b).await;
        let (id, v) = last(&b, c);
        assert_eq!((v.state, &*v.mime), (FileState::Ready, "application/octet-stream"), "{n}");
        assert_eq!(read(&b, id), data);
    }
    let huge = std::io::Read::take(std::io::repeat(7), (100 << 20) + 1);
    assert!(matches!(a.send_file(c, huge, info("x")), Err(CoreError::Invalid(_))));
    let bad = NewFile { name: "x".into(), mime: "a/b".into(), thumbnail: Some(b"<svg>".into()) };
    assert!(a.send_file(c, &b"x"[..], bad).is_err());
    assert_eq!(on_disk(&a), 5, "un intento fallido no deja restos");

    // Lo grande espera a que se pida.
    let big = content(3 * CHUNK);
    let id = a.send_file(c, &big[..], info("vídeo.mp4")).unwrap();
    settle(&mut a, &mut b).await;
    assert_eq!(last(&b, c).1.state, FileState::Remote);
    b.download_file(id).unwrap();
    assert_eq!(last(&b, c).1.state, FileState::Downloading);
    b.sync().await;
    assert_eq!(read(&b, id), big);
}

/// Un cierre en cualquier transacción, en cualquiera de los dos, no pierde ni
/// repite el mensaje.
#[tokio::test(flavor = "multi_thread")]
async fn crash_everywhere() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    let data = content(CHUNK + 1);
    let mut sent = 0;
    for who in 0..2 {
        for at in 1.. {
            for n in [&a, &b] {
                n.crash.count.store(0, SeqCst);
            }
            [&a, &b][who].crash.at.store(at, SeqCst);
            let name = format!("{who}-{at}.jpg");
            if a.send_file(c, &data[..], info(&name)).is_err() {
                a.restart();
            }
            let queued = a.view(c).len() > sent;
            assert_eq!(on_disk(&a), sent + queued as usize, "archivo sin mensaje");
            sent += queued as usize;
            settle(&mut a, &mut b).await;
            let fired = [&a, &b][who].crash.count.load(SeqCst) >= at;
            [&a, &b][who].crash.at.store(0, SeqCst);
            assert_eq!((a.view(c).len(), b.view(c).len()), (sent, sent), "{name}");
            if queued {
                let (id, v) = last(&b, c);
                assert_eq!((&*v.name, v.state), (&*name, FileState::Ready));
                assert_eq!(read(&b, id), data);
            }
            assert_eq!((on_disk(&a), on_disk(&b)), (sent, sent));
            if !fired {
                break;
            }
        }
    }
    assert!(sent > 10, "{sent}");
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_network_resumes() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    let data = content(2 * CHUNK + 9);
    a.send_file(c, &data[..], info("a.jpg")).unwrap();
    for n in [&a, &b] {
        n.net.lose_request.store(25, SeqCst);
        n.net.lose_response.store(25, SeqCst);
    }
    for i in 0.. {
        settle(&mut a, &mut b).await;
        later(&a, 2 * MIN);
        if b.view(c).last().is_some_and(|m| m.file.as_ref().unwrap().state == FileState::Ready) {
            break;
        }
        assert!(i < 200);
    }
    assert_eq!(read(&b, last(&b, c).0), data);
    assert_eq!(b.view(c).len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_and_quota() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    a.net.blobs_full.store(true, SeqCst);
    let id = a.send_file(c, &content(10)[..], info("a.jpg")).unwrap();
    a.send_text(c, "después").unwrap();
    for _ in 0..4 {
        settle(&mut a, &mut b).await;
        later(&a, 90 * MIN);
    }
    let v = a.view(c).into_iter().find(|m| m.event_id == id).unwrap().file.unwrap();
    assert!(v.stalled && v.state == FileState::Uploading);
    assert_eq!(b.texts(c), ["después"], "los mensajes no esperan a los archivos");
    a.delete_message(c, id).unwrap();
    a.net.blobs_full.store(false, SeqCst);
    settle(&mut a, &mut b).await;
    assert_eq!((a.texts(c), b.texts(c)), (vec!["después".to_string()], vec!["después".to_string()]));
    assert_eq!((on_disk(&a), blobs(&r)), (0, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn tampering_and_strangers() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    b.net.tamper.store(true, SeqCst);
    let id = a.send_file(c, &content(500)[..], info("a.jpg")).unwrap();
    settle(&mut a, &mut b).await;
    assert_eq!(last(&b, c).1.state, FileState::Requested, "nunca se da por bueno");
    assert!(b.open_file(id).is_err());
    b.net.tamper.store(false, SeqCst);
    later(&b, 10 * MIN);
    settle(&mut a, &mut b).await;
    assert_eq!(read(&b, id), content(500));

    // De una solicitud no se descarga nada hasta aceptarla.
    let mut x = Node::create("Extraña", &r.url, &a.clock, 0, None);
    let inv = a.create_invite().await.unwrap();
    let cx = x.accept_invite(&inv).unwrap();
    settle(&mut x, &mut a).await;
    let id = x.send_file(cx, &content(500)[..], info("a.jpg")).unwrap();
    settle(&mut x, &mut a).await;
    assert_eq!(last(&a, cx).1.state, FileState::Remote);
    assert!(a.download_file(id).is_err());
    assert!(a.send_file(cx, &b"x"[..], info("a")).is_err());
    a.accept_contact(cx).unwrap();
    a.download_file(id).unwrap();
    settle(&mut x, &mut a).await;
    assert_eq!(read(&a, id), content(500));
}

#[tokio::test(flavor = "multi_thread")]
async fn expired_blob_is_requested_again() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    b.net.blobs_gone.store(true, SeqCst);
    let id = a.send_file(c, &content(CHUNK + 5)[..], info("a.jpg")).unwrap();
    a.sync().await;
    let puts = a.net.blob_puts.load(SeqCst);
    settle(&mut a, &mut b).await;
    assert_eq!(last(&b, c).1.state, FileState::Requested);
    assert_eq!(a.net.blob_puts.load(SeqCst), puts + 2, "se sube otra vez, entero y una sola vez");
    assert_eq!(a.view(c).len(), 1);

    b.net.blobs_gone.store(false, SeqCst);
    later(&b, 10 * MIN);
    settle(&mut a, &mut b).await;
    assert_eq!(read(&b, id), content(CHUNK + 5));

    // Si nadie responde se deja de buscar, y se puede volver a intentar.
    b.net.blobs_gone.store(true, SeqCst);
    let id = a.send_file(c, &content(5)[..], info("b.jpg")).unwrap();
    a.sync().await;
    for _ in 0..20 {
        b.sync().await;
        later(&b, 8 * 60 * MIN);
    }
    assert_eq!(last(&b, c).1.state, FileState::Missing);
    b.net.blobs_gone.store(false, SeqCst);
    b.download_file(id).unwrap();
    settle(&mut a, &mut b).await;
    assert_eq!(read(&b, id), content(5));
}

async fn archive(n: &mut Node) {
    for _ in 0..200 {
        match n.archive_now().await {
            Ok(()) => return,
            Err(CoreError::Injected) => n.restart(),
            Err(CoreError::Storage(_)) => {}
            Err(e) => panic!("{e}"),
        }
    }
    panic!("no termina de archivar");
}
fn webdav() -> Storage {
    Storage::WebDav { url: "https://dav.test/yo".into(), user: "yo".into(), password: "secreto".into() }
}
fn stored(n: &Node) -> usize {
    n.net.dav.lock().unwrap().keys().filter(|k| k.contains("/media/")).count()
}

#[tokio::test(flavor = "multi_thread")]
async fn archive_and_recovery() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    a.set_archive(webdav(), None).await.unwrap();
    let data = content(CHUNK + 77);
    let mine = a.send_file(c, &data[..], info("mía.jpg")).unwrap();
    settle(&mut a, &mut b).await;
    let theirs = b.send_file(c, &content(99)[..], info("suya.jpg")).unwrap();
    let gone = b.send_file(c, &content(98)[..], info("fuera.jpg")).unwrap();
    settle(&mut a, &mut b).await;

    // Con fallos y cierres, se acaba guardando todo una sola vez.
    a.net.lose_request.store(20, SeqCst);
    a.net.lose_response.store(20, SeqCst);
    for at in 1..12 {
        a.crash.count.store(0, SeqCst);
        a.crash.at.store(at, SeqCst);
        archive(&mut a).await;
    }
    a.crash.at.store(0, SeqCst);
    a.net.lose_request.store(0, SeqCst);
    a.net.lose_response.store(0, SeqCst);
    archive(&mut a).await;
    assert_eq!((stored(&a), a.archive_status().unwrap().pending_files), (4, 0));
    {
        let dav = a.net.dav.lock().unwrap();
        assert!(!dav.keys().any(|k| k.contains(&mine.to_string())), "los nombres no revelan el mensaje");
    }
    // Lo que falte se repone.
    a.net.dav.lock().unwrap().retain(|k, _| !k.contains("/media/"));
    archive(&mut a).await;
    archive(&mut a).await;
    assert_eq!(stored(&a), 4);
    // Lo eliminado desaparece también de allí.
    b.delete_message(c, gone).unwrap();
    settle(&mut a, &mut b).await;
    archive(&mut a).await;
    assert_eq!(stored(&a), 3);

    // Equipo nuevo, con el relay ya sin los archivos.
    let mut n = Node::create("Alicia", &r.url, &a.clock, 0, Some(&a.phrase));
    n.net = a.net.clone();
    n.restart();
    n.net.blobs_gone.store(true, SeqCst);
    n.set_archive(webdav(), Some(&a.phrase)).await.unwrap();
    archive(&mut n).await;
    let v: Vec<_> = n.view(c).into_iter().map(|m| (m.event_id, m.file.map(|f| f.state))).collect();
    assert_eq!(v, [(mine, Some(FileState::Remote)), (theirs, Some(FileState::Remote)), (gone, None)]);
    for (id, want) in [(mine, data), (theirs, content(99))] {
        n.download_file(id).unwrap();
        n.sync().await;
        assert_eq!(read(&n, id), want);
    }
    archive(&mut n).await;
    assert_eq!(stored(&n), 3, "no se duplica");
}

#[tokio::test(flavor = "multi_thread")]
async fn own_devices() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    let mut s = Node::empty(&a.clock, 0);
    s.e = Some(Engine::link(&s.dir.path().join("db"), &[7; 32], "Portátil", &r.url, None, s.options()).unwrap());
    a.approve_device(&s.link_uri().await.unwrap()).unwrap();
    for _ in 0..4 {
        settle(&mut a, &mut s).await;
        settle(&mut a, &mut b).await;
    }
    let id = a.send_file(c, &content(321)[..], info("a.jpg")).unwrap();
    for _ in 0..2 {
        settle(&mut a, &mut s).await;
        settle(&mut b, &mut s).await;
    }
    let m = s.view(c).pop().unwrap();
    assert!(m.own && m.event_id == id);
    assert_eq!((read(&s, id), read(&b, id)), (content(321), content(321)));
    // Borrar desde el otro dispositivo también retira lo que subió este.
    s.delete_message(c, id).unwrap();
    settle(&mut a, &mut s).await;
    assert_eq!((on_disk(&a), on_disk(&s), blobs(&r)), (0, 0, 0));

    // Quien envió desaparece: responde el que queda.
    b.net.blobs_gone.store(true, SeqCst);
    let id = s.send_file(c, &content(322)[..], info("b.jpg")).unwrap();
    for _ in 0..2 {
        settle(&mut a, &mut s).await;
    }
    a.revoke_device(s.devices().unwrap().iter().find(|d| d.this).unwrap().device_id).unwrap();
    a.sync().await;
    let puts = a.net.blob_puts.load(SeqCst);
    for _ in 0..3 {
        settle(&mut a, &mut b).await;
    }
    assert_eq!(a.net.blob_puts.load(SeqCst), puts + 1);
    b.net.blobs_gone.store(false, SeqCst);
    later(&b, 10 * MIN);
    settle(&mut a, &mut b).await;
    assert_eq!(read(&b, id), content(322));
}

/// Con `run`, todo ocurre solo.
#[tokio::test(flavor = "multi_thread")]
async fn live() {
    let r = relay();
    let (a, b, c) = pair(&r.url, (0, 0)).await;
    let (x, y) = (a.e.clone().unwrap(), b.e.clone().unwrap());
    let run = [tokio::spawn(async move { x.run(|_| {}).await }), tokio::spawn(async move { y.run(|_| {}).await })];
    let id = a.send_file(c, &content(CHUNK + 1)[..], info("a.jpg")).unwrap();
    let ready = |n: &Node| n.view(c).last().and_then(|m| m.file.clone()).is_some_and(|f| f.state == FileState::Ready);
    for i in 0.. {
        if ready(&b) {
            break;
        }
        assert!(i < 300, "no llegó");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(read(&b, id), content(CHUNK + 1));
    run.iter().for_each(|t| t.abort());
}
