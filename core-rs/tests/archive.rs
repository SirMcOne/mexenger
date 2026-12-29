//! Archivo en el almacenamiento del usuario: historial, recuperación y vuelta
//! a las conversaciones.

mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::SeqCst;
use std::sync::Arc;

use common::*;
use core_rs::*;

fn folder(p: &Path) -> Storage {
    Storage::Folder { path: p.to_str().unwrap().into() }
}
fn webdav() -> Storage {
    Storage::WebDav { url: "https://dav.test/yo".into(), user: "yo".into(), password: "secreto".into() }
}

/// Archivos bajo una carpeta, con ruta relativa.
fn files(root: &Path) -> BTreeSet<PathBuf> {
    let (mut out, mut todo) = (BTreeSet::new(), vec![root.to_path_buf()]);
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(d).unwrap().map(|e| e.unwrap().path()) {
            if e.is_dir() { todo.push(e) } else { out.insert(e.strip_prefix(root).unwrap().into()); }
        }
    }
    out
}
fn segments(root: &Path) -> Vec<PathBuf> {
    files(root).into_iter().filter(|f| f.extension().is_some_and(|x| x == "seg")).collect()
}

/// Repite una operación con red, reabriendo tras un cierre simulado.
async fn archive(n: &mut Node) {
    for _ in 0..200 {
        match n.archive_now().await {
            Ok(()) => return,
            Err(CoreError::Injected) => n.restart(),
            Err(CoreError::Storage(_)) => {}
            Err(e) => panic!("{e}"),
        }
    }
    panic!("no termina de archivar: {:?}", n.archive_status().unwrap());
}
async fn set(n: &mut Node, s: Storage, phrase: Option<&str>) {
    for _ in 0..200 {
        match n.set_archive(s.clone(), phrase).await {
            Ok(()) => return,
            Err(CoreError::Injected) => n.restart(),
            Err(CoreError::Storage(_)) => {}
            Err(e) => panic!("{e}"),
        }
    }
    panic!("no se pudo configurar");
}

/// La misma identidad en un equipo nuevo, tras perder el anterior.
async fn recover(lost: &Node, relay: &str, s: Storage) -> Node {
    let mut n = Node::create("Alicia", relay, &lost.clock, 0, Some(&lost.phrase));
    let r = n.set_archive(s.clone(), None).await;
    assert!(matches!(r, Err(CoreError::PhraseNeeded)), "{r:?}");
    set(&mut n, s, Some(&lost.phrase)).await;
    archive(&mut n).await;
    n
}

async fn history(a: &mut Node, b: &mut Node, c: Id32) {
    a.send_text(c, "primero").unwrap();
    b.send_text(c, "segundo").unwrap();
    let id = a.send_text(c, "con errata").unwrap();
    a.edit_message(c, id, "sin errata").unwrap();
    let gone = b.send_text(c, "borrado").unwrap();
    settle(a, b).await;
    b.delete_message(c, gone).unwrap();
    settle(a, b).await;
    a.mark_read(c).unwrap();
    b.mark_read(c).unwrap();
    a.mark_verified(c, true).unwrap();
    settle(a, b).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_from_phrase() {
    let r = relay();
    // El reloj del teléfono que se perderá va dos minutos adelantado.
    let (mut a, mut b, c) = pair(&r.url, (2 * MIN, 0)).await;
    let dir = tempfile::tempdir().unwrap();
    history(&mut a, &mut b, c).await;
    a.set_archive(folder(dir.path()), None).await.unwrap();
    a.archive_now().await.unwrap();
    let s = a.archive_status().unwrap();
    assert_eq!((s.pending, s.restoring, s.missing, s.error), (0, false, 0, None));
    let before = a.view(c);
    let old = segments(dir.path());

    // Se pierde el teléfono; Bruno sigue escribiendo.
    let lost = a;
    b.send_text(c, "¿sigues ahí?").unwrap();
    b.sync().await;

    let wrong = Node::create("Alicia", &r.url, &lost.clock, 0, Some(&lost.phrase));
    let bad = wrong.set_archive(folder(dir.path()), Some(&generate_phrase())).await;
    assert!(matches!(bad, Err(CoreError::Invalid("frase de recuperación"))), "{bad:?}");
    assert!(wrong.archive_status().unwrap().storage.is_none());

    let mut a = recover(&lost, &r.url, folder(dir.path())).await;
    let v = |m: &[MessageView]| m.iter().map(|m| (m.event_id, m.own, m.text.clone(), m.edited, m.status)).collect::<Vec<_>>();
    assert_eq!(v(&a.view(c)), v(&before));
    let k = &a.conversations().unwrap()[0];
    assert_eq!((k.contact, k.verified, k.unread, k.usable, k.rejoining), (ContactState::Accepted, true, 0, false, true));
    assert_eq!(k.peer_name, "Bruno");
    // Lo del equipo perdido ya está en la carpeta del nuevo.
    assert!(old.iter().all(|f| !segments(dir.path()).contains(f)));

    // Vuelve a la conversación sin otra invitación, y recibe lo que faltaba.
    for _ in 0..3 {
        settle(&mut a, &mut b).await;
    }
    assert!(a.conversations().unwrap()[0].usable && !a.conversations().unwrap()[0].rejoining);
    assert_eq!(a.texts(c).last().unwrap(), "¿sigues ahí?");
    a.send_text(c, "ya he vuelto").unwrap();
    settle(&mut a, &mut b).await;
    b.send_text(c, "¡bien!").unwrap();
    settle(&mut a, &mut b).await;
    let view = b.view(c);
    assert_eq!(view.iter().filter(|m| m.notice.as_ref().is_some_and(|x| x.kind == NoticeKind::DeviceAdded)).count(), 1, "Bruno recibe un aviso");
    assert!(!b.conversations().unwrap()[0].verified && b.safety_code(c).unwrap() == a.safety_code(c).unwrap());
    let plain = |n: &Node| n.view(c).into_iter().filter(|m| m.notice.is_none()).map(|m| m.text).collect::<Vec<_>>();
    assert_eq!(plain(&a), plain(&b));
    assert!(b.view(c).iter().filter(|m| m.own).all(|m| m.status >= Status::Delivered || m.text.is_none()), "{view:?}");

    // Y se puede volver a recuperar desde lo que escribió el segundo equipo.
    a.archive_now().await.unwrap();
    let again = recover(&a, &r.url, folder(dir.path())).await;
    assert_eq!(plain(&again), plain(&a));
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_readable_in_storage() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    let dir = tempfile::tempdir().unwrap();
    history(&mut a, &mut b, c).await;
    a.set_archive(folder(dir.path()), None).await.unwrap();
    a.archive_now().await.unwrap();
    let all = files(dir.path());
    assert!(all.len() >= 2);
    let ids: Vec<_> = [a.user_id().unwrap().to_string(), c.to_string(), a.devices().unwrap()[0].device_id.to_string()].to_vec();
    for f in all {
        let name = f.to_str().unwrap();
        assert!(ids.iter().all(|i| !name.contains(i)), "{name}");
        let b = std::fs::read(dir.path().join(&f)).unwrap();
        for word in ["primero", "Bruno", "Alicia", "127.0.0.1"] {
            assert!(!b.windows(word.len()).any(|w| w == word.as_bytes()), "{name}: {word}");
        }
    }
}

/// Un borrado también desaparece de lo ya subido.
#[tokio::test(flavor = "multi_thread")]
async fn deletion_rewrites_segments() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    let dir = tempfile::tempdir().unwrap();
    let id = a.send_text(c, "me arrepiento").unwrap();
    a.send_text(c, "esto queda").unwrap();
    settle(&mut a, &mut b).await;
    a.set_archive(folder(dir.path()), None).await.unwrap();
    a.archive_now().await.unwrap();
    let old = segments(dir.path());
    a.delete_message(c, id).unwrap();
    a.archive_now().await.unwrap();
    assert!(segments(dir.path()).iter().all(|s| !old.contains(s)), "el segmento con el texto se sustituyó");
    let n = recover(&a, &r.url, folder(dir.path())).await;
    assert_eq!(n.texts(c), ["∅", "esto queda"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn small_segments_are_merged() {
    let r = relay();
    let (a, _b, c) = pair(&r.url, (0, 0)).await;
    let dir = tempfile::tempdir().unwrap();
    a.set_archive(folder(dir.path()), None).await.unwrap();
    for i in 0..80 {
        a.send_text(c, &i.to_string()).unwrap();
        a.archive_now().await.unwrap();
    }
    let n = segments(dir.path()).len();
    assert!(n <= 33, "{n}");
    let x = recover(&a, &r.url, folder(dir.path())).await;
    assert_eq!(x.texts(c), (0..80).map(|i| i.to_string()).collect::<Vec<_>>());
    assert_eq!(x.archive_status().unwrap().missing, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn damage_is_repaired_or_reported() {
    let r = relay();
    let (a, _b, c) = pair(&r.url, (0, 0)).await;
    let dir = tempfile::tempdir().unwrap();
    a.set_archive(folder(dir.path()), None).await.unwrap();
    for t in ["uno", "dos", "tres"] {
        a.send_text(c, t).unwrap();
        a.archive_now().await.unwrap();
    }
    // Con el dispositivo vivo, lo que falte se repone.
    let path = |i: usize| dir.path().join(&segments(dir.path())[i]);
    let total = segments(dir.path()).len();
    std::fs::remove_file(path(total - 2)).unwrap();
    a.archive_now().await.unwrap();
    assert_eq!(recover(&a, &r.url, folder(dir.path())).await.texts(c), ["uno", "dos", "tres"]);

    // Sin él, se recupera el resto y se avisa. No se borra lo que no se leyó.
    let dir = tempfile::tempdir().unwrap();
    a.set_archive(folder(dir.path()), None).await.unwrap();
    a.archive_now().await.unwrap();
    for t in ["cuatro", "cinco", "seis"] {
        a.send_text(c, t).unwrap();
        a.archive_now().await.unwrap();
    }
    let s = segments(dir.path());
    let n = s.len();
    std::fs::remove_file(dir.path().join(&s[n - 3])).unwrap();
    let mut b = std::fs::read(dir.path().join(&s[n - 2])).unwrap();
    b[100] ^= 1;
    std::fs::write(dir.path().join(&s[n - 2]), b).unwrap();
    let x = recover(&a, &r.url, folder(dir.path())).await;
    assert_eq!(x.texts(c), ["uno", "dos", "tres", "seis"]);
    assert_eq!(x.archive_status().unwrap().missing, 2);
    assert!(segments(dir.path()).contains(&s[n - 2]), "lo ilegible se conserva");
}

/// Dos dispositivos propios que comparten archivo, y su revocación.
#[tokio::test(flavor = "multi_thread")]
async fn history_reaches_new_devices() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    history(&mut a, &mut b, c).await;
    a.set_archive(webdav(), None).await.unwrap();
    a.archive_now().await.unwrap();

    let mut d = Node::empty(&a.clock, 0);
    d.net = Arc::new(Net { dav: a.net.dav.clone(), ..Default::default() });
    d.e = Some(Engine::link(&d.dir.path().join("db"), &[7; 32], "Portátil", &r.url, None, d.options()).unwrap());
    a.approve_device(&d.link_uri().await.unwrap()).unwrap();
    for _ in 0..6 {
        d.sync().await;
        a.sync().await;
        b.sync().await;
    }
    let plain = |n: &Node| n.view(c).into_iter().filter(|m| m.notice.is_none()).map(|m| (m.text, m.status)).collect::<Vec<_>>();
    assert_eq!(plain(&d), plain(&a), "recibe el historial sin configurar nada");
    assert_eq!(d.conversations().unwrap()[0].unread, 0);
    assert_eq!(d.archive_status().unwrap().storage, a.archive_status().unwrap().storage);
    assert_eq!(d.archive_status().unwrap().pending, 0, "no vuelve a subir lo que ya está");

    // Lo que solo vio el portátil sobrevive a su revocación.
    d.archive_now().await.unwrap();
    let keys = |n: &Node| n.net.dav.lock().unwrap().keys().filter(|k| k.contains("/keys/")).count();
    assert_eq!(keys(&a), 1);
    let id = a.devices().unwrap().iter().find(|d| !d.this).unwrap().device_id;
    a.revoke_device(id).unwrap();
    for _ in 0..4 {
        a.sync().await;
        d.sync().await;
        b.sync().await;
    }
    a.archive_now().await.unwrap();
    assert_eq!(keys(&a), 2, "clave nueva tras excluirlo");
    assert!(d.archive_status().unwrap().storage.is_none(), "el excluido olvida las credenciales");
    let dirs: BTreeSet<_> = a.net.dav.lock().unwrap().keys().filter_map(|k| Some(k.split_once("/log/")?.1.split('/').next()?.to_string())).collect();
    assert_eq!(dirs.len(), 1, "su carpeta se absorbió");

    let mut n = Node::empty(&a.clock, 0);
    n.net = Arc::new(Net { dav: a.net.dav.clone(), ..Default::default() });
    let p = Profile { display_name: "Alicia".into(), device_name: "x".into(), relay_url: r.url.clone(), access_code: None };
    n.e = Some(Engine::create(&n.dir.path().join("db"), &[7; 32], p, Some(&a.phrase), n.options()).unwrap().0);
    n.set_archive(webdav(), Some(&a.phrase)).await.unwrap();
    n.archive_now().await.unwrap();
    assert_eq!(plain(&n), plain(&a));

    // Desactivarlo se comparte y no borra nada.
    let before = a.net.dav.lock().unwrap().len();
    a.disable_archive().unwrap();
    a.send_text(c, "sin copia").unwrap();
    a.sync().await;
    assert!(a.archive_status().unwrap().storage.is_none());
    assert_eq!(a.net.dav.lock().unwrap().len(), before);
}

/// El contacto tiene dos dispositivos: ambos siguen a la cuenta recuperada.
#[tokio::test(flavor = "multi_thread")]
async fn rejoin_reaches_every_device_of_the_contact() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    let mut b2 = Node::empty(&a.clock, 0);
    b2.e = Some(Engine::link(&b2.dir.path().join("db"), &[7; 32], "Portátil", &r.url, None, b2.options()).unwrap());
    b.approve_device(&b2.link_uri().await.unwrap()).unwrap();
    for _ in 0..6 {
        b2.sync().await;
        b.sync().await;
        a.sync().await;
    }
    let dir = tempfile::tempdir().unwrap();
    a.set_archive(folder(dir.path()), None).await.unwrap();
    a.archive_now().await.unwrap();
    let mut a = recover(&a, &r.url, folder(dir.path())).await;
    for _ in 0..6 {
        a.sync().await;
        b2.sync().await;
        b.sync().await;
    }
    a.send_text(c, "de Alicia").unwrap();
    b.send_text(c, "del móvil").unwrap();
    b2.send_text(c, "del portátil").unwrap();
    for _ in 0..4 {
        a.sync().await;
        b2.sync().await;
        b.sync().await;
    }
    for (name, n) in [("a", &a), ("b", &b), ("b2", &b2)] {
        let t: BTreeSet<_> = n.view(c).into_iter().filter_map(|m| m.text).collect();
        assert_eq!(t, ["de Alicia", "del móvil", "del portátil"].map(String::from).into(), "{name}");
    }
}

/// Un contacto bloqueado no vuelve solo, y nadie más puede usar el aviso.
#[tokio::test(flavor = "multi_thread")]
async fn rejoin_respects_blocks() {
    let r = relay();
    let (a, mut b, c) = pair(&r.url, (0, 0)).await;
    let dir = tempfile::tempdir().unwrap();
    a.set_archive(folder(dir.path()), None).await.unwrap();
    a.archive_now().await.unwrap();
    b.block_contact(c).unwrap();
    let mut a = recover(&a, &r.url, folder(dir.path())).await;
    for _ in 0..3 {
        settle(&mut a, &mut b).await;
    }
    assert!(!a.conversations().unwrap()[0].usable);
    assert_eq!(b.conversations().unwrap()[0].contact, ContactState::Blocked);

    // Si cambia de opinión, el siguiente aviso lo resuelve. Los demás sobran.
    b.accept_contact(c).unwrap();
    for day in [2, 4, 8] {
        a.clock.fetch_add(day * 24 * 60 * MIN, SeqCst);
        for _ in 0..3 {
            settle(&mut a, &mut b).await;
        }
        assert!(a.conversations().unwrap()[0].usable);
    }
    assert_eq!(b.view(c).iter().filter(|m| m.notice.is_some()).count(), 1);
}

/// Sin conexión con el almacenamiento, los mensajes siguen funcionando.
#[tokio::test(flavor = "multi_thread")]
async fn storage_failures_do_not_stop_messages() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    a.net.dav_down.store(true, SeqCst);
    assert!(matches!(a.set_archive(webdav(), None).await, Err(CoreError::Storage(_))));
    assert!(a.archive_status().unwrap().storage.is_none(), "no se activa sin comprobarlo");
    a.net.dav_down.store(false, SeqCst);
    a.set_archive(webdav(), None).await.unwrap();
    a.net.dav_down.store(true, SeqCst);
    a.send_text(c, "hola").unwrap();
    a.clock.fetch_add(10 * MIN, SeqCst);
    let s = a.sync().await;
    assert!(!s.incomplete, "el archivo no cuenta como mensaje pendiente");
    b.sync().await;
    assert_eq!(b.texts(c), ["hola"]);
    let st = a.archive_status().unwrap();
    assert!(st.error.is_some() && st.pending > 0);
    a.net.dav_down.store(false, SeqCst);
    a.clock.fetch_add(2 * 60 * MIN, SeqCst);
    a.sync().await;
    let st = a.archive_status().unwrap();
    assert_eq!((st.pending, st.error), (0, None));
}

/// Archivar y recuperar con la red fallando.
#[tokio::test(flavor = "multi_thread")]
async fn unreliable_storage() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    for seed in 0..6 {
        a.net.rng.store(seed, SeqCst);
        a.net.lose_request.store(15, SeqCst);
        a.net.lose_response.store(15, SeqCst);
        a.say(c, &format!("n{seed}"));
        set(&mut a, webdav(), None).await;
        archive(&mut a).await;
    }
    a.net.lose_request.store(0, SeqCst);
    a.net.lose_response.store(0, SeqCst);
    settle(&mut a, &mut b).await;
    let mut n = Node::create("Alicia", &r.url, &a.clock, 0, Some(&a.phrase));
    n.net = Arc::new(Net { dav: a.net.dav.clone(), ..Default::default() });
    n.restart();
    n.net.lose_request.store(15, SeqCst);
    n.net.lose_response.store(15, SeqCst);
    set(&mut n, webdav(), Some(&a.phrase)).await;
    archive(&mut n).await;
    assert_eq!(n.texts(c), (0..6).map(|i| format!("n{i}")).collect::<Vec<_>>());
    assert_eq!(n.archive_status().unwrap().missing, 0);
}

/// Cierra el proceso en cada frontera de transacción al archivar, borrar,
/// recuperar y volver. Repartido en cuatro para que corra en paralelo.
macro_rules! crashes {
    ($($name:ident $first:literal),*) => {$(
        #[tokio::test(flavor = "multi_thread")]
        async fn $name() {
            crash_at($first).await
        }
    )*};
}
crashes!(crash_a 1, crash_b 2, crash_c 3, crash_d 4);

async fn crash_at(first: i64) {
    let r = relay();
    let mut done = [false; 2];
    for at in (first..).step_by(4) {
        if done == [true; 2] {
            assert!(at > 20);
            break;
        }
        let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
        let dir = tempfile::tempdir().unwrap();
        let id = a.send_text(c, "fuera").unwrap();
        b.send_text(c, "queda").unwrap();
        settle(&mut a, &mut b).await;
        a.crash.count.store(0, SeqCst);
        a.crash.at.store(at, SeqCst);
        set(&mut a, folder(dir.path()), None).await;
        archive(&mut a).await;
        a.attempt(|e| match e.delete_message(c, id) {
            Err(CoreError::NotFound) => Ok(()), // Se confirmó antes del cierre.
            r => r,
        });
        archive(&mut a).await;
        done[0] |= a.crash.count.load(SeqCst) < at;

        let mut n = Node::create("Alicia", &r.url, &a.clock, 0, Some(&a.phrase));
        n.crash.count.store(0, SeqCst);
        n.crash.at.store(at, SeqCst);
        set(&mut n, folder(dir.path()), Some(&a.phrase)).await;
        archive(&mut n).await;
        for _ in 0..3 {
            settle(&mut n, &mut b).await;
        }
        n.say(c, "vuelvo");
        settle(&mut n, &mut b).await;
        done[1] |= n.crash.count.load(SeqCst) < at;
        assert_eq!(n.texts(c), ["∅", "queda", "vuelvo"], "corte {at}");
        assert!(b.texts(c).contains(&"vuelvo".into()), "corte {at}");
        assert_eq!(n.archive_status().unwrap().missing, 0, "corte {at}");
    }
}
