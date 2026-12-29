//! Conversaciones de grupo.

mod common;

use std::sync::atomic::Ordering::SeqCst;

use common::*;
use core_rs::*;

async fn befriend(a: &mut Node, b: &mut Node) {
    let inv = a.create_invite().await.unwrap();
    let c = b.accept_invite(&inv).unwrap();
    settle(a, b).await;
    a.accept_contact(c).unwrap();
    settle(a, b).await;
}
async fn all(n: usize, nodes: &mut [Node]) {
    for _ in 0..n {
        for x in nodes.iter_mut() {
            x.sync().await;
        }
        // Los avisos de cambios se atienden como mucho cada diez segundos.
        nodes[0].clock.fetch_add(MIN / 3, SeqCst);
    }
}
fn id(n: &Node) -> Id32 {
    n.user_id().unwrap()
}
fn conv(n: &Node, g: Id32) -> Conversation {
    n.conversations().unwrap().into_iter().find(|c| c.conv_id == g).unwrap_or_else(|| panic!("no conoce el grupo"))
}
fn knows(n: &Node, g: Id32) -> bool {
    n.conversations().unwrap().iter().any(|c| c.conv_id == g)
}
fn names(n: &Node, g: Id32) -> Vec<String> {
    let mut v: Vec<_> = n.group_info(g).unwrap().members.into_iter().filter(|m| !m.pending).map(|m| m.name).collect();
    v.sort();
    v
}
fn said(n: &Node, g: Id32) -> Vec<(String, Option<String>)> {
    n.view(g).into_iter().filter(|m| m.notice.is_none()).map(|m| (m.text.unwrap_or("∅".into()), m.author.map(|a| a.name))).collect()
}
fn words(n: &Node, g: Id32) -> Vec<String> {
    let mut v: Vec<_> = said(n, g).into_iter().map(|m| m.0).collect();
    v.sort();
    v
}
fn kinds(n: &Node, g: Id32) -> Vec<NoticeKind> {
    n.view(g).into_iter().filter_map(|m| m.notice).map(|x| x.kind).collect()
}
fn status(n: &Node, g: Id32, m: Id16) -> Status {
    n.view(g).into_iter().find(|x| x.event_id == m).unwrap().status
}

const NAMES: [&str; 6] = ["Alicia", "Bruno", "Carla", "Dario", "Elena", "Fermín"];

/// Alicia es contacto de los demás, que no se conocen entre sí.
async fn people(url: &str, n: usize) -> Vec<Node> {
    let clock = new_clock();
    let mut v: Vec<_> = NAMES[..n].iter().map(|x| Node::create(x, url, &clock, 0, None)).collect();
    let (a, rest) = v.split_first_mut().unwrap();
    for b in rest {
        befriend(a, b).await;
    }
    all(2, &mut v).await;
    v
}
/// Grupo de todos, creado por Alicia y aceptado.
async fn group(url: &str, n: usize) -> (Vec<Node>, Id32) {
    let mut v = people(url, n).await;
    let ids: Vec<_> = v[1..].iter().map(id).collect();
    let g = v[0].create_group("Excursión", &ids).unwrap();
    all(3, &mut v).await;
    for x in &v[1..] {
        assert_eq!(conv(x, g).contact, ContactState::Requested);
        x.accept_contact(g).unwrap();
    }
    all(2, &mut v).await;
    (v, g)
}
/// Con el identificador de su log en el relay.
async fn group_and_log(url: &str) -> (Vec<Node>, Id32, String) {
    let mut v = people(url, 3).await;
    v[0].clock.fetch_add(DAY, SeqCst);
    all(2, &mut v).await;
    let before = v[0].net.logs.lock().unwrap().clone();
    let g = v[0].create_group("Excursión", &[id(&v[1]), id(&v[2])]).unwrap();
    all(3, &mut v).await;
    for x in &v[1..] {
        x.accept_contact(g).unwrap();
    }
    all(2, &mut v).await;
    let new: Vec<_> = v[0].net.logs.lock().unwrap().difference(&before).cloned().collect();
    let [log] = &new[..] else { panic!("{new:?}") };
    (v, g, log.clone())
}
/// Todos en el mismo epoch, con los mismos miembros y capaces de hablar.
async fn assert_converged(v: &mut [Node], g: Id32) {
    let tag = format!(" {}", v[0].view(g).len());
    all(6, v).await;
    let (epoch, who) = (v[0].epoch(g).unwrap(), names(&v[0], g));
    for (i, n) in v.iter().enumerate() {
        assert!(conv(n, g).usable, "{i}: {:?} {:?}", conv(n, g), n.view(g));
        assert_eq!(n.epoch(g).unwrap(), epoch, "{i}");
        assert_eq!(names(n, g), who, "{i}");
        n.send_text(g, &format!("fin {i}{tag}")).unwrap();
    }
    all(4, v).await;
    for (i, n) in v.iter().enumerate() {
        let w = words(n, g);
        for j in 0..v.len() {
            assert_eq!(w.iter().filter(|t| **t == format!("fin {j}{tag}")).count(), 1, "{i} lee a {j}");
        }
    }
}

#[tokio::test]
async fn group_life() {
    let r = relay();
    let (mut v, g) = group(&r.url, 3).await;
    let (a, b) = (id(&v[0]), id(&v[1]));
    for n in &v {
        assert_eq!(names(n, g), ["Alicia", "Bruno", "Carla"]);
        let c = conv(n, g);
        assert_eq!((&*c.peer_name, c.contact, c.usable, c.peer, c.left), ("Excursión", ContactState::Accepted, true, None, false));
    }
    let info = v[2].group_info(g).unwrap();
    assert!(!info.admin && !info.broken);
    let m = |u| info.members.iter().find(|m| m.user_id == u).unwrap();
    assert!(m(a).admin && m(a).contact && !m(b).admin && !m(b).contact);

    let text = v[1].send_text(g, "hola a todos").unwrap();
    v[1].sync().await;
    assert_eq!(status(&v[1], g, text), Status::Sent);
    v[0].sync().await;
    v[1].sync().await;
    assert_eq!(status(&v[1], g, text), Status::Sent, "falta Carla");
    assert_eq!(v[1].message_receipts(text).unwrap().iter().filter(|r| r.delivered_at.is_some()).count(), 1);
    all(2, &mut v).await;
    assert_eq!(status(&v[1], g, text), Status::Delivered);
    assert_eq!(said(&v[2], g), [("hola a todos".into(), Some("Bruno".into()))]);
    v[0].mark_read(g).unwrap();
    all(2, &mut v).await;
    assert_eq!(status(&v[1], g, text), Status::Delivered);
    v[2].mark_read(g).unwrap();
    all(2, &mut v).await;
    assert_eq!(status(&v[1], g, text), Status::Read);
    assert!(v[1].message_receipts(text).unwrap().iter().all(|r| r.read));

    // Editar y borrar solo lo propio.
    assert!(v[0].edit_message(g, text, "x").is_err());
    v[1].edit_message(g, text, "hola").unwrap();
    all(2, &mut v).await;
    assert_eq!(words(&v[2], g), ["hola"]);

    v[0].rename_group(g, "Montaña").unwrap();
    v[0].set_group_admin(g, b, true).unwrap();
    all(3, &mut v).await;
    for n in &v {
        assert_eq!(conv(n, g).peer_name, "Montaña");
        assert_eq!(n.group_info(g).unwrap().members.iter().filter(|m| m.admin).count(), 2);
        let k = kinds(n, g);
        assert!(k.contains(&NoticeKind::GroupRenamed) && k.contains(&NoticeKind::AdminAdded), "{k:?}");
    }
    assert!(v[2].rename_group(g, "no").is_err());
    // Bruno ya es administrador, pero Carla no es su contacto.
    assert!(v[1].add_members(g, &[id(&v[2])]).is_err());
    assert_converged(&mut v, g).await;
}

/// Criterio de salida de la fase: commits concurrentes sin bifurcación.
#[tokio::test]
async fn concurrent_changes_never_fork() {
    let r = relay();
    let mut v = people(&r.url, 6).await;
    let (last, first) = v.split_last_mut().unwrap();
    befriend(&mut first[1], last).await;
    let ids: Vec<_> = v.iter().map(id).collect();
    let g = v[0].create_group("Carrera", &ids[1..4]).unwrap();
    all(3, &mut v).await;
    for n in &v[1..4] {
        n.accept_contact(g).unwrap();
    }
    v[0].set_group_admin(g, ids[1], true).unwrap();
    v[0].set_group_admin(g, ids[2], true).unwrap();
    all(4, &mut v).await;

    // Tres administradores deciden a la vez, sin haberse visto.
    v[0].add_members(g, &[ids[4]]).unwrap();
    v[0].rename_group(g, "De Alicia").unwrap();
    v[1].add_members(g, &[ids[5]]).unwrap();
    v[1].rename_group(g, "De Bruno").unwrap();
    v[2].remove_member(g, ids[3]).unwrap();
    v[2].rename_group(g, "De Carla").unwrap();
    for (i, n) in v.iter().enumerate().take(4) {
        n.send_text(g, &format!("a la vez {i}")).unwrap();
    }
    {
        let [a, b, c, ..] = &mut v[..] else { panic!() };
        tokio::join!(a.sync(), b.sync(), c.sync());
        tokio::join!(c.sync(), a.sync(), b.sync());
    }
    all(5, &mut v).await;
    for n in &v[4..] {
        assert!(knows(n, g), "{:?} {:?}", names(&v[0], g), v[0].group_info(g).unwrap());
        n.accept_contact(g).unwrap();
    }
    let d = v.remove(3);
    assert!(conv(&d, g).left && d.send_text(g, "no").is_err());
    assert_converged(&mut v, g).await;
    let title = conv(&v[0], g).peer_name;
    for n in &v {
        assert_eq!(names(n, g), ["Alicia", "Bruno", "Carla", "Elena", "Fermín"]);
        assert_eq!(conv(n, g).peer_name, title);
    }
    for (i, n) in v.iter().enumerate().take(3) {
        for j in 0..4 {
            assert!(words(n, g).contains(&format!("a la vez {j}")), "{i} no leyó a {j}");
        }
    }
}

#[tokio::test]
async fn removed_and_returning() {
    let r = relay();
    let (mut v, g) = group(&r.url, 3).await;
    let c = id(&v[2]);
    v[1].send_text(g, "antes").unwrap();
    all(2, &mut v).await;
    v[0].remove_member(g, c).unwrap();
    v[0].sync().await;
    v[1].sync().await;
    v[0].send_text(g, "sin Carla").unwrap();
    all(3, &mut v).await;
    assert_eq!(words(&v[2], g), ["antes"]);
    assert!(conv(&v[2], g).left && !conv(&v[2], g).usable);
    assert_eq!(kinds(&v[2], g).last(), Some(&NoticeKind::MemberRemoved));
    assert!(v[2].send_text(g, "x").is_err() && v[2].add_members(g, &[]).is_err());

    v[0].add_members(g, &[c]).unwrap();
    all(3, &mut v).await;
    assert_eq!(conv(&v[2], g).contact, ContactState::Requested, "volver exige aceptarlo");
    v[2].accept_contact(g).unwrap();
    assert_converged(&mut v, g).await;
    assert!(!words(&v[2], g).contains(&"sin Carla".into()));
}

#[tokio::test]
async fn leaving() {
    let r = relay();
    let (mut v, g) = group(&r.url, 4).await;
    // Un miembro.
    v[3].leave_group(g).unwrap();
    assert!(conv(&v[3], g).left && v[3].send_text(g, "x").is_err());
    all(4, &mut v).await;
    assert_eq!(names(&v[1], g), ["Alicia", "Bruno", "Carla"]);
    assert_eq!(kinds(&v[1], g).last(), Some(&NoticeKind::MemberLeft));
    // La única administradora: alguien la releva.
    v[0].leave_group(g).unwrap();
    all(6, &mut v).await;
    assert_eq!(names(&v[1], g), ["Bruno", "Carla"]);
    assert!(v[1].group_info(g).unwrap().admin ^ v[2].group_info(g).unwrap().admin);
    assert_converged(&mut v[1..3], g).await;
    assert!(v[0].view(g).iter().all(|m| m.author.as_ref().is_none_or(|a| a.name != "Bruno")));
    // Los dos últimos.
    v[2].leave_group(g).unwrap();
    all(6, &mut v).await;
    v[1].leave_group(g).unwrap();
    all(4, &mut v).await;
    assert!(v.iter().all(|n| conv(n, g).left));
}

/// Un desconocido no puede meternos en un grupo, y rechazarlo nos saca.
#[tokio::test]
async fn invitations_are_declined() {
    let r = relay();
    let mut v = people(&r.url, 3).await;
    let ids: Vec<_> = v.iter().map(id).collect();
    let cv = v[1].conversations().unwrap()[0].conv_id;
    v[1].block_contact(cv).unwrap();
    assert!(v[0].create_group("", &ids[1..]).is_err());
    assert!(v[0].create_group("Yo", &ids[..1]).is_err());
    assert!(v[2].create_group("No", &ids[1..2]).is_err(), "no es su contacto");
    let g = v[0].create_group("Spam", &ids[1..]).unwrap();
    all(4, &mut v).await;
    assert!(!knows(&v[1], g), "Bruno bloqueó a Alicia");
    let c = conv(&v[2], g);
    assert_eq!((c.contact, &*c.peer_name), (ContactState::Requested, "Spam"));
    assert!(v[2].send_text(g, "x").is_err() && v[2].block_contact(g).is_err());
    v[2].leave_group(g).unwrap();
    all(5, &mut v).await;
    assert!(!names(&v[0], g).contains(&"Carla".into()));
}

#[tokio::test]
async fn blocked_member_is_silenced() {
    let r = relay();
    let (mut v, g) = group(&r.url, 3).await;
    let direct = v[1].conversations().unwrap().into_iter().find(|c| c.peer == Some(id(&v[0]))).unwrap().conv_id;
    v[1].block_contact(direct).unwrap();
    v[0].send_text(g, "de Alicia").unwrap();
    v[2].send_text(g, "de Carla").unwrap();
    all(3, &mut v).await;
    assert_eq!(words(&v[1], g), ["de Carla"]);
    assert_eq!(words(&v[2], g), ["de Alicia", "de Carla"]);
    // Sus cambios de grupo sí se aplican.
    v[0].rename_group(g, "Otro").unwrap();
    all(3, &mut v).await;
    assert_eq!(conv(&v[1], g).peer_name, "Otro");
    v[1].accept_contact(direct).unwrap();
    assert_converged(&mut v, g).await;
}

#[tokio::test]
async fn files_in_groups() {
    let r = relay();
    let (mut v, g) = group(&r.url, 3).await;
    let data = vec![9u8; 300_000];
    v[1].send_file(g, &data[..], NewFile { name: "mapa.bin".into(), mime: "application/zip".into(), thumbnail: None }).unwrap();
    all(3, &mut v).await;
    for n in [0, 2] {
        let m = v[n].view(g).into_iter().find(|m| m.file.is_some()).unwrap();
        let _ = v[n].download_file(m.event_id);
        all(2, &mut v).await;
        let got = v[n].open_file(m.event_id).unwrap().0.read_at(0, data.len()).unwrap();
        assert!(got == data);
    }
}

/// Todos los dispositivos de cada miembro participan.
#[tokio::test]
async fn several_devices() {
    let r = relay();
    let mut v = people(&r.url, 3).await;
    let a2 = add_device(&mut v[0], "Portátil", &r.url).await;
    let b2 = add_device(&mut v[1], "Tableta", &r.url).await;
    v.extend([a2, b2]);
    all(5, &mut v).await;
    let (b, c) = (id(&v[1]), id(&v[2]));
    // Desde un dispositivo vinculado.
    let g = v[3].create_group("Todos", &[b, c]).unwrap();
    all(5, &mut v).await;
    assert_eq!(conv(&v[0], g).contact, ContactState::Accepted);
    assert_eq!(conv(&v[4], g).contact, ContactState::Requested);
    v[4].accept_contact(g).unwrap();
    v[2].accept_contact(g).unwrap();
    all(4, &mut v).await;
    assert_eq!(conv(&v[1], g).contact, ContactState::Accepted, "lo aceptó el otro");
    assert_converged(&mut v, g).await;

    // Un dispositivo nuevo entra en los grupos que ya había.
    let c2 = add_device(&mut v[2], "Portátil", &r.url).await;
    v.push(c2);
    all(5, &mut v).await;
    assert!(kinds(&v[0], g).contains(&NoticeKind::DeviceAdded));
    assert_converged(&mut v, g).await;
    // Y uno revocado sale.
    let dev = v[4].devices().unwrap().into_iter().find(|d| d.this).unwrap().device_id;
    v[1].revoke_device(dev).unwrap();
    all(5, &mut v).await;
    v.remove(4);
    v[0].send_text(g, "sin la tableta").unwrap();
    assert_converged(&mut v, g).await;
    // Al salir, sale con todos.
    v[4].leave_group(g).unwrap();
    all(6, &mut v).await;
    assert!(conv(&v[2], g).left);
    assert_eq!(names(&v[1], g), ["Alicia", "Bruno"]);
}

async fn recover(lost: &Node, name: &str, url: &str, dir: &std::path::Path) -> Node {
    let mut n = Node::create(name, url, &lost.clock, 0, Some(&lost.phrase));
    n.set_archive(Storage::Folder { path: dir.to_str().unwrap().into() }, Some(&lost.phrase)).await.unwrap();
    n.archive_now().await.unwrap();
    n.sync().await;
    n
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_returns_to_groups() {
    for who in [0, 1] {
        let r = relay();
        let (mut v, g) = group(&r.url, 3).await;
        let dir = tempfile::tempdir().unwrap();
        v[2].send_text(g, "historia").unwrap();
        v[who].send_text(g, "mía").unwrap();
        all(3, &mut v).await;
        v[who].set_archive(Storage::Folder { path: dir.path().to_str().unwrap().into() }, None).await.unwrap();
        v[who].archive_now().await.unwrap();
        let old = said(&v[who], g);
        let n = recover(&v[who], NAMES[who], &r.url, dir.path()).await;
        assert_eq!(said(&n, g), old);
        assert!(conv(&n, g).rejoining && conv(&n, g).peer_name == "Excursión");
        v[2].send_text(g, "mientras").unwrap();
        v[who] = n;
        all(6, &mut v).await;
        assert!(conv(&v[who], g).usable, "{who}");
        assert!(v[0].group_info(g).unwrap().admin);
        assert_converged(&mut v, g).await;
    }
}

/// El log guarda 30 días: quien falta más vuelve a entrar solo.
#[tokio::test]
async fn long_absence() {
    let r = relay();
    let (mut v, g, log) = group_and_log(&r.url).await;
    let e = v[1].epoch(g).unwrap();
    v[1].send_text(g, "antes").unwrap();
    all(2, &mut v).await;
    v[1].net.logs_gone.lock().unwrap().insert(log);
    v[1].clock.fetch_add(DAY, SeqCst);
    v[1].sync().await;
    assert!(conv(&v[1], g).rejoining && !conv(&v[1], g).usable);
    v[1].net.logs_gone.lock().unwrap().clear();
    all(6, &mut v).await;
    assert!(conv(&v[1], g).usable && words(&v[1], g).contains(&"antes".into()));
    assert!(v[0].epoch(g).unwrap() > e);
    assert_converged(&mut v, g).await;
}

/// El relay perdió el log: un administrador lo reinicia.
#[tokio::test]
async fn restart() {
    let r = relay();
    let (mut v, g, log) = group_and_log(&r.url).await;
    assert!(v[0].restart_group(g).is_err());
    v[0].say(g, "antes");
    all(2, &mut v).await;
    v[0].clock.fetch_add(DAY, SeqCst);
    for n in &mut v {
        n.net.logs_gone.lock().unwrap().insert(log.clone());
        n.sync().await;
    }
    assert!(v[0].group_info(g).unwrap().broken && !conv(&v[0], g).usable);
    assert!(v[1].restart_group(g).is_err(), "no es administrador");
    v[0].restart_group(g).unwrap();
    assert_converged(&mut v, g).await;
    for n in &v {
        assert!(words(n, g).contains(&"antes".into()) && conv(n, g).contact == ContactState::Accepted);
        assert!(kinds(n, g).contains(&NoticeKind::GroupRestarted));
    }
}

/// Dos administradores lo reinician sin haberse visto.
#[tokio::test]
async fn simultaneous_restarts() {
    let r = relay();
    for round in 0..3 {
        let (mut v, g, log) = group_and_log(&r.url).await;
        v[0].set_group_admin(g, id(&v[1]), true).unwrap();
        all(4, &mut v).await;
        v[0].clock.fetch_add(DAY, SeqCst);
        for n in &mut v {
            n.net.logs_gone.lock().unwrap().insert(log.clone());
            n.sync().await;
        }
        let (x, y) = v.split_at_mut(1);
        x[0].restart_group(g).unwrap();
        y[0].restart_group(g).unwrap();
        // Bruno no conoce a Carla: solo puede volver a añadirla porque ya era miembro.
        tokio::join!(x[0].sync(), y[0].sync());
        all(3, &mut v).await;
        assert_converged(&mut v, g).await;
        assert_eq!(names(&v[2], g).len(), 3, "{round}");
        assert_eq!(v[2].group_info(g).unwrap().members.iter().filter(|m| m.admin).count(), 2);
    }
}

#[tokio::test]
async fn bad_network() {
    let r = relay();
    let (mut v, g) = group(&r.url, 4).await;
    let ids: Vec<_> = v.iter().map(id).collect();
    v[0].set_group_admin(g, ids[1], true).unwrap();
    all(4, &mut v).await;
    for (i, n) in v.iter().enumerate() {
        n.net.rng.store(i as u64 * 7919 + 1, SeqCst);
        n.net.lose_request.store(15, SeqCst);
        n.net.lose_response.store(15, SeqCst);
        n.net.duplicate.store(15, SeqCst);
    }
    for i in 0..6 {
        v[i % 2].rename_group(g, &format!("T{i}")).unwrap();
        v[i % 4].send_text(g, &format!("m{i}")).unwrap();
        if i == 2 {
            v[1].set_group_admin(g, ids[2], true).unwrap();
        }
        for n in v.iter_mut() {
            n.sync().await;
            n.clock.fetch_add(3 * MIN, SeqCst);
        }
    }
    for _ in 0..25 {
        for n in v.iter_mut() {
            n.sync().await;
            n.clock.fetch_add(3 * MIN, SeqCst);
        }
    }
    for n in &v {
        for x in [&n.net.lose_request, &n.net.lose_response, &n.net.duplicate] {
            x.store(0, SeqCst);
        }
        n.clock.fetch_add(60 * MIN, SeqCst);
    }
    assert_converged(&mut v, g).await;
    for n in &v {
        assert_eq!((0..6).filter(|i| words(n, g).contains(&format!("m{i}"))).count(), 6);
    }
}

/// Cierra el proceso en cada frontera de transacción de quien administra y de
/// quien entra. Repartido para que corra en paralelo.
macro_rules! crashes {
    ($($name:ident $first:literal),*) => {$(
        #[tokio::test(flavor = "multi_thread")]
        async fn $name() {
            crash_at($first).await
        }
    )*};
}
crashes!(crash_1 1, crash_2 2, crash_3 3, crash_4 4, crash_5 5, crash_6 6, crash_7 7, crash_8 8);

async fn crash_at(first: i64) {
    let r = relay();
    // Las mismas personas y un grupo nuevo en cada vuelta.
    let mut v = people(&r.url, 3).await;
    let ids: Vec<_> = v.iter().map(id).collect();
    let mut done = false;
    for at in (first..).step_by(8) {
        if done {
            assert!(at > 20);
            break;
        }
        let title = format!("Corte {at}");
        for n in &v[..2] {
            n.crash.count.store(0, SeqCst);
            n.crash.at.store(at, SeqCst);
        }
        let g = loop {
            match v[0].create_group(&title, &ids[1..]) {
                Ok(g) => break g,
                Err(CoreError::Injected) => {
                    v[0].restart();
                    let made = v[0].conversations().unwrap().into_iter().find(|c| c.peer_name == title);
                    if let Some(c) = made {
                        break c.conv_id;
                    }
                }
                Err(e) => panic!("{e}"),
            }
        };
        all(3, &mut v).await;
        for n in &mut v[1..] {
            n.attempt(|e| e.accept_contact(g));
        }
        all(2, &mut v).await;
        v[0].attempt(|e| e.rename_group(g, "Tras el corte"));
        v[1].say(g, "de Bruno");
        all(2, &mut v).await;
        v[0].attempt(|e| match e.remove_member(g, ids[2]) {
            Err(CoreError::NotFound) => Ok(()),
            r => r,
        });
        v[0].say(g, "de Alicia");
        all(4, &mut v).await;
        done = v[..2].iter().all(|n| n.crash.count.load(SeqCst) < at);
        assert!(conv(&v[2], g).left, "corte {at}");
        assert_eq!(conv(&v[1], g).peer_name, "Tras el corte", "corte {at}");
        assert_converged(&mut v[..2], g).await;
        assert_eq!(words(&v[0], g), words(&v[1], g), "corte {at}");
        assert_eq!(names(&v[1], g), ["Alicia", "Bruno"], "corte {at}");
    }
}

/// La reserva admite más grupos que KeyPackages guarda, también sin conexión.
#[tokio::test]
async fn offline_member_joins_many_groups() {
    let r = relay();
    let mut v = people(&r.url, 2).await;
    let b = id(&v[1]);
    let mut made = Vec::new();
    for i in 0..34 {
        made.push(v[0].create_group(&format!("G{i}"), &[b]).unwrap());
    }
    v[0].sync().await;
    assert!(made.iter().all(|g| v[0].group_info(*g).unwrap().members.iter().all(|m| !m.pending)));
    all(3, &mut v).await;
    for g in &made {
        v[1].accept_contact(*g).unwrap();
    }
    all(3, &mut v).await;
    for g in [made[0], made[33]] {
        assert_converged(&mut v, g).await;
    }
    // Un alta que aún no se publicó se puede cancelar.
    v[0].net.lose_request.store(100, SeqCst);
    let g = v[0].create_group("Sin red", &[b]).unwrap();
    let _ = v[0].sync_once().await;
    assert!(v[0].group_info(g).unwrap().members.iter().any(|m| m.pending));
    v[0].remove_member(g, b).unwrap();
    v[0].net.lose_request.store(0, SeqCst);
    all(4, &mut v).await;
    assert_eq!((names(&v[0], g), knows(&v[1], g)), (vec!["Alicia".into()], false));
    // Sin nadie más, lo que se escribe queda enviado.
    let m = v[0].send_text(g, "nota").unwrap();
    assert_eq!(status(&v[0], g, m), Status::Sent);
}

/// Cambios al azar de varios administradores, con mala red y sin orden.
macro_rules! random {
    ($($name:ident $seed:literal),*) => {$(
        #[tokio::test]
        async fn $name() {
            random_at($seed).await
        }
    )*};
}
random!(random_1 1, random_2 2, random_3 3, random_4 4, random_5 5, random_6 6);

async fn random_at(seed: u64) {
    let dice = Net::default();
    dice.rng.store(seed.wrapping_mul(0x1234_5678_9ABC_DEF1), SeqCst);
    let pick = |n: usize| (0..100).position(|_| dice.roll(&(100 / n as u64).into())).unwrap_or(0) % n;
    let r = relay();
    let clock = new_clock();
    let mut v: Vec<_> = NAMES[..5].iter().map(|x| Node::create(x, &r.url, &clock, 0, None)).collect();
    // Los tres primeros conocen a todos.
    for i in 0..3 {
        for j in i + 1..5 {
            let (x, y) = v.split_at_mut(j);
            befriend(&mut x[i], &mut y[0]).await;
        }
    }
    let ids: Vec<_> = v.iter().map(id).collect();
    let g = v[0].create_group("Azar", &ids[1..]).unwrap();
    all(4, &mut v).await;
    for n in &v[1..] {
        n.accept_contact(g).unwrap();
    }
    v[0].set_group_admin(g, ids[1], true).unwrap();
    v[0].set_group_admin(g, ids[2], true).unwrap();
    all(4, &mut v).await;
    for (i, n) in v.iter().enumerate() {
        n.net.rng.store(seed * 100 + i as u64, SeqCst);
        n.net.lose_request.store(8, SeqCst);
        n.net.lose_response.store(8, SeqCst);
        n.net.duplicate.store(8, SeqCst);
    }
    for step in 0..60 {
        let who = pick(3);
        let other = ids[pick(5)];
        // Lo que no proceda se rechaza sin más.
        let _ = match pick(8) {
            0 | 1 => v[who].add_members(g, &[other]),
            2 | 3 if other != ids[0] => v[who].remove_member(g, other),
            4 => v[who].rename_group(g, &format!("T{step}")),
            5 => v[who].set_group_admin(g, other, pick(3) > 0),
            6 => v[pick(5)].send_text(g, &format!("m{step}")).map(drop),
            _ => Ok(()),
        };
        for n in &v {
            let _ = n.accept_contact(g);
        }
        let n = pick(5);
        v[n].sync().await;
        if pick(3) == 0 {
            let [a, b, c, d, e] = &mut v[..] else { panic!() };
            tokio::join!(a.sync(), b.sync(), c.sync(), d.sync(), e.sync());
        }
        clock.fetch_add(MIN, SeqCst);
    }
    for n in &v {
        for x in [&n.net.lose_request, &n.net.lose_response, &n.net.duplicate] {
            x.store(0, SeqCst);
        }
    }
    clock.fetch_add(60 * MIN, SeqCst);
    for _ in 0..3 {
        all(5, &mut v).await;
        for n in &v {
            let _ = n.accept_contact(g);
        }
        clock.fetch_add(15 * MIN, SeqCst);
    }
    // Alicia nunca sale: los que están con ella deben coincidir en todo.
    let inside: Vec<_> = v[0].group_info(g).unwrap().members.iter().filter(|m| !m.pending).map(|m| m.user_id).collect();
    let (mut inn, out): (Vec<_>, Vec<_>) = v.into_iter().partition(|n| inside.contains(&id(n)));
    assert!(out.iter().all(|n| conv(n, g).left), "semilla {seed}");
    assert_converged(&mut inn, g).await;
    let title = conv(&inn[0], g).peer_name;
    assert!(inn.iter().all(|n| conv(n, g).peer_name == title && !n.group_info(g).unwrap().broken));
}
