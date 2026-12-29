//! Usuarios con varios dispositivos.

mod common;

use std::sync::atomic::{AtomicI64, Ordering::SeqCst};
use std::sync::Arc;
use std::time::Duration;

use common::*;
use core_rs::*;

fn blank(name: &str, url: &str, clock: &Arc<AtomicI64>, skew: i64) -> Node {
    let mut n = Node::empty(clock, skew);
    n.e = Some(Engine::link(&n.dir.path().join("db"), &[7; 32], name, url, None, n.options()).unwrap());
    n
}

async fn link_uri(n: &mut Node) -> String {
    loop {
        match n.link_uri().await {
            Ok(u) => return u,
            Err(CoreError::Injected) => n.restart(),
            Err(CoreError::Network) => {}
            Err(e) => panic!("{e}"),
        }
    }
}

async fn rounds(n: usize, nodes: &mut [&mut Node]) {
    for _ in 0..n {
        for x in nodes.iter_mut() {
            x.sync().await;
        }
    }
}

/// Vincula un dispositivo nuevo a la cuenta de `admin`.
async fn add_device(admin: &mut Node, name: &str, url: &str) -> Node {
    let mut n = blank(name, url, &admin.clock.clone(), 0);
    assert_eq!(n.status().unwrap(), DeviceStatus::Linking);
    let uri = link_uri(&mut n).await;
    assert_eq!(admin.inspect_link(&uri).unwrap().name, name);
    admin.approve_device(&uri).unwrap();
    rounds(4, &mut [admin, &mut n]).await;
    assert_eq!(n.status().unwrap(), DeviceStatus::Ready);
    n
}

/// Lo que ve el usuario, sin lo que depende del dispositivo.
fn seen(n: &Node, c: Id32) -> Vec<(Option<String>, bool, bool, Status)> {
    n.view(c).into_iter().filter(|m| m.notice.is_none()).map(|m| (m.text, m.own, m.edited, m.status)).collect()
}
fn chat(n: &Node, c: Id32) -> Vec<String> {
    seen(n, c).into_iter().map(|m| m.0.unwrap_or("∅".into())).collect()
}
fn notices(n: &Node, c: Id32) -> Vec<Notice> {
    n.view(c).into_iter().filter_map(|m| m.notice).collect()
}
fn unread(n: &Node, c: Id32) -> u32 {
    n.conversations().unwrap().into_iter().find(|x| x.conv_id == c).unwrap().unread
}
fn contact(n: &Node, c: Id32) -> ContactState {
    n.conversations().unwrap().into_iter().find(|x| x.conv_id == c).unwrap().contact
}

#[tokio::test]
async fn three_devices_converge() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    a.say(c, "antes");
    settle(&mut a, &mut b).await;
    let mut a2 = add_device(&mut a, "Portátil", &r.url).await;
    let mut a3 = add_device(&mut a, "Tableta", &r.url).await;
    rounds(3, &mut [&mut a, &mut a2, &mut a3, &mut b]).await;

    for n in [&a, &a2, &a3] {
        let mut names: Vec<_> = n.devices().unwrap().into_iter().map(|d| (d.name, d.synced)).collect();
        names.sort();
        assert_eq!(names, [("Portátil".into(), true), ("Principal".into(), true), ("Tableta".into(), true)]);
        assert_eq!(n.conversations().unwrap()[0].peer_name, "Bruno");
        assert_eq!(n.safety_code(c).unwrap(), b.safety_code(c).unwrap());
        assert_eq!(n.epoch(c).unwrap(), b.epoch(c).unwrap());
    }
    assert!(a.is_admin().unwrap() && !a2.is_admin().unwrap());
    assert!(a2.approve_device("mexenger://d#x").is_err());
    assert_eq!(notices(&b, c), [Notice::DeviceAdded; 2]);
    assert!(chat(&a2, c).is_empty(), "el historial anterior no se comparte");

    a.say(c, "desde a");
    a2.say(c, "desde a2");
    a3.say(c, "desde a3");
    b.say(c, "desde b");
    rounds(3, &mut [&mut a, &mut a2, &mut a3, &mut b]).await;
    assert_eq!(chat(&b, c).len(), 5);
    let want = seen(&a2, c);
    assert_eq!(want.len(), 4);
    assert!(want.iter().filter(|m| m.1).all(|m| m.3 == Status::Delivered), "{want:?}");
    assert_eq!(seen(&a3, c), want);
    assert_eq!(seen(&a, c)[1..], want);

    // Leer en un dispositivo lo marca en todos y avisa una vez al contacto.
    assert_eq!([&a, &a2, &a3].map(|n| unread(n, c)), [1; 3]);
    a3.mark_read(c).unwrap();
    rounds(2, &mut [&mut a3, &mut b, &mut a, &mut a2]).await;
    assert_eq!([&a, &a2, &a3].map(|n| unread(n, c)), [0; 3]);
    assert_eq!(b.view(c).iter().find(|m| m.own).unwrap().status, Status::Read);
    b.mark_read(c).unwrap();

    // Un dispositivo edita y otro borra lo que envió un tercero.
    let id = |n: &Node, t: &str| n.view(c).iter().find(|m| m.text.as_deref() == Some(t)).unwrap().event_id;
    a2.edit_message(c, id(&a2, "desde a"), "corregido").unwrap();
    a3.delete_message(c, id(&a3, "desde a2")).unwrap();
    rounds(3, &mut [&mut a2, &mut a3, &mut a, &mut b]).await;
    let want = seen(&a2, c);
    assert_eq!(want.iter().map(|m| m.0.as_deref()).collect::<Vec<_>>(), [Some("corregido"), None, Some("desde a3"), Some("desde b")]);
    assert!(want.iter().filter(|m| m.1).all(|m| m.3 == Status::Read), "{want:?}");
    assert_eq!(seen(&a3, c), want);
    assert_eq!(seen(&a, c)[1..], want);
    assert_eq!(chat(&b, c)[1..], chat(&a2, c));
}

/// Una conversación creada en cualquier dispositivo aparece en todos.
#[tokio::test]
async fn conversations_started_anywhere() {
    let r = relay();
    let clock = new_clock();
    let mut a = Node::create("Alicia", &r.url, &clock, 0, None);
    let mut a2 = add_device(&mut a, "Portátil", &r.url).await;
    let mut b = Node::create("Bruno", &r.url, &clock, 0, None);
    let mut b2 = add_device(&mut b, "Móvil", &r.url).await;
    // Reservas en ambos sentidos.
    rounds(3, &mut [&mut a, &mut a2, &mut b, &mut b2]).await;

    // Acepta el dispositivo secundario; la invitación también lo es.
    let inv = b2.create_invite().await.unwrap();
    let c = a2.accept_invite(&inv).unwrap();
    a2.say(c, "primero");
    rounds(3, &mut [&mut a2, &mut b2, &mut a, &mut b]).await;
    assert_eq!(chat(&a, c), ["primero"], "el otro dispositivo entra al crear el grupo");
    assert_eq!(contact(&b, c), ContactState::Requested, "la solicitud llega a los dos");
    // Se acepta en el dispositivo que no creó la invitación.
    b.accept_contact(c).unwrap();
    b.say(c, "respuesta");
    rounds(4, &mut [&mut b, &mut b2, &mut a, &mut a2]).await;
    assert_eq!(contact(&b2, c), ContactState::Accepted);
    for n in [&a, &a2] {
        assert_eq!(chat(n, c), ["primero", "respuesta"]);
        assert_eq!(seen(n, c)[0].3, Status::Delivered);
        assert_eq!(n.conversations().unwrap().len(), 1, "self_sync no se muestra");
    }
    assert_eq!(chat(&b2, c).last().unwrap(), "respuesta");

    // Bloquear se aplica en todos, y aceptar después lo deshace.
    a.block_contact(c).unwrap();
    rounds(2, &mut [&mut a, &mut a2]).await;
    assert_eq!(contact(&a2, c), ContactState::Blocked);
    a2.accept_contact(c).unwrap();
    a2.mark_verified(c, true).unwrap();
    rounds(2, &mut [&mut a2, &mut a]).await;
    assert_eq!(contact(&a, c), ContactState::Accepted);
    assert!(a.conversations().unwrap()[0].verified);
}

#[tokio::test]
async fn revoked_device_is_cut_off() {
    let r = relay();
    let (mut a, mut b, c) = pair(&r.url, (0, 0)).await;
    let mut a2 = add_device(&mut a, "Portátil", &r.url).await;
    let mut a3 = add_device(&mut a, "Perdido", &r.url).await;
    rounds(3, &mut [&mut a, &mut a2, &mut a3, &mut b]).await;
    b.say(c, "para los tres");
    rounds(2, &mut [&mut b, &mut a, &mut a2, &mut a3]).await;
    assert_eq!(chat(&a3, c), ["para los tres"]);

    let lost = a.devices().unwrap().into_iter().find(|d| d.name == "Perdido").unwrap().device_id;
    assert!(a2.revoke_device(lost).is_err(), "solo el dispositivo principal");
    let me = a.devices().unwrap().into_iter().find(|d| d.this).unwrap().device_id;
    assert!(a.revoke_device(me).is_err());
    a.revoke_device(lost).unwrap();
    // Desde ya no recibe nada de quien lo revocó, aunque el grupo no cambió.
    a.say(c, "secreto de a");
    rounds(3, &mut [&mut a, &mut a2, &mut b]).await;
    b.say(c, "secreto de b");
    a2.say(c, "secreto de a2");
    // Intenta escribir antes de enterarse.
    a3.say(c, "intruso");
    a3.sync().await;
    a.clock.fetch_add(MIN, SeqCst);
    rounds(4, &mut [&mut a3, &mut b, &mut a, &mut a2]).await;

    assert_eq!(a3.status().unwrap(), DeviceStatus::Revoked);
    assert_eq!(chat(&a3, c), ["para los tres", "intruso"], "conserva lo que ya tenía");
    assert!(a3.send_text(c, "x").is_err());
    assert!(a3.create_invite().await.is_err());
    assert!(!a3.conversations().unwrap()[0].usable);
    assert_eq!(notices(&b, c), [Notice::DeviceAdded, Notice::DeviceAdded, Notice::DeviceRemoved]);
    let want = ["para los tres", "secreto de a", "secreto de b", "secreto de a2"];
    for n in [&a, &a2, &b] {
        let got: Vec<_> = chat(n, c).into_iter().filter(|t| t != "intruso").collect();
        assert_eq!(got, want);
        assert_eq!(n.epoch(c).unwrap(), b.epoch(c).unwrap());
    }
    assert_eq!(a2.devices().unwrap().len(), 2);
    // Sigue inerte tras reiniciar, y queda sitio para otro dispositivo.
    a3.restart();
    a3.sync().await;
    assert_eq!(a3.status().unwrap(), DeviceStatus::Revoked);
    let mut a4 = add_device(&mut a, "Nuevo", &r.url).await;
    rounds(3, &mut [&mut a, &mut a2, &mut a4, &mut b]).await;
    b.say(c, "hola de nuevo");
    rounds(2, &mut [&mut b, &mut a, &mut a2, &mut a4]).await;
    assert_eq!(chat(&a4, c), ["hola de nuevo"]);
}

/// Más conversaciones que la reserva habitual de KeyPackages.
#[tokio::test]
async fn many_conversations() {
    let r = relay();
    let clock = new_clock();
    let mut a = Node::create("Alicia", &r.url, &clock, 0, None);
    let mut peers = Vec::new();
    for i in 0..25 {
        let mut p = Node::create(&format!("p{i}"), &r.url, &clock, 0, None);
        let c = p.accept_invite(&a.create_invite().await.unwrap()).unwrap();
        p.sync().await;
        peers.push((p, c));
    }
    a.sync().await;
    for (_, c) in &peers {
        a.accept_contact(*c).unwrap();
    }
    a.sync().await;
    let mut a2 = add_device(&mut a, "Portátil", &r.url).await;
    assert_eq!(a2.conversations().unwrap().len(), 25);
    for (p, c) in &mut peers {
        p.sync().await;
        p.say(*c, "hola");
        p.sync().await;
    }
    a2.sync().await;
    for (p, c) in &peers {
        assert_eq!(chat(&a2, *c), ["hola"], "{}", p.conversations().unwrap().len());
    }
}

#[tokio::test]
async fn link_codes_are_checked() {
    let r = relay();
    let clock = new_clock();
    let a = Node::create("Alicia", &r.url, &clock, 0, None);
    let mut n = blank("Otro", &r.url, &clock, 0);
    let uri = link_uri(&mut n).await;
    let mut forged = uri.clone();
    let at = forged.len() - 20;
    forged.replace_range(at..at + 1, if &uri[at..at + 1] == "A" { "B" } else { "A" });
    assert!(a.approve_device(&forged).is_err());
    assert!(a.accept_invite(&uri).is_err());
    // Un dispositivo pendiente no puede usar la cuenta.
    assert!(n.create_invite().await.is_err());
    assert!(n.conversations().unwrap().is_empty());
    n.restart();
    assert_eq!(n.status().unwrap(), DeviceStatus::Linking);
    clock.fetch_add(61 * MIN, SeqCst);
    assert!(a.approve_device(&uri).is_err(), "caducado");
    // Con cinco dispositivos no caben más.
    for i in 0..5 {
        let mut n = blank(&format!("d{i}"), &r.url, &clock, 0);
        let ok = a.approve_device(&link_uri(&mut n).await).is_ok();
        assert_eq!(ok, i < 4);
    }
}

/// Dos cuentas con dos dispositivos cada una, y pérdidas en toda la red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreliable_network_with_devices() {
    let r = relay();
    let url: Arc<str> = r.url.clone().into();
    let mut set = tokio::task::JoinSet::new();
    for seed in 0..4u64 {
        let url = url.clone();
        set.spawn(async move {
            let (mut a, mut b, c) = pair(&url, (0, 0)).await;
            let mut a2 = blank("a2", &url, &a.clock.clone(), 0);
            let mut b2 = blank("b2", &url, &a.clock.clone(), 0);
            for (i, n) in [&a, &b, &a2, &b2].into_iter().enumerate() {
                n.net.rng.store(seed * 1000 + i as u64, SeqCst);
                n.net.lose_request.store(20, SeqCst);
                n.net.lose_response.store(20, SeqCst);
                n.net.duplicate.store(20, SeqCst);
            }
            a.approve_device(&link_uri(&mut a2).await).unwrap();
            b.approve_device(&link_uri(&mut b2).await).unwrap();
            let mut joined = 0;
            for i in 0.. {
                assert!(i < 60, "semilla {seed}: el alta no termina");
                joined += [&a2, &b2].iter().all(|n| n.conversations().unwrap().iter().any(|x| x.usable)) as i32;
                if joined > 12 {
                    println!("semilla {seed}: {i} rondas");
                    break;
                }
                a.say(c, &format!("a{i}"));
                b.say(c, &format!("b{i}"));
                for (n, t) in [(&mut a2, "x"), (&mut b2, "y")] {
                    if n.conversations().unwrap().iter().any(|x| x.usable) {
                        n.say(c, &format!("{t}{i}"));
                    }
                }
                if i % 5 == 0 {
                    a.rotate_keys(c).unwrap();
                    b.rotate_keys(c).unwrap();
                }
                rounds(1, &mut [&mut a, &mut b, &mut a2, &mut b2]).await;
                a.clock.fetch_add(20_000, SeqCst);
            }
            // Hasta vaciar las colas, y un poco más para los acuses.
            let mut quiet = 0;
            for i in 0.. {
                assert!(i < 600, "semilla {seed}: las colas no se vacían");
                a.clock.fetch_add(16 * MIN, SeqCst);
                let mut queued = 0;
                for n in [&mut a, &mut b, &mut a2, &mut b2] {
                    queued += n.sync().await.queued;
                }
                quiet = if queued == 0 { quiet + 1 } else { 0 };
                if quiet == 10 {
                    break;
                }
            }
            let (x, y) = (seen(&a, c), seen(&b, c));
            let only = |p: &[_], q: &[(Option<String>, bool, bool, Status)]| -> Vec<_> {
                p.iter().filter(|m: &&(Option<String>, bool, bool, Status)| q.iter().all(|n| n.0 != m.0)).cloned().collect()
            };
            assert_eq!((only(&x, &y), only(&y, &x)), (vec![], vec![]), "semilla {seed}");
            assert_eq!(chat(&a, c), chat(&b, c), "semilla {seed}");
            assert!(chat(&a, c).len() > 24, "semilla {seed}: los secundarios también escriben");
            for (one, two) in [(&a, &a2), (&b, &b2)] {
                // Cada autor le escribe desde que supo de él. A partir de ahí
                // no puede faltar nada, ni cambiar el orden.
                let (all, part) = (seen(one, c), seen(two, c));
                let late: Vec<_> = all.iter().filter(|m| part.contains(m)).cloned().collect();
                let odd: Vec<_> = part.iter().filter(|m| !all.contains(m)).collect();
                assert!(odd.is_empty(), "semilla {seed}: {odd:?}");
                assert_eq!(late, part, "semilla {seed}");
                for author in ["a", "b", "x", "y"] {
                    let of = |v: &[(Option<String>, bool, bool, Status)]| -> Vec<String> {
                        v.iter().filter_map(|m| m.0.clone()).filter(|t| t.starts_with(author)).collect()
                    };
                    let (all, part) = (of(&all), of(&part));
                    assert!(part.len() >= 8, "semilla {seed}: {author} {part:?}");
                    assert!(all.ends_with(&part), "semilla {seed}: hueco de {author}: {all:?} {part:?}");
                }
                assert!(all.iter().filter(|m| m.1).all(|m| m.3 == Status::Delivered), "semilla {seed}: {all:?}");
            }
            for n in [&a2, &b, &b2] {
                assert_eq!(a.epoch(c).unwrap(), n.epoch(c).unwrap(), "semilla {seed}");
            }
        });
    }
    while let Some(r) = set.join_next().await {
        r.unwrap();
    }
}

/// Alta, uso y revocación con un cierre en cada transacción del principal,
/// del nuevo o del contacto.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn crash_while_linking_and_revoking() {
    async fn script(url: &str, crash: [i64; 3]) -> [i64; 3] {
        let (mut a, mut b, c) = pair(url, (0, 0)).await;
        let mut n = blank("nuevo", url, &a.clock.clone(), 0);
        for (x, at) in [&a, &n, &b].into_iter().zip(crash) {
            x.crash.count.store(0, SeqCst);
            x.crash.at.store(at, SeqCst);
        }
        let uri = link_uri(&mut n).await;
        a.attempt(|e| e.approve_device(&uri));
        rounds(5, &mut [&mut a, &mut n, &mut b]).await;
        a.say(c, "a0");
        n.say(c, "n0");
        b.say(c, "b0");
        rounds(3, &mut [&mut n, &mut a, &mut b]).await;
        a.clock.fetch_add(30 * MIN, SeqCst);
        rounds(3, &mut [&mut n, &mut a, &mut b]).await;
        let tag = format!("cierre en {crash:?}");
        for x in [&a, &n, &b] {
            let mut got = chat(x, c);
            got.sort();
            assert_eq!(got, ["a0", "b0", "n0"], "{tag}");
            assert_eq!(x.epoch(c).unwrap(), b.epoch(c).unwrap(), "{tag}");
            assert!(seen(x, c).iter().filter(|m| m.1).all(|m| m.3 == Status::Delivered), "{tag}");
        }
        let id = n.devices().unwrap().into_iter().find(|d| d.this).unwrap().device_id;
        a.attempt(|e| e.revoke_device(id));
        a.say(c, "a1");
        rounds(3, &mut [&mut a, &mut b, &mut n]).await;
        b.say(c, "b1");
        rounds(3, &mut [&mut b, &mut a, &mut n]).await;
        a.clock.fetch_add(30 * MIN, SeqCst);
        rounds(2, &mut [&mut b, &mut a, &mut n]).await;
        assert_eq!(n.status().unwrap(), DeviceStatus::Revoked, "{tag}");
        assert_eq!(chat(&n, c).len(), 3, "{tag}");
        assert_eq!(chat(&a, c), chat(&b, c), "{tag}");
        assert_eq!(chat(&a, c).len(), 5, "{tag}");
        assert_eq!(a.epoch(c).unwrap(), b.epoch(c).unwrap(), "{tag}");
        [&a, &n, &b].map(|x| x.crash.count.load(SeqCst))
    }
    let r = relay();
    let max = script(&r.url, [0; 3]).await;
    println!("fronteras: {max:?}");
    assert!(max.iter().all(|m| *m > 40));
    let mut set = tokio::task::JoinSet::new();
    let gate = Arc::new(tokio::sync::Semaphore::new(16));
    let url: Arc<str> = r.url.clone().into();
    for who in 0..3 {
        for at in 1..=max[who] {
            let (gate, url) = (gate.clone(), url.clone());
            set.spawn(async move {
                let _p = gate.acquire_owned().await.unwrap();
                let mut crash = [0; 3];
                crash[who] = at;
                script(&url, crash).await;
            });
        }
    }
    while let Some(r) = set.join_next().await {
        r.unwrap();
    }
}

/// Con las conexiones abiertas, el alta se completa sin intervención.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn linking_is_live() {
    let r = relay();
    let (a, b, c) = pair(&r.url, (0, 0)).await;
    let mut n = blank("Portátil", &r.url, &a.clock, 0);
    let engines = [&a, &b, &n].map(|x| x.e.clone().unwrap());
    let tasks = engines.clone().map(|e| tokio::spawn(async move { e.run(|_| {}).await.unwrap() }));
    let uri = link_uri(&mut n).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let start = std::time::Instant::now();
    a.approve_device(&uri).unwrap();
    let wait = |what: &'static str, f: Box<dyn Fn() -> bool + Send>| async move {
        while !f() {
            assert!(start.elapsed() < Duration::from_secs(15), "tarda demasiado: {what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let e = engines[2].clone();
    wait("alta", Box::new(move || e.conversations().unwrap().iter().any(|x| x.usable))).await;
    println!("alta completa en {:?}", start.elapsed());
    engines[2].send_text(c, "en vivo").unwrap();
    for x in [0, 1] {
        let e = engines[x].clone();
        wait("mensaje", Box::new(move || {
            e.messages(c, None, 9).unwrap().iter().any(|m| m.text.as_deref() == Some("en vivo"))
        }))
        .await;
    }
    tasks.iter().for_each(|t| t.abort());
}
