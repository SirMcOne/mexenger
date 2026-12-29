//! Cliente de pruebas. Guarda la clave de la base en un archivo contiguo, así
//! que no protege los datos de quien pueda leer el disco.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Parser, Subcommand};
use core_rs::{Change, ContactState, CoreError, Engine, Id16, Id32, MessageView, Options, Profile, Status};
use tokio::io::{AsyncBufReadExt, BufReader};

type Res<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[derive(Parser)]
#[command(name = "mx", about = "Cliente de pruebas de mexenger")]
struct Args {
    /// Base de datos local
    #[arg(long, env = "MX_DB", default_value = "mx.db")]
    db: PathBuf,
    /// Admite un relay http en este equipo
    #[arg(long, env = "MX_INSECURE")]
    insecure: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Crea la identidad y muestra la frase de recuperación
    Init {
        #[arg(long)]
        name: String,
        #[arg(long)]
        relay: String,
        /// Lee una frase existente de la entrada estándar
        #[arg(long)]
        restore: bool,
        #[arg(long, env = "RELAY_ACCESS_CODE", hide_env_values = true)]
        access_code: Option<String>,
    },
    /// Genera una invitación de un solo uso
    Invite,
    /// Acepta una invitación recibida
    Join { invite: String },
    /// Lista las conversaciones
    Chats,
    /// Acepta una solicitud
    Accept { chat: String },
    /// Bloquea a un contacto
    Block { chat: String },
    /// Envía un mensaje
    Send { chat: String, text: String },
    /// Muestra los últimos mensajes y los marca como leídos
    Read {
        chat: String,
        #[arg(short, default_value_t = 20)]
        n: u32,
    },
    /// Corrige un mensaje propio
    Edit { chat: String, message: String, text: String },
    /// Elimina un mensaje propio
    Delete { chat: String, message: String },
    /// Muestra el código de seguridad
    Verify {
        chat: String,
        /// Confirma que el código coincide
        #[arg(long)]
        confirm: bool,
    },
    /// Renueva las claves de la conversación
    Rotate { chat: String },
    /// Sincroniza una vez
    Sync,
    /// Conversación en vivo
    Chat { chat: String },
}

fn key_file(db: &Path) -> PathBuf {
    let mut p = db.as_os_str().to_owned();
    p.push(".key");
    p.into()
}

fn new_key(db: &Path) -> Res<[u8; 32]> {
    let mut k = [0; 32];
    getrandom::fill(&mut k).map_err(|e| e.to_string())?;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(key_file(db))?.write_all(&k)?;
    Ok(k)
}

fn load_key(db: &Path) -> Res<[u8; 32]> {
    let k = std::fs::read(key_file(db)).map_err(|_| "no hay identidad aquí: usa «mx init»")?;
    Ok(k.try_into().map_err(|_| "archivo de clave dañado")?)
}

/// Busca por prefijo del identificador o por nombre exacto.
fn find(e: &Engine, q: &str) -> Res<Id32> {
    let all = e.conversations()?;
    let hits: Vec<_> = all.iter().filter(|c| c.conv_id.to_string().starts_with(q) || c.peer_name == q).collect();
    match hits[..] {
        [c] => Ok(c.conv_id),
        [] => Err("no hay ninguna conversación con ese nombre o identificador".into()),
        _ => Err("hay varias conversaciones posibles: usa el identificador".into()),
    }
}

/// El texto ajeno no debe poder controlar el terminal.
fn clean(s: &str) -> String {
    s.chars().map(|c| if c.is_control() && c != '\n' { '�' } else { c }).collect()
}

fn line(peer: &str, m: &MessageView) -> String {
    let who = if m.own { "yo" } else { peer };
    let mark = match m.status {
        Status::Pending => " (en cola)",
        Status::Sent => " ✓",
        Status::Delivered => " ✓✓",
        Status::Read => " ✓✓ leído",
        Status::Expired => " (caducado)",
        Status::Received => "",
    };
    let edited = if m.edited { " (editado)" } else { "" };
    let text = m.text.as_deref().map_or("[eliminado]".into(), clean);
    format!("{}  {}: {text}{edited}{mark}", m.event_id, clean(who))
}

async fn sync(e: &Engine) -> Res {
    let s = e.sync_once().await?;
    if s.incomplete {
        eprintln!("sincronización incompleta; en cola: {}", s.queued);
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

async fn run() -> Res {
    let a = Args::parse();
    let mut o = Options::new()?;
    o.allow_insecure = a.insecure;

    if let Cmd::Init { name, relay, restore, access_code } = a.cmd {
        let mut phrase = None;
        if restore {
            eprintln!("Escribe las 24 palabras:");
            let mut s = String::new();
            std::io::stdin().read_line(&mut s)?;
            phrase = Some(s);
        }
        let key = load_key(&a.db).or_else(|_| new_key(&a.db))?;
        let p = Profile { display_name: name, relay_url: relay, access_code };
        let (e, words) = Engine::create(&a.db, &key, p, phrase.as_deref(), o)?;
        println!("Identidad: {}", e.user_id()?);
        if phrase.is_none() {
            println!("\nAnota esta frase. Sin ella y sin tus dispositivos se pierde todo:\n\n{}\n", *words);
        }
        return Ok(());
    }

    let e = Engine::open(&a.db, &load_key(&a.db)?, o)?;
    match a.cmd {
        Cmd::Init { .. } => unreachable!(),
        Cmd::Invite => println!("{}", e.create_invite().await?),
        Cmd::Join { invite } => {
            println!("{}", e.accept_invite(&invite)?);
            sync(&e).await?;
        }
        Cmd::Chats => {
            sync(&e).await?;
            for c in e.conversations()? {
                let state = match c.contact {
                    ContactState::Requested => " [solicitud]",
                    ContactState::Blocked => " [bloqueado]",
                    ContactState::Accepted if !c.usable => " [necesita otra invitación]",
                    ContactState::Accepted if c.verified => " [verificado]",
                    ContactState::Accepted => "",
                };
                let last = clean(&c.last_text.unwrap_or_default()).replace('\n', " ");
                println!("{:.12}  {}{state}  sin leer: {}  {last}", c.conv_id.to_string(), clean(&c.peer_name), c.unread);
            }
        }
        Cmd::Accept { chat } => {
            e.accept_contact(find(&e, &chat)?)?;
            sync(&e).await?;
        }
        Cmd::Block { chat } => e.block_contact(find(&e, &chat)?)?,
        Cmd::Send { chat, text } => {
            e.send_text(find(&e, &chat)?, &text)?;
            sync(&e).await?;
        }
        Cmd::Read { chat, n } => {
            sync(&e).await?;
            let c = find(&e, &chat)?;
            show(&e, c, n)?;
            e.mark_read(c)?;
            sync(&e).await?;
        }
        Cmd::Edit { chat, message, text } => {
            e.edit_message(find(&e, &chat)?, Id16::from_hex(&message)?, &text)?;
            sync(&e).await?;
        }
        Cmd::Delete { chat, message } => {
            e.delete_message(find(&e, &chat)?, Id16::from_hex(&message)?)?;
            sync(&e).await?;
        }
        Cmd::Verify { chat, confirm } => {
            let c = find(&e, &chat)?;
            println!("{}", e.safety_code(c)?);
            if confirm {
                e.mark_verified(c, true)?;
            }
        }
        Cmd::Rotate { chat } => {
            e.rotate_keys(find(&e, &chat)?)?;
            sync(&e).await?;
        }
        Cmd::Sync => sync(&e).await?,
        Cmd::Chat { chat } => live(e, &chat).await?,
    }
    Ok(())
}

fn peer(e: &Engine, c: Id32) -> Res<String> {
    Ok(e.conversations()?.into_iter().find(|x| x.conv_id == c).map(|x| x.peer_name).unwrap_or_default())
}

fn show(e: &Engine, c: Id32, n: u32) -> Res {
    let name = peer(e, c)?;
    for m in e.messages(c, None, n)?.iter().rev() {
        println!("{}", line(&name, m));
    }
    Ok(())
}

async fn live(e: Arc<Engine>, chat: &str) -> Res {
    let c = find(&e, chat)?;
    let name = peer(&e, c)?;
    let mut changes = e.subscribe();
    show(&e, c, 20)?;
    e.mark_read(c)?;
    let mut seen: std::collections::HashSet<_> = e.messages(c, None, 1000)?.into_iter().map(|m| m.event_id).collect();
    println!("— escribe y pulsa Intro; Ctrl-D para salir —");
    let bg = e.clone();
    let mut net = tokio::spawn(async move { bg.run(|_| {}).await });
    let mut input = BufReader::new(tokio::io::stdin()).lines();
    loop {
        tokio::select! {
            l = input.next_line() => match l? {
                Some(t) if t.is_empty() => {}
                Some(t) => { seen.insert(e.send_text(c, &t)?); }
                None => break,
            },
            ch = changes.recv() => {
                if matches!(ch, Ok(Change::Messages(id)) if id != c) || matches!(ch, Ok(Change::Conversations)) {
                    continue;
                }
                let new: Vec<_> = e.messages(c, None, 100)?.into_iter().filter(|m| seen.insert(m.event_id)).collect();
                for m in new.iter().rev() {
                    println!("{}", line(&name, m));
                }
                if !new.is_empty() {
                    e.mark_read(c)?;
                }
            }
            r = &mut net => return Ok(r??),
            _ = tokio::signal::ctrl_c() => break,
        }
    }
    net.abort();
    let _ = net.await;
    match e.sync_once().await {
        Err(CoreError::Network) | Ok(_) => Ok(()), // Lo pendiente queda en cola.
        Err(e) => Err(e.into()),
    }
}
