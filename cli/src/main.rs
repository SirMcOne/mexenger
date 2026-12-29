//! Cliente de pruebas. Guarda la clave de la base en un archivo contiguo, así
//! que no protege los datos de quien pueda leer el disco.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Parser, Subcommand};
use core_rs::{
    Change, ContactState, CoreError, DeviceInfo, DeviceStatus, Engine, FileState, FileView, Id16, Id32, MessageView, NewFile, Notice, NoticeKind, Options, Person, Profile, Status,
    Storage,
};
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
        /// Nombre de este dispositivo; solo lo ven los tuyos
        #[arg(long, default_value = "Terminal")]
        device: String,
        /// Lee una frase existente de la entrada estándar
        #[arg(long)]
        restore: bool,
        #[arg(long, env = "RELAY_ACCESS_CODE", hide_env_values = true)]
        access_code: Option<String>,
    },
    /// Une este dispositivo a una identidad que ya existe en otro
    Link {
        /// Nombre de este dispositivo; solo lo ven los tuyos
        #[arg(long, default_value = "Terminal")]
        device: String,
        /// Necesario la primera vez
        #[arg(long)]
        relay: Option<String>,
        #[arg(long, env = "RELAY_ACCESS_CODE", hide_env_values = true)]
        access_code: Option<String>,
    },
    /// Da acceso a tu cuenta a otro dispositivo
    Approve {
        code: String,
        /// No pide confirmación
        #[arg(long)]
        yes: bool,
    },
    /// Lista tus dispositivos
    Devices,
    /// Quita uno de tus dispositivos
    Revoke { device: String },
    /// Genera una invitación de un solo uso
    Invite,
    /// Acepta una invitación recibida
    Join { invite: String },
    /// Lista las conversaciones
    Chats,
    /// Acepta una solicitud, o haber sido añadido a un grupo
    Accept { chat: String },
    /// Bloquea a un contacto
    Block { chat: String },
    /// Envía un mensaje
    Send { chat: String, text: String },
    /// Envía un archivo tal cual, con sus metadatos
    SendFile { chat: String, path: PathBuf },
    /// Guarda un archivo recibido; lo descarga si hace falta
    Save {
        chat: String,
        message: String,
        /// Carpeta o archivo de destino. No sobrescribe
        #[arg(default_value = ".")]
        to: PathBuf,
    },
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
    /// Conversaciones de grupo
    Group {
        #[command(subcommand)]
        cmd: GroupCmd,
    },
    /// Muestra a quién le llegó un mensaje propio de grupo
    Receipts { chat: String, message: String },
    /// Copia de seguridad cifrada en un almacenamiento tuyo
    Backup {
        #[command(subcommand)]
        cmd: Backup,
    },
    /// Sincroniza una vez
    Sync,
    /// Conversación en vivo
    Chat { chat: String },
}

/// Los contactos se indican por su nombre o por el identificador de su
/// conversación; los miembros, por su nombre o identificador.
#[derive(Subcommand)]
enum GroupCmd {
    /// Crea un grupo con contactos tuyos
    New { title: String, contacts: Vec<String> },
    /// Muestra los miembros
    Info { chat: String },
    /// Añade contactos tuyos
    Add { chat: String, contacts: Vec<String> },
    /// Quita a un miembro
    Remove { chat: String, member: String },
    /// Nombra administrador a un miembro
    Admin {
        chat: String,
        member: String,
        /// Deja de serlo
        #[arg(long)]
        off: bool,
    },
    Rename { chat: String, title: String },
    /// Sale del grupo, o rechaza haber sido añadido
    Leave { chat: String },
    /// Reinicia un grupo que dejó de funcionar
    Restart { chat: String },
}

/// Las contraseñas se piden por la entrada estándar si no están en el entorno.
/// Si allí ya hay una copia de esta identidad, se pide la frase y se recupera.
#[derive(Subcommand)]
enum Backup {
    /// Guarda en una carpeta de este equipo
    Dir { path: PathBuf },
    /// Guarda en un servicio compatible con S3
    S3 {
        #[arg(long)]
        endpoint: String,
        #[arg(long, default_value = "auto")]
        region: String,
        #[arg(long)]
        bucket: String,
        #[arg(long, default_value = "")]
        prefix: String,
        #[arg(long)]
        access_key: String,
        #[arg(long, env = "MX_BACKUP_SECRET", hide_env_values = true)]
        secret: Option<String>,
    },
    /// Guarda en un servidor WebDAV, como Nextcloud
    Webdav {
        url: String,
        #[arg(long)]
        user: String,
        #[arg(long, env = "MX_BACKUP_SECRET", hide_env_values = true)]
        secret: Option<String>,
    },
    /// Muestra el estado
    Status,
    /// Lee y sube ahora
    Now,
    /// Deja de guardar copias en todos tus dispositivos
    Off,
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

fn find_device(e: &Engine, q: &str) -> Res<DeviceInfo> {
    let mut hits: Vec<_> =
        e.devices()?.into_iter().filter(|d| d.device_id.to_string().starts_with(q) || d.name == q).collect();
    match hits.len() {
        1 => Ok(hits.remove(0)),
        0 => Err("no hay ningún dispositivo con ese nombre o identificador".into()),
        _ => Err("hay varios dispositivos posibles: usa el identificador".into()),
    }
}

fn find_contacts(e: &Engine, q: &[String]) -> Res<Vec<Id32>> {
    let all = e.conversations()?;
    q.iter()
        .map(|q| {
            let c = all.iter().filter(|c| c.peer.is_some() && (c.peer_name == *q || c.conv_id.to_string().starts_with(q)));
            match c.collect::<Vec<_>>()[..] {
                [c] => Ok(c.peer.unwrap_or(c.conv_id)),
                [] => Err(format!("no hay ningún contacto «{q}»").into()),
                _ => Err(format!("hay varios contactos «{q}»: usa el identificador").into()),
            }
        })
        .collect()
}
fn find_member(e: &Engine, c: Id32, q: &str) -> Res<Id32> {
    let all = e.group_info(c)?.members;
    let hits: Vec<_> = all.iter().filter(|m| m.user_id.to_string().starts_with(q) || m.name == q).collect();
    match hits[..] {
        [m] => Ok(m.user_id),
        [] => Err("no hay ningún miembro con ese nombre o identificador".into()),
        _ => Err("hay varios miembros posibles: usa el identificador".into()),
    }
}

async fn group(e: &Engine, cmd: GroupCmd) -> Res {
    match cmd {
        GroupCmd::New { title, contacts } => println!("{}", e.create_group(&title, &find_contacts(e, &contacts)?)?),
        GroupCmd::Info { chat } => {
            sync(e).await?;
            let g = e.group_info(find(e, &chat)?)?;
            println!("{}{}", clean(&g.title), if g.broken { " [no funciona: un administrador puede reiniciarlo]" } else { "" });
            for m in g.members {
                let mut notes = vec![];
                for (on, what) in [
                    (m.me, "tú"),
                    (m.admin, "administrador"),
                    (m.pending, "alta pendiente"),
                    (!m.me && !m.contact, "no es contacto tuyo"),
                    (m.verified, "verificado"),
                ] {
                    if on {
                        notes.push(what);
                    }
                }
                println!("{:.12}  {}  {}", m.user_id.to_string(), clean(&m.name), notes.join(", "));
            }
            return Ok(());
        }
        GroupCmd::Add { chat, contacts } => e.add_members(find(e, &chat)?, &find_contacts(e, &contacts)?)?,
        GroupCmd::Remove { chat, member } => {
            let c = find(e, &chat)?;
            e.remove_member(c, find_member(e, c, &member)?)?;
        }
        GroupCmd::Admin { chat, member, off } => {
            let c = find(e, &chat)?;
            e.set_group_admin(c, find_member(e, c, &member)?, !off)?;
        }
        GroupCmd::Rename { chat, title } => e.rename_group(find(e, &chat)?, &title)?,
        GroupCmd::Leave { chat } => e.leave_group(find(e, &chat)?)?,
        GroupCmd::Restart { chat } => e.restart_group(find(e, &chat)?)?,
    }
    sync(e).await
}

fn notice(me: Id32, n: &Notice) -> String {
    let own = |p: &Option<Person>| p.as_ref().is_some_and(|p| p.user_id == me);
    let name = |p: &Option<Person>| p.as_ref().map_or("alguien".into(), |p| clean(&p.name));
    let by = if own(&n.actor) { "tú".into() } else { name(&n.actor) };
    let to = name(&n.subject);
    // Lo que alguien hace a otro, o a quien lee.
    let did = |what: &str| if own(&n.subject) { format!("{by} te {what}") } else { format!("{by} {what} a {to}") };
    match n.kind {
        NoticeKind::DeviceAdded => format!("{by}: dispositivo añadido"),
        NoticeKind::DeviceRemoved => format!("{by}: dispositivo quitado"),
        NoticeKind::GroupCreated => format!("grupo creado por {by}"),
        NoticeKind::MemberAdded => did("añadió"),
        NoticeKind::MemberRemoved => did("quitó"),
        NoticeKind::MemberLeft => format!("{by} salió"),
        NoticeKind::AdminAdded => did("nombró administrador"),
        NoticeKind::AdminRemoved => did("quitó como administrador"),
        NoticeKind::GroupRenamed => format!("{by} cambió el nombre a «{}»", clean(n.title.as_deref().unwrap_or_default())),
        NoticeKind::GroupRestarted => format!("grupo reiniciado por {by}"),
    }
}

fn line(me: Id32, m: &MessageView) -> String {
    if let Some(n) = &m.notice {
        return format!("— {} —", notice(me, n));
    }
    let who = m.author.as_ref().map_or("yo", |a| &a.name);
    let mark = match m.status {
        Status::Pending => " (en cola)",
        Status::Sent => " ✓",
        Status::Delivered => " ✓✓",
        Status::Read => " ✓✓ leído",
        Status::Expired => " (caducado)",
        Status::Received => "",
    };
    let edited = if m.edited { " (editado)" } else { "" };
    let text = match (&m.text, &m.file) {
        (Some(t), _) => clean(t),
        (_, Some(f)) => file_line(f),
        _ => "[eliminado]".into(),
    };
    format!("{}  {}: {text}{edited}{mark}", m.event_id, clean(who))
}

fn file_line(f: &FileView) -> String {
    let state = match f.state {
        FileState::Uploading => format!("subiendo, {} %", f.progress),
        FileState::Remote => "sin descargar".into(),
        FileState::Downloading => format!("descargando, {} %", f.progress),
        FileState::Requested => "pedido de nuevo a quien lo envió".into(),
        FileState::Missing => "no disponible".into(),
        FileState::Ready => "descargado".into(),
    };
    format!("[archivo: {}, {} KiB, {state}]", clean(&f.name), f.size.div_ceil(1024))
}

/// Tipo según la extensión. Solo orienta a quien lo recibe.
fn mime(p: &Path) -> &'static str {
    match p.extension().and_then(|e| e.to_str()).unwrap_or_default().to_ascii_lowercase().as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "pdf" => "application/pdf",
        "mp4" => "video/mp4",
        "txt" => "text/plain",
        _ => "application/octet-stream",
    }
}

async fn save(e: &Engine, id: Id16, to: &Path) -> Res {
    if matches!(e.open_file(id), Err(CoreError::NotFound)) {
        e.download_file(id)?;
        sync(e).await?;
    }
    let (mut r, f) = match e.open_file(id) {
        Err(CoreError::NotFound) => return Err("aún no se pudo descargar: vuelve a intentarlo más tarde".into()),
        r => r?,
    };
    let to = if to.is_dir() { to.join(&f.name) } else { to.to_owned() };
    let mut out = std::fs::File::create_new(&to).map_err(|e| format!("{}: {e}", to.display()))?;
    let mut at = 0;
    loop {
        let b = r.read_at(at, 1 << 20)?;
        if b.is_empty() {
            break;
        }
        out.write_all(&b)?;
        at += b.len() as u64;
    }
    println!("{}", to.display());
    Ok(())
}

async fn sync(e: &Engine) -> Res {
    let mut s = e.sync_once().await?;
    if e.transfer_files().await? {
        s = e.sync_once().await?;
    }
    if s.incomplete {
        eprintln!("sincronización incompleta; en cola: {}", s.queued);
    }
    e.archive_if_due().await?;
    Ok(())
}

fn ask(what: &str) -> Res<String> {
    eprintln!("{what}:");
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    Ok(s.trim_end_matches(['\r', '\n']).into())
}

async fn backup(e: &Engine, cmd: Backup) -> Res {
    let secret = |s: Option<String>| s.map_or_else(|| ask("Contraseña del almacenamiento"), Ok);
    let storage = match cmd {
        Backup::Status => return backup_status(e),
        Backup::Now => {
            e.archive_now().await?;
            return backup_status(e);
        }
        Backup::Off => {
            e.disable_archive()?;
            println!("Desactivada. Lo ya guardado sigue allí.");
            return sync(e).await;
        }
        Backup::Dir { path } => {
            std::fs::create_dir_all(&path)?;
            Storage::Folder { path: path.canonicalize()?.to_str().ok_or("ruta no válida")?.into() }
        }
        Backup::S3 { endpoint, region, bucket, prefix, access_key, secret: s } => {
            Storage::S3 { endpoint, region, bucket, prefix, access_key, secret_key: secret(s)? }
        }
        Backup::Webdav { url, user, secret: s } => Storage::WebDav { url, user, password: secret(s)? },
    };
    match e.set_archive(storage.clone(), None).await {
        Err(CoreError::PhraseNeeded) => {
            let phrase = ask("Ya hay una copia de esta identidad. Escribe las 24 palabras para recuperarla")?;
            e.set_archive(storage, Some(&phrase)).await?;
        }
        r => r?,
    }
    e.archive_now().await?;
    sync(e).await?;
    backup_status(e)
}

fn backup_status(e: &Engine) -> Res {
    let s = e.archive_status()?;
    let Some((kind, place)) = s.storage else {
        println!("Sin copia de seguridad");
        return Ok(());
    };
    println!("{kind}: {}", clean(&place));
    if s.restoring {
        println!("Recuperación sin terminar");
    }
    println!("Mensajes sin guardar: {}", s.pending);
    println!("Archivos sin guardar: {}", s.pending_files);
    if s.missing > 0 {
        println!("Partes de la copia que faltan o están dañadas: {}", s.missing);
    }
    if let Some(e) = s.error {
        println!("Último fallo: {e}");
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

    if let Cmd::Init { name, relay, device, restore, access_code } = a.cmd {
        let mut phrase = None;
        if restore {
            phrase = Some(ask("Escribe las 24 palabras")?);
        }
        let key = load_key(&a.db).or_else(|_| new_key(&a.db))?;
        let p = Profile { display_name: name, device_name: device, relay_url: relay, access_code };
        let (e, words) = Engine::create(&a.db, &key, p, phrase.as_deref(), o)?;
        println!("Identidad: {}", e.user_id()?);
        if phrase.is_none() {
            println!("\nAnota esta frase. Sin ella y sin tus dispositivos se pierde todo:\n\n{}\n", *words);
        }
        return Ok(());
    }

    if let Cmd::Link { device, relay, access_code } = a.cmd {
        let key = load_key(&a.db).or_else(|_| new_key(&a.db))?;
        let e = match relay {
            Some(r) => Engine::link(&a.db, &key, &device, &r, access_code, o)?,
            None => Engine::open(&a.db, &key, o)?,
        };
        return link(&e).await;
    }

    let e = Engine::open(&a.db, &load_key(&a.db)?, o)?;
    match e.status()? {
        DeviceStatus::Linking => return Err("falta aprobar este dispositivo: usa «mx link»".into()),
        DeviceStatus::Revoked => eprintln!("Este dispositivo fue desvinculado: solo conserva lo ya recibido."),
        DeviceStatus::Ready => {}
    }
    match a.cmd {
        Cmd::Init { .. } | Cmd::Link { .. } => unreachable!(),
        Cmd::Approve { code, yes } => {
            let r = e.inspect_link(&code)?;
            if !yes {
                eprint!(
                    "«{}» podrá leer y escribir en todas tus conversaciones.\n\
                     Continúa solo si el código es de un dispositivo tuyo que tienes delante. ¿Añadirlo? [s/N] ",
                    clean(&r.name)
                );
                let mut s = String::new();
                std::io::stdin().read_line(&mut s)?;
                if !matches!(s.trim(), "s" | "S" | "sí") {
                    return Err("cancelado".into());
                }
            }
            e.approve_device(&code)?;
            eprintln!("Esperando al dispositivo…");
            for _ in 0..30 {
                sync(&e).await?;
                if e.devices()?.iter().any(|d| d.device_id == r.device_id && d.synced) {
                    sync(&e).await?;
                    println!("Añadido: {}", clean(&r.name));
                    return Ok(());
                }
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
            println!("Aprobado. Terminará cuando ambos se sincronicen.");
        }
        Cmd::Devices => {
            sync(&e).await?;
            for d in e.devices()? {
                let note = if d.this { " (este)" } else if d.synced { "" } else { " (alta sin terminar)" };
                println!("{:.12}  {}{note}", d.device_id.to_string(), clean(&d.name));
            }
        }
        Cmd::Revoke { device } => {
            let d = find_device(&e, &device)?;
            e.revoke_device(d.device_id)?;
            sync(&e).await?;
            println!("Quitado: {}. Lo que ya recibió sigue en él.", clean(&d.name));
        }
        Cmd::Invite => println!("{}", e.create_invite().await?),
        Cmd::Join { invite } => {
            println!("{}", e.accept_invite(&invite)?);
            sync(&e).await?;
        }
        Cmd::Chats => {
            sync(&e).await?;
            for c in e.conversations()? {
                let state = match c.contact {
                    _ if c.left => " [ya no estás]",
                    ContactState::Requested if c.peer.is_none() => " [te han añadido: accept o group leave]",
                    ContactState::Requested => " [solicitud]",
                    ContactState::Blocked => " [bloqueado]",
                    ContactState::Accepted if c.rejoining => " [esperando a que se conecte]",
                    ContactState::Accepted if !c.usable && c.peer.is_none() => " [un administrador debe reiniciarlo]",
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
        Cmd::SendFile { chat, path } => {
            let c = find(&e, &chat)?;
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("archivo").into();
            let f = std::fs::File::open(&path)?;
            let id = e.send_file(c, f, NewFile { name, mime: mime(&path).into(), thumbnail: None })?;
            sync(&e).await?;
            if let Some(m) = e.messages(c, None, 20)?.iter().find(|m| m.event_id == id) {
                println!("{}", line(e.user_id()?, m));
            }
        }
        Cmd::Save { chat, message, to } => {
            find(&e, &chat)?;
            save(&e, Id16::from_hex(&message)?, &to).await?;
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
        Cmd::Group { cmd } => group(&e, cmd).await?,
        Cmd::Receipts { chat, message } => {
            sync(&e).await?;
            find(&e, &chat)?;
            for r in e.message_receipts(Id16::from_hex(&message)?)? {
                let state = if r.read { "leído" } else if r.delivered_at.is_some() { "entregado" } else { "aún no" };
                println!("{}: {state}", clean(&r.person.name));
            }
        }
        Cmd::Backup { cmd } => backup(&e, cmd).await?,
        Cmd::Sync => sync(&e).await?,
        Cmd::Chat { chat } => live(e, &chat).await?,
    }
    Ok(())
}

/// Muestra el código y espera la aprobación.
async fn link(e: &Engine) -> Res {
    if e.status()? == DeviceStatus::Linking {
        eprintln!("Apruébalo en tu dispositivo principal con «mx approve <código>». Vale una hora:\n");
        println!("{}", e.link_uri().await?);
        while e.status()? == DeviceStatus::Linking {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            e.sync_once().await?;
        }
    }
    // El principal responde a los datos que acabamos de enviarle.
    for _ in 0..30 {
        if e.devices()?.iter().filter(|d| !d.this).any(|d| d.synced) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        e.sync_once().await?;
    }
    sync(e).await?;
    println!("Vinculado a la identidad {}", e.user_id()?);
    Ok(())
}

fn show(e: &Engine, c: Id32, n: u32) -> Res {
    let me = e.user_id()?;
    for m in e.messages(c, None, n)?.iter().rev() {
        println!("{}", line(me, m));
    }
    Ok(())
}

async fn live(e: Arc<Engine>, chat: &str) -> Res {
    let c = find(&e, chat)?;
    let me = e.user_id()?;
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
                if matches!(ch, Ok(Change::Messages(id)) if id != c) || matches!(ch, Ok(Change::Conversations | Change::Archive)) {
                    continue;
                }
                let new: Vec<_> = e.messages(c, None, 100)?.into_iter().filter(|m| seen.insert(m.event_id)).collect();
                for m in new.iter().rev() {
                    println!("{}", line(me, m));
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
