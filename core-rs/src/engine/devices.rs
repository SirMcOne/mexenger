//! Varios dispositivos por usuario: alta, revocación y estado compartido.
//!
//! La lista firmada por el administrador es la referencia. Cada dispositivo
//! compara con ella sus grupos y publica los commits que falten.

use super::*;
use crate::identity::{self_conv_id, MAX_DEVICES};
use crate::mls::{OwnDevices, Plan, MAX_LEAVES};
use openmls::prelude::KeyPackage;

const LINK_URI: &str = "mexenger://d#";
const LINK: &str = "mx/link/v1";
const SPARES: &str = "mx/spares/v1";
const LINK_TTL: i64 = 60 * MIN;
/// KeyPackages que cada dispositivo reserva a cada hermano.
const SPARE_TARGET: u32 = 10;
const SPARE_MIN: u32 = 5;
const SPARE_USE: i64 = 30 * DAY;
/// Validez real del KeyPackage, con margen sobre `SPARE_USE`.
const SPARE_LIFE: i64 = 60 * DAY;
/// Cada KeyPackage ocupa unos 700 bytes; el sobre admite 256 KiB.
const SPARE_BATCH: u32 = 250;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceStatus {
    /// Espera a que otro dispositivo lo apruebe.
    Linking,
    Ready,
    /// Otro dispositivo lo quitó. Conserva lo ya recibido.
    Revoked,
}
#[derive(Clone, Debug)]
pub struct DeviceInfo {
    pub device_id: Id16,
    pub name: String,
    pub this: bool,
    pub added_at: i64,
    /// Falso si aún no completó el alta.
    pub synced: bool,
}
/// Lo que pide un código de alta. El nombre lo eligió quien lo creó.
#[derive(Clone, Debug)]
pub struct LinkRequest {
    pub device_id: Id16,
    pub name: String,
}

// ---- Formatos ----

#[derive(Serialize, Deserialize)]
struct Link {
    v: u8,
    device_id: Id16,
    dk_pub: Id32,
    name: String,
    address: MailboxAddress,
    expires_at: i64,
}
#[derive(Serialize, Deserialize)]
struct Approval {
    v: u8,
    cert: Signed,
    list: Signed,
    name: String,
    recovery_pub: Id32,
    admin: Id16,
    reply: MailboxAddress,
    /// KeyPackages que necesita quien aprueba.
    spares: u32,
}
#[derive(Serialize, Deserialize)]
struct Spares {
    v: u8,
    to: Id16,
    address: MailboxAddress,
    key_packages: Vec<serde_bytes::ByteBuf>,
}
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct SharedContact {
    pub ik_pub: Id32,
    name: String,
    state: String,
    state_stamp: String,
    verified_at: Option<i64>,
    verified_stamp: String,
    device_list: Signed,
}
#[derive(Clone, Serialize, Deserialize)]
struct DeviceName {
    device_id: Id16,
    name: String,
    added_at: i64,
}
/// Parte del Welcome que solo se acepta de un dispositivo propio.
#[derive(Serialize, Deserialize)]
pub(super) struct OwnInfo {
    contact: Option<SharedContact>,
    devices: Vec<DeviceName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    group: Option<groups::SharedGroup>,
}
/// Commit propio pendiente que cambia dispositivos.
#[derive(Serialize, Deserialize)]
struct Pending {
    change: DeviceChange,
    removed: Vec<Id16>,
}

/// KeyPackage de un hermano, listo para añadirlo a un grupo.
pub(super) struct Spare {
    pub id: i64,
    pub to: PeerAddress,
    pub kp: KeyPackage,
}

fn valid_list(raw: &[u8], ik_pub: &Id32) -> Result<DeviceList> {
    DeviceList::verify(&decode(raw)?, ik_pub)
}

pub(super) fn own_ik(me: &Me) -> Result<Id32> {
    Ok(decode::<Signed>(&me.cert)?.peek::<DeviceCert>()?.ik_pub)
}

pub(super) fn own_list(me: &Me) -> Result<DeviceList> {
    valid_list(&me.list, &own_ik(me)?)
}

fn admin_key(c: &Connection) -> Result<SigningKey> {
    let k: Option<Vec<u8>> = c.query_row("SELECT ik_priv FROM local_device", [], |r| r.get(0))?;
    let k = Zeroizing::new(k.ok_or(CoreError::Invalid("solo puede hacerlo el dispositivo principal"))?);
    Ok(SigningKey::from_bytes(&Zeroizing::new(k[..].try_into().map_err(|_| CoreError::Invalid("clave"))?)))
}

impl Engine {
    // ---- API ----

    /// Prepara este dispositivo para unirse a una identidad existente.
    pub fn link(
        path: &Path, key: &[u8; 32], device_name: &str, relay_url: &str, access_code: Option<String>, o: Options,
    ) -> Result<Arc<Self>> {
        check_name(device_name)?;
        let relay_url = normalize_relay(relay_url, o.allow_insecure)?;
        let e = Self::build(path, key, o)?;
        e.tx(|t| {
            check_unused(t)?;
            let (_, dk_pub) = Device::generate(&Provider::new(t))?;
            t.execute(
                "INSERT INTO linking (singleton, device_id, dk_pub, device_name, relay_url, access_code)
                 VALUES (1,?,?,?,?,?)",
                params![Id16::random(), dk_pub, device_name.trim(), relay_url, access_code],
            )?;
            e.lobby(t, &relay_url)?;
            Ok(())
        })?;
        Ok(e)
    }

    pub fn status(&self) -> Result<DeviceStatus> {
        self.read(|c| match me(c) {
            Ok(m) if m.revoked => Ok(DeviceStatus::Revoked),
            Ok(_) => Ok(DeviceStatus::Ready),
            Err(CoreError::NotFound) if is_linking(c)? => Ok(DeviceStatus::Linking),
            Err(e) => Err(e),
        })
    }

    /// Código que debe leer el dispositivo principal. Necesita conexión y
    /// vale una hora.
    pub async fn link_uri(&self) -> Result<String> {
        self.register(&mut *self.relay.lock().await).await?;
        self.kick.notify_one();
        self.read(|c| {
            if !is_linking(c)? {
                return Err(CoreError::NotFound);
            }
            let ready: bool = c.query_row("SELECT registered FROM own_mailboxes WHERE lobby = 1", [], |r| r.get(0))?;
            if !ready {
                return Err(CoreError::Network);
            }
            let (device_id, dk_pub, name) = c.query_row("SELECT device_id, dk_pub, device_name FROM linking", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?;
            let address = lobby_address(c)?.ok_or(CoreError::NotFound)?;
            let l = Link { v: 1, device_id, dk_pub, name, address, expires_at: self.now() + LINK_TTL };
            let s = Device::load(&Provider::new(c), &dk_pub, vec![])?.sign(LINK, &l)?;
            Ok(format!("{LINK_URI}{}", B64.encode(encode(&s))))
        })
    }

    fn parse_link(&self, uri: &str) -> Result<Link> {
        let bad = || CoreError::Invalid("código de dispositivo");
        let raw = uri.trim().strip_prefix(LINK_URI).ok_or_else(bad)?;
        let s: Signed = decode(&B64.decode(raw).map_err(|_| bad())?)?;
        let l: Link = s.peek()?;
        s.check(&l.dk_pub, LINK)?;
        if l.v != 1 || l.expires_at <= self.now() {
            return Err(CoreError::Invalid("código de dispositivo caducado"));
        }
        check_name(&l.name)?;
        l.address.check(self.allow_insecure)?;
        Ok(l)
    }

    /// Lee un código sin aprobarlo, para pedir confirmación.
    pub fn inspect_link(&self, uri: &str) -> Result<LinkRequest> {
        self.parse_link(uri).map(|l| LinkRequest { device_id: l.device_id, name: l.name })
    }

    /// Da a otro dispositivo acceso a la cuenta: podrá leer y escribir en
    /// todas las conversaciones a partir de ahora. No usa la red.
    pub fn approve_device(&self, uri: &str) -> Result<()> {
        let l = self.parse_link(uri)?;
        let now = self.now();
        self.tx(|t| {
            let me = ready(t)?;
            let ik = admin_key(t)?;
            let old = own_list(&me)?;
            if old.devices.contains(&l.device_id) {
                return Ok(()); // Ya aprobado: la respuesta está enviada o en cola.
            }
            if old.devices.len() >= MAX_DEVICES {
                return Err(CoreError::Invalid("máximo de dispositivos"));
            }
            let devices = old.devices.iter().copied().chain([l.device_id]).collect();
            let list = next_list(&me, &old, &ik, devices, now);
            self.set_own_list(t, &list)?;
            t.execute(
                "UPDATE own_devices SET name = ?, added_at = ? WHERE device_id = ?",
                params![l.name, now, l.device_id],
            )?;
            let groups: u32 = t.query_row("SELECT count(*) FROM groups WHERE state = 'active'", [], |r| r.get(0))?;
            let a = Approval {
                v: 1,
                cert: DeviceCert::issue(&ik, l.device_id, l.dk_pub, now),
                list,
                name: me.name,
                recovery_pub: t.query_row("SELECT recovery_pub FROM local_device", [], |r| r.get(0))?,
                admin: me.device_id,
                reply: self.lobby(t, &me.relay_url)?,
                spares: (groups + SPARE_TARGET).min(SPARE_BATCH),
            };
            enqueue(t, &l.address, env::LINK, encode(&a), None, false, now)
        })?;
        self.changed(Change::Devices);
        self.kick.notify_one();
        Ok(())
    }

    pub fn is_admin(&self) -> Result<bool> {
        self.read(is_admin)
    }

    pub fn devices(&self) -> Result<Vec<DeviceInfo>> {
        self.read(|c| {
            let me = me(c)?;
            rows(
                c,
                "SELECT device_id, name, added_at, EXISTS (SELECT 1 FROM peer_mailboxes p JOIN groups g USING (group_id)
                    WHERE p.device_id = d.device_id AND g.conv_id = ? AND g.state = 'active')
                 FROM own_devices d ORDER BY added_at, device_id",
                [self_conv_id(&me.user_id)],
                |r| {
                    let device_id = r.get(0)?;
                    let this = device_id == me.device_id;
                    Ok(DeviceInfo { device_id, name: r.get(1)?, this, added_at: r.get(2)?, synced: this || r.get(3)? })
                },
            )
        })
    }

    /// Quita un dispositivo propio. Deja de recibir al instante lo que envíe
    /// este; los demás lo excluyen al sincronizar. No borra sus datos.
    pub fn revoke_device(&self, device: Id16) -> Result<()> {
        self.tx(|t| {
            let me = ready(t)?;
            let ik = admin_key(t)?;
            let old = own_list(&me)?;
            if device == me.device_id {
                return Err(CoreError::Invalid("no puedes quitar este dispositivo"));
            }
            if !old.devices.contains(&device) {
                return Ok(());
            }
            let devices = old.devices.iter().copied().filter(|d| *d != device).collect();
            self.set_own_list(t, &next_list(&me, &old, &ik, devices, self.now()))?;
            self.adopt_archive(t, &device)
        })?;
        self.changed(Change::Devices);
        self.kick.notify_one();
        Ok(())
    }

    // ---- Alta ----

    /// Buzón común del dispositivo: recibe altas y Welcomes de los hermanos.
    fn lobby(&self, t: &Connection, relay_url: &str) -> Result<MailboxAddress> {
        if let Some(a) = lobby_address(t)? {
            return Ok(a);
        }
        let a = self.new_mailbox(t, relay_url, None, None)?;
        t.execute("UPDATE own_mailboxes SET lobby = 1, retire_at = NULL WHERE mailbox_id = ?", [a.mailbox_id])?;
        Ok(a)
    }

    pub(super) fn on_link(&self, t: &Connection, body: &[u8]) -> Result<()> {
        if is_linking(t)? { self.on_approval(t, decode(body)?) } else { self.on_first_spares(t, &decode(body)?) }
    }

    fn on_approval(&self, t: &Connection, a: Approval) -> Result<()> {
        let bad = || CoreError::Invalid("aprobación");
        let (device_id, dk_pub): (Id16, Id32) =
            t.query_row("SELECT device_id, dk_pub FROM linking", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let cert = DeviceCert::verify(&a.cert)?;
        let list = DeviceList::verify(&a.list, &cert.ik_pub)?;
        if a.v != 1
            || cert.device_id != device_id
            || cert.dk_pub != dk_pub
            || a.admin == device_id
            || a.spares > SPARE_BATCH
            || ![device_id, a.admin].iter().all(|d| list.devices.contains(d))
        {
            return Err(bad());
        }
        check_name(&a.name)?;
        a.reply.check(self.allow_insecure)?;
        let now = self.now();
        t.execute(
            "INSERT INTO local_device (singleton, user_id, device_id, dk_pub, device_cert, device_list, recovery_pub,
                 display_name, relay_url, access_code, last_hlc, created_at, device_name)
             SELECT 1, ?, device_id, dk_pub, ?, ?, ?, ?, relay_url, access_code, '0', ?, device_name FROM linking",
            params![cert.user_id, encode(&a.cert), encode(&a.list), a.recovery_pub, a.name.trim(), now],
        )?;
        t.execute(
            "INSERT INTO own_devices SELECT device_id, device_name, ? FROM linking",
            [cert.created_at],
        )?;
        t.execute("DELETE FROM linking", [])?;
        let me = me(t)?;
        self.sync_own_devices(t, &me, &list)?;
        let s = self.make_spares(t, &me, &a.admin, a.spares)?;
        let d = Device::load(&Provider::new(t), &me.dk_pub, me.cert)?;
        enqueue(t, &a.reply, env::LINK, encode(&d.sign(SPARES, &s)?), None, false, now)?;
        self.changed(Change::Devices);
        Ok(())
    }

    /// Respuesta de un dispositivo recién aprobado, aún fuera de `self_sync`.
    fn on_first_spares(&self, t: &Connection, s: &Signed) -> Result<()> {
        let bad = || CoreError::Invalid("reserva");
        let x: Spares = s.peek()?;
        let first = x.key_packages.first().ok_or_else(bad)?;
        let (_, cert) = mls::parse_key_package(&Provider::new(t), first, self.now())?;
        s.check(&cert.dk_pub, SPARES)?;
        self.store_spares(t, &cert.device_id, x)
    }

    // ---- Reservas de KeyPackages ----

    fn make_spares(&self, t: &Connection, me: &Me, to: &Id16, n: u32) -> Result<Spares> {
        let (p, now) = (Provider::new(t), self.now());
        let d = Device::load(&p, &me.dk_pub, me.cert.clone())?;
        let mut key_packages = Vec::new();
        for _ in 0..n {
            let (kp, r) = mls::key_package(&p, &d, now, (SPARE_LIFE / DAY) as u64, false)?;
            t.execute("INSERT INTO spare_kps (kp_ref, for_device, created_at) VALUES (?,?,?)", params![r, to, now])?;
            key_packages.push(serde_bytes::ByteBuf::from(kp));
        }
        Ok(Spares { v: 1, to: *to, address: self.lobby(t, &me.relay_url)?, key_packages })
    }

    fn store_spares(&self, t: &Connection, from: &Id16, s: Spares) -> Result<()> {
        let bad = || CoreError::Invalid("reserva");
        let me = me(t)?;
        if s.to != me.device_id {
            return Ok(()); // Para otro hermano.
        }
        if s.v != 1 || s.key_packages.len() > SPARE_BATCH as usize || !own_list(&me)?.devices.contains(from) {
            return Err(bad());
        }
        s.address.check(self.allow_insecure)?;
        let p = Provider::new(t);
        for kp in &s.key_packages {
            let (_, cert) = mls::parse_key_package(&p, kp, self.now())?;
            if cert.user_id != me.user_id || cert.device_id != *from {
                return Err(bad());
            }
            t.execute(
                "INSERT OR IGNORE INTO sibling_kps (device_id, address, key_package, received_at) VALUES (?,?,?,?)",
                params![from, encode(&s.address), kp.as_slice(), self.now()],
            )?;
        }
        Ok(())
    }

    /// Un KeyPackage por cada dispositivo de `wanted` que tenga reserva.
    pub(super) fn take_spares(&self, t: &Connection, me: &Me, wanted: &[Id16]) -> Result<Vec<Spare>> {
        let (p, now) = (Provider::new(t), self.now());
        let mut out = Vec::new();
        for dev in wanted {
            let found = rows(
                t,
                "SELECT id, address, key_package FROM sibling_kps
                 WHERE device_id = ? AND reserved_by IS NULL AND received_at > ? ORDER BY id",
                params![dev, now - SPARE_USE],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?)),
            )?;
            for (id, address, kp) in found {
                match mls::parse_key_package(&p, &kp, now) {
                    Ok((kp, _)) => {
                        let to = PeerAddress { device_id: *dev, user_id: me.user_id, address: decode(&address)? };
                        out.push(Spare { id, to, kp });
                        break;
                    }
                    Err(_) => t.execute("DELETE FROM sibling_kps WHERE id = ?", [id])?,
                };
            }
        }
        Ok(out)
    }

    /// Repone las reservas gastadas y borra las caducadas.
    pub(super) fn replenish(&self, t: &Connection) -> Result<()> {
        let now = self.now();
        let Ok(me) = ready(t) else { return Ok(()) };
        let conv = self_conv_id(&me.user_id);
        let old = rows(t, "SELECT kp_ref FROM spare_kps WHERE created_at <= ?", [now - SPARE_LIFE], |r| r.get(0))?;
        drop_spares(t, old)?;
        t.execute("DELETE FROM sibling_kps WHERE received_at <= ? AND reserved_by IS NULL", [now - SPARE_USE])?;
        let Some(g) = Group::active(t, &conv)? else { return Ok(()) };
        let low = rows(
            t,
            "SELECT device_id FROM peer_mailboxes p WHERE group_id = ? AND
             (SELECT count(*) FROM spare_kps s WHERE s.for_device = p.device_id AND s.created_at > ?) < ?",
            params![g.id, now - SPARE_USE, SPARE_MIN],
            |r| r.get::<_, Id16>(0),
        )?;
        for dev in low {
            let s = self.make_spares(t, &me, &dev, SPARE_TARGET)?;
            self.emit(t, &conv, events::SELF_KP, events::body(&s))?;
        }
        Ok(())
    }

    // ---- Lista propia ----

    /// Adopta una lista propia más reciente.
    fn set_own_list(&self, t: &Connection, s: &Signed) -> Result<()> {
        let me = me(t)?;
        let new = DeviceList::verify(s, &own_ik(&me)?)?;
        if new.version <= own_list(&me)?.version {
            return Ok(());
        }
        t.execute("UPDATE local_device SET device_list = ?", [encode(s)])?;
        self.changed(Change::Devices);
        if !new.devices.contains(&me.device_id) {
            return self.revoked(t);
        }
        self.sync_own_devices(t, &me, &new)
    }

    /// Los contactos rechazan una lista que no sea posterior a la que conocen,
    /// y el reloj de un dispositivo perdido pudo ir adelantado.
    pub(super) fn surpass_list(&self, t: &Connection, old: &Signed) -> Result<()> {
        let me = me(t)?;
        let (old, mine) = (DeviceList::verify(old, &own_ik(&me)?)?, own_list(&me)?);
        if old.version < mine.version || old.devices.contains(&me.device_id) || old.version >= i64::MAX as u64 {
            return Ok(());
        }
        let list = DeviceList::issue(&admin_key(t)?, old.version + 1, mine.devices, Some(hash("mx/device-list/v1", &me.list)));
        self.set_own_list(t, &list)
    }

    fn sync_own_devices(&self, t: &Connection, me: &Me, list: &DeviceList) -> Result<()> {
        let have = rows(t, "SELECT device_id FROM own_devices", [], |r| r.get::<_, Id16>(0))?;
        for d in have.iter().filter(|d| !list.devices.contains(d)) {
            t.execute("DELETE FROM own_devices WHERE device_id = ?", [d])?;
            t.execute("DELETE FROM sibling_kps WHERE device_id = ? AND reserved_by IS NULL", [d])?;
            drop_spares(t, rows(t, "SELECT kp_ref FROM spare_kps WHERE for_device = ?", [d], |r| r.get(0))?)?;
        }
        for d in list.devices.iter().filter(|d| !have.contains(d) && **d != me.device_id) {
            t.execute("INSERT INTO own_devices (device_id, name, added_at) VALUES (?, '', ?)", params![d, self.now()])?;
        }
        Ok(())
    }

    /// Este dispositivo ya no pertenece a la cuenta: deja de enviar y recibir.
    fn revoked(&self, t: &Connection) -> Result<()> {
        let now = self.now();
        t.execute("UPDATE local_device SET revoked_at = ?", [now])?;
        t.execute("UPDATE groups SET state = 'needs_rejoin', log_init = NULL WHERE state IN ('active','superseded')", [])?;
        t.execute("UPDATE own_mailboxes SET retire_at = ?, announce = 0", [now])?;
        t.execute("DELETE FROM own_mailboxes WHERE registered = 0", [])?;
        for table in ["outbox", "pending_receipts", "gaps", "pending_commits", "sibling_kps"] {
            t.execute(&format!("DELETE FROM {table}"), [])?;
        }
        drop_spares(t, rows(t, "SELECT kp_ref FROM spare_kps", [], |r| r.get(0))?)?;
        self.forget_archive(t)?;
        media::stop_media(t)?;
        pool::drop_pool(t)?;
        t.execute("DELETE FROM group_ops", [])?;
        t.execute("DELETE FROM taken_kps", [])?;
        self.changed(Change::Conversations);
        Ok(())
    }

    // ---- Reconciliación ----

    /// Prepara los commits que igualan cada grupo con la lista propia.
    /// Devuelve si quedó alguno por publicar.
    pub(super) fn reconcile(&self) -> Result<bool> {
        let Some((me, list)) = self.read(|c| match ready(c) {
            Ok(me) => own_list(&me).map(|l| Some((me, l))),
            Err(_) => Ok(None),
        })?
        else {
            return Ok(false);
        };
        let conv = self_conv_id(&me.user_id);
        if list.devices.len() > 1 && self.read(|c| Ok(admin_key(c).is_ok() && Group::active(c, &conv)?.is_none()))? {
            self.tx(|t| self.create_self_sync(t, &conv))?;
        }
        let groups = self.read(|c| {
            rows(
                c,
                &format!(
                    "SELECT {GROUP}, state FROM groups g WHERE state IN ('active','superseded') AND log_init IS NULL
                     AND NOT EXISTS (SELECT 1 FROM pending_commits p WHERE p.group_id = g.group_id)"
                ),
                [],
                |r| Ok((Group::row(r)?, r.get::<_, String>(5)? == "active")),
            )
        })?;
        let mut any = false;
        for (g, active) in groups {
            let have = self.read(|c| own_members(c, &g.id, &me))?;
            let want: Vec<_> = list.devices.iter().copied().filter(|d| *d != me.device_id).collect();
            let extra: Vec<_> = have.iter().copied().filter(|d| !want.contains(d)).collect();
            let missing: Vec<_> = want.into_iter().filter(|d| active && !have.contains(d)).collect();
            let mut busy = false;
            if !extra.is_empty() || !missing.is_empty() {
                busy = self.tx(|t| self.prepare_devices(t, &g, &extra, &missing))?;
            }
            // Un commit cada vez: primero, los dispositivos propios.
            if !busy && active && self.read(|c| Ok(groups::has_ops(c, &g.conv)? && is_current(c, &g)?))? {
                busy = self.tx(|t| self.prepare_members(t, &g))?;
            }
            any |= busy;
        }
        Ok(any)
    }

    fn prepare_devices(&self, t: &Connection, g: &Group, remove: &[Id16], missing: &[Id16]) -> Result<bool> {
        let me = me(t)?;
        let mut spares = self.take_spares(t, &me, missing)?;
        let have: usize = t.query_row("SELECT count(*) + 1 FROM peer_mailboxes WHERE group_id = ?", [g.id], |r| r.get::<_, i64>(0))? as usize;
        spares.truncate((MAX_LEAVES + remove.len()).saturating_sub(have));
        if spares.is_empty() && remove.is_empty() {
            return Ok(false); // Aún no hay reservas de ese dispositivo.
        }
        let p = Provider::new(t);
        let d = Device::load(&p, &me.dk_pub, me.cert.clone())?;
        let (mut added, mut kps) = (Vec::new(), Vec::new());
        for s in spares {
            t.execute("UPDATE sibling_kps SET reserved_by = ? WHERE id = ?", params![g.id, s.id])?;
            added.push(s.to);
            kps.push(s.kp);
        }
        let change = DeviceChange { v: 1, list: decode(&me.list)?, added };
        let c = mls::prepare_commit(&p, &d, &mut mls::load(&p, &g.id)?, &g.log_id, Plan { aad: encode(&change), adds: kps, remove, meta: None })?;
        let x = Pending { change, removed: remove.to_vec() };
        save_commit(t, g, &c, Some(encode(&x)), false)?;
        Ok(true)
    }

    fn create_self_sync(&self, t: &Connection, conv: &Id32) -> Result<()> {
        let me = me(t)?;
        let others: Vec<_> = own_list(&me)?.devices.into_iter().filter(|d| *d != me.device_id).collect();
        let spares = self.take_spares(t, &me, &others)?;
        if spares.is_empty() {
            return Ok(());
        }
        t.execute("INSERT OR IGNORE INTO conversations (conv_id, conv_type) VALUES (?, 'self_sync')", [conv])?;
        let what = NewGroup { kind: "self_sync", admins: vec![me.user_id], title: None, replaces: None };
        self.start_group(t, &me, conv, what, vec![decode(&me.list)?], spares, None)?;
        self.share_all(t)?;
        self.changed(Change::Devices);
        Ok(())
    }

    /// Efectos de un commit propio ya confirmado.
    pub(super) fn after_own_commit(&self, t: &Connection, g: &Group, change: &[u8], welcome: Option<Vec<u8>>) -> Result<()> {
        let (me, x): (Me, Pending) = (me(t)?, decode(change)?);
        t.execute("DELETE FROM sibling_kps WHERE reserved_by = ?", [g.id])?;
        let added = x.change.added.clone();
        self.on_devices_changed(t, g, &OwnDevices { author: me.user_id, change: x.change, removed: x.removed })?;
        if let Some(w) = welcome {
            self.send_welcome(t, &me, g, &w, &added)?;
            if g.conv == self_conv_id(&me.user_id) {
                self.share_all(t)?;
            }
        }
        Ok(())
    }

    pub(super) fn on_devices_changed(&self, t: &Connection, g: &Group, a: &OwnDevices) -> Result<()> {
        let me = me(t)?;
        let raw = encode(&a.change.list);
        put_list(t, &g.id, &a.author, &raw)?;
        for d in &a.removed {
            t.execute("DELETE FROM peer_mailboxes WHERE group_id = ? AND device_id = ?", params![g.id, d])?;
            t.execute("DELETE FROM gaps WHERE conv_id = ? AND device_id = ?", params![g.conv, d])?;
        }
        for p in a.change.added.iter().filter(|p| p.device_id != me.device_id) {
            p.address.check(self.allow_insecure)?;
            put_peer(t, g, p)?;
        }
        self.changed(Change::Devices);
        if a.author == me.user_id {
            self.set_own_list(t, &a.change.list)?;
            if !a.removed.is_empty() && g.conv == self_conv_id(&me.user_id) && ready(t).is_ok() {
                self.rotate_archive_key(t)?; // Ya no está en el grupo: no verá la nueva.
            }
            return Ok(());
        }
        let v = a.change.list.peek::<DeviceList>()?.version as i64;
        for table in ["contacts", "people"] {
            t.execute(
                &format!("UPDATE {table} SET device_list = ?1, device_list_version = ?2 WHERE user_id = ?3 AND device_list_version < ?2"),
                params![raw, v, a.author],
            )?;
        }
        let added = a.change.added.iter().map(|_| "device_added");
        for kind in added.chain(a.removed.iter().map(|_| "device_removed")) {
            self.notice(t, &g.conv, kind, Some(&a.author), None, None)?;
        }
        self.changed(Change::Messages(g.conv));
        Ok(())
    }

    pub(super) fn notice(
        &self, t: &Connection, conv: &Id32, kind: &str, actor: Option<&Id32>, subject: Option<&Id32>, title: Option<&str>,
    ) -> Result<()> {
        let now = self.now();
        t.execute(
            "INSERT INTO notices (notice_id, conv_id, order_key, kind, actor, subject, title, at) VALUES (?,?,?,?,?,?,?,?)",
            params![Id16::random(), conv, events::stamp(t, now, &me(t)?.device_id)?, kind, actor, subject, title, now],
        )?;
        Ok(())
    }

    // ---- Estado compartido ----

    /// Anota un cambio local del contacto y lo comparte.
    pub(super) fn touch_contact(&self, t: &Connection, user: &Id32, column: &str) -> Result<()> {
        let s = events::stamp(t, self.now(), &me(t)?.device_id)?;
        t.execute(&format!("UPDATE contacts SET {column} = ? WHERE user_id = ?"), params![s, user])?;
        if let Some(c) = shared_contact(t, user)? {
            self.share(t, vec![c])?;
        }
        Ok(())
    }

    fn share(&self, t: &Connection, contacts: Vec<SharedContact>) -> Result<()> {
        self.emit_self(t, events::SELF_CONTACTS, &contacts)
    }

    /// Envía algo a los demás dispositivos propios, si los hay.
    pub(super) fn emit_self<T: Serialize>(&self, t: &Connection, kind: &str, v: &T) -> Result<()> {
        let conv = self_conv_id(&me(t)?.user_id);
        let Some(g) = Group::active(t, &conv)? else { return Ok(()) };
        let alone: bool =
            t.query_row("SELECT NOT EXISTS (SELECT 1 FROM peer_mailboxes WHERE group_id = ?)", [g.id], |r| r.get(0))?;
        if !alone {
            self.emit(t, &conv, kind, events::body(v))?;
        }
        Ok(())
    }

    /// Un dispositivo nuevo no puede leer los eventos anteriores.
    fn share_all(&self, t: &Connection) -> Result<()> {
        let mut users = rows(t, "SELECT user_id FROM contacts", [], |r| r.get::<_, Id32>(0))?.into_iter().peekable();
        while users.peek().is_some() {
            let part = users.by_ref().take(50).filter_map(|u| shared_contact(t, &u).transpose());
            self.share(t, part.collect::<Result<_>>()?)?;
        }
        self.share_groups(t)?;
        self.share_archive(t)
    }

    pub(super) fn own_info(&self, t: &Connection, conv: &Id32) -> Result<OwnInfo> {
        let peer: Option<Id32> = t.query_row("SELECT peer_user FROM conversations WHERE conv_id = ?", [conv], |r| r.get(0))?;
        Ok(OwnInfo {
            contact: peer.map(|u| shared_contact(t, &u)).transpose()?.flatten(),
            devices: rows(t, "SELECT device_id, name, added_at FROM own_devices", [], |r| {
                Ok(DeviceName { device_id: r.get(0)?, name: r.get(1)?, added_at: r.get(2)? })
            })?,
            group: if groups::is_group(t, conv)? { Some(groups::shared_group(t, conv)?) } else { None },
        })
    }

    /// `peer` es el contacto del grupo, o nulo en `self_sync`.
    pub(super) fn on_own_info(&self, t: &Connection, o: OwnInfo, list: &Signed, peer: Option<&Id32>) -> Result<()> {
        self.set_own_list(t, list)?;
        for d in &o.devices {
            self.on_device_name(t, d)?;
        }
        match (o.contact, peer) {
            (Some(c), Some(u)) if identity::user_id(&c.ik_pub) == *u => self.on_contact(t, c),
            (None, None) => Ok(()),
            _ => Err(CoreError::Invalid("welcome")),
        }
    }

    pub(super) fn on_own_group_info(&self, t: &Connection, o: OwnInfo, list: &Signed) -> Result<groups::SharedGroup> {
        self.set_own_list(t, list)?;
        for d in &o.devices {
            self.on_device_name(t, d)?;
        }
        match (o.contact, o.group) {
            (None, Some(g)) => Ok(g),
            _ => Err(CoreError::Invalid("welcome")),
        }
    }

    fn on_device_name(&self, t: &Connection, d: &DeviceName) -> Result<()> {
        if !d.name.is_empty() {
            check_name(&d.name)?;
        }
        t.execute(
            "UPDATE own_devices SET name = ?, added_at = ? WHERE device_id = ? AND name = ''",
            params![d.name, d.added_at, d.device_id],
        )?;
        Ok(())
    }

    pub(super) fn on_self_event(&self, t: &Connection, e: &Event) -> Result<()> {
        let body = e.body.as_deref().unwrap_or_default();
        match &*e.kind {
            events::SELF_CONTACTS => {
                for c in decode::<Vec<SharedContact>>(body)? {
                    self.on_contact(t, c)?;
                }
            }
            events::SELF_DEVICE => {
                let d: DeviceName = decode(body)?;
                if d.device_id != e.author_device {
                    return Err(CoreError::Invalid("dispositivo"));
                }
                self.on_device_name(t, &d)?;
                self.changed(Change::Devices);
            }
            events::SELF_GROUPS => {
                for g in decode::<Vec<groups::SharedGroup>>(body)? {
                    self.on_shared_group(t, &g)?;
                }
            }
            events::SELF_ARCHIVE => self.on_shared_archive(t, body)?,
            events::SELF_KP => self.store_spares(t, &e.author_device, decode(body)?)?,
            _ => {}
        }
        Ok(())
    }

    /// Presenta este dispositivo a sus hermanos al entrar en `self_sync`.
    pub(super) fn introduce(&self, t: &Connection, me: &Me) -> Result<()> {
        let d = t.query_row("SELECT device_id, name, added_at FROM own_devices WHERE device_id = ?", [me.device_id], |r| {
            Ok(DeviceName { device_id: r.get(0)?, name: r.get(1)?, added_at: r.get(2)? })
        })?;
        if !d.name.is_empty() {
            self.emit(t, &self_conv_id(&me.user_id), events::SELF_DEVICE, events::body(&d))?;
        }
        Ok(())
    }

    pub(super) fn on_contact(&self, t: &Connection, c: SharedContact) -> Result<()> {
        let bad = || CoreError::Invalid("contacto");
        let me = me(t)?;
        let user = identity::user_id(&c.ik_pub);
        let list = DeviceList::verify(&c.device_list, &c.ik_pub)?;
        let version = i64::try_from(list.version).map_err(|_| bad())?;
        check_name(&c.name)?;
        if user == me.user_id || !matches!(&*c.state, "requested" | "accepted" | "blocked") {
            return Err(bad());
        }
        let conv = direct_conv_id(&me.user_id, &user);
        let known: Option<(String, String, String)> = t
            .query_row("SELECT state, state_stamp, verified_stamp FROM contacts WHERE user_id = ?", [user], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        let Some((state, state_stamp, verified_stamp)) = known else {
            t.execute(
                "INSERT INTO contacts (user_id, ik_pub, display_name, state, verified_at, device_list,
                     device_list_version, state_stamp, verified_stamp) VALUES (?,?,?,?,?,?,?,?,?)",
                params![
                    user, c.ik_pub, c.name, c.state, c.verified_at, encode(&c.device_list), version, c.state_stamp,
                    c.verified_stamp
                ],
            )?;
            t.execute(
                "INSERT INTO conversations (conv_id, conv_type, peer_user) VALUES (?, 'direct', ?)",
                params![conv, user],
            )?;
            self.changed(Change::Conversations);
            return Ok(());
        };
        t.execute(
            "UPDATE contacts SET device_list = ?1, device_list_version = ?2 WHERE user_id = ?3 AND device_list_version < ?2",
            params![encode(&c.device_list), version, user],
        )?;
        // Pudo recuperar su cuenta: ya no queda nadie en los grupos anteriores.
        let current: Vec<u8> = t.query_row("SELECT device_list FROM contacts WHERE user_id = ?", [user], |r| r.get(0))?;
        retire_dead_groups(t, &conv, &user, &valid_list(&current, &c.ik_pub)?)?;
        if c.verified_stamp > verified_stamp {
            t.execute(
                "UPDATE contacts SET verified_at = ?, verified_stamp = ? WHERE user_id = ?",
                params![c.verified_at, c.verified_stamp, user],
            )?;
        }
        if c.state_stamp > state_stamp {
            t.execute(
                "UPDATE contacts SET state = ?, state_stamp = ? WHERE user_id = ?",
                params![c.state, c.state_stamp, user],
            )?;
            if state != c.state {
                self.on_state(t, &conv, &c.state)?;
            }
        }
        self.changed(Change::Conversations);
        Ok(())
    }

    /// Efectos de aceptar o bloquear, aquí o en otro dispositivo.
    pub(super) fn on_state(&self, t: &Connection, conv: &Id32, state: &str) -> Result<()> {
        match state {
            "accepted" => {
                t.execute(
                    "INSERT OR IGNORE INTO pending_receipts (conv_id, event_id, state)
                     SELECT conv_id, event_id, 1 FROM messages WHERE conv_id = ? AND status = 'received'",
                    [conv],
                )?;
                // Quien transportó el enlace pudo ver la dirección del buzón.
                let groups = rows(
                    t,
                    "SELECT DISTINCT group_id FROM own_mailboxes b JOIN groups g USING (group_id)
                     WHERE g.conv_id = ? AND g.state = 'active' AND b.from_invite = 1 AND b.retire_at IS NULL",
                    [conv],
                    |r| r.get::<_, Id32>(0),
                )?;
                for g in groups {
                    self.replace_mailbox(t, &g)?;
                }
            }
            "blocked" => {
                t.execute("DELETE FROM pending_receipts WHERE conv_id = ?", [conv])?;
                t.execute("UPDATE media SET job = NULL WHERE conv_id = ? AND job = 'down'", [conv])?;
                if !groups::is_group(t, conv)? {
                    self.rotate_pool(t)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Crea un buzón que sustituirá al actual en cuanto exista en el relay.
    pub(super) fn replace_mailbox(&self, t: &Connection, g: &Id32) -> Result<()> {
        let a = self.new_mailbox(t, &me(t)?.relay_url, Some(g), None)?;
        t.execute("UPDATE own_mailboxes SET announce = 1 WHERE mailbox_id = ?", [a.mailbox_id])?;
        Ok(())
    }

    pub(super) fn announce_mailbox(&self, t: &Connection, id: &Id32) -> Result<()> {
        let sql = "UPDATE own_mailboxes SET announce = 0 WHERE mailbox_id = ? AND announce = 1 RETURNING group_id";
        let Some(gid) = t.query_row(sql, [id], |r| r.get::<_, Id32>(0)).optional()? else { return Ok(()) };
        t.execute(
            "UPDATE own_mailboxes SET retire_at = ? WHERE group_id = ? AND mailbox_id <> ? AND retire_at IS NULL",
            params![self.now() + MESSAGE_TTL, gid, id],
        )?;
        let g = Group::get(t, &gid)?;
        // El anuncio va por el grupo activo; en otro no serviría.
        if Group::active(t, &g.conv)?.is_some_and(|a| a.id == gid) {
            let a = address(t, id)?.ok_or(CoreError::NotFound)?;
            self.emit(t, &g.conv, events::ADDRESS, events::body(&a))?;
        }
        Ok(())
    }
}

// ---- Consultas ----

fn next_list(me: &Me, old: &DeviceList, ik: &SigningKey, devices: Vec<Id16>, now: i64) -> Signed {
    let version = (old.version + 1).max(now as u64 / 1000);
    DeviceList::issue(ik, version, devices, Some(hash("mx/device-list/v1", &me.list)))
}

/// Cuenta utilizable: ni pendiente de aprobación ni revocada.
pub(super) fn ready(c: &Connection) -> Result<Me> {
    let me = me(c)?;
    if me.revoked { Err(CoreError::Invalid("este dispositivo fue desvinculado")) } else { Ok(me) }
}

pub(super) fn is_admin(c: &Connection) -> Result<bool> {
    Ok(c.query_row("SELECT ik_priv IS NOT NULL AND revoked_at IS NULL FROM local_device", [], |r| r.get(0))?)
}

pub(super) fn is_linking(c: &Connection) -> Result<bool> {
    Ok(c.query_row("SELECT EXISTS (SELECT 1 FROM linking)", [], |r| r.get(0))?)
}

pub(super) fn check_unused(c: &Connection) -> Result<()> {
    let used: bool = c.query_row(
        "SELECT EXISTS (SELECT 1 FROM local_device) OR EXISTS (SELECT 1 FROM linking)",
        [],
        |r| r.get(0),
    )?;
    if used { Err(CoreError::Invalid("la base ya tiene una identidad")) } else { Ok(()) }
}

/// Relay y código de acceso, también antes de tener identidad.
pub(super) fn home(c: &Connection) -> Result<(String, Option<String>)> {
    c.query_row(
        "SELECT relay_url, access_code FROM local_device UNION ALL SELECT relay_url, access_code FROM linking",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()?
    .ok_or(CoreError::NotFound)
}

fn address_where(c: &Connection, cond: &str, p: impl rusqlite::Params) -> Result<Option<MailboxAddress>> {
    let sql = format!("SELECT relay_url, mailbox_id, send_token, ek_pub FROM own_mailboxes WHERE {cond} ORDER BY rowid DESC LIMIT 1");
    Ok(c.query_row(&sql, p, |r| {
        Ok(MailboxAddress { relay_url: r.get(0)?, mailbox_id: r.get(1)?, send_token: r.get(2)?, ek_pub: r.get(3)? })
    })
    .optional()?)
}
pub(super) fn address(c: &Connection, id: &Id32) -> Result<Option<MailboxAddress>> {
    address_where(c, "mailbox_id = ?", [id])
}
fn lobby_address(c: &Connection) -> Result<Option<MailboxAddress>> {
    address_where(c, "lobby = 1", [])
}
/// Dirección propia que usa un grupo, incluso si su buzón aún no existe.
pub(super) fn group_address(c: &Connection, g: &Id32) -> Result<MailboxAddress> {
    match address_where(c, "group_id = ? AND announce = 0 AND retire_at IS NULL", [g])? {
        Some(a) => Ok(a),
        None => match lobby_address(c)? {
            Some(a) => Ok(a),
            None => address_where(c, "pool = 2", [])?.ok_or(CoreError::NotFound),
        },
    }
}

/// Grupo por el que se envía en su conversación.
fn is_current(c: &Connection, g: &Group) -> Result<bool> {
    Ok(Group::active(c, &g.conv)?.is_some_and(|a| a.id == g.id))
}

/// Hermanos que figuran en un grupo.
fn own_members(c: &Connection, g: &Id32, me: &Me) -> Result<Vec<Id16>> {
    rows(c, "SELECT device_id FROM peer_mailboxes WHERE group_id = ? AND user_id = ?", params![g, me.user_id], |r| r.get(0))
}

fn drop_spares(t: &Connection, refs: Vec<Vec<u8>>) -> Result<()> {
    let p = Provider::new(t);
    for r in refs {
        mls::delete_key_package(&p, &r)?;
        t.execute("DELETE FROM spare_kps WHERE kp_ref = ?", [r])?;
    }
    Ok(())
}

/// Olvida las reservas que ya consumió un Welcome.
pub(super) fn forget_used_spares(t: &Connection) -> Result<()> {
    let p = Provider::new(t);
    for r in rows(t, "SELECT kp_ref FROM spare_kps", [], |r| r.get::<_, Vec<u8>>(0))? {
        if !mls::has_key_package(&p, &r)? {
            t.execute("DELETE FROM spare_kps WHERE kp_ref = ?", [r])?;
        }
    }
    Ok(())
}

pub(super) fn shared_contact(c: &Connection, user: &Id32) -> Result<Option<SharedContact>> {
    let row = c
        .query_row(
            "SELECT ik_pub, display_name, state, state_stamp, verified_at, verified_stamp, device_list
             FROM contacts WHERE user_id = ?",
            [user],
            |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get::<_, Vec<u8>>(6)?))
            },
        )
        .optional()?;
    row.map(|(ik_pub, name, state, state_stamp, verified_at, verified_stamp, list)| {
        Ok(SharedContact { ik_pub, name, state, state_stamp, verified_at, verified_stamp, device_list: decode(&list)? })
    })
    .transpose()
}
