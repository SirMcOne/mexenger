//! Conversaciones de grupo (02 §4).
//!
//! Cada cambio se guarda como intención en `group_ops`. En cada pasada se
//! calcula, contra el estado vigente, el commit que la cumple. Si otro commit
//! se adelanta, se vuelve a calcular: el log nunca se bifurca.

use super::*;
use crate::identity::self_conv_id;
use crate::mls::{MemberChange, NewMember, Plan, Snapshot, MAX_LEAVES};

/// Un aviso perdido se repite a los 2, 4, 8 y 14 días.
const REJOIN_TRIES: i64 = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Person {
    pub user_id: Id32,
    pub name: String,
}
#[derive(Clone, Debug)]
pub struct Member {
    pub user_id: Id32,
    pub name: String,
    pub me: bool,
    pub admin: bool,
    /// Lo aceptamos como contacto. Si no, el nombre lo eligió otro miembro.
    pub contact: bool,
    pub verified: bool,
    /// Alta aún sin publicar: faltan conexión o KeyPackages.
    pub pending: bool,
}
#[derive(Clone, Debug)]
pub struct GroupInfo {
    pub title: String,
    /// Este usuario puede cambiar miembros y título.
    pub admin: bool,
    pub members: Vec<Member>,
    /// El log se perdió o quedó bloqueado: un administrador puede reiniciarlo.
    pub broken: bool,
}
#[derive(Clone, Debug)]
pub struct ReceiptView {
    pub person: Person,
    /// Nulo si aún no le llegó.
    pub delivered_at: Option<i64>,
    pub read: bool,
}

// ---- Formatos ----

/// Estado de un grupo entre dispositivos propios.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct SharedGroup {
    pub conv_id: Id32,
    pub title: String,
    pub state: String,
    pub stamp: String,
}
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Named {
    pub ik_pub: Id32,
    pub name: String,
}
/// Copia de un grupo en el archivo del usuario.
#[derive(Serialize, Deserialize)]
pub(super) struct ArchivedGroup {
    pub at: i64,
    pub group: SharedGroup,
    pub last: Option<Id32>,
    /// Miembros y si son administradores.
    pub members: Vec<(Id32, bool)>,
    /// También quienes se fueron, si escribieron algo.
    pub people: Vec<Named>,
    pub peers: Vec<PeerAddress>,
}

// ---- Consultas ----

pub(super) fn is_group(c: &Connection, conv: &Id32) -> Result<bool> {
    let sql = "SELECT EXISTS (SELECT 1 FROM conversations WHERE conv_id = ? AND conv_type = 'group')";
    Ok(c.query_row(sql, [conv], |r| r.get(0))?)
}
pub(super) fn has_ops(c: &Connection, conv: &Id32) -> Result<bool> {
    Ok(c.query_row("SELECT EXISTS (SELECT 1 FROM group_ops WHERE conv_id = ?)", [conv], |r| r.get(0))?)
}
fn group_state(c: &Connection, conv: &Id32) -> Result<String> {
    c.query_row("SELECT state FROM conversations WHERE conv_id = ? AND conv_type = 'group'", [conv], |r| r.get(0))
        .optional()?
        .ok_or(CoreError::NotFound)
}
/// Lista más reciente que conocemos de otra persona.
pub(super) fn newest_list(c: &Connection, user: &Id32) -> Result<Option<DeviceList>> {
    signed_list(c, user)?.map(|l| l.peek()).transpose()
}
fn signed_list(c: &Connection, user: &Id32) -> Result<Option<Signed>> {
    let sql = "SELECT device_list FROM persons WHERE user_id = ?";
    let raw: Option<Option<Vec<u8>>> = c.query_row(sql, [user], |r| r.get(0)).optional()?;
    raw.flatten().map(|r| decode(&r)).transpose()
}
fn name_of(c: &Connection, user: &Id32) -> Result<String> {
    let n: Option<String> = c.query_row("SELECT name FROM persons WHERE user_id = ?", [user], |r| r.get(0)).optional()?;
    Ok(n.unwrap_or_else(|| user.to_string()[..8].into()))
}
fn members(c: &Connection, conv: &Id32) -> Result<BTreeMap<Id32, bool>> {
    Ok(rows(c, "SELECT user_id, admin FROM members WHERE conv_id = ?", [conv], |r| Ok((r.get(0)?, r.get(1)?)))?.into_iter().collect())
}
fn is_group_admin(c: &Connection, conv: &Id32) -> Result<bool> {
    Ok(members(c, conv)?.get(&me(c)?.user_id) == Some(&true))
}
fn is_contact(c: &Connection, user: &Id32) -> Result<bool> {
    let sql = "SELECT EXISTS (SELECT 1 FROM contacts WHERE user_id = ? AND state = 'accepted')";
    Ok(c.query_row(sql, [user], |r| r.get(0))?)
}

/// Anota lo que otro miembro o el propio interesado dice de una persona.
pub(super) fn learn(t: &Connection, ik: &Id32, name: Option<&str>, list: Option<&Signed>) -> Result<()> {
    let user = identity::user_id(ik);
    if user == me(t)?.user_id {
        return Ok(());
    }
    t.execute(
        "INSERT INTO people (user_id, ik_pub, name) SELECT ?1, ?2, '' WHERE NOT EXISTS (SELECT 1 FROM contacts WHERE user_id = ?1)
         ON CONFLICT DO NOTHING",
        params![user, ik],
    )?;
    if let Some(n) = name {
        check_name(n)?;
        t.execute("UPDATE people SET name = ? WHERE user_id = ? AND name = ''", params![n.trim(), user])?;
    }
    if let Some(l) = list {
        let v = i64::try_from(DeviceList::verify(l, ik)?.version).map_err(|_| CoreError::Invalid("lista de dispositivos"))?;
        for table in ["people", "contacts"] {
            t.execute(
                &format!("UPDATE {table} SET device_list = ?1, device_list_version = ?2 WHERE user_id = ?3 AND device_list_version < ?2"),
                params![encode(l), v, user],
            )?;
        }
    }
    Ok(())
}

fn put_op(t: &Connection, conv: &Id32, op: &str, user: Option<&Id32>, title: Option<&str>, force: bool) -> Result<()> {
    // Lo último que se pidió sustituye a lo contrario.
    let (a, b) = match op {
        "add" | "remove" => ("add", "remove"),
        "admin" | "member" => ("admin", "member"),
        o => (o, o),
    };
    t.execute("DELETE FROM group_ops WHERE conv_id = ? AND op IN (?,?) AND user_id IS ?", params![conv, a, b, user])?;
    t.execute(
        "INSERT INTO group_ops (conv_id, op, user_id, title, force) VALUES (?,?,?,?,?)",
        params![conv, op, user, title, force],
    )?;
    Ok(())
}
fn done(t: &Connection, conv: &Id32, id: i64, user: Option<&Id32>) -> Result<()> {
    let op: String = t.query_row("DELETE FROM group_ops WHERE op_id = ? RETURNING op", [id], |r| r.get(0))?;
    if op == "add" {
        t.execute("DELETE FROM taken_kps WHERE conv_id = ? AND user_id = ?", params![conv, user])?;
    }
    Ok(())
}

impl Engine {
    // ---- API ----

    /// Crea un grupo con contactos aceptados. No usa la red: cada uno entra
    /// en cuanto se obtiene un KeyPackage suyo.
    pub fn create_group(&self, title: &str, users: &[Id32]) -> Result<Id32> {
        check_name(title)?;
        let conv = Id32::random();
        self.tx(|t| {
            let me = ready(t)?;
            t.execute(
                "INSERT INTO conversations (conv_id, conv_type, title) VALUES (?, 'group', ?)",
                params![conv, title.trim()],
            )?;
            let siblings = own_list(&me)?.devices.into_iter().filter(|d| *d != me.device_id).collect::<Vec<_>>();
            let spares = self.take_spares(t, &me, &siblings)?;
            // Antes del Welcome, que ya incluye este estado.
            self.touch_group(t, &conv)?;
            let what = NewGroup { kind: "group", admins: vec![me.user_id], title: Some(title.trim().into()), replaces: None };
            self.start_group(t, &me, &conv, what, vec![decode(&me.list)?], spares, None)?;
            self.notice(t, &conv, "created", Some(&me.user_id), None, None)?;
            self.want_members(t, &me, &conv, users)
        })?;
        self.group_changed(conv);
        Ok(conv)
    }

    fn want_members(&self, t: &Connection, me: &Me, conv: &Id32, users: &[Id32]) -> Result<()> {
        for u in users {
            if *u == me.user_id || !is_contact(t, u)? {
                return Err(CoreError::Invalid("solo puedes añadir contactos aceptados"));
            }
            put_op(t, conv, "add", Some(u), None, false)?;
        }
        let have: u32 = t.query_row(
            "SELECT count(*) FROM peer_mailboxes p JOIN groups g USING (group_id) WHERE g.conv_id = ? AND g.state = 'active'",
            [conv],
            |r| r.get(0),
        )?;
        let mut more = 0;
        for u in rows(t, "SELECT user_id FROM group_ops WHERE conv_id = ? AND op = 'add'", [conv], |r| r.get::<_, Id32>(0))? {
            more += newest_list(t, &u)?.map_or(0, |l| l.devices.len());
        }
        if have as usize + 1 + more > MAX_LEAVES {
            return Err(CoreError::Invalid("el grupo admite 100 dispositivos"));
        }
        Ok(())
    }

    fn group_changed(&self, conv: Id32) {
        self.changed(Change::Conversations);
        self.changed(Change::Messages(conv));
        self.kick.notify_one();
    }

    /// Ejecuta un cambio que exige ser administrador de un grupo utilizable.
    fn admin_change(&self, conv: Id32, f: impl FnOnce(&Connection, &Me) -> Result<()>) -> Result<()> {
        self.tx(|t| {
            let me = ready(t)?;
            if group_state(t, &conv)? != "accepted" || !is_group_admin(t, &conv)? {
                return Err(CoreError::Invalid("solo puede hacerlo un administrador del grupo"));
            }
            f(t, &me)
        })?;
        self.group_changed(conv);
        Ok(())
    }

    pub fn add_members(&self, conv: Id32, users: &[Id32]) -> Result<()> {
        self.admin_change(conv, |t, me| self.want_members(t, me, &conv, users))
    }

    /// También cancela un alta pendiente.
    pub fn remove_member(&self, conv: Id32, user: Id32) -> Result<()> {
        self.admin_change(conv, |t, me| {
            if user == me.user_id {
                return Err(CoreError::Invalid("para irte, sal del grupo"));
            }
            put_op(t, &conv, "remove", Some(&user), None, false)
        })
    }

    pub fn set_group_admin(&self, conv: Id32, user: Id32, admin: bool) -> Result<()> {
        self.admin_change(conv, |t, _| {
            let all = members(t, &conv)?;
            if !all.contains_key(&user) {
                return Err(CoreError::NotFound);
            }
            if !admin && all.iter().all(|(u, a)| *u == user || !a) {
                return Err(CoreError::Invalid("el grupo necesita un administrador"));
            }
            put_op(t, &conv, if admin { "admin" } else { "member" }, Some(&user), None, false)
        })
    }

    pub fn rename_group(&self, conv: Id32, title: &str) -> Result<()> {
        check_name(title)?;
        self.admin_change(conv, |t, _| put_op(t, &conv, "title", None, Some(title.trim()), false))
    }

    /// Sale del grupo, o rechaza haber sido añadido. Deja de recibir al
    /// instante; un administrador publica la baja. Si era el único, el
    /// miembro más antiguo pasa a serlo.
    pub fn leave_group(&self, conv: Id32) -> Result<()> {
        self.tx(|t| {
            ready(t)?;
            if matches!(&*group_state(t, &conv)?, "left" | "removed") {
                return Ok(());
            }
            self.set_group_state(t, &conv, "left")?;
            t.execute("DELETE FROM group_ops WHERE conv_id = ?", [conv])?;
            t.execute("DELETE FROM taken_kps WHERE conv_id = ?", [conv])?;
            put_op(t, &conv, "leave", None, None, false)
        })?;
        self.group_changed(conv);
        Ok(())
    }

    pub fn group_info(&self, conv: Id32) -> Result<GroupInfo> {
        self.read(|c| {
            let me = me(c)?;
            group_state(c, &conv)?;
            let (title, broken): (Option<String>, bool) = c.query_row(
                "SELECT title, last_group IS NOT NULL AND NOT EXISTS
                 (SELECT 1 FROM groups g WHERE g.conv_id = v.conv_id AND g.state = 'active') FROM conversations v WHERE conv_id = ?",
                [conv],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            let sql = "SELECT m.user_id, coalesce(p.name, ''), m.admin, coalesce(k.state = 'accepted', 0), k.verified_at IS NOT NULL, 0
                       FROM members m LEFT JOIN persons p USING (user_id) LEFT JOIN contacts k USING (user_id) WHERE m.conv_id = ?1 AND m.leaving = 0
                       UNION ALL
                       SELECT o.user_id, coalesce(p.name, ''), 0, 1, 0, 1 FROM group_ops o LEFT JOIN persons p USING (user_id)
                       WHERE o.conv_id = ?1 AND o.op = 'add' AND NOT EXISTS
                       (SELECT 1 FROM members m WHERE m.conv_id = ?1 AND m.user_id = o.user_id)
                       ORDER BY 6, 3 DESC, 2, 1";
            let mut members = rows(c, sql, [conv], |r| {
                let user_id: Id32 = r.get(0)?;
                Ok(Member {
                    me: user_id == me.user_id,
                    user_id,
                    name: r.get(1)?,
                    admin: r.get(2)?,
                    contact: r.get(3)?,
                    verified: r.get(4)?,
                    pending: r.get(5)?,
                })
            })?;
            for m in members.iter_mut().filter(|m| m.me) {
                m.name.clone_from(&me.name);
            }
            Ok(GroupInfo { title: title.unwrap_or_default(), admin: is_group_admin(c, &conv)?, members, broken })
        })
    }

    /// A quién llegó un mensaje propio de grupo.
    pub fn message_receipts(&self, id: Id16) -> Result<Vec<ReceiptView>> {
        self.read(|c| {
            rows(
                c,
                "SELECT x.user_id, coalesce(p.name, ''), min(r.at), coalesce(max(r.state) = 2, 0)
                 FROM recipients x LEFT JOIN persons p USING (user_id)
                 LEFT JOIN receipts r ON r.event_id = x.event_id AND r.user_id = x.user_id
                 WHERE x.event_id = ? GROUP BY x.user_id ORDER BY max(r.state) DESC, 2, 1",
                [id],
                |r| Ok(ReceiptView { person: Person { user_id: r.get(0)?, name: r.get(1)? }, delivered_at: r.get(2)?, read: r.get(3)? }),
            )
        })
    }

    /// Sustituye un grupo cuyo log se perdió o quedó bloqueado (02 §4.3).
    pub fn restart_group(&self, conv: Id32) -> Result<()> {
        self.admin_change(conv, |t, me| {
            let last: Option<Id32> = t.query_row("SELECT last_group FROM conversations WHERE conv_id = ?", [conv], |r| r.get(0))?;
            if last.is_none() || Group::active(t, &conv)?.is_some() {
                return Err(CoreError::Invalid("el grupo funciona"));
            }
            let title: Option<String> = t.query_row("SELECT title FROM conversations WHERE conv_id = ?", [conv], |r| r.get(0))?;
            let old = rows(t, "SELECT user_id, admin FROM members WHERE conv_id = ? AND leaving = 0", [conv], |r| {
                Ok((r.get::<_, Id32>(0)?, r.get::<_, bool>(1)?))
            })?;
            let siblings = own_list(me)?.devices.into_iter().filter(|d| *d != me.device_id).collect::<Vec<_>>();
            let spares = self.take_spares(t, me, &siblings)?;
            let what = NewGroup { kind: "group", admins: vec![me.user_id], title, replaces: last };
            self.start_group(t, me, &conv, what, vec![decode(&me.list)?], spares, None)?;
            self.notice(t, &conv, "restarted", Some(&me.user_id), None, None)?;
            for (u, admin) in old.iter().filter(|(u, _)| *u != me.user_id) {
                put_op(t, &conv, "add", Some(u), None, false)?;
                if *admin {
                    put_op(t, &conv, "admin", Some(u), None, false)?;
                }
            }
            Ok(())
        })
    }

    // ---- Estado propio ----

    pub(super) fn set_group_state(&self, t: &Connection, conv: &Id32, state: &str) -> Result<()> {
        let n = t.execute("UPDATE conversations SET state = ?1 WHERE conv_id = ?2 AND state <> ?1", params![state, conv])?;
        if n > 0 {
            self.on_group_state(t, conv, state)?;
            self.touch_group(t, conv)?;
        }
        Ok(())
    }

    fn on_group_state(&self, t: &Connection, conv: &Id32, state: &str) -> Result<()> {
        self.on_state(t, conv, if state == "accepted" { state } else { "blocked" })
    }

    fn touch_group(&self, t: &Connection, conv: &Id32) -> Result<()> {
        let s = events::stamp(t, self.now(), &me(t)?.device_id)?;
        t.execute("UPDATE conversations SET state_stamp = ? WHERE conv_id = ?", params![s, conv])?;
        self.emit_self(t, events::SELF_GROUPS, &vec![shared_group(t, conv)?])
    }

    pub(super) fn share_groups(&self, t: &Connection) -> Result<()> {
        let all = rows(t, "SELECT conv_id FROM conversations WHERE conv_type = 'group'", [], |r| r.get::<_, Id32>(0))?;
        for part in all.chunks(200) {
            self.emit_self(t, events::SELF_GROUPS, &part.iter().map(|c| shared_group(t, c)).collect::<Result<Vec<_>>>()?)?;
        }
        Ok(())
    }

    pub(super) fn on_shared_group(&self, t: &Connection, g: &SharedGroup) -> Result<()> {
        if !matches!(&*g.state, "requested" | "accepted" | "left" | "removed") || g.stamp.len() > 64 || check_name(&g.title).is_err() {
            return Err(CoreError::Invalid("grupo"));
        }
        let known: Option<(String, String, String)> = t
            .query_row("SELECT conv_type, state, state_stamp FROM conversations WHERE conv_id = ?", [g.conv_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        match known {
            None => {
                t.execute(
                    "INSERT INTO conversations (conv_id, conv_type, title, state, state_stamp) VALUES (?, 'group', ?, ?, ?)",
                    params![g.conv_id, g.title, g.state, g.stamp],
                )?;
            }
            Some((kind, state, stamp)) if kind == "group" => {
                if g.stamp > stamp {
                    t.execute(
                        "UPDATE conversations SET state = ?, state_stamp = ? WHERE conv_id = ?",
                        params![g.state, g.stamp, g.conv_id],
                    )?;
                    if g.state != state {
                        self.on_group_state(t, &g.conv_id, &g.state)?;
                    }
                }
            }
            _ => return Err(CoreError::Invalid("grupo")),
        }
        self.changed(Change::Conversations);
        Ok(())
    }

    // ---- Commits ----

    /// Prepara el commit que cumple lo que se pueda de `group_ops`. Devuelve
    /// si quedó alguno por publicar.
    pub(super) fn prepare_members(&self, t: &Connection, g: &Group) -> Result<bool> {
        let ops = rows(
            t,
            "SELECT op_id, op, user_id, title, force FROM group_ops WHERE conv_id = ? ORDER BY op_id",
            [g.conv],
            |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<Id32>>(2)?, r.get::<_, Option<String>>(3)?, r.get::<_, bool>(4)?))
            },
        )?;
        if ops.is_empty() {
            return Ok(false);
        }
        let me = me(t)?;
        let p = Provider::new(t);
        let mut group = mls::load(&p, &g.id)?;
        let was = Snapshot::of(&group)?;
        let admin = was.meta.admins.contains(&me.user_id);
        let mut now = was.clone();
        let users = was.users();
        let (mut added, mut adds) = (Vec::new(), Vec::new());

        if ops.iter().any(|o| o.1 == "leave") {
            if admin && users.len() > 1 {
                // Con otro administrador, uno que siga siéndolo tras la baja.
                now.meta.admins.retain(|a| *a != me.user_id);
                if now.meta.admins.is_empty() {
                    let leaving = rows(t, "SELECT user_id FROM members WHERE conv_id = ? AND leaving = 1", [g.conv], |r| r.get::<_, Id32>(0))?;
                    let mut order = mls::members(&group)?.into_iter().map(|c| c.user_id).filter(|u| *u != me.user_id).collect::<Vec<_>>();
                    order.sort_by_key(|u| leaving.contains(u)); // Estable: conserva la antigüedad.
                    now.meta.admins.extend(order.first());
                }
            } else {
                if users.len() > 1 {
                    self.emit(t, &g.conv, events::LEAVE, None)?;
                } else {
                    self.forget_group(t, g)?;
                }
                t.execute("DELETE FROM group_ops WHERE conv_id = ?", [g.conv])?;
                return Ok(false);
            }
        } else {
            for (id, op, user, title, force) in &ops {
                let u = user.unwrap_or(me.user_id);
                let present = now.users().contains(&u);
                let set = |v: &mut Vec<Id32>, on: bool| {
                    v.retain(|a| *a != u);
                    if on {
                        v.push(u);
                        v.sort();
                    }
                };
                match &**op {
                    "title" if admin && now.meta.title != *title => now.meta.title.clone_from(title),
                    // Puede que entre más adelante, tras un reinicio.
                    "admin" if admin && !present && ops.iter().any(|o| o.1 == "add" && o.2 == *user) => {}
                    "admin" if admin && present && !now.meta.admins.contains(&u) => set(&mut now.meta.admins, true),
                    "member" if admin && now.meta.admins.contains(&u) && now.meta.admins.len() > 1 => set(&mut now.meta.admins, false),
                    "remove" if admin && present && u != me.user_id => {
                        now.devices.retain(|_, c| c.user_id != u);
                        set(&mut now.meta.admins, false);
                    }
                    "add" => {
                        let have: Vec<_> = now.devices.values().filter(|c| c.user_id == u).map(|c| c.device_id).collect();
                        let list = newest_list(t, &u)?.map(|l| l.devices).unwrap_or_default();
                        let stale = have.iter().all(|d| !list.contains(d));
                        if have.is_empty() && !admin || !stale && !(*force && admin) {
                            done(t, &g.conv, *id, user.as_ref())?;
                            continue;
                        }
                        let mut kps = Vec::new();
                        for (dev, address, kp) in rows(
                            t,
                            "SELECT device_id, address, key_package FROM taken_kps WHERE conv_id = ? AND user_id = ?",
                            params![g.conv, u],
                            |r| Ok((r.get::<_, Id16>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?)),
                        )? {
                            match mls::parse_key_package(&p, &kp, self.now()) {
                                Ok((kp, cert)) if list.contains(&dev) => kps.push((kp, cert, decode::<MailboxAddress>(&address)?)),
                                _ => {
                                    t.execute("DELETE FROM taken_kps WHERE conv_id = ? AND device_id = ?", params![g.conv, dev])?;
                                }
                            }
                        }
                        if kps.is_empty() || now.devices.len() - have.len() + kps.len() > MAX_LEAVES {
                            continue; // Aún no hay reserva suya, o no cabe.
                        }
                        now.devices.retain(|_, c| c.user_id != u);
                        now.devices.extend(kps.iter().map(|(_, c, _)| (c.device_id, c.clone())));
                        let list = signed_list(t, &u)?.ok_or(CoreError::NotFound)?;
                        let devices = kps.iter().map(|(_, c, a)| PeerAddress { device_id: c.device_id, user_id: u, address: a.clone() });
                        added.push(NewMember { name: name_of(t, &u)?, list, devices: devices.collect() });
                        adds.extend(kps.into_iter().map(|k| k.0));
                    }
                    // Ya se cumplió, o dejamos de poder hacerlo.
                    _ => done(t, &g.conv, *id, user.as_ref())?,
                }
            }
        }

        let change = MemberChange { v: 1, added };
        // Quien se sustituye sale y vuelve, aunque repita dispositivo.
        let again: BTreeSet<Id16> = change.added.iter().flat_map(|m| &m.devices).map(|d| d.device_id).collect();
        let remove: Vec<_> = was.devices.keys().filter(|d| !now.devices.contains_key(*d) || again.contains(*d)).copied().collect();
        let new_meta = (encode(&was.meta) != encode(&now.meta)).then_some(&now.meta);
        if remove.is_empty() && adds.is_empty() && new_meta.is_none() {
            return Ok(false);
        }
        if let Err(e) = mls::check_members_change(&was, &now, &me.user_id, &change, &lists(t, &g.id)?) {
            if is_content_error(&e) {
                // Nadie lo aceptaría: insistir bloquearía los demás cambios.
                t.execute("DELETE FROM group_ops WHERE conv_id = ? AND op <> 'leave'", [g.conv])?;
                t.execute("DELETE FROM taken_kps WHERE conv_id = ?", [g.conv])?;
                return Ok(false);
            }
            return Err(e);
        }
        let d = Device::load(&p, &me.dk_pub, me.cert.clone())?;
        let c = mls::prepare_commit(&p, &d, &mut group, &g.log_id, Plan { aad: encode(&change), adds, remove: &remove, meta: new_meta })?;
        save_commit(t, g, &c, Some(encode(&change)), true)?;
        Ok(true)
    }

    /// Efectos de un commit propio ya confirmado.
    pub(super) fn after_own_members(&self, t: &Connection, g: &Group, change: &[u8], welcome: Option<Vec<u8>>) -> Result<()> {
        let (me, change): (Me, MemberChange) = (me(t)?, decode(change)?);
        self.on_members_changed(t, g, &me.user_id, &change)?;
        if let Some(w) = welcome {
            let to: Vec<_> = change.added.iter().flat_map(|m| m.devices.clone()).collect();
            self.send_welcome(t, &me, g, &w, &to)?;
        }
        Ok(())
    }

    /// Un commit ya aplicado cambió miembros o metadatos.
    pub(super) fn on_members_changed(&self, t: &Connection, g: &Group, author: &Id32, change: &MemberChange) -> Result<()> {
        let me = me(t)?;
        let snap = Snapshot::of(&mls::load(&Provider::new(t), &g.id)?)?;
        for m in &change.added {
            let user = m.list.peek::<DeviceList>()?.user_id;
            let ik = snap.devices.values().find(|c| c.user_id == user).ok_or(CoreError::Invalid("cambio de miembros"))?.ik_pub;
            learn(t, &ik, Some(&m.name), Some(&m.list))?;
            put_list(t, &g.id, &user, &encode(&m.list))?;
            // Lo hiciera quien lo hiciera, ya está.
            t.execute("DELETE FROM group_ops WHERE conv_id = ? AND op = 'add' AND user_id = ?", params![g.conv, user])?;
            t.execute("DELETE FROM taken_kps WHERE conv_id = ? AND user_id = ?", params![g.conv, user])?;
        }
        let again: BTreeSet<Id16> = change.added.iter().flat_map(|m| &m.devices).map(|d| d.device_id).collect();
        for d in rows(t, "SELECT device_id FROM peer_mailboxes WHERE group_id = ?", [g.id], |r| r.get::<_, Id16>(0))? {
            if !snap.devices.contains_key(&d) || again.contains(&d) {
                t.execute("DELETE FROM peer_mailboxes WHERE group_id = ? AND device_id = ?", params![g.id, d])?;
                t.execute("DELETE FROM gaps WHERE conv_id = ? AND device_id = ?", params![g.conv, d])?;
            }
        }
        for a in change.added.iter().flat_map(|m| &m.devices) {
            a.address.check(self.allow_insecure)?;
            put_peer(t, g, a)?;
        }

        // Todos deben validar lo siguiente con las mismas listas, también quien
        // acaba de entrar.
        let users = snap.users();
        for u in rows(t, "SELECT user_id FROM group_lists WHERE group_id = ?", [g.id], |r| r.get::<_, Id32>(0))? {
            if !users.contains(&u) {
                t.execute("DELETE FROM group_lists WHERE group_id = ? AND user_id = ?", params![g.id, u])?;
            }
        }

        let before = members(t, &g.conv)?;
        let leaving = rows(t, "SELECT user_id FROM members WHERE conv_id = ? AND leaving = 1", [g.conv], |r| r.get::<_, Id32>(0))?;
        let title: Option<String> = t.query_row("SELECT title FROM conversations WHERE conv_id = ?", [g.conv], |r| r.get(0))?;
        self.set_members(t, g, &snap)?;
        let after = members(t, &g.conv)?;
        let mut expelled = false;
        for (u, was_admin) in &before {
            match after.get(u) {
                None if leaving.contains(u) => self.notice(t, &g.conv, "left", Some(u), None, None)?,
                None => {
                    expelled = true;
                    self.notice(t, &g.conv, "removed", Some(author), Some(u), None)?;
                }
                // Quien sale deja de serlo antes: el aviso de su baja basta.
                Some(false) if *was_admin && u != author => self.notice(t, &g.conv, "admin_removed", Some(author), Some(u), None)?,
                Some(true) if !was_admin => self.notice(t, &g.conv, "admin_added", Some(author), Some(u), None)?,
                _ => {}
            }
        }
        for m in &change.added {
            let u = m.list.peek::<DeviceList>()?.user_id;
            let kind = if before.contains_key(&u) { "device_added" } else { "added" };
            let (actor, subject) = if kind == "added" { (author, Some(&u)) } else { (&u, None) };
            self.notice(t, &g.conv, kind, Some(actor), subject, None)?;
        }
        if snap.meta.title != title {
            self.notice(t, &g.conv, "renamed", Some(author), None, snap.meta.title.as_deref())?;
        }
        if expelled && ready(t).is_ok() {
            // Quien salió conoce la dirección de este buzón.
            self.replace_mailbox(t, &g.id)?;
        }
        // Quizá solo faltaba esa persona por leer.
        for id in rows(
            t,
            "SELECT event_id FROM messages WHERE conv_id = ? AND status IN ('sent','delivered') ORDER BY order_key DESC LIMIT 200",
            [g.conv],
            |r| r.get::<_, Id16>(0),
        )? {
            settle(t, &g.conv, &id)?;
        }
        debug_assert!(snap.devices.contains_key(&me.device_id));
        self.changed(Change::Conversations);
        self.changed(Change::Messages(g.conv));
        Ok(())
    }

    /// Guarda el estado visible del grupo tras un commit o un Welcome.
    pub(super) fn set_members(&self, t: &Connection, g: &Group, snap: &Snapshot) -> Result<()> {
        let users = snap.users();
        for u in members(t, &g.conv)?.keys().filter(|u| !users.contains(u)) {
            t.execute("DELETE FROM members WHERE conv_id = ? AND user_id = ?", params![g.conv, u])?;
        }
        for u in &users {
            t.execute(
                "INSERT INTO members (conv_id, user_id, admin) VALUES (?1,?2,?3) ON CONFLICT DO UPDATE SET admin = ?3",
                params![g.conv, u, snap.meta.admins.contains(u)],
            )?;
        }
        t.execute(
            "UPDATE conversations SET title = ?, last_group = ?, wanted = 0, peers = NULL WHERE conv_id = ?",
            params![snap.meta.title, g.id, g.conv],
        )?;
        self.remove_leaving(t, &g.conv)
    }

    /// Cualquier administrador publica la baja de quien pidió salir.
    fn remove_leaving(&self, t: &Connection, conv: &Id32) -> Result<()> {
        if group_state(t, conv)? != "left" && is_group_admin(t, conv)? {
            for u in rows(t, "SELECT user_id FROM members WHERE conv_id = ? AND leaving = 1", [conv], |r| r.get::<_, Id32>(0))? {
                put_op(t, conv, "remove", Some(&u), None, false)?;
            }
        }
        Ok(())
    }

    pub(super) fn on_leave(&self, t: &Connection, e: &Event) -> Result<()> {
        t.execute("UPDATE members SET leaving = 1 WHERE conv_id = ? AND user_id = ?", params![e.conv_id, e.author_user])?;
        self.remove_leaving(t, &e.conv_id)?;
        self.changed(Change::Conversations);
        self.kick.notify_one();
        Ok(())
    }

    /// Un commit dejó fuera a este dispositivo.
    pub(super) fn on_removed(&self, t: &Connection, g: &Group, author: &Id32, change: &MemberChange) -> Result<()> {
        let me = me(t)?.user_id;
        for m in &change.added {
            if m.list.peek::<DeviceList>()?.user_id == me {
                // Es para volver a incluirnos: el Welcome va aparte.
                t.execute("UPDATE groups SET state = 'needs_rejoin' WHERE group_id = ?", [g.id])?;
                t.execute(
                    "UPDATE conversations SET wanted = 1, tries = 0, sent_at = ? WHERE conv_id = ? AND last_group = ?",
                    params![self.now(), g.conv, g.id],
                )?;
                return Ok(());
            }
        }
        if group_state(t, &g.conv)? != "left" {
            t.execute("UPDATE conversations SET state = 'removed' WHERE conv_id = ?", [g.conv])?;
            self.on_group_state(t, &g.conv, "removed")?;
            self.notice(t, &g.conv, "removed", Some(author), Some(&me), None)?;
        }
        self.forget_group(t, g)?;
        self.changed(Change::Conversations);
        self.changed(Change::Messages(g.conv));
        Ok(())
    }

    fn forget_group(&self, t: &Connection, g: &Group) -> Result<()> {
        t.execute("UPDATE groups SET state = 'needs_rejoin', log_init = NULL WHERE conv_id = ?", [g.conv])?;
        t.execute(
            "UPDATE own_mailboxes SET retire_at = ?, announce = 0 WHERE group_id IN (SELECT group_id FROM groups WHERE conv_id = ?)",
            params![self.now(), g.conv],
        )?;
        t.execute("DELETE FROM members WHERE conv_id = ? AND user_id = ?", params![g.conv, me(t)?.user_id])?;
        t.execute("UPDATE conversations SET last_group = NULL, wanted = 0, peers = NULL WHERE conv_id = ?", [g.conv])?;
        for table in ["group_ops", "taken_kps", "gaps", "pending_receipts"] {
            t.execute(&format!("DELETE FROM {table} WHERE conv_id = ?"), [g.conv])?;
        }
        Ok(())
    }

    // ---- Entrada ----

    /// Decide si un Welcome de grupo es admisible y prepara la conversación.
    pub(super) fn admit(&self, t: &Connection, id: &Id32, snap: &Snapshot, sender: &DeviceCert, own: Option<SharedGroup>, names: &[Named]) -> Result<()> {
        let bad = || CoreError::Invalid("welcome");
        let me = me(t)?;
        let meta = &snap.meta;
        let conv = meta.conv_id;
        if conv == self_conv_id(&me.user_id) {
            return Err(bad());
        }
        type Known = (String, String, Option<Id32>);
        let known: Option<Known> = t
            .query_row("SELECT conv_type, state, last_group FROM conversations WHERE conv_id = ?", [conv], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        if known.as_ref().is_some_and(|k| k.0 != "group") {
            return Err(bad());
        }
        let last = known.as_ref().and_then(|k| k.2);
        let mut notice = "added";
        if let Some(s) = own {
            if s.conv_id != conv {
                return Err(bad());
            }
            self.on_shared_group(t, &s)?;
        } else if last == Some(*id) {
            notice = "rejoined"; // Volvemos al mismo grupo.
        } else if let Some(last) = last {
            // Un reinicio solo vale si lo hizo un administrador del anterior.
            let from = meta.replaces.ok_or_else(bad)?;
            let p = Provider::new(t);
            let current = mls::load(&p, &last).ok();
            let twin = current.as_ref().map(mls::meta).transpose()?.and_then(|m| m.replaces) == Some(from);
            // Si dos lo reiniciaron a la vez, todos se quedan con el menor.
            if from != last && !(twin && *id < last) {
                return Err(bad());
            }
            let admin = match mls::load(&p, &from) {
                Ok(old) => mls::meta(&old)?.admins.contains(&sender.user_id),
                Err(_) => members(t, &conv)?.get(&sender.user_id) == Some(&true),
            };
            if !admin {
                return Err(bad());
            }
            notice = "restarted";
        } else {
            // Un desconocido no puede meternos en un grupo.
            if !is_contact(t, &sender.user_id)? {
                return Err(CoreError::Invalid("lo envía alguien que no es un contacto"));
            }
            t.execute(
                "INSERT INTO conversations (conv_id, conv_type, title, state) VALUES (?1, 'group', ?2, 'requested')
                 ON CONFLICT DO UPDATE SET state = iif(state = 'accepted', state, 'requested')",
                params![conv, meta.title],
            )?;
        }
        t.execute("UPDATE groups SET state = 'superseded' WHERE conv_id = ? AND group_id <> ? AND state = 'active'", params![conv, id])?;
        let iks: BTreeMap<_, _> = snap.devices.values().map(|c| (c.user_id, c.ik_pub)).collect();
        for n in names.iter().filter(|n| iks.get(&identity::user_id(&n.ik_pub)) == Some(&n.ik_pub)) {
            learn(t, &n.ik_pub, Some(&n.name), None)?;
        }
        if sender.user_id != me.user_id && notice != "rejoined" {
            let subject = (notice == "added").then_some(&me.user_id);
            self.notice(t, &conv, notice, Some(&sender.user_id), subject, None)?;
        }
        Ok(())
    }

    pub(super) fn names(&self, t: &Connection, conv: &Id32) -> Result<Vec<Named>> {
        let mut v = rows(
            t,
            "SELECT p.ik_pub, p.name FROM members m JOIN persons p USING (user_id) WHERE m.conv_id = ? AND p.name <> ''",
            [conv],
            |r| Ok(Named { ik_pub: r.get(0)?, name: r.get(1)? }),
        )?;
        let me = me(t)?;
        v.push(Named { ik_pub: own_ik(&me)?, name: me.name });
        Ok(v)
    }

    // ---- Volver a entrar ----

    /// Pide a los miembros que vuelvan a incluir a este dispositivo.
    pub(super) fn request_group_rejoins(&self, t: &Connection) -> Result<()> {
        let now = self.now();
        let Ok(me) = ready(t) else { return Ok(()) };
        let due = rows(
            t,
            "SELECT conv_id, last_group, peers FROM conversations v WHERE wanted = 1 AND state = 'accepted' AND tries < ?
             AND coalesce(sent_at, 0) <= ? - min(1 << tries, 14) * ?
             AND NOT EXISTS (SELECT 1 FROM groups g WHERE g.conv_id = v.conv_id AND g.state = 'active')",
            params![REJOIN_TRIES, now, DAY],
            |r| Ok((r.get::<_, Id32>(0)?, r.get::<_, Option<Id32>>(1)?, r.get::<_, Option<Vec<u8>>>(2)?)),
        )?;
        for (conv, last, peers) in due {
            let mut to = match last {
                Some(g) => peers_of(t, &g)?,
                None => vec![],
            };
            if to.is_empty() {
                to = peers.map(|p| decode(&p)).transpose()?.unwrap_or_default();
            }
            to.retain(|a| a.user_id != me.user_id);
            t.execute("UPDATE conversations SET sent_at = ?, tries = tries + 1 WHERE conv_id = ?", params![now, conv])?;
            if to.is_empty() {
                continue;
            }
            // Una sola invitación: solo un commit puede ganar.
            let (s, _) = self.make_invite(t, &me, 16 * DAY)?;
            for a in to {
                enqueue(t, &a.address, env::REJOIN, encode(&s), None, false, now)?;
            }
        }
        Ok(())
    }

    /// Un miembro recuperó su cuenta o estuvo ausente demasiado tiempo.
    pub(super) fn on_group_rejoin(&self, t: &Connection, g: &Group, s: &Signed, inv: &Invite) -> Result<()> {
        let now = self.now();
        let bad = || CoreError::Invalid("rejoin");
        let user = identity::user_id(&inv.ik_pub);
        if !members(t, &g.conv)?.contains_key(&user) || user == me(t)?.user_id || inv.v != 1 || inv.expires_at <= now {
            return Err(bad());
        }
        if t.execute("INSERT OR IGNORE INTO seen_rejoins (invite_id, at) VALUES (?,?)", params![inv.invite_id, now])? == 0 {
            return Ok(());
        }
        inv.bundle.mailbox_address.check(self.allow_insecure)?;
        let (_, cert) = mls::parse_key_package(&Provider::new(t), &inv.bundle.key_package, now)?;
        s.check(&cert.dk_pub, INVITE)?;
        if cert.ik_pub != inv.ik_pub {
            return Err(bad());
        }
        learn(t, &inv.ik_pub, None, Some(&inv.device_list))?;
        if newest_list(t, &user)?.is_none_or(|l| !l.devices.contains(&cert.device_id)) {
            return Err(bad());
        }
        pool::put_taken(t, &g.conv, &cert, &inv.bundle)?;
        // Si el grupo se reinició después, puede que ya esté en el nuevo.
        let current = Group::active(t, &g.conv)?.is_some_and(|a| a.id == g.id);
        put_op(t, &g.conv, "add", Some(&user), None, current)
    }

    // ---- Archivo ----

    pub(super) fn archived_group(&self, t: &Connection, conv: &Id32) -> Result<ArchivedGroup> {
        let me = me(t)?;
        let (last, old): (Option<Id32>, Option<Vec<u8>>) =
            t.query_row("SELECT last_group, peers FROM conversations WHERE conv_id = ?", [conv], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let mut peers = match last {
            Some(g) => peers_of(t, &g)?,
            None => vec![],
        };
        if peers.is_empty() {
            peers = old.map(|o| decode(&o)).transpose()?.unwrap_or_default();
        }
        peers.retain(|p| p.user_id != me.user_id);
        let people = rows(
            t,
            "SELECT ik_pub, name FROM persons WHERE name <> '' AND user_id IN
             (SELECT user_id FROM members WHERE conv_id = ?1 UNION SELECT author_user FROM messages WHERE conv_id = ?1) ORDER BY user_id",
            [conv],
            |r| Ok(Named { ik_pub: r.get(0)?, name: r.get(1)? }),
        )?;
        Ok(ArchivedGroup { at: 0, group: shared_group(t, conv)?, last, members: members(t, conv)?.into_iter().collect(), people, peers })
    }

    pub(super) fn absorb_group(&self, t: &Connection, a: &ArchivedGroup, wanted: bool) -> Result<()> {
        for p in &a.peers {
            p.address.check(self.allow_insecure)?;
        }
        self.on_shared_group(t, &a.group)?;
        for p in &a.people {
            learn(t, &p.ik_pub, Some(&p.name), None)?;
        }
        let conv = a.group.conv_id;
        let fresh = t.execute(
            "UPDATE conversations SET peers = ?1, peers_at = ?2, title = ?3, last_group = ?4, wanted = max(wanted, ?5) WHERE conv_id = ?6 AND peers_at < ?2
             AND NOT EXISTS (SELECT 1 FROM groups g WHERE g.conv_id = conversations.conv_id AND g.state = 'active')",
            params![encode(&a.peers), a.at, a.group.title, a.last, wanted && a.last.is_some(), conv],
        )?;
        if fresh > 0 {
            t.execute("DELETE FROM members WHERE conv_id = ?", [conv])?;
            for (u, admin) in &a.members {
                t.execute("INSERT OR REPLACE INTO members (conv_id, user_id, admin) VALUES (?,?,?)", params![conv, u, admin])?;
            }
        }
        Ok(())
    }
}

/// Anota a quién se dirige un mensaje propio de grupo.
pub(super) fn note_recipients(t: &Connection, conv: &Id32, id: &Id16) -> Result<()> {
    t.execute(
        "INSERT OR IGNORE INTO recipients (event_id, user_id)
         SELECT ?1, m.user_id FROM members m JOIN conversations v USING (conv_id)
         WHERE v.conv_id = ?2 AND v.conv_type = 'group' AND m.leaving = 0 AND m.user_id <> (SELECT user_id FROM local_device)",
        params![id, conv],
    )?;
    Ok(())
}

/// Un mensaje de grupo está entregado o leído cuando lo está para todos los
/// que lo esperan y siguen en el grupo.
pub(super) fn settle(t: &Connection, conv: &Id32, id: &Id16) -> Result<()> {
    let state: Option<u8> = t.query_row(
        "SELECT min(coalesce((SELECT max(state) FROM receipts r WHERE r.event_id = x.event_id AND r.user_id = x.user_id), 0))
         FROM recipients x JOIN members m ON m.user_id = x.user_id AND m.conv_id = ? AND m.leaving = 0 WHERE x.event_id = ?",
        params![conv, id],
        |r| r.get(0),
    )?;
    let Some(to) = state.and_then(|s| [None, Some("delivered"), Some("read")][s.min(2) as usize]) else { return Ok(()) };
    let below = if to == "read" { "'pending','sent','expired','delivered'" } else { "'pending','sent','expired'" };
    t.execute(&format!("UPDATE messages SET status = ? WHERE event_id = ? AND status IN ({below})"), params![to, id])?;
    Ok(())
}

pub(super) fn shared_group(c: &Connection, conv: &Id32) -> Result<SharedGroup> {
    Ok(c.query_row("SELECT coalesce(title, ''), state, state_stamp FROM conversations WHERE conv_id = ?", [conv], |r| {
        Ok(SharedGroup { conv_id: *conv, title: r.get(0)?, state: r.get(1)?, stamp: r.get(2)? })
    })?)
}
