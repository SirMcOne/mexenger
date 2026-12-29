//! Reserva de KeyPackages (02 §3.3): permite que un contacto nos añada a un
//! grupo sin que estemos conectados.
//!
//! Son dos buzones: uno guarda los KeyPackages y solo lo conocen quienes
//! pueden gastarlos; el otro recibe los Welcomes y lo ve todo el grupo.

use super::*;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

const TARGET: u32 = 30;
const LOW: u32 = 10;
/// Validez real, con margen sobre el plazo del relay (60 días).
const LIFE: i64 = 60 * DAY;
const LAST_RESORT_LIFE: i64 = 30 * DAY;
/// Repite el anuncio por si se perdió.
const TELL_AGAIN: i64 = 30 * DAY;

#[derive(Serialize, Deserialize)]
struct Pool {
    v: u8,
    address: MailboxAddress,
    key: Id32,
}

fn cipher(key: &Id32) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new((&key.0).into())
}
fn aad(mailbox: &Id32) -> Vec<u8> {
    encode(&("mx/kp/v1", mailbox))
}
fn seal(key: &Id32, mailbox: &Id32, b: &Bundle) -> Vec<u8> {
    let nonce: [u8; 24] = random();
    let p = Payload { msg: &encode(b), aad: &aad(mailbox) };
    let ct = cipher(key).encrypt(&XNonce::from(nonce), p).expect("cifrar en memoria no falla");
    [&nonce[..], &ct].concat()
}
fn unseal(key: &Id32, mailbox: &Id32, b: &[u8]) -> Result<Bundle> {
    let bad = || CoreError::Invalid("KeyPackage");
    let (nonce, ct) = b.split_at_checked(24).ok_or_else(bad)?;
    let nonce: [u8; 24] = nonce.try_into().map_err(|_| bad())?;
    let p = Payload { msg: ct, aad: &aad(mailbox) };
    decode(&cipher(key).decrypt(&XNonce::from(nonce), p).map_err(|_| bad())?)
}

impl Engine {
    /// Crea la reserva cuando hay con quién compartirla.
    pub(super) fn ensure_pool(&self) -> Result<()> {
        let needed = self.read(|c| {
            Ok(ready(c).is_ok()
                && c.query_row(
                    "SELECT EXISTS (SELECT 1 FROM chats WHERE state = 'accepted')
                     AND NOT EXISTS (SELECT 1 FROM own_mailboxes WHERE pool = 1 AND retire_at IS NULL)",
                    [],
                    |r| r.get(0),
                )?)
        })?;
        if needed { self.tx(|t| self.new_pool(t)) } else { Ok(()) }
    }

    fn new_pool(&self, t: &Connection) -> Result<()> {
        let url = me(t)?.relay_url;
        let door = self.new_mailbox(t, &url, None, None)?;
        let store = self.new_mailbox(t, &url, None, None)?;
        t.execute("UPDATE own_mailboxes SET pool = 2, retire_at = NULL WHERE mailbox_id = ?", [door.mailbox_id])?;
        t.execute(
            "UPDATE own_mailboxes SET pool = 1, retire_at = NULL, pool_door = ?, kp_key = ? WHERE mailbox_id = ?",
            params![door.mailbox_id, Id32::random(), store.mailbox_id],
        )?;
        Ok(())
    }

    /// Un contacto bloqueado no debe poder seguir gastando la reserva.
    pub(super) fn rotate_pool(&self, t: &Connection) -> Result<()> {
        let n = t.execute(
            "UPDATE own_mailboxes SET retire_at = ? WHERE pool > 0 AND retire_at IS NULL",
            [self.now() + MESSAGE_TTL],
        )?;
        if n > 0 { self.new_pool(t) } else { Ok(()) }
    }

    /// Repone los KeyPackages gastados.
    pub(super) async fn stock_pool(&self, net: &mut Relay) -> Result<()> {
        let now = self.now();
        let due = self.read(|c| {
            Ok(c.query_row(
                "SELECT s.mailbox_id, s.relay_url, s.kp_key, s.pool_door FROM own_mailboxes s
                 JOIN own_mailboxes d ON d.mailbox_id = s.pool_door
                 WHERE s.pool = 1 AND s.retire_at IS NULL AND s.registered = 1 AND d.registered = 1
                 AND (s.stocked_at <= ? OR s.stocked_at > ?)",
                params![now - DAY, now],
                |r| Ok((r.get::<_, Id32>(0)?, r.get::<_, String>(1)?, r.get::<_, Id32>(2)?, r.get::<_, Id32>(3)?)),
            )
            .optional()?)
        })?;
        let Some((id, url, key, door)) = due else { return Ok(()) };
        let sess = self.session_with(net, &url, Some(id)).await?;
        let have = net.count_key_packages(&url, &sess, &id).await.map_err(|e| self.note(net, &url, e))?;
        let fresh: bool = self.read(|c| {
            Ok(c.query_row(
                "SELECT EXISTS (SELECT 1 FROM pool_kps WHERE last_resort = 1 AND replaced_at IS NULL AND created_at > ?)",
                [now - LAST_RESORT_LIFE],
                |r| r.get(0),
            )?)
        })?;
        let n = if have < LOW { TARGET - have } else { 0 };
        // Con la reserva a cero pudo gastarse el último recurso.
        let last = have == 0 || !fresh;
        if n > 0 || last {
            // Si la subida falla, estas claves caducan sin usarse.
            let (items, refs) = self.tx(|t| {
                let me = ready(t)?;
                let p = Provider::new(t);
                let d = Device::load(&p, &me.dk_pub, me.cert)?;
                let mailbox_address = devices::address(t, &door)?.ok_or(CoreError::NotFound)?;
                let (mut items, mut refs) = (Vec::new(), Vec::new());
                for last in std::iter::repeat_n(false, n as usize).chain(last.then_some(true)) {
                    let (key_package, r) = mls::key_package(&p, &d, now, (LIFE / DAY) as u64, last)?;
                    t.execute("INSERT INTO pool_kps (kp_ref, last_resort, created_at) VALUES (?,?,?)", params![r, last, now])?;
                    items.push((seal(&key, &id, &Bundle { key_package, mailbox_address: mailbox_address.clone() }), last));
                    refs.push(r);
                }
                Ok((items, refs))
            })?;
            net.put_key_packages(&url, &sess, &id, items).await.map_err(|e| self.note(net, &url, e))?;
            if last {
                self.tx(|t| {
                    let new = refs.last().ok_or(CoreError::NotFound)?;
                    Ok(t.execute(
                        "UPDATE pool_kps SET replaced_at = ? WHERE last_resort = 1 AND replaced_at IS NULL AND kp_ref <> ?",
                        params![now, new],
                    )?)
                })?;
            }
        }
        self.tx(|t| Ok(t.execute("UPDATE own_mailboxes SET stocked_at = ? WHERE mailbox_id = ?", params![now, id])?))?;
        Ok(())
    }

    /// Un Welcome pudo gastar uno: contarlos en la próxima pasada.
    pub(super) fn pool_used(&self, t: &Connection) -> Result<()> {
        t.execute("UPDATE own_mailboxes SET stocked_at = 0 WHERE pool = 1", [])?;
        Ok(())
    }

    /// Comunica la reserva a los dispositivos que aún no la conocen.
    pub(super) fn tell_pool(&self, t: &Connection) -> Result<()> {
        let now = self.now();
        let pool: Option<(Id32, Id32)> = t
            .query_row(
                "SELECT mailbox_id, kp_key FROM own_mailboxes WHERE pool = 1 AND retire_at IS NULL AND stocked_at > 0",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (Some((id, key)), Ok(me)) = (pool, ready(t)) else { return Ok(()) };
        // Primero por las conversaciones directas; un grupo solo hace falta
        // con quien no es un contacto.
        let untold = rows(
            t,
            "SELECT g.conv_id, p.device_id FROM groups g JOIN chats k USING (conv_id) JOIN peer_mailboxes p USING (group_id)
             WHERE g.state = 'active' AND k.state = 'accepted' AND p.user_id <> ?
             AND NOT EXISTS (SELECT 1 FROM contacts b WHERE b.user_id = p.user_id AND b.state = 'blocked')
             AND NOT EXISTS (SELECT 1 FROM pool_told x WHERE x.device_id = p.device_id AND x.mailbox_id = ? AND x.at > ?)
             ORDER BY k.conv_type, g.conv_id",
            params![me.user_id, id, now - TELL_AGAIN],
            |r| Ok((r.get::<_, Id32>(0)?, r.get::<_, Id16>(1)?)),
        )?;
        let mut told = BTreeSet::new();
        let mut by_conv: Vec<(Id32, Vec<Id16>)> = Vec::new();
        for (conv, dev) in untold.into_iter().filter(|(_, d)| told.insert(*d)) {
            match by_conv.last_mut() {
                Some((c, v)) if *c == conv => v.push(dev),
                _ => by_conv.push((conv, vec![dev])),
            }
        }
        for (conv, devs) in by_conv {
            let address = devices::address(t, &id)?.ok_or(CoreError::NotFound)?;
            self.emit_to(t, &conv, events::POOL, events::body(&Pool { v: 1, address, key }), To::Devices(&devs))?;
            for d in devs {
                t.execute(
                    "INSERT INTO pool_told (device_id, mailbox_id, at) VALUES (?1,?2,?3)
                     ON CONFLICT DO UPDATE SET mailbox_id = ?2, at = ?3",
                    params![d, id, now],
                )?;
            }
        }
        Ok(())
    }

    pub(super) fn on_pool(&self, t: &Connection, e: &Event) -> Result<()> {
        let p: Pool = decode(e.body.as_deref().unwrap_or_default())?;
        if p.v != 1 {
            return Err(CoreError::Invalid("reserva"));
        }
        p.address.check(self.allow_insecure)?;
        t.execute(
            "INSERT INTO peer_pools (device_id, user_id, address, kp_key, hlc) VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT DO UPDATE SET address = ?3, kp_key = ?4, hlc = ?5, retry_at = 0 WHERE hlc < ?5",
            params![e.author_device, e.author_user, encode(&p.address), p.key, format!("{:016x}", e.hlc)],
        )?;
        Ok(())
    }

    /// Obtiene los KeyPackages que faltan para las altas pendientes.
    pub(super) async fn take_packages(&self, net: &Relay) -> Result<()> {
        let now = self.now();
        let wanted = self.read(|c| {
            rows(
                c,
                "SELECT DISTINCT o.conv_id, p.user_id, p.device_id, p.address, p.kp_key FROM group_ops o JOIN peer_pools p USING (user_id)
                 WHERE o.op = 'add' AND p.retry_at <= ? AND NOT EXISTS
                 (SELECT 1 FROM taken_kps k WHERE k.conv_id = o.conv_id AND k.device_id = p.device_id)",
                [now],
                |r| {
                    Ok((r.get::<_, Id32>(0)?, r.get::<_, Id32>(1)?, r.get::<_, Id16>(2)?, r.get::<_, Vec<u8>>(3)?, r.get::<_, Id32>(4)?))
                },
            )
        })?;
        let mut last = Ok(());
        for (conv, user, dev, address, key) in wanted {
            let known = self.read(|c| groups::newest_list(c, &user))?;
            if known.is_none_or(|l| !l.devices.contains(&dev)) {
                continue; // Ya no es suyo.
            }
            let a: MailboxAddress = decode(&address)?;
            let got = match net.take_key_package(&a.relay_url, &a.mailbox_id, &a.send_token).await {
                Ok(b) => self.tx(|t| {
                    let b = unseal(&key, &a.mailbox_id, &b)?;
                    let (_, cert) = mls::parse_key_package(&Provider::new(t), &b.key_package, now)?;
                    b.mailbox_address.check(self.allow_insecure)?;
                    if cert.user_id != user || cert.device_id != dev {
                        return Err(CoreError::Invalid("KeyPackage"));
                    }
                    put_taken(t, &conv, &cert, &b)
                }),
                Err(e) => Err(e),
            };
            match got {
                Ok(()) => continue,
                Err(CoreError::Network) => last = Err(CoreError::Network),
                // Agotada, retirada o con basura: volver a probar más tarde.
                Err(e) if is_soft(&e) || is_content_error(&e) => {}
                Err(e) => return Err(e),
            }
            self.tx(|t| Ok(t.execute("UPDATE peer_pools SET retry_at = ? WHERE device_id = ?", params![now + 10 * MIN, dev])?))?;
        }
        last
    }

    pub(super) fn prune_pool(&self, t: &Connection) -> Result<()> {
        let now = self.now();
        let old = rows(
            t,
            "SELECT kp_ref FROM pool_kps WHERE created_at <= ? OR replaced_at <= ?",
            params![now - LIFE, now - LAST_RESORT_LIFE],
            |r| r.get::<_, Vec<u8>>(0),
        )?;
        for r in old {
            mls::delete_key_package(&Provider::new(t), &r)?;
            t.execute("DELETE FROM pool_kps WHERE kp_ref = ?", [r])?;
        }
        Ok(())
    }
}

pub(super) fn put_taken(t: &Connection, conv: &Id32, cert: &DeviceCert, b: &Bundle) -> Result<()> {
    t.execute(
        "INSERT INTO taken_kps (conv_id, user_id, device_id, address, key_package) VALUES (?1,?2,?3,?4,?5)
         ON CONFLICT DO UPDATE SET user_id = ?2, address = ?4, key_package = ?5",
        params![conv, cert.user_id, cert.device_id, encode(&b.mailbox_address), b.key_package],
    )?;
    Ok(())
}

pub(super) fn drop_pool(t: &Connection) -> Result<()> {
    for r in rows(t, "SELECT kp_ref FROM pool_kps", [], |r| r.get::<_, Vec<u8>>(0))? {
        mls::delete_key_package(&Provider::new(t), &r)?;
    }
    t.execute("DELETE FROM pool_kps", [])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn items_are_bound_to_their_pool() {
        let (key, id) = (Id32::random(), Id32::random());
        let (_, ek_pub) = env::keypair(&[1; 32]).unwrap();
        let mailbox_address = MailboxAddress { relay_url: "https://r.example".into(), mailbox_id: id, send_token: id, ek_pub };
        let b = seal(&key, &id, &Bundle { key_package: vec![7; 900], mailbox_address });
        assert_eq!(unseal(&key, &id, &b).unwrap().key_package, [7; 900]);
        assert!(unseal(&Id32::random(), &id, &b).is_err() && unseal(&key, &Id32::random(), &b).is_err());
        assert!(unseal(&key, &id, &b[..20]).is_err());
    }
}
