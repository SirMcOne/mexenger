-- Varios dispositivos por usuario.

ALTER TABLE local_device ADD COLUMN device_name TEXT NOT NULL DEFAULT '';
ALTER TABLE local_device ADD COLUMN revoked_at INTEGER;

-- Dispositivo que espera la aprobación de otro. Excluye a "local_device"
CREATE TABLE linking (
    singleton     INTEGER PRIMARY KEY CHECK (singleton = 1),
    device_id     BLOB NOT NULL,
    dk_pub        BLOB NOT NULL,
    device_name   TEXT NOT NULL,
    relay_url     TEXT NOT NULL,
    access_code   TEXT
) STRICT;

CREATE TABLE own_devices (
    device_id  BLOB PRIMARY KEY,
    name       TEXT NOT NULL,
    added_at   INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
UPDATE local_device SET device_name = 'Principal'; -- Era el único
INSERT INTO own_devices SELECT device_id, device_name, created_at FROM local_device;

-- Última lista de cada usuario aceptada en cada grupo. Solo cambia con el
-- log, para que todos los miembros validen con los mismos datos.
CREATE TABLE group_lists (
    group_id    BLOB NOT NULL REFERENCES groups(group_id),
    user_id     BLOB NOT NULL,
    device_list BLOB NOT NULL,
    PRIMARY KEY (group_id, user_id)
) STRICT, WITHOUT ROWID;
INSERT INTO group_lists SELECT g.group_id, d.user_id, d.device_list FROM groups g, local_device d;
INSERT INTO group_lists SELECT g.group_id, k.user_id, k.device_list
    FROM groups g JOIN conversations v USING (conv_id) JOIN contacts k ON k.user_id = v.peer_user;

-- Orden del último cambio: gana el mayor entre los dispositivos propios
ALTER TABLE contacts ADD COLUMN state_stamp TEXT NOT NULL DEFAULT '';
ALTER TABLE contacts ADD COLUMN verified_stamp TEXT NOT NULL DEFAULT '';

ALTER TABLE pending_commits ADD COLUMN change BLOB;    -- Cambio de dispositivos
ALTER TABLE pending_commits ADD COLUMN welcome BLOB;   -- Se envía tras confirmarse

ALTER TABLE own_mailboxes ADD COLUMN lobby INTEGER NOT NULL DEFAULT 0;       -- Entrada común del dispositivo
ALTER TABLE own_mailboxes ADD COLUMN from_invite INTEGER NOT NULL DEFAULT 0; -- Sustituir al aceptar
ALTER TABLE own_mailboxes ADD COLUMN announce INTEGER NOT NULL DEFAULT 0;    -- Anunciar tras el alta
UPDATE own_mailboxes SET from_invite = 1 WHERE group_id IS NOT NULL;

-- Primer device_seq propio que ese dispositivo puede descifrar
ALTER TABLE peer_mailboxes ADD COLUMN from_seq INTEGER NOT NULL DEFAULT 1;

-- Grupo de un mensaje llegado a la entrada común antes que su Welcome
ALTER TABLE inbound_raw ADD COLUMN wait_group BLOB;

-- KeyPackages propios reservados a cada dispositivo hermano
CREATE TABLE spare_kps (
    kp_ref      BLOB PRIMARY KEY,
    for_device  BLOB NOT NULL,
    created_at  INTEGER NOT NULL
) STRICT;
-- KeyPackages de los hermanos que este dispositivo puede gastar
CREATE TABLE sibling_kps (
    id           INTEGER PRIMARY KEY,
    device_id    BLOB NOT NULL,
    address      BLOB NOT NULL,
    key_package  BLOB NOT NULL UNIQUE,
    received_at  INTEGER NOT NULL,
    reserved_by  BLOB                     -- Grupo con un commit pendiente
) STRICT;

-- Acuses llegados antes que su mensaje
CREATE TABLE early_receipts (
    event_id   BLOB NOT NULL,
    device_id  BLOB NOT NULL,
    conv_id    BLOB NOT NULL,
    user_id    BLOB NOT NULL,
    state      INTEGER NOT NULL,
    at         INTEGER NOT NULL,
    PRIMARY KEY (event_id, device_id)
) STRICT, WITHOUT ROWID;

-- Cambios de dispositivos de un contacto, mostrados en el chat
CREATE TABLE notices (
    notice_id  BLOB PRIMARY KEY,
    conv_id    BLOB NOT NULL REFERENCES conversations(conv_id),
    order_key  TEXT NOT NULL,
    kind       TEXT NOT NULL CHECK (kind IN ('device_added','device_removed')),
    at         INTEGER NOT NULL
) STRICT;
CREATE INDEX notices_page ON notices(conv_id, order_key DESC);
