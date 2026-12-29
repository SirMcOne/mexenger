-- Conversaciones de grupo (02 §4).

-- Estado propio en un grupo. En "direct" manda el del contacto
ALTER TABLE conversations ADD COLUMN state TEXT NOT NULL DEFAULT 'accepted'
    CHECK (state IN ('requested','accepted','left','removed'));
ALTER TABLE conversations ADD COLUMN state_stamp TEXT NOT NULL DEFAULT '';
ALTER TABLE conversations ADD COLUMN title TEXT;
ALTER TABLE conversations ADD COLUMN last_group BLOB;      -- Nulo si ya no somos miembros
-- Volver a entrar tras recuperarse o tras una ausencia larga
ALTER TABLE conversations ADD COLUMN peers BLOB;           -- Buzones según el archivo
ALTER TABLE conversations ADD COLUMN peers_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE conversations ADD COLUMN wanted INTEGER NOT NULL DEFAULT 0;
ALTER TABLE conversations ADD COLUMN sent_at INTEGER;
ALTER TABLE conversations ADD COLUMN tries INTEGER NOT NULL DEFAULT 0;
ALTER TABLE conversations ADD COLUMN archive_hash BLOB;
ALTER TABLE conversations ADD COLUMN archive_seq INTEGER;

CREATE VIEW chats AS
    SELECT v.conv_id, v.conv_type, k.state FROM conversations v JOIN contacts k ON k.user_id = v.peer_user
    UNION ALL
    SELECT conv_id, conv_type, state FROM conversations WHERE conv_type = 'group';

-- Miembros de algún grupo que no son contactos
CREATE TABLE people (
    user_id             BLOB PRIMARY KEY,
    ik_pub              BLOB NOT NULL,
    name                TEXT NOT NULL,         -- El que usa quien lo añadió
    device_list         BLOB,
    device_list_version INTEGER NOT NULL DEFAULT 0
) STRICT, WITHOUT ROWID;
CREATE VIEW persons AS
    SELECT user_id, ik_pub, display_name AS name, device_list, device_list_version FROM contacts
    UNION ALL
    SELECT user_id, ik_pub, name, device_list, device_list_version FROM people p
        WHERE NOT EXISTS (SELECT 1 FROM contacts k WHERE k.user_id = p.user_id);

-- Últimos miembros conocidos; la fuente es el estado MLS
CREATE TABLE members (
    conv_id  BLOB NOT NULL REFERENCES conversations(conv_id),
    user_id  BLOB NOT NULL,
    admin    INTEGER NOT NULL,
    leaving  INTEGER NOT NULL DEFAULT 0,       -- Pidió salir
    PRIMARY KEY (conv_id, user_id)
) STRICT, WITHOUT ROWID;

-- Cambios que este dispositivo quiere hacer. Se recalculan contra el estado
-- vigente hasta que se cumplen, aunque otro commit se adelante
CREATE TABLE group_ops (
    op_id    INTEGER PRIMARY KEY,
    conv_id  BLOB NOT NULL REFERENCES conversations(conv_id),
    op       TEXT NOT NULL CHECK (op IN ('add','remove','admin','member','title','leave')),
    user_id  BLOB,
    title    TEXT,
    force    INTEGER NOT NULL DEFAULT 0        -- Sustituir sus dispositivos aunque sigan vigentes
) STRICT;
CREATE INDEX group_ops_conv ON group_ops(conv_id);

-- KeyPackages ajenos ya obtenidos para una de esas altas
CREATE TABLE taken_kps (
    conv_id      BLOB NOT NULL,
    user_id      BLOB NOT NULL,
    device_id    BLOB NOT NULL,
    address      BLOB NOT NULL,
    key_package  BLOB NOT NULL,
    PRIMARY KEY (conv_id, device_id)
) STRICT, WITHOUT ROWID;

-- Reserva propia: 1 guarda los KeyPackages, 2 recibe los Welcomes
ALTER TABLE own_mailboxes ADD COLUMN pool INTEGER NOT NULL DEFAULT 0;
ALTER TABLE own_mailboxes ADD COLUMN pool_door BLOB;       -- Buzón 2 de esta reserva
ALTER TABLE own_mailboxes ADD COLUMN kp_key BLOB;
ALTER TABLE own_mailboxes ADD COLUMN stocked_at INTEGER NOT NULL DEFAULT 0;
CREATE TABLE pool_kps (
    kp_ref       BLOB PRIMARY KEY,
    last_resort  INTEGER NOT NULL,
    created_at   INTEGER NOT NULL,
    replaced_at  INTEGER
) STRICT;
-- Quién conoce cada reserva propia
CREATE TABLE pool_told (
    device_id   BLOB PRIMARY KEY,
    mailbox_id  BLOB NOT NULL,
    at          INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
-- Reservas de los demás
CREATE TABLE peer_pools (
    device_id  BLOB PRIMARY KEY,
    user_id    BLOB NOT NULL,
    address    BLOB NOT NULL,
    kp_key     BLOB NOT NULL,
    hlc        TEXT NOT NULL,
    retry_at   INTEGER NOT NULL DEFAULT 0
) STRICT, WITHOUT ROWID;

ALTER TABLE pending_commits ADD COLUMN members INTEGER NOT NULL DEFAULT 0;  -- "change" cambia miembros

-- A quién iba dirigido un mensaje propio de grupo
CREATE TABLE recipients (
    event_id  BLOB NOT NULL,
    user_id   BLOB NOT NULL,
    PRIMARY KEY (event_id, user_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE notices_new (
    notice_id  BLOB PRIMARY KEY,
    conv_id    BLOB NOT NULL REFERENCES conversations(conv_id),
    order_key  TEXT NOT NULL,
    kind       TEXT NOT NULL,
    actor      BLOB,
    subject    BLOB,
    title      TEXT,
    at         INTEGER NOT NULL
) STRICT;
INSERT INTO notices_new SELECT notice_id, conv_id, order_key, kind,
    (SELECT peer_user FROM conversations v WHERE v.conv_id = n.conv_id), NULL, NULL, at FROM notices n;
DROP TABLE notices;
ALTER TABLE notices_new RENAME TO notices;
CREATE INDEX notices_page ON notices(conv_id, order_key DESC);
