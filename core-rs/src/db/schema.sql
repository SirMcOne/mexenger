-- Esquema v1. Las tablas de MLS las gestiona openmls_sqlite_storage.
-- Los instantes *_at son milisegundos Unix UTC.

CREATE TABLE local_device (
    singleton     INTEGER PRIMARY KEY CHECK (singleton = 1),
    user_id       BLOB NOT NULL,
    device_id     BLOB NOT NULL,
    dk_pub        BLOB NOT NULL,          -- La privada vive en el almacén de OpenMLS
    device_cert   BLOB NOT NULL,
    device_list   BLOB NOT NULL,
    ik_priv       BLOB,                   -- Solo en administradores
    recovery_pub  BLOB NOT NULL,
    display_name  TEXT NOT NULL,
    relay_url     TEXT NOT NULL,
    access_code   TEXT,
    last_hlc      TEXT NOT NULL,
    created_at    INTEGER NOT NULL
) STRICT;

CREATE TABLE contacts (
    user_id             BLOB PRIMARY KEY,
    ik_pub              BLOB NOT NULL UNIQUE,
    display_name        TEXT NOT NULL,
    state               TEXT NOT NULL CHECK (state IN ('requested','accepted','blocked')),
    verified_at         INTEGER,
    device_list         BLOB NOT NULL,
    device_list_version INTEGER NOT NULL
) STRICT;

CREATE TABLE conversations (
    conv_id        BLOB PRIMARY KEY,
    conv_type      TEXT NOT NULL CHECK (conv_type IN ('direct','group','self_sync')),
    peer_user      BLOB REFERENCES contacts(user_id),
    next_seq       INTEGER NOT NULL DEFAULT 1    -- device_seq propio
) STRICT;

-- Una conversación puede tener varios grupos MLS: creación simultánea,
-- reinicio o cambio de suite. Se envía por el activo de menor identificador.
CREATE TABLE groups (
    group_id       BLOB PRIMARY KEY,
    conv_id        BLOB NOT NULL REFERENCES conversations(conv_id),
    log_relay_url  TEXT NOT NULL,
    log_id         BLOB NOT NULL,
    log_read_token BLOB NOT NULL,
    log_init       BLOB,                  -- Alta pendiente en el relay
    log_checked_at INTEGER NOT NULL DEFAULT 0,
    own_update_at  INTEGER NOT NULL,      -- Última renovación de claves propia
    state          TEXT NOT NULL DEFAULT 'active'
                   CHECK (state IN ('active','superseded','needs_rejoin','broken'))
) STRICT;
CREATE INDEX groups_conv ON groups(conv_id, state, group_id);

-- Commit propio preparado y aún sin confirmar
CREATE TABLE pending_commits (
    group_id    BLOB PRIMARY KEY REFERENCES groups(group_id),
    epoch       INTEGER NOT NULL,
    data        BLOB NOT NULL,            -- Entrada cifrada
    log_body    BLOB NOT NULL             -- Bytes exactos para reintentar
) STRICT;

CREATE TABLE own_mailboxes (
    mailbox_id  BLOB PRIMARY KEY,
    relay_url   TEXT NOT NULL,
    group_id    BLOB REFERENCES groups(group_id),   -- Nulo: invitación sin usar
    kp_ref      BLOB,                     -- KeyPackage de la invitación
    bk_priv     BLOB NOT NULL,
    ek_priv     BLOB NOT NULL,
    ek_pub      BLOB NOT NULL,
    send_token  BLOB NOT NULL,
    registered  INTEGER NOT NULL DEFAULT 0,
    retire_at   INTEGER
) STRICT;

CREATE TABLE peer_mailboxes (
    group_id    BLOB NOT NULL REFERENCES groups(group_id),
    device_id   BLOB NOT NULL,
    user_id     BLOB NOT NULL,
    address     BLOB NOT NULL,
    order_key   TEXT NOT NULL DEFAULT '',  -- Del último address.update
    PRIMARY KEY (group_id, device_id)
) STRICT, WITHOUT ROWID;

-- Sobres recibidos y aún sin procesar
CREATE TABLE inbound_raw (
    id           INTEGER PRIMARY KEY,
    mailbox_id   BLOB NOT NULL REFERENCES own_mailboxes(mailbox_id) ON DELETE CASCADE,
    envelope     BLOB NOT NULL,
    received_at  INTEGER NOT NULL,
    wait_epoch   INTEGER                  -- No procesar antes de este epoch
) STRICT;

-- Depósitos ya guardados: descarta repeticiones si se pierde un ack
CREATE TABLE seen_blobs (
    mailbox_id  BLOB NOT NULL,
    blob_id     BLOB NOT NULL,
    at          INTEGER NOT NULL,
    PRIMARY KEY (mailbox_id, blob_id)
) STRICT, WITHOUT ROWID;

-- Fuente de verdad. Solo se inserta; un borrado vacía "body"
CREATE TABLE events (
    event_id       BLOB PRIMARY KEY,
    conv_id        BLOB NOT NULL REFERENCES conversations(conv_id),
    author_user    BLOB NOT NULL,
    author_device  BLOB NOT NULL,
    device_seq     INTEGER NOT NULL CHECK (device_seq > 0),
    hlc            TEXT NOT NULL,
    order_key      TEXT NOT NULL,         -- hlc:dispositivo:evento
    type           TEXT NOT NULL,
    target_id      BLOB,                  -- Mensaje editado o borrado
    body           BLOB,
    received_at    INTEGER NOT NULL,
    UNIQUE (conv_id, author_device, device_seq)
) STRICT;
CREATE INDEX events_target ON events(target_id) WHERE target_id IS NOT NULL;

-- Vista materializada; se puede reconstruir desde "events"
CREATE TABLE messages (
    event_id    BLOB PRIMARY KEY REFERENCES events(event_id),
    conv_id     BLOB NOT NULL REFERENCES conversations(conv_id),
    author_user BLOB NOT NULL,
    order_key   TEXT NOT NULL,
    text        TEXT,
    edited      INTEGER NOT NULL DEFAULT 0,
    deleted     INTEGER NOT NULL DEFAULT 0,
    status      TEXT NOT NULL CHECK (status IN
                ('pending','sent','delivered','read','expired','received')),
    at          INTEGER NOT NULL
) STRICT;
CREATE INDEX messages_page ON messages(conv_id, order_key DESC);
CREATE INDEX messages_unsettled ON messages(at) WHERE status IN ('pending','sent');

CREATE TABLE receipts (
    event_id   BLOB NOT NULL REFERENCES events(event_id),
    device_id  BLOB NOT NULL,
    user_id    BLOB NOT NULL,
    state      INTEGER NOT NULL CHECK (state IN (1, 2)),  -- 1 entregado, 2 leído
    at         INTEGER NOT NULL,
    PRIMARY KEY (event_id, device_id)
) STRICT, WITHOUT ROWID;

-- Acuses propios por enviar
CREATE TABLE pending_receipts (
    conv_id    BLOB NOT NULL REFERENCES conversations(conv_id),
    event_id   BLOB NOT NULL,
    state      INTEGER NOT NULL CHECK (state IN (1, 2)),
    PRIMARY KEY (conv_id, event_id)
) STRICT, WITHOUT ROWID;

-- Huecos en device_seq de otros dispositivos
CREATE TABLE gaps (
    conv_id    BLOB NOT NULL REFERENCES conversations(conv_id),
    device_id  BLOB NOT NULL,
    seq        INTEGER NOT NULL,
    next_at    INTEGER NOT NULL,
    tries      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (conv_id, device_id, seq)
) STRICT, WITHOUT ROWID;

CREATE TABLE outbox (
    outbox_id     INTEGER PRIMARY KEY,
    event_id      BLOB,                   -- Mensaje cuyo estado depende del envío
    relay_url     TEXT NOT NULL,
    mailbox_id    BLOB NOT NULL,
    send_token    BLOB NOT NULL,
    blob_id       BLOB NOT NULL UNIQUE,   -- Se conserva en los reintentos
    envelope      BLOB NOT NULL,
    quiet         INTEGER NOT NULL,       -- No despertar al destinatario
    attempts      INTEGER NOT NULL DEFAULT 0,
    next_retry_at INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL
) STRICT;
CREATE INDEX outbox_due ON outbox(next_retry_at);
CREATE INDEX outbox_event ON outbox(event_id) WHERE event_id IS NOT NULL;
