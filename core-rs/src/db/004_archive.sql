-- Archivo cifrado en el almacenamiento del usuario (02 §8).

CREATE TABLE archive (
    singleton      INTEGER PRIMARY KEY CHECK (singleton = 1),
    storage        BLOB,                      -- Nulo: desactivado
    target         BLOB,                      -- Lugar al que se refiere lo demás
    stamp          TEXT NOT NULL DEFAULT '',  -- Orden del último cambio entre dispositivos
    next_seq       INTEGER NOT NULL DEFAULT 1,
    last_upload_at INTEGER,
    check_at       INTEGER NOT NULL DEFAULT 0,
    import_at      INTEGER NOT NULL DEFAULT 0, -- 0: aún no se leyó
    retry_at       INTEGER NOT NULL DEFAULT 0,
    failures       INTEGER NOT NULL DEFAULT 0,
    error          TEXT
) STRICT;
INSERT INTO archive (singleton) VALUES (1);

CREATE TABLE archive_keys (
    ak_id    BLOB PRIMARY KEY,
    ak       BLOB NOT NULL,
    stamp    TEXT NOT NULL,                   -- Se cifra con la mayor
    uploaded INTEGER NOT NULL DEFAULT 0
) STRICT;

-- Segmentos propios. "data" se conserva hasta confirmar la subida
CREATE TABLE archive_segments (
    seq      INTEGER PRIMARY KEY,
    data     BLOB,
    size     INTEGER NOT NULL,
    dropped  INTEGER NOT NULL DEFAULT 0       -- Sustituido: borrar al acabar de subir
) STRICT;

-- Segmentos ajenos ya leídos
CREATE TABLE archive_seen (
    tag  TEXT NOT NULL,
    seq  INTEGER NOT NULL,
    PRIMARY KEY (tag, seq)
) STRICT, WITHOUT ROWID;

-- Carpetas de dispositivos que ya no existen: se copian a la propia y se borran
CREATE TABLE archive_sources (
    tag      TEXT PRIMARY KEY,
    missing  INTEGER NOT NULL DEFAULT 0       -- Segmentos ausentes o ilegibles
) STRICT, WITHOUT ROWID;

-- Segmento propio que contiene cada elemento. Nulo: pendiente. 0: ya está en
-- la carpeta de otro dispositivo propio
ALTER TABLE events ADD COLUMN archive_seq INTEGER;
ALTER TABLE events ADD COLUMN archive_body INTEGER NOT NULL DEFAULT 0;
CREATE INDEX events_to_archive ON events(received_at)
    WHERE archive_seq IS NULL AND type IN ('message.text','message.edit','message.delete');
CREATE INDEX events_archived_deleted ON events(archive_seq) WHERE archive_body = 1 AND body IS NULL;
ALTER TABLE messages ADD COLUMN mark_state INTEGER NOT NULL DEFAULT 0;
ALTER TABLE messages ADD COLUMN mark_seq INTEGER;
ALTER TABLE contacts ADD COLUMN archive_hash BLOB;
ALTER TABLE contacts ADD COLUMN archive_seq INTEGER;

-- Buzones de los contactos según el archivo, para volver tras recuperarse
CREATE TABLE routes (
    user_id  BLOB PRIMARY KEY REFERENCES contacts(user_id),
    at       INTEGER NOT NULL,
    peers    BLOB NOT NULL,
    wanted   INTEGER NOT NULL DEFAULT 0,      -- Hay que pedir volver
    sent_at  INTEGER,
    tries    INTEGER NOT NULL DEFAULT 0
) STRICT, WITHOUT ROWID;
-- Avisos de recuperación ya atendidos
CREATE TABLE seen_rejoins (
    invite_id  BLOB PRIMARY KEY,
    at         INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
