-- Adjuntos (02 §7). El contenido está cifrado en archivos junto a la base.
-- La fila sobrevive al borrado del mensaje hasta retirar todas las copias.
CREATE TABLE media (
    event_id     BLOB PRIMARY KEY,
    conv_id      BLOB NOT NULL REFERENCES conversations(conv_id),
    state        TEXT NOT NULL CHECK (state IN
                 ('new','remote','ready','dropped')),  -- new: aún sin evento
    order_key    TEXT NOT NULL,             -- Solo se usa en "new"
    at           INTEGER NOT NULL,
    file_id      BLOB NOT NULL,
    key          BLOB NOT NULL,
    size         INTEGER NOT NULL,
    sha256       BLOB NOT NULL,
    name         TEXT NOT NULL,
    mime         TEXT NOT NULL,
    thumbnail    BLOB,
    relay_url    TEXT NOT NULL,
    chunks       BLOB NOT NULL,             -- Identificadores de 32 bytes seguidos
    delete_token BLOB,                      -- Solo si lo subió este dispositivo
    job          TEXT CHECK (job IN ('up','down','drop')),
    done         INTEGER NOT NULL DEFAULT 0, -- Trozos ya transferidos
    attempts     INTEGER NOT NULL DEFAULT 0, -- Fallos seguidos
    next_at      INTEGER NOT NULL DEFAULT 0,
    missing      INTEGER NOT NULL DEFAULT 0, -- Ya no estaba donde se buscó
    requested_at INTEGER,                   -- Última petición al autor
    served_at    INTEGER,                   -- Última vez que se volvió a subir
    archived     INTEGER NOT NULL DEFAULT 0 -- Trozos en el archivo del usuario
) STRICT, WITHOUT ROWID;
CREATE INDEX media_jobs ON media(next_at) WHERE job IS NOT NULL;
CREATE INDEX media_new ON media(conv_id, order_key) WHERE state = 'new';

-- Para encontrar los que llegaron antes de que la app supiera mostrarlos.
CREATE INDEX events_media ON events(event_id) WHERE type = 'message.media';

DROP INDEX events_to_archive;
CREATE INDEX events_to_archive ON events(received_at)
    WHERE archive_seq IS NULL AND type IN ('message.text','message.media','message.edit','message.delete');
