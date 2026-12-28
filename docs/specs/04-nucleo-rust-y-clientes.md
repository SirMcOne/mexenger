# 04 · Núcleo `core-rs` y clientes (v2)

## 1. Dependencias

Versiones comprobadas el 28-12-2026. Se fija `Cargo.lock` y se revisa con `cargo audit` y `cargo deny`.

| Crate | Versión | Uso |
|---|---|---|
| `openmls` | 0.10 | MLS |
| `openmls_sqlite_storage` | 0.4 | Estado MLS dentro de nuestra base |
| `rusqlite` | **0.41** | Con `bundled-sqlcipher-vendored-openssl` |
| `uniffi` | 0.33 | Kotlin |
| `opendal` | 0.60 | BYOS, fase 4 |
| `iroh` | 1.7 | P2P, fase 6 |
| `keyring` | 4.2 | Solo Desktop |

Además: `hpke`, `chacha20poly1305`, `argon2`, `ed25519-dalek`, `zeroize`, `tokio`, un cliente HTTP con `rustls` y un codificador CBOR determinista.

- `rusqlite` se mantiene en 0.41 porque es la que exige `openmls_sqlite_storage` 0.4, aunque exista 0.44. Las dos no pueden enlazar SQLite por separado.
- Se eliminan `cr-sqlite`, `automerge`, `yrs` y `load_extension`.
- Con `iroh` hay que configurar relays y descubrimiento propios o informar al usuario de que intervienen terceros.

**Comprobado con una prueba en Linux:** con OpenMLS 0.10 y SQLCipher, (a) el estado MLS y las tablas propias comparten transacción, incluido el *rollback*; (b) un commit pendiente sobrevive a recargar el grupo desde la base; (c) el exportador del commit pendiente coincide con el del epoch siguiente. Falta repetirlo en Android.

## 2. Reglas del motor

1. Existe **una sola instancia** de `CoreEngine` por base de datos y proceso. Un bloqueo de archivo impide una segunda.
2. Una única conexión escribe. Las operaciones MLS se serializan.
3. No se hace red con una transacción abierta.
4. El estado MLS se guarda usando la misma transacción que los eventos.
5. Las claves en memoria usan `zeroize`. Ni claves ni contenido aparecen en registros, errores o `Debug`.
6. La UI no recibe claves ni accede a SQL.

```rust
pub struct CoreEngine { /* … */ }

impl CoreEngine {
    pub fn open(db_path: String, db_key: Vec<u8>) -> Result<Arc<Self>, CoreError>;
    pub async fn sync_once(&self, deadline_ms: u64) -> Result<SyncSummary, CoreError>;
    pub async fn start_listening(&self) -> Result<(), CoreError>;
    pub fn send_text(&self, conv_id: String, text: String) -> Result<String, CoreError>;
    pub fn messages(&self, conv_id: String, before: Option<String>, limit: u32)
        -> Result<Vec<MessageView>, CoreError>;
    pub fn create_invite(&self) -> Result<String, CoreError>;
    pub fn accept_invite(&self, uri: String) -> Result<String, CoreError>;
    pub fn subscribe(&self, listener: Arc<dyn ChangeListener>);
}
```

## 3. Base de datos

### 3.1 Apertura

```sql
PRAGMA key = "x'<64 dígitos hexadecimales>'";
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;
PRAGMA secure_delete = ON;
PRAGMA busy_timeout = 5000;
```

- El formato `x'…'` usa los 256 bits como clave directa. Sin él, SQLCipher trata el texto como contraseña y deriva **otra** clave. Con clave directa, `kdf_iter` no se aplica.
- `synchronous = FULL` es necesario: confirmamos al relay después de guardar, y con `NORMAL` un corte de energía podría deshacer esa escritura.
- Tras `PRAGMA key` se ejecuta `SELECT count(*) FROM sqlite_master` para validar la clave. Un fallo nunca debe borrar ni recrear la base.

### 3.2 Esquema

Las tablas MLS las crea y migra `openmls_sqlite_storage`; se conserva su esquema sin tocarlo. Los instantes `*_at` son milisegundos Unix UTC.

```sql
CREATE TABLE local_device (
    singleton     INTEGER PRIMARY KEY CHECK (singleton = 1),
    user_id       BLOB NOT NULL,
    device_id     BLOB NOT NULL,
    dk_pub        BLOB NOT NULL,          -- La privada vive en el almacén de OpenMLS
    device_cert   BLOB NOT NULL,
    ik_priv       BLOB,                   -- Solo en administradores
    recovery_pub  BLOB NOT NULL,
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
    title          TEXT,
    mls_group_id   BLOB NOT NULL UNIQUE,
    log_relay_url  TEXT NOT NULL,
    log_id         BLOB NOT NULL,
    log_read_token BLOB NOT NULL,
    next_seq       INTEGER NOT NULL DEFAULT 1,   -- device_seq propio
    last_order_key TEXT NOT NULL DEFAULT '',
    state          TEXT NOT NULL DEFAULT 'active'
                   CHECK (state IN ('active','left','needs_rejoin'))
) STRICT;

-- Commit propio publicado pero aún sin confirmar
CREATE TABLE pending_commits (
    conv_id     BLOB PRIMARY KEY REFERENCES conversations(conv_id),
    epoch       INTEGER NOT NULL,
    log_body    BLOB NOT NULL,            -- Bytes exactos para reintentar
    welcomes    BLOB,                     -- Sobres que se envían al confirmar
    created_at  INTEGER NOT NULL
) STRICT;

CREATE TABLE own_mailboxes (
    mailbox_id  BLOB PRIMARY KEY,
    relay_url   TEXT NOT NULL,
    purpose     TEXT NOT NULL CHECK (purpose IN ('conversation','invite','kp_pool')),
    conv_id     BLOB REFERENCES conversations(conv_id),
    bk_priv     BLOB NOT NULL,
    ek_priv     BLOB NOT NULL,
    send_token  BLOB NOT NULL,
    cursor_seq  INTEGER NOT NULL DEFAULT 0,
    kp_key      BLOB,                     -- Solo en 'kp_pool'
    retire_at   INTEGER,
    CHECK ((purpose = 'kp_pool') = (kp_key IS NOT NULL))
) STRICT;

-- Reservas de KeyPackages de contactos y de dispositivos propios
CREATE TABLE peer_kp_pools (
    device_id   BLOB PRIMARY KEY,
    user_id     BLOB NOT NULL,
    relay_url   TEXT NOT NULL,
    mailbox_id  BLOB NOT NULL,
    send_token  BLOB NOT NULL,
    kp_key      BLOB NOT NULL
) STRICT;

-- Nonces de "rejoin" vistos; se purgan a los 14 días
CREATE TABLE seen_rejoins (
    nonce       BLOB PRIMARY KEY,
    issued_at   INTEGER NOT NULL
) STRICT;

CREATE TABLE peer_mailboxes (
    conv_id     BLOB NOT NULL REFERENCES conversations(conv_id),
    device_id   BLOB NOT NULL,
    user_id     BLOB NOT NULL,
    relay_url   TEXT NOT NULL,
    mailbox_id  BLOB NOT NULL,
    send_token  BLOB NOT NULL,
    ek_pub      BLOB NOT NULL,
    PRIMARY KEY (conv_id, device_id)
) STRICT, WITHOUT ROWID;

-- Sobres recibidos y aún sin procesar
CREATE TABLE inbound_raw (
    mailbox_id   BLOB NOT NULL REFERENCES own_mailboxes(mailbox_id),
    blob_id      BLOB NOT NULL,
    envelope     BLOB NOT NULL,
    received_at  INTEGER NOT NULL,
    attempts     INTEGER NOT NULL DEFAULT 0,
    wait_epoch   INTEGER,
    PRIMARY KEY (mailbox_id, blob_id)
) STRICT;

-- Fuente de verdad. Solo se inserta; un borrado vacía "body"
CREATE TABLE events (
    event_id       BLOB PRIMARY KEY,
    conv_id        BLOB NOT NULL REFERENCES conversations(conv_id),
    author_user    BLOB NOT NULL,
    author_device  BLOB NOT NULL,
    device_seq     INTEGER NOT NULL,
    order_key      TEXT NOT NULL,         -- hlc:device:event, en hexadecimal
    type           TEXT NOT NULL,
    target_id      BLOB,                  -- Mensaje editado, borrado, etc.
    body           BLOB,
    received_at    INTEGER NOT NULL,
    UNIQUE (conv_id, author_device, device_seq)
) STRICT;
CREATE INDEX events_target ON events(target_id) WHERE target_id IS NOT NULL;

-- Vista materializada para la UI; se puede reconstruir desde "events"
CREATE TABLE messages (
    event_id    BLOB PRIMARY KEY REFERENCES events(event_id),
    conv_id     BLOB NOT NULL REFERENCES conversations(conv_id),
    author_user BLOB NOT NULL,
    order_key   TEXT NOT NULL,
    text        TEXT,
    edited      INTEGER NOT NULL DEFAULT 0,
    deleted     INTEGER NOT NULL DEFAULT 0,
    status      TEXT NOT NULL CHECK (status IN
                ('pending','sent','delivered','read','expired','received'))
) STRICT;
CREATE INDEX messages_page ON messages(conv_id, order_key DESC);

CREATE TABLE receipts (
    event_id   BLOB NOT NULL REFERENCES events(event_id),
    device_id  BLOB NOT NULL,
    user_id    BLOB NOT NULL,
    state      INTEGER NOT NULL CHECK (state IN (1, 2)),  -- 1 entregado, 2 leído
    at         INTEGER NOT NULL,
    PRIMARY KEY (event_id, device_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE media (
    file_id     BLOB PRIMARY KEY,
    event_id    BLOB NOT NULL REFERENCES events(event_id),
    descriptor  BLOB NOT NULL,            -- Clave, trozos, hash, tamaño
    local_path  TEXT,                     -- Archivo cifrado en disco
    state       TEXT NOT NULL CHECK (state IN
                ('remote','downloading','local','uploading','missing'))
) STRICT;

CREATE TABLE outbox (
    outbox_id     INTEGER PRIMARY KEY,
    event_id      BLOB REFERENCES events(event_id),
    relay_url     TEXT NOT NULL,
    mailbox_id    BLOB NOT NULL,
    send_token    BLOB NOT NULL,
    blob_id       BLOB NOT NULL UNIQUE,   -- Se conserva en los reintentos
    envelope      BLOB NOT NULL,
    attempts      INTEGER NOT NULL DEFAULT 0,
    next_retry_at INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL
) STRICT;
CREATE INDEX outbox_due ON outbox(next_retry_at);

CREATE TABLE archive_keys (
    ak_id      INTEGER PRIMARY KEY,
    key        BLOB NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE archive_cursors (
    device_tag BLOB PRIMARY KEY,
    last_seq   INTEGER NOT NULL,
    last_hash  BLOB NOT NULL
) STRICT;

CREATE TABLE archived_events (
    event_id BLOB PRIMARY KEY REFERENCES events(event_id)
) STRICT, WITHOUT ROWID;
```

- `UNIQUE (conv_id, author_device, device_seq)`: si llega otro `event_id` con la misma secuencia, el emisor falla o es malicioso. Se descarta, se registra el incidente y no se bloquea la cola.
- La búsqueda de texto usará FTS5 en la misma base cifrada. Al borrar un mensaje se elimina también del índice.
- Los adjuntos locales se guardan cifrados con su propia clave, fuera de SQLite.

### 3.3 Reintentos

- Espera exponencial con variación aleatoria: de 2 segundos a 15 minutos.
- `201` o `200`: borrar de `outbox`. `429`: respetar `Retry-After`. `404`: buscar una dirección actualizada; si no hay, marcar el fallo.
- `409` en un depósito indica un error propio: generar otro `blob_id` y registrarlo.
- Un sobre indescifrable se aparta tras 10 intentos y se elimina a los 30 días. No bloquea a los demás. Esperar un epoch no cuenta como intento.

## 4. Android

### 4.1 Compilación

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
```

```bash
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 \
  -o ../android-app/app/src/main/jniLibs build --release
```

```bash
cargo build && cargo run --bin uniffi-bindgen generate \
  --library target/debug/libcore_rs.so \
  --language kotlin \
  --out-dir ../android-app/app/src/main/kotlin/com/app/core
```

- Los bindings se generan desde la biblioteca de depuración del host: en la de producción, los metadatos pueden perderse al eliminar símbolos.
- Los `.so` de 64 bits deben admitir páginas de memoria de 16 KiB, requisito de Google Play. Se usa NDK r28 o posterior y se comprueba en CI.
- `minSdk` 28. `com.app` es un identificador provisional y no puede publicarse.

### 4.2 Clave de la base

1. Generar 32 bytes con `SecureRandom`.
2. Crear una clave AES-256-GCM en Android Keystore. Intentar StrongBox y, ante `StrongBoxUnavailableException`, usar el TEE.
3. Guardar solo el texto cifrado y el IV en `noBackupFilesDir`.
4. Al arrancar, descifrar, pasar los bytes a `core-rs` y sobrescribir el array.

- No exigir autenticación biométrica para esta clave: impediría sincronizar en segundo plano. El bloqueo de la app es una protección de UI independiente.
- Desactivar `allowBackup` y excluir todo en `dataExtractionRules`, incluida la transferencia entre dispositivos.
- Si se pierde la clave del Keystore, la base no es recuperable: se ofrece vincular o recuperar con la frase, sin borrar automáticamente.

### 4.3 Segundo plano

- `CoreEngine` pertenece a `Application`. UI, `FcmService` y `SyncWorker` comparten instancia y proceso.
- `FcmService` encola trabajo único acelerado, con `RUN_AS_NON_EXPEDITED_WORK_REQUEST` si no queda cuota.
- `SyncWorker` llama a `sync_once` con plazo y publica notificaciones locales.
- FCM puede rebajar la prioridad si los avisos de alta prioridad no producen notificaciones visibles. Por eso los avisos de control, como los acuses, no deben despertar el teléfono: el cliente los agrupa con `X-Push: none` en el depósito.
- Hay sincronización periódica de respaldo cada 15 minutos como mínimo; Doze puede retrasarla. BYOS usa otra tarea, con red sin límite de datos por defecto.
- UnifiedPush se elige en ajustes o cuando no hay servicios de Google.
- Las notificaciones ocultan el contenido en pantalla bloqueada por defecto.

### 4.4 UI

Compose observa flujos alimentados por `ChangeListener`; nunca consulta la red. `FLAG_SECURE` es opcional en las conversaciones y obligatorio al mostrar la frase.

## 5. Desktop: Windows y Linux

- Tauri v2 enlaza `core-rs` directamente. El `CoreEngine` vive en el estado de Tauri.
- `tauri-plugin-single-instance` evita abrir dos veces la base.
- **WebView:** CSP estricta, sin contenido remoto, permisos mínimos y texto de mensajes insertado siempre como texto. Los comandos no exponen claves ni rutas arbitrarias. Los enlaces se abren en el navegador tras validar el esquema.
- **Clave:** Windows Credential Manager o Secret Service mediante `keyring`.
- Si Linux no dispone de Secret Service, se pide una contraseña maestra: Argon2id con 64 MiB, 3 iteraciones y paralelismo 1, ajustable al equipo. Nunca se guarda la clave en claro.
- En la bandeja mantiene el WebSocket, con reconexión exponencial y sincronización al salir de suspensión.
- Paquetes firmados `.msi`, `.exe`, `.AppImage` y `.deb`. Las actualizaciones verifican firma.

El almacén de credenciales de escritorio protege ante el robo del disco, no ante malware del mismo usuario.

## 6. BYOS

- Orden: disco local, S3/R2, WebDAV; después Google Drive.
- Las credenciales se guardan en la base cifrada. Se recomiendan claves limitadas a un prefijo.
- Drive debe usar el permiso limitado a archivos de la app para evitar acceso completo a la cuenta.
- La subida usa escritura condicional donde exista. En los demás casos se verifica antes que la secuencia no exista; cada carpeta tiene un solo escritor.
- Los eventos de un segmento se marcan en `archived_events` solo tras confirmar la subida.

## 7. Publicación

Para tiendas de aplicaciones hacen falta bloqueo y denuncia de usuarios, política de privacidad, y declaración de cifrado y datos. Una denuncia solo puede incluir mensajes que el usuario decida adjuntar. Los requisitos legales deben revisarse por país.
