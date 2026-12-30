# 04 · Núcleo `core-rs` y clientes (v2)

## 1. Dependencias

Versiones comprobadas el 28-12-2026. Se fija `Cargo.lock` y se revisa con `cargo audit` y `cargo deny`.

| Crate | Versión | Uso |
|---|---|---|
| `openmls` | 0.10 | MLS |
| `openmls_sqlite_storage` | 0.4 | Estado MLS dentro de nuestra base |
| `rusqlite` | **0.41** | Con `bundled-sqlcipher-vendored-openssl` |
| `uniffi` | 0.33 | Kotlin |
| `opendal` | 0.60 | BYOS, sobre el transporte HTTP propio |
| `iroh` | 1.7 | P2P, fase 6 |
| `keyring` | 4.2 | Solo Desktop |

Además: `chacha20poly1305`, `argon2`, `ed25519-dalek`, `zeroize`, `tokio`, un cliente HTTP con `rustls` y un codificador CBOR determinista.

- `rusqlite` se mantiene en 0.41 porque es la que exige `openmls_sqlite_storage` 0.4, aunque exista 0.44. Las dos no pueden enlazar SQLite por separado.
- HPKE usa la implementación que ya incluye `openmls_rust_crypto`.
- Se eliminan `cr-sqlite`, `automerge`, `yrs` y `load_extension`.
- Con `iroh` hay que configurar relays y descubrimiento propios o informar al usuario de que intervienen terceros.

**Comprobado con una prueba en Linux:** con OpenMLS 0.10 y SQLCipher, (a) el estado MLS y las tablas propias comparten transacción, incluido el *rollback*; (b) un commit pendiente sobrevive a recargar el grupo desde la base; (c) el exportador del commit pendiente coincide con el del epoch siguiente. Falta repetirlo en Android.

## 2. Reglas del motor

1. Existe **una sola instancia** de `Engine` por base de datos y proceso. Un bloqueo de archivo impide una segunda.
2. Una única conexión escribe. Las operaciones MLS se serializan.
3. No se hace red con una transacción abierta.
4. El estado MLS se guarda usando la misma transacción que los eventos.
5. Las claves en memoria usan `zeroize`. Ni claves ni contenido aparecen en registros, errores o `Debug`.
6. La UI no recibe claves ni accede a SQL.

La fachada es `Engine` ([`core-rs/src/engine.rs`](../../core-rs/src/engine.rs)). Leer y escribir es síncrono y local. Solo usan la red `sync_once` (una pasada, para `SyncWorker`), `run` (WebSocket, primer plano y Desktop), `create_invite` y el archivo (`set_archive`, `archive_now`, `archive_if_due`). `run` incluye el archivo, que no bloquea los mensajes. Todos se pueden cancelar en cualquier punto.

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

El esquema vigente es [`core-rs/src/db/`](../../core-rs/src/db) (`schema.sql` y migraciones numeradas). Las tablas MLS las crea y migra `openmls_sqlite_storage`, sin tocarlas. Los instantes `*_at` son milisegundos Unix UTC.

| Tabla | Función |
|---|---|
| `local_device`, `contacts`, `conversations` | Identidad propia, contactos y conversaciones |
| `groups`, `pending_commits` | Grupos MLS de cada conversación, su log y el commit propio sin confirmar |
| `own_mailboxes`, `peer_mailboxes` | Buzones propios y direcciones ajenas, por grupo |
| `members`, `people` | Últimos miembros conocidos de cada grupo y los que no son contactos |
| `group_ops`, `taken_kps` | Cambios de grupo por hacer y KeyPackages ya obtenidos para ellos |
| `pool_kps`, `pool_told`, `peer_pools` | Reserva propia, quién la conoce y reservas ajenas |
| `inbound_raw`, `seen_blobs`, `outbox` | Entrada y salida resistentes a cierres |
| `events` | Fuente de verdad, append-only. Un borrado vacía `body` |
| `messages` | Vista para la UI, reconstruible desde `events` |
| `receipts`, `recipients`, `pending_receipts`, `gaps` | Acuses, destinatarios de cada mensaje de grupo y detección de pérdidas |
| `archive*` | Archivo BYOS: lugar, claves, segmentos propios y ajenos leídos |
| `media` | Adjuntos: clave, trozos y transferencia en curso |
| `routes`, `seen_rejoins` | Vuelta a las conversaciones tras recuperar |

- Una conversación puede tener varios grupos (creación simultánea, reinicio, cambio de suite). Se envía por el activo de menor identificador y se recibe de todos.
- Si llega otro `event_id` con una secuencia ya usada, se descarta sin bloquear la cola.
- La búsqueda de texto usará FTS5 en la misma base cifrada. Al borrar un mensaje se elimina también del índice.
- Los adjuntos se guardan cifrados con su propia clave en la carpeta `<base>.media`. Si se mueve la base, debe moverse también la carpeta.
- Un evento recibido por una versión que no lo conocía se muestra al actualizar.

### 3.3 Reintentos

- Espera exponencial con variación aleatoria: de 2 segundos a 15 minutos.
- `201` o `200`: borrar de `outbox`. `429`: respetar `Retry-After`. `404`: buscar una dirección actualizada; si no hay, marcar el fallo.
- `409` en un depósito indica un error propio: generar otro `blob_id` y registrarlo.
- Un sobre inválido se descarta de inmediato y se cuenta en `SyncSummary.rejected`: reintentarlo daría el mismo resultado, y si era legítimo lo recupera la detección de huecos. Un fallo del almacenamiento local nunca descarta el sobre.
- Un mensaje de un epoch futuro espera en `inbound_raw` hasta 30 días. Uno que llega antes que su Welcome, también.

## 4. Android

### 4.1 Compilación

`core-ffi` expone el núcleo con UniFFI. Gradle lo compila con `cargo-ndk`, genera el código Kotlin y lo incluye en la app; no hay pasos manuales ni código generado en el repositorio. Ver [`android-app/README.md`](../../android-app/README.md).

- El código Kotlin se genera desde la biblioteca de depuración del host: en la de producción, los metadatos pueden perderse al eliminar símbolos.
- Los `.so` de 64 bits admiten páginas de memoria de 16 KiB, requisito de Google Play. Se usa NDK r28.
- TLS usa las raíces de Mozilla incluidas en el binario, igual en todas las plataformas. Una CA privada instalada en el teléfono no se acepta. El intercambio de claves prefiere el híbrido poscuántico X25519MLKEM768.
- `minSdk` 28. `com.app` es un identificador provisional y no puede publicarse.

### 4.2 Clave de la base

1. Generar 32 bytes con `SecureRandom`.
2. Crear una clave AES-256-GCM en Android Keystore, con un alias nuevo cada vez. Intentar StrongBox y, ante `StrongBoxUnavailableException`, usar el TEE.
3. Guardar solo el alias, el texto cifrado y el IV en `noBackupFilesDir`.
4. Al arrancar, descifrar, pasar los bytes a `core-rs` y sobrescribir el array.

- No exigir autenticación biométrica para esta clave: impediría sincronizar en segundo plano. El bloqueo de la app es una protección de UI independiente.
- Desactivar `allowBackup` y excluir todo en `dataExtractionRules`, incluida la transferencia entre dispositivos.
- Si se pierde la clave del Keystore, la base no es recuperable: se ofrece vincular o recuperar con la frase. La base y su clave se apartan con otro nombre, sin borrarlas.

### 4.3 Segundo plano

- La frase se genera, se muestra y se comprueba antes de crear la identidad: si la app se cierra a medias, no queda una identidad sin copia.
- `Engine` pertenece a `Application`. UI, `FcmService` y `SyncWorker` comparten instancia y proceso.
- `FcmService` encola trabajo único acelerado, con `RUN_AS_NON_EXPEDITED_WORK_REQUEST` si no queda cuota.
- `SyncWorker` llama a `sync_once` con plazo, publica notificaciones locales y después llama a `transfer_files` y `archive_if_due`, también con plazo.
- FCM puede rebajar la prioridad si los avisos de alta prioridad no producen notificaciones visibles. Por eso los avisos de control, como los acuses, no deben despertar el teléfono: el cliente los agrupa con `X-Push: none` en el depósito.
- Hay sincronización periódica de respaldo cada 15 minutos como mínimo; Doze puede retrasarla.
- UnifiedPush se elige en ajustes. El aviso se envía sin cifrar, porque no lleva datos: los distribuidores que exigen Web Push (RFC 8291) pueden rechazarlo.
- Firebase se inicia a mano y solo si la compilación incluye su configuración. Sin ella no se contacta con Google.
- El núcleo registra el destino en cada buzón, lo renueva a los 30 días y avisa a la UI si el relay no lo admite.
- Las notificaciones ocultan el contenido en pantalla bloqueada por defecto.

### 4.4 UI

Compose observa flujos alimentados por `Core.changes()`; nunca consulta la red. `FLAG_SECURE` es opcional en las conversaciones y obligatorio al mostrar la frase.

Los adjuntos se descifran al leerlos. Otra app los abre mediante un `ContentProvider` propio, con permiso temporal y sin dejar una copia en claro. "Guardar en…" sí la crea, y la app lo avisa.

## 5. Desktop: Windows y Linux

Está en [`desktop-tauri`](../../desktop-tauri/README.md). Tauri v2 enlaza `core-rs` directamente y el `Engine` vive en el proceso principal; la ventana es HTML y JavaScript sin dependencias.

- **Una sola copia:** `tauri-plugin-single-instance`. Abrir la app otra vez muestra la ventana y le entrega el enlace de invitación, que nunca se acepta solo.
- **WebView:** CSP sin código en línea, sin red y sin contenido remoto. No puede navegar fuera de la app. Solo tiene permiso para escuchar avisos de cambios y llamar a las órdenes propias. El texto ajeno se inserta siempre como texto.
- **Imágenes:** la ventana nunca recibe los bytes que envió otra persona. El proceso principal comprueba las medidas, decodifica con bibliotecas en Rust y entrega una imagen nueva. Solo se admiten JPEG, PNG, WebP y GIF.
- **Archivos:** la ventana no da ni recibe rutas. Los diálogos los abre el proceso principal y devuelve un identificador de un solo uso. No se abren archivos recibidos: se guardan, y en Windows quedan marcados como llegados de fuera.
- **Fotos:** se puede enviar una copia rehecha, sin metadatos, o el original.
- **Enlaces:** solo `http` y `https`, sin credenciales en la dirección, y tras mostrar la dirección completa.
- **Clave:** Windows Credential Manager o Secret Service mediante `keyring`. `mx.key` solo guarda el nombre de la entrada; cada base usa la suya.
- Si el almacén no funciona, se pide una contraseña de 8 caracteres o más: Argon2id con 64 MiB, 3 iteraciones y paralelismo 1. Los parámetros se guardan junto a la clave cifrada. Nunca se guarda la clave en claro.
- **Segundo plano:** al cerrar la ventana sigue conectado, salvo que se desactive en Ajustes. Si el reloj salta más de 25 segundos, supone que el equipo estuvo suspendido y reconecta.
- **Avisos:** por defecto solo dicen «Mensaje nuevo», porque muchos escritorios los muestran con la pantalla bloqueada.
- **Paquetes:** `.deb` y `.AppImage`; `.msi` y `.exe` desde Windows. Falta firmarlos y las actualizaciones automáticas, que deberán verificar la firma.

El almacén de credenciales de escritorio protege ante el robo del disco, no ante malware del mismo usuario.

## 6. BYOS

- Hay carpeta local (en escritorio y `mx`), S3 y compatibles, y WebDAV; Google Drive queda para la fase 6.
- Solo se admite `https` con un certificado reconocido. Un NAS con `http` o certificado propio necesita un proxy inverso.
- Las credenciales se guardan en la base cifrada. Se recomiendan claves limitadas a un prefijo.
- Drive debe usar el permiso limitado a archivos de la app para evitar acceso completo a la cuenta.
- Solo se usan las operaciones que todos admiten: leer, escribir, borrar y listar una carpeta. Cada carpeta tiene un solo escritor.
- `events.archive_seq` indica qué segmento contiene cada evento. Rehacer un segmento es volver a dejar pendiente su contenido.
- Los fallos del almacenamiento se guardan en `archive_status`, se reintentan con espera de 1 minuto a 1 hora y no afectan a los mensajes.

## 7. Publicación

Para tiendas de aplicaciones hacen falta bloqueo y denuncia de usuarios, política de privacidad, y declaración de cifrado y datos. Una denuncia solo puede incluir mensajes que el usuario decida adjuntar. Los requisitos legales deben revisarse por país.
