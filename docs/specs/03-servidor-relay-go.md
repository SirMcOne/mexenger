# 03 · Servidor `relay-go` (v2)

## 1. Propósito

Entrega temporal de bytes opacos y orden de commits. No tiene cuentas, contactos ni historial. Dos binarios Go estáticos: `relay` y `push-gateway`.

**Estado:** implementado en `relay-go/` salvo ACME.

El relay ve metadatos (02 §9). No debe describirse como *zero-knowledge*.

## 2. Stack

- Versión de Go con soporte vigente, `net/http`, `github.com/coder/websocket`.
- Pebble para buzones, logs, KeyPackages e índices. Archivos en disco para blobs.
- Interfaz `Store` para permitir Valkey más adelante. El MVP solo implementa Pebble en un nodo.
- TLS propio con ACME o detrás de un proxy inverso. `X-Forwarded-For` solo se acepta desde proxies configurados.

## 3. Autorización

| Credencial | Permite | Forma |
|---|---|---|
| `send_token` | Depositar en un buzón | `Authorization: Bearer` |
| Sesión | Leer, confirmar y configurar buzones propios; subir blobs | `Authorization: Bearer` |
| `read_token` | Leer un log | `Authorization: Bearer` |
| Firma del epoch | Escribir la siguiente entrada del log | En el cuerpo |
| ID de blob | Descargarlo | 32 bytes aleatorios en la URL |

Los tokens de envío y lectura se guardan como SHA-256 y se comparan en tiempo constante.

### 3.1 Sesión

1. `POST /v1/challenge` → `{nonce, expires_at}`: 32 bytes, 30 segundos, un solo uso.
2. El cliente firma con la `BK` de cada buzón:

   ```text
   "mx/relay-auth/v1" || 0x00 || CBOR([relay_host, nonce, mailbox_id])
   ```

3. `POST /v1/session` con `{nonce, boxes: [{bk_pub, sig}]}`, máximo 256 buzones.
4. El relay comprueba que `mailbox_id` deriva de `bk_pub`, verifica las firmas y devuelve un token de 15 minutos limitado a esos buzones.

`relay_host` sale de la configuración, nunca de la cabecera `Host`. Impide que otro relay reutilice la firma.

## 4. API

Cuerpos de control en JSON, con binarios en base64url. Los sobres se transfieren como bytes. Lotes, escrituras del log, KeyPackages y frames de WebSocket usan CBOR determinista y rechazan campos desconocidos. Errores: `{"error": "codigo"}`.

### 4.1 Buzones

| Método y ruta | Credencial | Resultado |
|---|---|---|
| `PUT /v1/box/{id}` | Sesión | Crea o actualiza `{send_token_hash}` |
| `DELETE /v1/box/{id}` | Sesión | Elimina buzón y contenido |
| `PUT /v1/box/{id}/msg/{blob_id}` | `send_token` | `201`; `200` si es idéntico; `409` si el contenido difiere |
| `GET /v1/box/{id}/msg?after={seq}&limit={n}` | Sesión | Lote CBOR `[{seq, blob_id, data}]`, máximo 4 MiB |
| `POST /v1/box/{id}/ack` | Sesión | `{blob_ids: [...]}` → `204`, idempotente |
| `PUT` / `DELETE /v1/box/{id}/push` | Sesión | Configura o elimina el aviso |

- `blob_id`: 16 bytes aleatorios elegidos por el cliente.
- Solo se aceptan sobres de 1, 4, 16, 64 o 256 KiB.
- `seq` es creciente por buzón y lo asigna el relay. Si el buzón se elimina y se vuelve a crear, empieza de nuevo en 1.
- `X-Push: none` deposita sin avisar. Se usa para acuses y control. Revela al relay que no es un mensaje visible; se acepta para ahorrar batería.
- Buzón inexistente y token incorrecto devuelven el mismo `404`.
- Buzón lleno: `507`. Límite de frecuencia: `429` con `Retry-After`.
- `201` solo se responde tras una escritura sincronizada en disco.
- Repetir un depósito después del `ack` puede crear otra copia. El cliente la descarta por `event_id`.

### 4.2 WebSocket `GET /v1/listen`

Todos los frames son binarios, en CBOR.

1. Primer frame en menos de 10 segundos: `{type: "auth", session}`. El token no va en la URL porque acabaría en los registros.
2. El relay responde `{type: "ready"}`, envía lo pendiente y después lo nuevo: `{type: "msg", mailbox_id, seq, blob_id, data}`.
3. El cliente responde `{type: "ack", mailbox_id, blob_ids}` tras guardarlo. Lo recibido por WebSocket se confirma por WebSocket: un `ack` HTTP no libera la ventana.
4. Máximo 64 mensajes o 4 MiB sin confirmar; después, el relay espera.
5. El cliente renueva con otro `auth` antes de que caduque la sesión; la nueva lista de buzones sustituye a la anterior. Si caduca, el relay cierra con `4401`. Ping cada 30 segundos.

La suscripción se registra antes de leer lo pendiente, para no perder mensajes entre ambos pasos. Cada conexión lee del almacén a partir de su cursor `seq`, así que no envía duplicados. Lo no confirmado se vuelve a entregar al reconectar.

### 4.3 Log de commits

| Método y ruta | Credencial | Resultado |
|---|---|---|
| `POST /v1/log` | Sesión | Crea `{log_id, epoch, write_pk, read_token_hash}` |
| `PUT /v1/log/{log_id}/{epoch}` | Firma | `201`; `200` si es idéntica; `409` con el epoch vigente |
| `GET /v1/log/{log_id}?from={epoch}` | `read_token` | CBOR `{epoch, entries: [{epoch, data, next_write_pk, sig}]}`, máximo 4 MiB; repetir hasta alcanzar `epoch` |

`log_id` son 32 bytes aleatorios. Cuerpo del `PUT`: CBOR `{data, next_write_pk, sig}`, con

```text
sig = Ed25519(write_sk, "mx/log-append/v1" || 0x00 ||
              CBOR([relay_host, log_id, epoch, SHA-256(data), next_write_pk]))
```

Dentro de una única sección crítica por log:

1. Si `epoch` ya existe: `200` si coinciden `data`, `next_write_pk` y `sig`; si no, `409`.
2. Si `epoch` no es el vigente: `409`.
3. Verificar la firma con `write_pk`.
4. En un único batch sincronizado: guardar la entrada, incrementar el epoch y sustituir `write_pk`.

Las entradas caducan a los 30 días, pero **el epoch vigente y `write_pk` se conservan** mientras el log se use. Pedir una entrada caducada devuelve `410`, y el cliente solicita reincorporarse. Los clientes consultan el log al conectarse, cada 15 minutos en primer plano y al recibir un mensaje de epoch futuro. El autor de un commit también avisa a los miembros con un sobre `log-hint`.

### 4.4 Reserva de KeyPackages

| Método y ruta | Credencial | Resultado |
|---|---|---|
| `PUT /v1/box/{id}/kp` | Sesión | CBOR `[{data, last_resort}]`. Un `last_resort` nuevo sustituye al anterior |
| `GET /v1/box/{id}/kp` | Sesión | `{remaining}` |
| `POST /v1/box/{id}/kp/take` | `send_token` | Entrega y elimina uno, de forma atómica. Sin de un solo uso, devuelve el `last_resort`; si tampoco hay, `410` |

Máximo 100 elementos de 4 KiB. `take` está limitado a 10 por hora y token, para evitar agotar la reserva. Un buzón de reserva se comparte entre contactos, por lo que ese límite también es común. Ese buzón no recibe Welcomes: van a otro (02 §3.3).

### 4.5 Blobs

| Método y ruta | Credencial | Resultado |
|---|---|---|
| `PUT /v1/blob/{blob_id}?box={mailbox_id}` | Sesión que incluya ese buzón | Hasta 4 MiB más 64 bytes de cifrado. Incluye `X-Delete-Token-Hash`. `201`; `200` si es idéntico, y renueva el plazo; `409` si difiere; `507` sin espacio |
| `GET /v1/blob/{blob_id}` | ID | Bytes; admite `Range` |
| `DELETE /v1/blob/{blob_id}` | Token de borrado | `204`; `404` si no existe o el token no coincide |

Se escribe en un archivo temporal, se sincroniza y se renombra. Al arrancar se eliminan los archivos sin registro. La cuota se carga al buzón indicado y hay un tope para todo el relay. Los blobs caducan a los 15 días, uno más que los mensajes. `/v1/info` publica `max_blob`; `0` indica que no se admiten. Los blobs se sirven como `application/octet-stream`, con `nosniff`.

### 4.6 Salud

`GET /v1/info` devuelve versión, límites y nombre público. `/healthz` y `/metrics` escuchan solo en la interfaz interna.

## 5. Push

### 5.1 FCM mediante pasarela

Un relay autohospedado no puede tener las credenciales FCM de la app. Por eso:

1. El cliente envía su token FCM a la pasarela y recibe *handles* cifrados y aleatorios, uno por buzón.
2. Registra cada handle en su relay: `{type: "gateway", url, handle}`.
3. El relay llama a la pasarela con el handle. Esta lo descifra y envía `{"t": "ping"}`.

El relay no ve el token FCM ni puede vincular buzones comparando handles. La pasarela no ve buzones. Los handles caducan a los 60 días y el cliente los renueva a los 30.

La pasarela expone `POST /v1/handles` con `{token, count}` y `POST /v1/push` con `{handle}`. No guarda nada: el token va cifrado dentro del handle, con longitud fija. Limita por dispositivo, y responde `410` si el handle caducó o FCM ya no reconoce el token; el relay borra entonces ese destino. Cualquiera puede pedir handles, pero hace falta conocer el token FCM.

### 5.2 UnifiedPush

`{type: "unifiedpush", url}`. Es la alternativa sin Google.

### 5.3 Reglas

- Solo se avisa si no hay WebSocket activo. Los avisos se agrupan: máximo uno cada 10 segundos por buzón. Lo que llega durante la espera produce un aviso al terminar, para no perder el último.
- Si el WebSocket se corta sin confirmar un mensaje, se avisa entonces. Una conexión muerta, por ejemplo al perder cobertura, se detecta en un minuto como máximo.
- Un fallo temporal se reintenta a los 5 y 30 segundos. Los avisos en espera viven en memoria: tras un reinicio los cubre la sincronización periódica.
- Un destino no admitido devuelve `400 bad_push_target`. `/v1/info` publica `push_gateways` y `unified_push`.
- Un fallo de push nunca afecta al depósito.
- **SSRF:** toda URL externa debe ser HTTPS y resolver a una IP pública. Se conecta a la IP validada, no se siguen redirecciones y se limitan tiempo y respuesta.
- Las pasarelas admitidas se configuran en una lista del relay.

APNs queda fuera hasta que exista un cliente iOS: los avisos silenciosos no garantizan entrega y harán falta otras decisiones.

## 6. Abuso y límites

| Recurso | Valor inicial |
|---|---|
| Buzón | 2000 mensajes o 64 MiB |
| Depósitos por buzón | 120/min |
| Depósitos por IP | 600/min |
| Buzones creados por IP | 100/día |
| Blobs por buzón | 500 MiB activos |
| Blobs en total | 20 GiB (`-blob-gib`) |
| Peticiones de blobs por IP | 300/min |
| Subidas simultáneas | 8 por IP, 64 en total |
| Conexiones WebSocket por IP | 20 |

- IPv6 se limita por prefijo `/64`.
- Un relay privado puede exigir un código de acceso para crear buzones.
- Sin Proof-of-Work en v1: penaliza más al móvil que al atacante.
- El spam se detiene cambiando `send_token`. En grupos, todos los miembros lo conocen, así que hay que eliminar al responsable y rotar.
- Una sesión puede incluir buzones que aún no existen: la posesión de `BK` basta para crearlos.

## 7. Retención y borrado

- `ack` hace el mensaje inaccesible en la API al instante.
- Pebble borra físicamente **al compactar**, no al momento. Cada 12 horas se rotan los WAL y se compacta todo; máximo documentado, 24 horas con el relay en marcha. Pebble recicla archivos WAL sin truncarlos, y ahí sobrevivían mensajes borrados: el relay desactiva ese reciclaje y una prueba busca los bytes en disco.
- El volumen debe estar cifrado y **no** incluirse en copias de seguridad ni instantáneas. En SSD no se garantiza el borrado de bloques.
- La limpieza por TTL recorre un índice ordenado por caducidad. Las lecturas comprueban siempre la caducidad.

## 8. Registros y métricas

NO DEBEN registrarse rutas completas, IDs, tokens, IP ni cuerpos. Se registran la plantilla de la ruta, el estado y la duración. Los límites por IP viven solo en memoria. Las métricas son agregadas.

## 9. Claves en Pebble

```text
b/{mailbox_id}                      → configuración, contadores
m/{mailbox_id}/{seq:u64be}          → blob_id, expires_at, datos
i/{mailbox_id}/{blob_id}            → seq, hash
k/{mailbox_id}/{n:u64be}            → expires_at, KeyPackage opaco
r/{mailbox_id}                      → KeyPackage last_resort
l/{log_id}                          → epoch, write_pk, read_token_hash
e/{log_id}/{epoch:u64be}            → entrada
f/{blob_id}                         → tamaño, expires_at, hash de borrado
x/{expires_at:u64be}/{clave}        → índice de caducidad
```

Las barras son ilustrativas: los componentes tienen ancho fijo y no llevan separador. Los contadores y datos relacionados se actualizan en el mismo batch.

## 10. Pruebas de aceptación

- 100 escrituras concurrentes sobre el mismo epoch: exactamente una obtiene `201`.
- `kill -9` durante depósitos: todo `201` sobrevive al reinicio.
- Dos `take` simultáneos nunca entregan el mismo elemento de un solo uso.
- Nonce repetido, caducado o firmado para otro host: rechazado.
- Depósito durante la apertura de un WebSocket: llega.
- URL de push hacia `127.0.0.1`, red privada, metadatos de nube o DNS cambiante: rechazada.
- Ningún identificador aparece en los registros.
- `go test -race` y fuzzing de decodificadores.
