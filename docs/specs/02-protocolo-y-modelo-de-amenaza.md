# 02 · Protocolo y modelo de amenaza (v2)

Los términos DEBE y NO DEBE son normativos.

**Estado:** `core-rs` implementa el chat 1-a-1 con hasta 5 dispositivos por usuario, los grupos, los adjuntos (§7) y el archivo BYOS (§8). Pendiente: la imagen de grupo y mostrar un aviso ante un evento desconocido (§1): hoy solo se guarda.

## 1. Convenciones

- Estructuras propias en **CBOR determinista** (RFC 8949 §4.2). Los objetos MLS conservan su codificación TLS.
- Toda firma cubre `etiqueta || 0x00 || CBOR(datos)`. Cada uso tiene su etiqueta, para que una firma no sirva en otro contexto.
- `H` es SHA-256; `KDF` es HKDF-SHA-256.
- Los campos o versiones desconocidos en estructuras firmadas se rechazan. Un tipo de evento desconocido se guarda y se muestra como "actualiza la app".

| Uso | Algoritmo |
|---|---|
| E2EE | MLS, RFC 9420, `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` |
| Sobre externo | HPKE, RFC 9180: X25519, HKDF-SHA256, ChaCha20-Poly1305 |
| Log, archivo y adjuntos | XChaCha20-Poly1305 |
| Firmas propias | Ed25519 |
| Contraseña elegida por el usuario | Argon2id |

Esta suite no protege contra un adversario cuántico futuro. Por eso `conv_id` es independiente del grupo MLS: permite migrar la conversación a otra suite.

## 2. Identidad

### 2.1 Claves

| Clave | Origen | Dónde vive |
|---|---|---|
| Semilla `S` | 256 bits aleatorios, mostrados como 24 palabras BIP-39 | Papel; no se guarda |
| Identidad `IK` | `KDF(S, "mx/identity/v1")` → Ed25519 | Solo dispositivos administradores |
| Recuperación `RK` | `KDF(S, "mx/recovery/v1")` → X25519 | La pública, en todos; la privada, solo desde la frase |
| Dispositivo `DK` | Aleatoria, Ed25519 | Su dispositivo. Es la clave de firma de su hoja MLS |
| Buzón `BK` / `EK` | Aleatorias, Ed25519 / X25519, por buzón | Su dispositivo |

`user_id = H("mx/user/v1" || 0x00 || IK_pub)`. Ninguna clave se reutiliza para otro propósito.

El primer dispositivo es administrador. Los demás no reciben `IK` salvo decisión explícita. Si se compromete `IK`, no hay revocación posible: el usuario crea otra identidad y sus contactos deben verificarla.

### 2.2 Dispositivos

- `DeviceCert = {v, user_id, ik_pub, device_id, dk_pub, created_at}` firmado por `IK`. Es el contenido de la credencial básica de MLS.
- `DeviceList = {v, user_id, version, devices[], prev_hash}` firmada por `IK`. `version = max(anterior + 1, segundos Unix)`: solo puede crecer, y tras recuperar la identidad solo con la frase no repite un número ya usado.

Los clientes DEBEN rechazar una hoja MLS cuyo certificado no sea válido, cuya clave no coincida o que no figure en la última lista conocida. Si llegan dos listas distintas con la misma versión, DEBEN bloquear los cambios de dispositivos de ese contacto y avisar. Añadir un dispositivo se muestra en la conversación.

### 2.3 Alta y revocación

**Alta.** Los mensajes 2 y 3 van en sobres de tipo `link` (§5).

1. El dispositivo nuevo muestra `mexenger://d#<base64url>`: `{v, device_id, dk_pub, name, address, expires_at}` firmado por su `DK`. Caduca en una hora.
2. El administrador muestra el nombre, pide confirmación y responde a `address` con `{v, cert, list, name, recovery_pub, admin, reply, spares}`. `spares` es el número de KeyPackages que necesita.
3. El nuevo comprueba que el certificado es para su clave y que la lista lo incluye, y envía a `reply` sus KeyPackages, firmados por su `DK`.
4. El administrador lo añade a los grupos (reconciliación).

El código da acceso a la cuenta a quien lo haya generado. Por eso los clientes DEBEN advertirlo antes de confirmar y NO DEBEN abrirlo desde un enlace. Quien vea el código antes que el administrador puede vincular el dispositivo nuevo a *otra* cuenta; no obtiene acceso a ninguna.

**Reconciliación.** Cada dispositivo compara la lista propia con sus grupos y publica un commit que añade a los que faltan y quita a los que sobran. Si varios lo intentan, el log elige uno y los demás vuelven a comparar.

Para añadir a un hermano desconectado, cada dispositivo reserva a cada uno de los demás 10 KeyPackages mediante `self.kp`, y repone cuando quedan menos de 5. Se gastan durante 30 días y valen 60. Los Welcomes llegan a una *entrada* común del dispositivo. Al entrar en un grupo, crea un buzón propio y lo anuncia con `address.update` cuando ya existe en el relay.

**Revocación.**

1. Un administrador firma una `DeviceList` sin el dispositivo. Desde ese momento ya no le envía nada.
2. Se elimina de `self_sync` y de todas las conversaciones por reconciliación.
3. El revocado, al leerlo, borra sus buzones y KeyPackages, y conserva los mensajes en modo de lectura.
4. Se crea otra clave de archivo (§8). El revocado borra las suyas y las credenciales, pero pudo copiarlas: la app pide cambiar la contraseña del almacenamiento.

Lo ya descifrado en el dispositivo perdido no se puede recuperar ni borrar a distancia de forma garantizada. Hasta que un contacto aplica el commit, sus mensajes aún llegan al revocado: normalmente segundos, o hasta que ese contacto se conecte. El revocado conserva direcciones de buzones a las que puede enviar basura, que se descarta.

Recuperar la identidad desde la frase emite una lista con un solo dispositivo: los anteriores quedan fuera a medida que los contactos aceptan una invitación nueva.

### 2.4 Código de seguridad

`KDF("mx/safety/v1", min(IK_a, IK_b) || max(IK_a, IK_b), 60 bytes)`, dividido en 12 grupos de 5 bytes; cada grupo, módulo 100000, da 5 dígitos. También se muestra como QR. El resultado es igual en ambos lados.

## 3. Direcciones, invitaciones y KeyPackages

### 3.1 Dirección de buzón

`MailboxAddress = {relay_url, mailbox_id, send_token, ek_pub}`

- `mailbox_id = H("mx/box/v1" || 0x00 || BK_pub)`.
- `send_token`: 32 bytes aleatorios, autoriza solo depósitos. El relay guarda su hash.
- Cada dispositivo usa un buzón distinto por conversación. Se rota creando otro, anunciándolo con `address.update` y atendiendo el anterior 14 días más.

`relay_url` DEBE ser `https`. El usuario puede permitir `http` solo para direcciones `.onion`, si el cliente admite Tor.

### 3.2 Invitación

`Invite = {v, invite_id, name, ik_pub, device_list, bundle, expires_at}` firmada por `DK`, donde `bundle = {key_package, mailbox_address}`.

- URI `mexenger://i#<base64url>`. El fragmento evita enviarlo a servidores si se usa una URL web.
- Es de un solo uso: el KeyPackage solo admite un Welcome. Su buzón pasa a ser el de la conversación; al aceptar la solicitud se anuncia otro con `address.update` y el primero se retira a los 14 días. Si caduca sin usarse, se borran buzón y clave privada.
- Ocupa unos 1.500 caracteres: un QR denso. Si resulta poco legible, se sube la invitación cifrada como blob y el QR lleva ID, clave e `ik_pub`.
- Quien intercepte un enlace puede usarlo antes o sustituirlo. Escanear en persona autentica al invitador; la autenticación mutua requiere el código de seguridad.

### 3.3 Reserva de KeyPackages

Para que un contacto te añada a un grupo estando offline, cada dispositivo publica una reserva de `bundle` cifrados con una `kp_key` aleatoria. Usa dos buzones:

- El **almacén** guarda los elementos. Su dirección y `kp_key` se comunican con `kp.pool` a los contactos aceptados y a los miembros de los grupos aceptados, que así pueden reiniciarlos. Nunca a un usuario bloqueado.
- La **puerta** recibe los Welcomes. Su dirección va en cada `bundle` y la ve todo el grupo, pero no permite gastar la reserva. Al entrar en un grupo se crea un buzón propio, que se anuncia con `address.update`.

Cada elemento es `nonce (24 B) || XChaCha20-Poly1305(kp_key, aad=CBOR(["mx/kp/v1", mailbox_id]), bundle)`. Quien lo obtiene comprueba que es del usuario y del dispositivo que buscaba, y que este sigue en su `DeviceList`.

- El relay entrega cada elemento una vez y no puede leer la identidad contenida.
- Reponer cuando queden menos de 10; objetivo, 30. Validez máxima, 60 días.
- Un elemento `last_resort` evita quedar inalcanzable. Se sustituye si la reserva se agotó y cada 30 días, y no aporta la misma protección que uno de un solo uso.
- Al bloquear un contacto se crea una reserva nueva con otra `kp_key` y se comunica al resto. La anterior se retira a los 14 días.

## 4. Conversaciones MLS

### 4.1 Tipos e identificadores

| Tipo | Miembros | `conv_id` |
|---|---|---|
| `direct` | Dispositivos de dos usuarios | `H("mx/direct/v1" ‖ 0x00 ‖ min(user_id) ‖ max(user_id))` |
| `group` | Dispositivos de varios usuarios | 32 bytes aleatorios |
| `self_sync` | Dispositivos propios | `H("mx/self/v1" ‖ 0x00 ‖ user_id)` |

`mls_group_id` son 32 bytes aleatorios y puede cambiar sin cambiar `conv_id`. Si dos usuarios crean a la vez su grupo `direct`, ambos conservan el de menor `mls_group_id`. Los mensajes del otro se aceptan, pero no se envían más por él.

### 4.2 Metadatos autenticados

Una extensión de aplicación del GroupContext contiene `{v, conv_id, type, admins[], log, title?, replaces?}`, con `log = {relay_url, log_id, read_token}`. `title` y `replaces` (§4.3) solo existen en `group`. Al formar parte del estado MLS, todos validan con los mismos datos.

Un commit que cambia dispositivos lleva en sus datos autenticados `{v, list, added: [{device_id, user_id, address}]}`. Para que todos decidan lo mismo, cada grupo recuerda la última lista de cada usuario aceptada **en ese grupo**. El Welcome la entrega a quien entra. El commit se rechaza si la lista es anterior, si tiene la misma versión y otro contenido, si queda alguna hoja del autor fuera de ella, o si quita un dispositivo que sigue en ella. No se comprueba la vigencia de los KeyPackages al aplicar el log, porque dependería del reloj de cada miembro: la comprueba quien añade.

Un commit que cambia miembros o metadatos lleva `{v, added: [{name, list, devices: [{device_id, user_id, address}]}]}`, con un elemento por usuario que entra o se sustituye. `name` es el que usa quien lo añade: los clientes DEBEN indicar que no es un contacto.

Un commit solo es válido si:

- Añade o elimina a otros usuarios, o cambia metadatos, y su autor es administrador; o
- Añade o elimina dispositivos **del propio autor** de acuerdo con su `DeviceList`; o
- Solo sustituye a un usuario que ya era miembro y cuyos dispositivos en el grupo ya no figuran en su nueva `DeviceList`: lo autoriza la firma de esa persona, así que cualquiera puede publicarlo; o
- Solo renueva las claves del autor.

Además, el resultado DEBE tener al menos un administrador, todos ellos miembros, y como máximo 100 hojas. `conv_id`, `type`, `log` y `replaces` no cambian. Un commit no mezcla dispositivos del autor con cambios de otros. Quien prepara un commit aplica las mismas comprobaciones que quien lo recibe.

En `direct`, ambos usuarios son administradores, pero no se admite un tercero. Se usan commits con propuestas incluidas; no se aceptan propuestas sueltas en v1. 

**Salir.** El miembro deja de procesar mensajes al instante y envía `conv.leave`. Los demás dejan de enviarle y cualquier administrador publica su baja. Un administrador renuncia antes a serlo; si era el único, en el mismo commit nombra al miembro más antiguo.

**Entrar.** Un Welcome de `group` solo se acepta si lo envía un contacto aceptado, y deja el grupo como solicitud: no se envían acuses ni se descarga nada hasta que el usuario acepta. Volver tras una expulsión exige aceptar de nuevo.

**Usuario bloqueado.** En los grupos comunes se descarta lo que escribe, pero se aplican sus commits, su dirección y sus acuses.

### 4.3 Log de commits

El log ordena los cambios. La entrada `n` contiene el commit que lleva del epoch `n` al `n+1`.

El commit que crea el grupo y añade al primer miembro no pasa por el log, porque nadie puede competir con él. El log se da de alta en el epoch resultante.

Con el exportador MLS del epoch `n` se derivan:

- `log_enc_n = MLS-Exporter("mx/log-enc/v1", "", 32)`: cifra la entrada `n`.
- `log_sign_n = MLS-Exporter("mx/log-write/v1", "", 32)`: semilla Ed25519 que autoriza escribirla.

El dato cifrado es `0x01 || nonce (24 B) || XChaCha20-Poly1305(log_enc_n, aad=CBOR([log_id, n]), commit con el relleno de §5)`.

La entrada incluye `next_write_pk`, la clave pública de `log_sign_{n+1}`, que el autor deriva de su commit pendiente. El relay acepta la entrada `n` solo si no existe y la firma corresponde a la clave vigente. Así, un miembro eliminado no puede escribir en epochs posteriores.

Reglas:

- El commit pendiente y los bytes exactos de la entrada se guardan **antes** de publicar.
- NO DEBE aplicarse el commit propio hasta recibir `201` o `200`.
- El Welcome se envía después de esa confirmación.
- Al menos cada 7 días de actividad, cada dispositivo renueva sus claves con un commit.

**Carreras.** Cada cambio que pide el usuario se guarda como intención ("añadir a X"), no como commit. En cada pasada se calcula el commit que la cumple desde el estado vigente. Si otro se adelanta, se descarta el commit y se vuelve a calcular; la intención se da por cumplida cuando el estado ya la refleja o cuando el autor deja de ser administrador. Así, varios administradores pueden actuar a la vez sin bifurcar el grupo.

**Límite conocido:** un miembro actual malicioso puede publicar una entrada inválida y bloquear el grupo. Todos la rechazan igual, así que no hay bifurcación, y un administrador ejecuta un reinicio.

**Reinicio:** un administrador crea otro grupo MLS y log con el mismo `conv_id`, indica el grupo reemplazado y vuelve a añadir a los miembros. Los clientes verifican que `replaces` es su último grupo y que el autor lo administraba. Si dos administradores lo reinician a la vez, todos se quedan con el de menor `mls_group_id`. También se usa si el relay desaparece.

**Ausencia de más de 30 días o cuenta recuperada:** el dispositivo envía un `rejoin` (§5) con una sola invitación a los buzones de los miembros que conoce. Quien lo recibe comprueba la firma y que esa identidad es miembro, y lo sustituye en un commit. Si responden varios, el log elige uno y los demás dan su intención por cumplida.

### 4.4 Configuración MLS

- `max_past_epochs = 5`. El valor por defecto de OpenMLS es 0 y perdería mensajes en tránsito durante un cambio.
- Tolerancia de desorden inicial: 64 mensajes; avance máximo: 2000. Los valores por defecto son 5 y 1000. Aumentarlos retiene claves más tiempo.
- Mensajes de aplicación y commits como `PrivateMessage`.
- El estado MLS NO DEBE copiarse, exportarse ni restaurarse. Restaurarlo puede reutilizar claves y nonces.

## 5. Sobre externo

`PrivateMessage` deja visibles `group_id` y `epoch`. Por eso todo depósito va dentro de un sobre distinto por destinatario:

```text
Envelope = 0x01 || enc (32 B) || HPKE.Seal(ek_pub, info="mx/env/v1", aad=mailbox_id, Padded)
Padded   = CBOR({kind, body}) || 0x80 || 0x00...
kind     = "mls" | "welcome" | "link" | "rejoin" | "log-hint"
```

- Tamaño total del `Envelope`: exactamente 1, 4, 16, 64 o 256 KiB.
- `welcome` lleva el nombre de quien invita, el Welcome (con el árbol MLS incluido), los buzones de los miembros y una lista de dispositivos por usuario. Entre dispositivos propios incluye además el contacto o el estado del grupo, y los nombres de los dispositivos; en un grupo, también los nombres de los miembros; solo se acepta si MLS confirma que lo envía uno propio. Si no cabe, el contenido va en un blob cifrado.
- HPKE no autentica al emisor. La autenticidad procede de MLS o, en `rejoin`, de la firma de `IK`.
- `log-hint` está vacío e indica que se consulte el log. No está autenticado: solo provoca una lectura, como máximo una cada 10 segundos y conversación. Si llega antes, se aplaza en lugar de descartarse.
- `rejoin` contiene una invitación (§3.2) firmada, con un buzón y un KeyPackage distintos para cada dispositivo del contacto. Vale 16 días. Se rechaza si su `IK` no es la del contacto de ese buzón, si su `DeviceList` no es posterior a la conocida o si ya se atendió. Se ignora si el contacto no está aceptado. En un grupo es una sola invitación para todos los miembros (§4.3).

## 6. Eventos

### 6.1 Formato

```text
Event = {v, event_id, conv_id, author_user, author_device, device_seq, hlc, type, body}
```

- `event_id`: UUIDv7. El reenvío conserva el mismo ID.
- `device_seq`: contador por dispositivo y conversación, desde 1 y sin huecos. Permite detectar pérdidas. Los eventos efímeros (`receipt`, `message.resend`, `seq.base`, `kp.pool`) usan 0 y no se guardan.
- `body`: bytes con el CBOR propio del tipo, o nulo si el autor ya eliminó el contenido.
- Los `device_id` DEBEN ser únicos en el grupo: si no, un miembro podría ocupar la secuencia de otro.
- El receptor DEBE comprobar que `author_user`, `author_device` y `conv_id` coinciden con la hoja MLS y el grupo que cifraron el mensaje.

### 6.2 Orden

El HLC son 48 bits de milisegundos y 16 de contador, codificados en 16 dígitos hexadecimales. El orden total es `(hlc, author_device, event_id)`.

Un HLC más de 5 minutos por delante del reloj local no hace avanzar el reloj propio. El evento conserva su valor original para que todos ordenen igual; la UI muestra la hora de recepción.

### 6.3 Tipos y convergencia

| Tipo | Regla |
|---|---|
| `message.text`, `message.media` | Unión por `event_id` |
| `message.edit` | Solo el autor; gana el mayor orden |
| `message.delete` | Solo el autor; prevalece siempre, aunque llegue antes que el mensaje |
| `reaction` | Último valor por `(mensaje, usuario)` |
| `receipt` | `delivered` < `read`; el estado nunca retrocede |
| `message.resend`, `media.request` | Petición; no se muestra |
| `conv.leave`, `address.update`, `kp.pool` | Control |
| `seq.base` | `{from}`: el autor no reenviará a ese dispositivo nada anterior |
| `self.contacts` | Solo en `self_sync`. Estado y verificación por separado; gana la marca de tiempo mayor |
| `self.archive` | Solo en `self_sync`. Claves de archivo (unión) y lugar (gana la marca de tiempo mayor) |
| `self.groups` | Solo en `self_sync`. Título y estado de cada grupo (solicitud, aceptado, abandonado, expulsado); gana la marca de tiempo mayor |
| `self.device`, `self.kp` | Solo en `self_sync`: nombre del dispositivo y KeyPackages reservados |

Un evento que llega antes que su objetivo se guarda y se aplica después. Al procesar un borrado se vacía el contenido del mensaje y sus ediciones, y se eliminan el adjunto local, su copia en el archivo propio y, si lo subió ese dispositivo, sus trozos en el relay. Es una petición a clientes honestos, no una garantía.

### 6.4 Entrega y reenvío

- Cada dispositivo acusa por lotes. Los acuses no se acusan. `read` es opcional y recíproco.
- `delivered` solo se envía al contacto. `read` va también a los dispositivos propios, que así marcan el mensaje como leído. Un acuse que llega antes que su mensaje se guarda.
- En grupos, los acuses van solo al autor del mensaje, y `media.request` también. El mensaje está entregado o leído cuando lo está para todos los destinatarios que siguen en el grupo; el detalle por persona se conserva.
- Lo que envía un dispositivo no despierta a los demás del mismo usuario.
- Al detectar un hueco en `device_seq`, el receptor espera 1 minuto y envía `message.resend`.
- El autor vuelve a cifrar el evento original para ese dispositivo si era miembro cuando se creó. NO DEBE reenviar eventos anteriores a su incorporación: responde con `seq.base`, y el receptor deja de pedirlos.
- Sin acuse a los 14 días, el mensaje pasa a `expired` y la UI ofrece reenviar.

## 7. Adjuntos

- Clave aleatoria de 32 bytes por archivo. Cada trozo de 4 MiB usa nonce aleatorio de 24 bytes, que va delante, y AAD `("mx/media/v1", file_id, índice, último)`. `último` es un booleano: detecta un archivo cortado sin conocer el tamaño al empezar.
- El mismo texto cifrado sirve en el relay, en el dispositivo y en el archivo BYOS.
- El evento incluye `{file_id, chunks[], key, size, sha256, mime, name, thumbnail, relay_url}`. Se envía cuando el relay tiene todos los trozos. La miniatura es JPEG y ocupa como máximo 16 KiB.
- El último trozo se rellena hasta 64 KiB o múltiplo; el tamaño real va dentro del evento.
- El receptor verifica trozos, total y hash antes de mostrar el archivo. `mime` y `name` no son confiables: se sanean y no se abre nada automáticamente.
- Se descarga solo lo que ocupa hasta 10 MiB y viene de un contacto aceptado o de un dispositivo propio. Lo demás espera a que el usuario lo pida. Descargar revela la IP al relay del autor.
- Si un trozo ya no está, el receptor prueba en su archivo y envía `media.request` `{target}`, como máximo una vez al día. Tras 16 intentos fallidos se marca como no disponible.
- Responde el dispositivo que envió el archivo o, si ya no está en la `DeviceList`, cualquier otro del mismo usuario. Sube los mismos trozos con los mismos identificadores, como máximo una vez por hora.
- Al enviar como foto, la app vuelve a codificar la imagen, sin EXIF ni nombre original. Enviado como archivo va sin cambios, y la app lo avisa.

## 8. Archivo BYOS

```text
mexenger/v1/{archive_id}/
├── keys/{ak_id}                     # Clave de archivo sellada a RK_pub
├── log/{tag}/{seq:016}.seg          # Segmentos de un dispositivo, inmutables
└── media/{etiqueta}/{índice:04}     # Trozos de un adjunto, ya cifrados
```

`archive_id` y `tag` son hashes de `RK_pub` y, el segundo, del `device_id`. Ni el proveedor ni los contactos conocen `RK_pub`; los dispositivos propios sí, y así encuentran las carpetas de los demás.

**Claves.** `AK` es aleatoria. Cada una se sella con HPKE a `RK_pub`, así que crear otra no exige la frase, y abrirlas sin ningún dispositivo solo exige la frase. Se cifra con la más reciente y se conservan todas. Se crea una nueva al recuperar la cuenta y al revocar un dispositivo. Claves, lugar y credenciales se comparten con `self.archive`; una carpeta local no se comparte.

**Segmentos.** `0x01 || ak_id || nonce (24 B) || XChaCha20-Poly1305`, con clave derivada de `AK` y AAD `{archive_id, tag, seq, ak_id}`. El contenido se rellena con Padmé (mínimo 4 KiB) e incluye:

- eventos `message.*`, con su hora de recepción y si se entregaron o leyeron;
- los contactos a los que se refieren esos eventos, con su `DeviceList` y sus buzones: cada segmento se entiende por sí solo;
- los grupos que cambiaron o a los que se refieren: título, estado, miembros, nombres y buzones;
- los demás segmentos vigentes de la carpeta y la `DeviceList` propia.

**Adjuntos.** `etiqueta` es un hash de `RK_pub` y `event_id`, igual en todos los dispositivos propios: el primero que lo sube evita que lo repitan los demás. La clave está en el evento archivado. Tras recuperar, cada archivo se descarga cuando se pide.

**Nunca** se archivan estado MLS, `IK`, `DK` ni claves de buzón.

**Escritura.** Cada dispositivo escribe solo en su carpeta lo que no haya leído en la de otro; los duplicados son inocuos. Los bytes cifrados se guardan en la base antes de subirlos, de modo que un reintento escribe lo mismo. Se agrupa hasta 5 minutos o 200 mensajes; lo demás, hasta una hora.

**Mantenimiento.**

- Un borrado rehace el segmento que contenía el mensaje: primero se sube el sustituto y después se elimina el original. El versionado del proveedor puede conservar copias.
- Con 32 segmentos pequeños, se funden.
- Una vez al día se compara la carpeta con lo anotado y se repone lo que falte.
- La carpeta de un dispositivo perdido o revocado se copia a la propia. Solo se elimina si se leyó entera.

**Recuperación.** Con la frase se abren las claves y se leen todas las carpetas. Un segmento ausente o dañado no impide leer el resto, y se avisa. Una vez perdidos todos los dispositivos, no se puede detectar que falten los **últimos** segmentos: un archivo antiguo pero íntegro parece el más reciente.

Tras leer, el dispositivo emite una `DeviceList` posterior a la archivada y envía `rejoin` (§5) a cada contacto aceptado y a los miembros de cada grupo. Mientras no haya respuesta, lo repite a los 2, 4 y 8 días y después cada 14, hasta 8 veces en total.

## 9. Modelo de amenaza

### 9.1 Qué protege

| Adversario | Protegido | No protegido |
|---|---|---|
| Red | Contenido y rutas (TLS) | IP del relay, volumen, horarios |
| Relay malicioso | Contenido, nombres, identidades, `group_id` MLS | IP, horarios, tamaño por rangos, retener o borrar mensajes |
| Proveedor BYOS | Contenido, contactos | Tamaño aproximado, horarios, número de dispositivos, cuenta, borrar datos o devolver una copia antigua |
| Ladrón de la frase | — | Identidad y, si accede al almacenamiento, contactos e historial. Los contactos ven el aviso de dispositivo nuevo |
| Google (FCM) | Contenido, emisor, buzón | Que esta app recibió un aviso y cuándo |
| Pasarela push | Contenido y buzón | Token FCM, relay y horario |
| Contacto malicioso | Otras conversaciones | Lo que recibe, capturas, reenvíos |
| Ladrón con dispositivo apagado | Base de datos | Depende del bloqueo y del almacén de claves |
| Dispositivo propio comprometido, no administrador | `IK`: no puede añadir ni quitar dispositivos | Mensajes, contactos y su verificación hasta revocarlo |
| Malware en dispositivo desbloqueado | — | Todo |

### 9.2 Metadatos que el relay puede inferir

- Los buzones consultados en una misma sesión o desde una misma IP pertenecen probablemente al mismo dispositivo. Separarlos limita spam y correlación entre contactos, **no** oculta esto al relay.
- Quienes leen un mismo `log_id` participan probablemente en la misma conversación. Es el precio de ordenar commits.
- De un adjunto, el relay conoce el tamaño aproximado, la hora, el buzón a cuya cuota se carga y las IP de quien lo sube y de quien lo descarga. Eso relaciona a ambos.
- Depósitos simultáneos de una IP en varios buzones sugieren un grupo.

Mitigaciones: autohospedar, usar relays distintos, VPN o Tor. No se ofrece anonimato de red.

### 9.3 Fuera de alcance en v1

Anonimato frente a un observador global, negación plausible, resistencia postcuántica y protección ante un sistema operativo comprometido.

## 10. Antes de congelar el formato

- Vectores de prueba para derivaciones, sobre, log, segmento y código de seguridad.
- Revisión independiente de §4.3, la parte menos convencional.
- Con 100 hojas, el Welcome completo cabe en el sobre de 256 KiB (lo comprueba una prueba). Falta medir la invitación.
