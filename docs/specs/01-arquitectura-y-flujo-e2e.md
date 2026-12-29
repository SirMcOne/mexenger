# 01 · Arquitectura general y flujo E2E (v2)

Estado: propuesta, pendiente de auditoría criptográfica externa.

| Documento | Contenido |
|---|---|
| **01** (este) | Principios, componentes, flujos, plan de entrega |
| [02](02-protocolo-y-modelo-de-amenaza.md) | Identidad, MLS, sobres, eventos, archivo BYOS, amenazas |
| [03](03-servidor-relay-go.md) | API y operación del relay |
| [04](04-nucleo-rust-y-clientes.md) | `core-rs`, esquema SQLite, Android, Desktop |

Si dos documentos se contradicen, manda el 02.

## 1. Principios

1. **Cero confianza en la nube.** No decimos "0 % nube": hay un relay y, opcionalmente, push. La nube transporta bytes cifrados; no lee contenido ni guarda historial permanente.
2. **Local-first.** La UI lee y escribe solo en SQLite local y nunca espera a la red.
3. **Relay autohospedable.** La URL del relay forma parte de cada dirección. Dos contactos pueden usar relays distintos.
4. **BYOS es un archivo personal.** Guarda *tu* historial cifrado. Nunca sirve para entregar algo a otra persona.
5. **Cada dispositivo es un miembro.** Tiene claves, hoja MLS y buzones propios.
6. **Ningún paso con pérdida.** Todo cambio de estado criptográfico se confirma en la misma transacción que los datos que produce.
7. **Promesas verificables.** Lo que el relay sí puede observar está documentado en 02 §9.

## 2. Componentes

```text
   Dispositivo A                                         Dispositivo B
 ┌──────────────┐   sobre HPKE    ┌───────────────┐    ┌──────────────┐
 │ UI           │ ──────────────► │ relay de B    │ ─► │ UI           │
 │ core-rs      │                 │  buzones      │    │ core-rs      │
 │ SQLCipher    │   commits MLS   ├───────────────┤    │ SQLCipher    │
 │              │ ◄─────────────► │ relay del     │ ◄► │              │
 └──────┬───────┘                 │ grupo: log    │    └──────┬───────┘
        │                         └──────┬────────┘           │
        ▼                                ▼                    ▼
   BYOS de A                    pasarela push (opcional)  BYOS de B
```

| Componente | Función | Obligatorio |
|---|---|---|
| `core-rs` | Protocolo, base de datos, sincronización | Sí |
| `relay-go`, modo `relay` | Buzones, log de commits, KeyPackages, blobs temporales | Sí |
| `relay-go/cmd/push-gateway` | Traduce avisos opacos a FCM. Lo opera quien publica la app | Solo con FCM |
| BYOS | Archivo cifrado y recuperación | No |
| `iroh` | Transferencia directa entre dispositivos propios | No, fase 6 |

## 3. Monorepo

```text
/
├── docs/specs/
├── core-rs/
│   ├── src/
│   │   ├── db/          # Conexión, migraciones, repositorios
│   │   ├── identity/    # Frase, identidad, dispositivos, invitaciones
│   │   ├── mls/         # Grupos, commits, validación
│   │   ├── envelope/    # HPKE y padding
│   │   ├── events/      # HLC, tipos de evento, proyección
│   │   ├── transport/   # Cliente HTTP/WS, outbox
│   │   ├── media/       # Cifrado por trozos
│   │   ├── archive/     # BYOS vía OpenDAL
│   │   ├── engine.rs    # Única fachada pública
│   └── tests/           # Simulador de red y fallos
├── cli/                 # Cliente de pruebas, primer consumidor de core-rs
├── relay-go/
├── android-app/
└── desktop-tauri/
```

## 4. Flujos

### 4.1 Primer contacto

1. Alice crea una invitación (QR o enlace) con su clave de identidad, un KeyPackage y un buzón nuevo.
2. Bob la abre y crea el grupo MLS `direct`: el dispositivo de Alice y todos los de Bob.
3. Bob envía el Welcome al buzón de la invitación. Alice lo ve como **solicitud**; mientras no la acepte no se envían acuses.
4. El dispositivo de Alice añade a los demás suyos con un commit. La solicitud aparece en todos y se acepta en cualquiera.
5. Ambos pueden comparar el código de seguridad (02 §2.4).

### 4.2 Enviar un mensaje

1. En **una transacción**: insertar el evento, actualizar la vista `messages` (`pending`), cifrar con MLS y guardar un sobre por buzón de destino en `outbox`.
2. La UI se actualiza al confirmar la transacción.
3. El transporte envía cada sobre con `PUT /v1/box/{id}/msg/{blob_id}`. Repetirlo es seguro: `blob_id` lo elige el cliente.
4. Cuando todos los relays aceptan, el estado pasa a `sent`.
5. Con el primer acuse E2EE del destinatario pasa a `delivered`. En grupos se guarda el detalle por usuario.

Los demás dispositivos del autor también son miembros del grupo y reciben el mensaje por la misma vía.

### 4.3 Recibir un mensaje

1. Descargar por WS o HTTP.
2. **Transacción 1:** guardar el sobre crudo en `inbound_raw`.
3. Confirmar al relay (`ack`), que lo borra. El mensaje ya es durable aquí.
4. **Transacción 2:** abrir HPKE, descifrar MLS, guardar estado MLS + evento + vista, encolar el acuse y borrar la fila de `inbound_raw`.
5. Si pertenece a un epoch futuro, dejarlo en `inbound_raw`, leer el log de commits y reintentar.

Un cierre en cualquier punto se recupera al arrancar. Un reenvío duplicado se descarta por `event_id`.

### 4.4 Cambiar un grupo

1. Guardar lo que pide el usuario como intención. Para añadir a alguien, obtener antes un KeyPackage de su reserva; no hace falta que esté conectado.
2. Preparar desde el estado vigente el commit que la cumple y persistirlo como pendiente **sin aplicarlo**.
3. Publicarlo en `PUT /v1/log/{log_id}/{epoch}`.
4. `201`, o `200` si era un reintento idéntico: aplicarlo y enviar los Welcome.
5. `409`: descartarlo, aplicar el commit ganador y volver al paso 2 si el cambio aún hace falta.

Quien es añadido decide si acepta; hasta entonces no envía acuses. El título y los administradores forman parte del estado MLS, así que también los ordena el log.

### 4.5 Enviar un adjunto

1. Cifrar el archivo por trozos con una clave aleatoria, guardarlo así en el dispositivo y subirlo a `/v1/blob` del relay propio. Una subida cortada continúa por el trozo siguiente.
2. Con todos los trozos subidos, enviar un evento `message.media` con URL, clave, tamaño y hash.
3. El receptor descarga, verifica y guarda localmente; si usa BYOS, lo archiva en el suyo. Hasta 10 MiB se descarga solo, y únicamente de contactos aceptados.
4. Si el blob caducó, el receptor lo busca en su archivo y, si no está, pide al autor que vuelva a subirlo con `media.request`.

### 4.6 Añadir un dispositivo propio

1. El dispositivo nuevo muestra un QR con su clave, su nombre y un buzón. Vale una hora.
2. El dispositivo administrador lo escanea, pide confirmación, firma su certificado y la nueva lista de dispositivos, y se los envía.
3. El nuevo responde con KeyPackages. El administrador lo añade a `self_sync` y a todas las conversaciones, y le envía los contactos.
4. El nuevo ve los mensajes que cada persona envía desde que supo de él. MLS no permite descifrar los anteriores: con archivo BYOS, los lee de él sin configurar nada.

Detalle en [02 §2.3](02-protocolo-y-modelo-de-amenaza.md).

### 4.7 Recuperación

| Situación | Resultado |
|---|---|
| Se pierde un dispositivo y queda otro administrador | Revocarlo y vincular uno nuevo |
| Se pierden todos; hay frase y BYOS | Se recuperan identidad, contactos e historial archivado. Entra como dispositivo nuevo y sus contactos lo vuelven a incluir solos cuando se conectan |
| Se pierden todos; hay frase pero no BYOS | Se recupera solo la identidad. Hay que volver a invitar a los contactos |
| Se pierden todos y la frase | **Pérdida total e irreversible** |

La app debe explicar la última fila durante el alta y comprobar que la frase se anotó.

Para volver a las conversaciones tras recuperarse, el dispositivo envía a sus contactos una solicitud `rejoin` firmada con la identidad, usando los buzones guardados en el archivo. El cliente que la recibe verifica la firma, abre un grupo nuevo, reenvía lo que no se había entregado y avisa del cambio de dispositivo. No pide confirmación, porque la identidad es la misma. Un contacto bloqueado o sin aceptar no vuelve.

Puede perderse lo recibido en los minutos anteriores a la última subida, o en más tiempo si Android retrasó la tarea.

## 5. Parámetros

Son valores iniciales y deben medirse. Los de MLS y relay son configurables.

| Parámetro | Valor |
|---|---|
| Sobre máximo | 256 KiB, padding incluido |
| TTL de mensaje / blob | 14 / 15 días |
| TTL de entrada del log de commits | 30 días |
| Caducidad de buzón o log sin uso del propietario | 180 días |
| Adjunto máximo / trozo | 100 MiB / 4 MiB |
| Descarga automática | Hasta 10 MiB |
| Dispositivos por usuario | 5 |
| Hojas MLS por grupo | 100 |
| Epochs pasados conservados | 5 |
| Validez de una invitación | 7 días, un solo uso |

El límite de 100 hojas existe porque cada mensaje se sube una vez por dispositivo receptor.

## 6. Plan de entrega

| Fase | Alcance | Criterio de salida |
|---|---|---|
| 0 | Vectores de prueba y revisión de 02 | Formatos congelados como `v1` |
| 1 | `core-rs` + relay + CLI, chat 1-a-1 | Ver pruebas §7 |
| 2 | Android con push | Entrega con la app en segundo plano y en Doze |
| 3 | Multi-dispositivo; Desktop con interfaz gráfica pendiente (hoy, `mx`) | Alta, revocación y convergencia de 3 dispositivos |
| 4 | BYOS (disco, S3, WebDAV) y adjuntos | Recuperación completa desde frase + BYOS |
| 5 | Grupos | Commits concurrentes sin bifurcación |
| 6 | `iroh`, Google Drive, Valkey, iOS | Según demanda |

El log de commits se implementa en la fase 1 aunque los grupos lleguen en la 5: un chat 1-a-1 multi-dispositivo ya es un grupo MLS. Antes del lanzamiento público hace falta una auditoría externa.

## 7. Pruebas obligatorias de la fase 1

El simulador corre varios `core-rs` contra un relay real, con reloj y red controlados:

- Matar el proceso en cada frontera de transacción y de red: ningún mensaje se pierde ni se duplica.
- Duplicar, desordenar y retrasar sobres dentro de los límites de §5.
- Perder la respuesta de `PUT` y `ack`.
- Dos commits simultáneos en el mismo epoch: todos acaban en el mismo estado.
- Relojes desviados ±1 día: el orden converge en todos los dispositivos.
- Un miembro eliminado no descifra mensajes nuevos ni escribe en el log.
- Fuzzing de todos los decodificadores de entrada externa.

## 8. Cambios respecto a v1

| v1 | v2 | Motivo |
|---|---|---|
| Commits por buzones independientes | Log con un solo commit por epoch | Evitar bifurcaciones |
| Sin primer contacto | Invitaciones, KeyPackages y código de seguridad | No se podía iniciar un chat |
| `media_ref` a BYOS del emisor | Blob temporal en el relay | El receptor no tenía acceso |
| Descifrar y luego guardar | Transacciones e `inbound_raw` | Evitar pérdida al cerrarse la app |
| Un buzón por usuario | Un buzón por dispositivo y conversación | `DELETE` dejaba sin copia a los demás |
| `cr-sqlite` | Eventos append-only + HLC | Dependencia innecesaria y sin versiones npm desde enero de 2024 |
| `self_sync` transporta mensajes | Solo estado privado | Los mensajes ya llegan a cada dispositivo |
| "Zero-knowledge" | Modelo de amenaza explícito | El relay ve metadatos |
