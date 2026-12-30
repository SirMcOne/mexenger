# mexenger

Mensajería local-first con cifrado de extremo a extremo. La nube transporta bytes cifrados y temporales; no lee ni conserva el historial.

> **No lo uses para comunicaciones reales.** El protocolo no ha pasado una auditoría externa.

| Carpeta | Contenido |
|---|---|
| [`docs/specs`](docs/specs/01-arquitectura-y-flujo-e2e.md) | Arquitectura, protocolo y modelo de amenaza |
| [`relay-go`](relay-go/README.md) | Relay de buzones ciegos |
| `core-rs` | Núcleo: identidad, MLS, base cifrada y sincronización |
| `core-ffi` | API del núcleo para Kotlin |
| [`android-app`](android-app/README.md) | App Android |
| [`desktop-tauri`](desktop-tauri/README.md) | App de escritorio para Linux y Windows |
| `cli` | Cliente de pruebas `mx` |

## Probar un chat en local

Hacen falta Rust, Go, un compilador de C y Perl (para OpenSSL). Arranca el relay:

```bash
cd relay-go && go run ./cmd/relay -host 127.0.0.1:8080 -data /tmp/mx-relay
```

En otra terminal, desde la raíz:

```bash
cargo build -p mx && export MX_INSECURE=true PATH="$PWD/target/debug:$PATH"
```

```bash
mx --db alicia.db init --name Alicia --relay http://127.0.0.1:8080
```

```bash
mx --db bruno.db init --name Bruno --relay http://127.0.0.1:8080
```

```bash
mx --db bruno.db join "$(mx --db alicia.db invite)"
```

```bash
mx --db alicia.db chats && mx --db alicia.db accept Bruno
```

Y en dos terminales, `mx --db alicia.db chat Bruno` y `mx --db bruno.db chat Alicia`.

## Grupos

Los miembros deben ser contactos aceptados, y cada uno decide si se queda:

```bash
mx --db alicia.db group new Excursión Bruno Carla
```

```bash
mx --db bruno.db chats && mx --db bruno.db accept Excursión
```

Después se usa como cualquier otra conversación. `mx group --help` muestra cómo añadir, quitar, nombrar administradores o salir, y `mx receipts` a quién le llegó un mensaje.

## Enviar archivos

Hasta 100 MiB, cifrados antes de salir del equipo:

```bash
mx --db alicia.db send-file Bruno foto.jpg
```

`mx --db bruno.db read Alicia` muestra el identificador del mensaje, y con él se guarda el archivo:

```bash
mx --db bruno.db save Alicia <mensaje>
```

`mx` envía el archivo sin cambios, con sus metadatos. La app Android los quita de las fotos.

## Añadir otro dispositivo

`link` muestra un código y espera. Usa el mismo relay que el dispositivo principal:

```bash
mx --db portatil.db link --device Portátil --relay http://127.0.0.1:8080
```

En otra terminal, apruébalo desde el dispositivo principal:

```bash
mx --db alicia.db approve "<código>"
```

`mx --db alicia.db devices` los lista, y `revoke Portátil` lo quita. En Android está en Ajustes, Dispositivos.

## Copia de seguridad

Guarda contactos, mensajes y archivos, cifrados, en una carpeta, un servicio compatible con S3 o un WebDAV como Nextcloud:

```bash
mx --db alicia.db backup webdav https://nube.example/remote.php/dav/files/alicia/mexenger --user alicia
```

`backup dir` y `backup s3` son las otras opciones; `backup status`, `now` y `off` la gestionan. Los dispositivos vinculados la usan sin configurar nada.

Para recuperarlo todo en un equipo nuevo, crea la identidad con la frase:

```bash
mx --db nueva.db init --name Alicia --relay http://127.0.0.1:8080 --restore
```

Y repite la orden `backup` con `--db nueva.db`: detecta la copia, pide la frase y la lee. Cada conversación continúa cuando el contacto se conecta. En Android está en Ajustes, Copia de seguridad.

## Pruebas

```bash
cargo test
```

El simulador compila y arranca el relay real. Cierra el proceso en cada frontera de transacción y altera la red y el reloj.
