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

## Pruebas

```bash
cargo test
```

El simulador compila y arranca el relay real. Cierra el proceso en cada frontera de transacción y altera la red y el reloj.
