# relay-go

Relay de buzones ciegos y logs de commits. Contrato: [docs/specs/03-servidor-relay-go.md](../docs/specs/03-servidor-relay-go.md).

## Uso

```bash
go build -o relay ./cmd/relay
```

```bash
./relay -host relay.example.org -data ./data -listen 127.0.0.1:8080
```

- `-host` forma parte de las firmas: debe coincidir con el nombre que usan los clientes. Cambiarlo invalida las que ya hayan preparado.
- Sin `-tls-cert` y `-tls-key`, hay que ponerlo detrás de un proxy con TLS y declarar este en `-trusted-proxies`. Sin eso, todos los clientes comparten el límite por IP.
- `RELAY_ACCESS_CODE` exige un código (`X-Access-Code`) para crear buzones y logs.
- `-blob-gib` limita el espacio para adjuntos (20 GiB por defecto). Con `0` no se admiten.
- Salud y métricas: `127.0.0.1:9090/healthz` y `/metrics`. No exponer.
- `-insecure-no-limits` es solo para pruebas.
- No incluir `-data` en copias de seguridad ni instantáneas.

## Pruebas

```bash
go test -race ./...
```

```bash
go test ./internal/api -run '^$' -fuzz FuzzBodies -fuzztime 30s
```

## Estado

Implementado: sesiones, buzones, WebSocket, log de commits, KeyPackages, adjuntos, límites, caducidad y purga.
Pendiente: ACME.

## Avisos

El relay puede despertar teléfonos sin enviar ningún dato del mensaje.

- **UnifiedPush** funciona sin configurar nada. `-unifiedpush=false` lo desactiva.
- **FCM** necesita una pasarela, que opera quien publica la app. Admítela en el relay con `-push-gateways https://push.ejemplo.org`.

Para poner en marcha la pasarela, crea su clave una vez y guárdala: si cambia, los avisos fallan hasta que cada app se registre de nuevo.

```bash
openssl rand -base64 32
```

```bash
GATEWAY_KEY='…' go run ./cmd/push-gateway -credentials cuenta-de-servicio.json
```

Escucha en `127.0.0.1:8090`: ponla detrás de un proxy con TLS. No subas el archivo de credenciales al repositorio.
