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

Implementado: sesiones, buzones, WebSocket, log de commits, KeyPackages, límites, caducidad y purga.
Pendiente: push y pasarela (fase 2), blobs (fase 4), ACME.
