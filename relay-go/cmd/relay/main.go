// Command relay sirve buzones ciegos y logs de commits.
package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/SirMcOne/mexenger/relay-go/internal/api"
	"github.com/SirMcOne/mexenger/relay-go/internal/store"
)

func main() {
	if err := run(os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		slog.Error("el relay se detuvo", "error", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("relay", flag.ContinueOnError)
	host := fs.String("host", "", "nombre público del relay, p. ej. relay.example.org (obligatorio)")
	addr := fs.String("listen", "127.0.0.1:8080", "dirección pública")
	internal := fs.String("internal", "127.0.0.1:9090", "dirección de salud y métricas; vacía la desactiva")
	data := fs.String("data", "./data", "directorio de datos")
	name := fs.String("name", "", "nombre visible")
	cert := fs.String("tls-cert", "", "certificado TLS; sin él se espera un proxy inverso")
	keyFile := fs.String("tls-key", "", "clave TLS")
	gateways := fs.String("push-gateways", "", "pasarelas de avisos admitidas, separadas por comas")
	unified := fs.Bool("unifiedpush", true, "admite destinos UnifiedPush públicos")
	noLimits := fs.Bool("insecure-no-limits", false, "desactiva los límites de frecuencia; solo para pruebas")
	blobGiB := fs.Uint64("blob-gib", 20, "espacio máximo para adjuntos, en GiB; 0 los desactiva")
	proxies := fs.String("trusted-proxies", "", "prefijos CIDR separados por comas")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *host == "" {
		return errors.New("falta -host")
	}
	if (*cert == "") != (*keyFile == "") {
		return errors.New("-tls-cert y -tls-key van juntos")
	}
	cfg := api.Config{Host: *host, Name: *name, AccessCode: os.Getenv("RELAY_ACCESS_CODE")}
	cfg.UnifiedPush = *unified
	for _, g := range strings.Split(*gateways, ",") {
		if g = strings.TrimRight(strings.TrimSpace(g), "/"); g != "" {
			cfg.PushGateways = append(cfg.PushGateways, g)
		}
	}
	if *noLimits {
		const n = 1 << 30
		cfg.Limits = api.Limits{RequestsPerMinIP: n, AuthPerMinIP: n, DepositsPerMinIP: n, DepositsPerMinBox: n,
			CreatesPerDayIP: n, KeyPackagesPerHour: n, WebSocketsPerIP: n, BlobsPerMinIP: n, UploadsPerIP: n}
	}
	for _, p := range strings.Split(*proxies, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(p)
		if err != nil {
			return err
		}
		cfg.TrustedProxies = append(cfg.TrustedProxies, prefix)
	}

	// Escuchar antes de abrir los datos: un puerto ocupado falla sin efectos.
	pub, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	defer pub.Close()
	var priv net.Listener
	if *internal != "" {
		if priv, err = net.Listen("tcp", *internal); err != nil {
			return err
		}
		defer priv.Close()
	}
	if err := os.MkdirAll(*data, 0o700); err != nil {
		return err
	}
	opt := store.DefaultOptions()
	opt.MaxBlobTotal = *blobGiB << 30
	st, err := store.OpenPebble(*data, opt)
	if err != nil {
		return err
	}
	defer st.Close()

	srv := api.New(cfg, st)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errs := make(chan error, 2)
	main := newServer(srv.Handler())
	go func() {
		if *cert != "" {
			errs <- main.ServeTLS(pub, *cert, *keyFile)
		} else {
			errs <- main.Serve(pub)
		}
	}()
	servers := []*http.Server{main}
	if priv != nil {
		in := newServer(srv.Internal())
		servers = append(servers, in)
		go func() { errs <- in.Serve(priv) }()
	}
	done := make(chan struct{})
	go func() { defer close(done); maintain(ctx, srv, st) }()
	slog.Info("relay iniciado", "listen", pub.Addr().String(), "tls", *cert != "")

	select {
	case <-ctx.Done():
		err = nil
	case err = <-errs:
		stop()
	}
	sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, s := range servers {
		if e := s.Shutdown(sctx); e != nil {
			// Aún hay manejadores usando el almacén; no es seguro cerrarlo.
			// Todo lo confirmado ya está en disco.
			slog.Error("cierre forzado")
			os.Exit(1)
		}
	}
	srv.Close()
	<-done
	return err
}

func newServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second,
		WriteTimeout: 2 * time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10,
		// Los errores de net/http incluyen la IP del cliente.
		ErrorLog: log.New(io.Discard, "", 0),
	}
}

// maintain aplica caducidades cada minuto y purga el disco cada 12 horas.
func maintain(ctx context.Context, srv *api.Server, st store.Store) {
	sweep, purge := time.NewTicker(time.Minute), time.NewTicker(12*time.Hour)
	defer sweep.Stop()
	defer purge.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sweep.C:
			srv.Sweep()
			if _, err := st.Sweep(ctx); err != nil && ctx.Err() == nil {
				slog.Error("falló la limpieza", "error", err)
			}
		case <-purge.C:
			if err := st.Purge(ctx); err != nil && ctx.Err() == nil {
				slog.Error("falló la purga", "error", err)
			}
		}
	}
}
