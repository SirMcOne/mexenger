// Command push-gateway entrega avisos vacíos por FCM. Lo opera quien publica
// la app, porque solo esa persona tiene las credenciales de Firebase.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"

	"github.com/SirMcOne/mexenger/relay-go/internal/gateway"
)

func main() {
	if err := run(); err != nil {
		slog.Error("la pasarela se detuvo", "error", err)
		os.Exit(1)
	}
}

func run() error {
	addr := flag.String("listen", "127.0.0.1:8090", "dirección; ponla detrás de un proxy con TLS")
	creds := flag.String("credentials", "", "archivo JSON de la cuenta de servicio de Firebase (obligatorio)")
	flag.Parse()
	key, err := base64.StdEncoding.DecodeString(os.Getenv("GATEWAY_KEY"))
	if err != nil || len(key) != 32 {
		return errors.New("GATEWAY_KEY debe ser una clave de 32 bytes en base64 (openssl rand -base64 32)")
	}
	raw, err := os.ReadFile(*creds)
	if err != nil {
		return err
	}
	var account struct {
		Project string `json:"project_id"`
	}
	if json.Unmarshal(raw, &account) != nil || account.Project == "" {
		return errors.New("credenciales de Firebase no válidas")
	}
	conf, err := google.JWTConfigFromJSON(raw, "https://www.googleapis.com/auth/firebase.messaging")
	if err != nil {
		return errors.New("credenciales de Firebase no válidas")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	base := &http.Client{Timeout: 10 * time.Second}
	client := conf.Client(context.WithValue(context.Background(), oauth2.HTTPClient, base))
	client.Timeout = 10 * time.Second
	g, err := gateway.New(key, gateway.FCM{Client: client, Project: account.Project, Base: "https://fcm.googleapis.com"})
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: *addr, Handler: g.Handler(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute,
		ErrorLog: log.New(io.Discard, "", 0)}
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				g.Sweep()
			case <-ctx.Done():
				c, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				srv.Shutdown(c)
				return
			}
		}
	}()
	slog.Info("pasarela iniciada", "listen", *addr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
