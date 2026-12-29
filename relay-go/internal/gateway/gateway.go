// Package gateway traduce avisos opacos a FCM. No guarda nada: cada handle
// contiene el token cifrado, y el relay no puede leerlo ni compararlo.
package gateway

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/time/rate"
)

const (
	HandleTTL  = 60 * 24 * time.Hour
	maxToken   = 500
	plainSize  = 8 + 2 + maxToken // Longitud fija: no revela el token.
	maxHandles = 256
)

var ErrGone = errors.New("el dispositivo ya no existe")

// Notifier entrega un aviso vacío a un token.
type Notifier interface {
	Ping(ctx context.Context, token string) error
}

type Gateway struct {
	aead   cipher.AEAD
	notify Notifier
	now    func() time.Time
	mu     sync.Mutex
	limits map[[32]byte]*limiter
}
type limiter struct {
	*rate.Limiter
	used time.Time
}

func New(key []byte, n Notifier) (*Gateway, error) {
	a, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return &Gateway{aead: a, notify: n, now: time.Now, limits: map[[32]byte]*limiter{}}, nil
}

func (g *Gateway) seal(token string) string {
	p := make([]byte, plainSize)
	binary.BigEndian.PutUint64(p, uint64(g.now().Add(HandleTTL).Unix()))
	binary.BigEndian.PutUint16(p[8:], uint16(len(token)))
	copy(p[10:], token)
	nonce := make([]byte, g.aead.NonceSize())
	rand.Read(nonce)
	return base64.RawURLEncoding.EncodeToString(g.aead.Seal(nonce, nonce, p, nil))
}

func (g *Gateway) open(handle string) (string, error) {
	b, err := base64.RawURLEncoding.DecodeString(handle)
	if err != nil || len(b) < g.aead.NonceSize() {
		return "", ErrGone
	}
	p, err := g.aead.Open(nil, b[:g.aead.NonceSize()], b[g.aead.NonceSize():], nil)
	if err != nil || len(p) != plainSize || g.now().Unix() >= int64(binary.BigEndian.Uint64(p)) {
		return "", ErrGone
	}
	return string(p[10 : 10+binary.BigEndian.Uint16(p[8:])]), nil
}

// allow limita por dispositivo; solo guarda el hash del token en memoria.
func (g *Gateway) allow(token string) bool {
	k := sha256.Sum256([]byte(token))
	g.mu.Lock()
	defer g.mu.Unlock()
	l := g.limits[k]
	if l == nil {
		l = &limiter{Limiter: rate.NewLimiter(rate.Every(2*time.Second), 30)}
		g.limits[k] = l
	}
	l.used = time.Now()
	return l.Allow()
}

func (g *Gateway) Sweep() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, l := range g.limits {
		if time.Since(l.used) > 2*time.Minute {
			delete(g.limits, k)
		}
	}
}

func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/handles", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Token string `json:"token"`
			Count int    `json:"count"`
		}
		if !read(w, r, &in) || in.Token == "" || len(in.Token) > maxToken || in.Count < 1 || in.Count > maxHandles {
			w.WriteHeader(400)
			return
		}
		out := make([]string, in.Count)
		for i := range out {
			out[i] = g.seal(in.Token)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"handles": out, "expires_at": g.now().Add(HandleTTL).UnixMilli()})
	})
	mux.HandleFunc("POST /v1/push", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Handle string `json:"handle"`
		}
		if !read(w, r, &in) {
			w.WriteHeader(400)
			return
		}
		token, err := g.open(in.Handle)
		if err == nil {
			if !g.allow(token) {
				w.WriteHeader(429)
				return
			}
			err = g.notify.Ping(r.Context(), token)
		}
		switch {
		case errors.Is(err, ErrGone):
			w.WriteHeader(410)
		case err != nil:
			w.WriteHeader(502)
		default:
			w.WriteHeader(204)
		}
	})
	return mux
}

func read(w http.ResponseWriter, r *http.Request, v any) bool {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<10))
	return err == nil && json.Unmarshal(b, v) == nil
}

// FCM usa la API HTTP v1. Client debe añadir la autorización de Google.
type FCM struct {
	Client  *http.Client
	Project string
	Base    string // https://fcm.googleapis.com
}

func (f FCM) Ping(ctx context.Context, token string) error {
	body, _ := json.Marshal(map[string]any{"message": map[string]any{
		"token": token,
		"data":  map[string]string{"t": "ping"},
		"android": map[string]string{
			"priority": "HIGH", "ttl": "86400s", "collapse_key": "ping",
		},
	}})
	r, err := http.NewRequestWithContext(ctx, "POST", fmt.Sprintf("%s/v1/projects/%s/messages:send", f.Base, f.Project), bytes.NewReader(body))
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/json")
	resp, err := f.Client.Do(r)
	if err != nil {
		return errors.New("FCM no responde") // El error original puede incluir datos.
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	switch {
	case resp.StatusCode == 200:
		return nil
	// 404 también puede ser un proyecto mal configurado: exige el código FCM.
	case bytes.Contains(b, []byte(`"UNREGISTERED"`)):
		return ErrGone
	}
	return fmt.Errorf("FCM respondió %d", resp.StatusCode)
}
