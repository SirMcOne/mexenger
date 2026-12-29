// Package push avisa a dispositivos sin conexión. Un aviso no lleva datos.
package push

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/SirMcOne/mexenger/relay-go/internal/wire"
)

const (
	Interval   = 10 * time.Second // Como máximo un aviso por buzón.
	maxWaiting = 100_000
	workers    = 64
)

// Target es el destino que registra el cliente.
type Target struct {
	Type   string `json:"type"` // "gateway" | "unifiedpush"
	URL    string `json:"url"`
	Handle string `json:"handle,omitempty"`
}

var ErrTarget = errors.New("destino de avisos no admitido")

// Store es lo que el emisor necesita del almacén.
type Store interface {
	Push(wire.ID) ([]byte, error)
	ClearPush(box wire.ID, old []byte) error
}

type Sender struct {
	store    Store
	gateways []string
	unified  bool
	active   func(wire.ID) bool
	interval time.Duration
	retry    []time.Duration

	trusted, public *http.Client
	sem             chan struct{}
	ctx             context.Context
	cancel          context.CancelFunc

	mu     sync.Mutex
	boxes  map[wire.ID]*state
	closed bool
	wg     sync.WaitGroup
}

type state struct {
	next    time.Time
	waiting bool
}

// New admite solo las pasarelas de la lista. active indica si el buzón ya
// tiene una conexión que recibirá el mensaje.
func New(st Store, gateways []string, unified bool, active func(wire.ID) bool) *Sender {
	ctx, cancel := context.WithCancel(context.Background())
	return &Sender{store: st, gateways: gateways, unified: unified, active: active,
		interval: Interval, retry: []time.Duration{5 * time.Second, 30 * time.Second},
		// La pasarela la elige quien opera el relay; un punto UnifiedPush, no.
		trusted: client(nil), public: client(denyPrivate),
		sem: make(chan struct{}, workers), ctx: ctx, cancel: cancel, boxes: map[wire.ID]*state{}}
}

func client(control func(string, string, syscall.RawConn) error) *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second, Control: control}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{Proxy: nil, DialContext: d.DialContext, TLSHandshakeTimeout: 5 * time.Second,
			MaxIdleConnsPerHost: 4, IdleConnTimeout: time.Minute, MaxResponseHeaderBytes: 16 << 10},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// denyPrivate se ejecuta con la IP ya resuelta, justo antes de conectar: un
// DNS cambiante no puede esquivarlo.
func denyPrivate(_, addr string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil || !isPublic(ap.Addr()) {
		return ErrTarget
	}
	return nil
}

var reserved = func() (out []netip.Prefix) {
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32",
		"2001:db8::/32", "100::/64", "fec0::/10"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return
}()

func isPublic(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.Zone() != "" {
		return false
	}
	return !slices.ContainsFunc(reserved, func(p netip.Prefix) bool { return p.Contains(a) })
}

// Check valida un destino antes de guardarlo.
func (s *Sender) Check(t Target) error {
	switch t.Type {
	case "gateway":
		if slices.Contains(s.gateways, t.URL) && t.Handle != "" && len(t.Handle) <= 2048 {
			return nil
		}
	case "unifiedpush":
		u, err := url.Parse(t.URL)
		if s.unified && err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && len(t.URL) <= 1024 && t.Handle == "" {
			if a, err := netip.ParseAddr(u.Hostname()); err != nil || isPublic(a) {
				return nil
			}
		}
	}
	return ErrTarget
}

// Notify no bloquea. Lo que llega durante el intervalo produce un único
// aviso al terminar, para que el último mensaje nunca quede sin avisar.
func (s *Sender) Notify(box wire.ID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	st := s.boxes[box]
	if st == nil {
		if len(s.boxes) >= maxWaiting {
			return
		}
		st = &state{}
		s.boxes[box] = st
	}
	if st.waiting {
		return
	}
	st.waiting = true
	wait := time.Until(st.next)
	s.wg.Go(func() {
		if !s.sleep(wait) {
			return
		}
		s.mu.Lock()
		st.waiting, st.next = false, time.Now().Add(s.interval)
		s.mu.Unlock()
		s.deliver(box)
	})
}

func (s *Sender) sleep(d time.Duration) bool {
	if d <= 0 {
		return s.ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-s.ctx.Done():
		return false
	}
}

func (s *Sender) deliver(box wire.ID) {
	for i := 0; ; i++ {
		if s.active(box) {
			return
		}
		raw, err := s.store.Push(box)
		var t Target
		if err != nil || len(raw) == 0 || json.Unmarshal(raw, &t) != nil || s.Check(t) != nil {
			return
		}
		select {
		case s.sem <- struct{}{}:
		case <-s.ctx.Done():
			return
		}
		status := s.post(t)
		<-s.sem
		switch {
		// El dispositivo ya no existe. Un 404 de la pasarela es un error de
		// configuración, y no debe borrar los registros de todos.
		case status == 410 || status == 404 && t.Type == "unifiedpush":
			s.store.ClearPush(box, raw)
			return
		case status > 0 && status < 500 && status != 429:
			return
		}
		if i >= len(s.retry) || !s.sleep(s.retry[i]) {
			return
		}
	}
}

// post devuelve 0 si no hubo respuesta.
func (s *Sender) post(t Target) int {
	c, target, body, mime := s.public, t.URL, []byte(`{"t":"ping"}`), "application/octet-stream"
	if t.Type == "gateway" {
		c, target, mime = s.trusted, t.URL+"/v1/push", "application/json"
		body, _ = json.Marshal(map[string]string{"handle": t.Handle})
	}
	r, err := http.NewRequestWithContext(s.ctx, "POST", target, bytes.NewReader(body))
	if err != nil {
		return 400
	}
	r.Header.Set("Content-Type", mime)
	r.Header.Set("TTL", "86400")
	r.Header.Set("Urgency", "high")
	resp, err := c.Do(r)
	if errors.Is(err, ErrTarget) {
		return 400
	}
	if err != nil {
		return 0
	}
	io.CopyN(io.Discard, resp.Body, 4096)
	resp.Body.Close()
	return resp.StatusCode
}

// Sweep olvida los buzones cuyo intervalo terminó.
func (s *Sender) Sweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, st := range s.boxes {
		if !st.waiting && time.Now().After(st.next) {
			delete(s.boxes, k)
		}
	}
}

// Close cancela los avisos pendientes y espera a que terminen.
func (s *Sender) Close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.cancel()
	s.wg.Wait()
}
