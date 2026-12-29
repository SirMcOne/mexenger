package push

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SirMcOne/mexenger/relay-go/internal/wire"
)

type fake struct {
	mu sync.Mutex
	m  map[wire.ID][]byte
}

func (f *fake) Push(b wire.ID) ([]byte, error) { f.mu.Lock(); defer f.mu.Unlock(); return f.m[b], nil }
func (f *fake) ClearPush(b wire.ID, old []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if bytes.Equal(f.m[b], old) {
		delete(f.m, b)
	}
	return nil
}

func TestIsPublic(t *testing.T) {
	for a, want := range map[string]bool{"8.8.8.8": true, "2606:4700::1111": true, "127.0.0.1": false, "10.1.1.1": false,
		"169.254.169.254": false, "100.100.100.200": false, "::1": false, "fd00::1": false, "::ffff:127.0.0.1": false,
		"64:ff9b::7f00:1": false, "2002:7f00:1::": false, "0.0.0.0": false, "224.0.0.1": false, "fe80::1": false} {
		if isPublic(netip.MustParseAddr(a)) != want {
			t.Error(a)
		}
	}
}

func TestSSRF(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	s := New(&fake{}, nil, true, func(wire.ID) bool { return false })
	defer s.Close()
	for _, u := range []string{srv.URL, "http://example.org/x", "https://10.0.0.1/", "https://u:p@example.org/", "ftp://a", "https://[::1]/"} {
		if s.Check(Target{Type: "unifiedpush", URL: u}) == nil {
			t.Error("admitido:", u)
		}
	}
	// Un nombre que resuelve a una IP privada supera Check, pero no conecta.
	name := "https://localhost:" + srv.URL[len("https://127.0.0.1:"):]
	if s.Check(Target{Type: "unifiedpush", URL: name}) != nil {
		t.Fatal("un nombre no se puede juzgar sin resolverlo")
	}
	if st := s.post(Target{Type: "unifiedpush", URL: name}); st != 400 || hits.Load() != 0 {
		t.Fatal(st, hits.Load())
	}
	if s.Check(Target{Type: "gateway", URL: srv.URL, Handle: "x"}) == nil {
		t.Error("pasarela fuera de la lista")
	}
}

func TestCoalesceRetryAndGone(t *testing.T) {
	var hits atomic.Int32
	var status atomic.Int32
	status.Store(200)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/v1/push" || string(b) != `{"handle":"h"}` {
			t.Error(r.URL.Path, string(b))
		}
		hits.Add(1)
		w.WriteHeader(int(status.Load()))
	}))
	defer srv.Close()
	box := wire.ID{1}
	raw, _ := json.Marshal(Target{Type: "gateway", URL: srv.URL, Handle: "h"})
	st := &fake{m: map[wire.ID][]byte{box: raw}}
	var online atomic.Bool
	s := New(st, []string{srv.URL}, false, func(wire.ID) bool { return online.Load() })
	defer s.Close()
	s.interval, s.retry = 300*time.Millisecond, []time.Duration{10 * time.Millisecond}
	expect := func(n int32) {
		t.Helper()
		time.Sleep(150 * time.Millisecond)
		if h := hits.Swap(0); h != n {
			t.Fatalf("%d avisos, se esperaban %d", h, n)
		}
	}
	for range 50 {
		s.Notify(box)
	}
	expect(1)
	s.Notify(box) // Dentro del intervalo: se aplaza, no se pierde.
	expect(0)
	time.Sleep(200 * time.Millisecond)
	expect(1)
	time.Sleep(350 * time.Millisecond)
	online.Store(true)
	s.Notify(box)
	expect(0)
	online.Store(false)
	time.Sleep(350 * time.Millisecond)
	status.Store(503)
	s.Notify(box)
	expect(2)
	time.Sleep(350 * time.Millisecond)
	status.Store(404)
	s.Notify(box)
	expect(1)
	if b, _ := st.Push(box); b == nil {
		t.Fatal("una pasarela mal configurada no borra registros")
	}
	time.Sleep(350 * time.Millisecond)
	status.Store(410)
	s.Notify(box)
	expect(1)
	if b, _ := st.Push(box); b != nil {
		t.Fatal("un destino desaparecido se elimina")
	}
}
