package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/SirMcOne/mexenger/relay-go/internal/auth"
	"github.com/SirMcOne/mexenger/relay-go/internal/store"
	"github.com/SirMcOne/mexenger/relay-go/internal/wire"
)

const testHost = "relay.test"

type env struct {
	t    testing.TB
	url  string
	srv  *Server
	skew atomic.Int64
}

func (e *env) now() time.Time { return time.Now().Add(time.Duration(e.skew.Load())) }

func start(t testing.TB, edit func(*Config)) *env {
	e := &env{t: t}
	opt := store.DefaultOptions()
	opt.Now = e.now
	st, err := store.OpenPebble(t.TempDir(), opt)
	if err != nil {
		t.Fatal(err)
	}
	const n = 1_000_000
	cfg := Config{Host: testHost, Now: e.now, Limits: Limits{n, n, n, n, n, n, 50, n, 2}}
	if edit != nil {
		edit(&cfg)
	}
	e.srv = New(cfg, st)
	h := httptest.NewServer(e.srv.Handler())
	e.url = h.URL
	t.Cleanup(func() { e.srv.Close(); h.Close(); st.Close() })
	return e
}

func (e *env) do(method, path, token string, body []byte, hdr ...string) (int, []byte) {
	e.t.Helper()
	r, _ := http.NewRequest(method, e.url+path, bytes.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		e.t.Error(err)
		return 0, nil
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (e *env) expect(status int, method, path, token string, body []byte, hdr ...string) []byte {
	e.t.Helper()
	got, b := e.do(method, path, token, body, hdr...)
	if got != status {
		e.t.Fatalf("%s: estado %d, se esperaba %d: %s", method, got, status, b)
	}
	return b
}

func js(v any) []byte { b, _ := json.Marshal(v); return b }
func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

type mailbox struct {
	sk   ed25519.PrivateKey
	id   wire.ID
	send []byte
}

func newMailbox() mailbox {
	pk, sk, _ := ed25519.GenerateKey(nil)
	return mailbox{sk, auth.MailboxID(pk), random(32)}
}
func (m mailbox) path() string  { return "/v1/box/" + m.id.String() }
func (m mailbox) token() string { return wire.Encode(m.send) }

func (e *env) nonce() []byte {
	var out struct{ Nonce wire.Bytes }
	json.Unmarshal(e.expect(200, "POST", "/v1/challenge", "", nil), &out)
	return out.Nonce
}

func proof(host string, nonce []byte, boxes ...mailbox) []byte {
	var ps []auth.Proof
	for _, m := range boxes {
		ps = append(ps, auth.Proof{PK: wire.Bytes(m.sk.Public().(ed25519.PublicKey)),
			Sig: ed25519.Sign(m.sk, auth.SessionMessage(host, nonce, m.id))})
	}
	return js(map[string]any{"nonce": wire.Bytes(nonce), "boxes": ps})
}

func (e *env) login(boxes ...mailbox) string {
	e.t.Helper()
	var out struct{ Session string }
	json.Unmarshal(e.expect(200, "POST", "/v1/session", "", proof(testHost, e.nonce(), boxes...)), &out)
	return out.Session
}

func (e *env) create(sess string, m mailbox) {
	e.t.Helper()
	h := sha256.Sum256(m.send)
	e.expect(201, "PUT", m.path(), sess, js(map[string]any{"send_token_hash": wire.Bytes(h[:])}))
}

func (e *env) deposit(m mailbox, size int) []byte {
	e.t.Helper()
	blob := random(16)
	e.expect(201, "PUT", m.path()+"/msg/"+wire.Encode(blob), m.token(), random(size))
	return blob
}

func TestMailboxLifecycle(t *testing.T) {
	e := start(t, nil)
	a, b := newMailbox(), newMailbox()
	sess := e.login(a)
	e.create(sess, a)
	msg := a.path() + "/msg"
	blob := random(16)
	put, data := msg+"/"+wire.Encode(blob), random(1024)
	e.expect(201, "PUT", put, a.token(), data)
	e.expect(200, "PUT", put, a.token(), data)
	e.expect(409, "PUT", put, a.token(), random(1024))
	e.expect(400, "PUT", msg+"/"+wire.Encode(random(16)), a.token(), random(1000))
	e.expect(413, "PUT", msg+"/"+wire.Encode(random(16)), a.token(), random(MaxEnvelope+1))

	// Token incorrecto y buzón inexistente no se distinguen.
	_, x := e.do("PUT", put, b.token(), data)
	st, y := e.do("PUT", b.path()+"/msg/"+wire.Encode(blob), b.token(), data)
	if st != 404 || !bytes.Equal(x, y) {
		t.Fatal(st, string(x), string(y))
	}

	e.expect(401, "GET", msg, "", nil)
	e.expect(401, "GET", msg, a.token(), nil)
	e.expect(403, "GET", msg, e.login(b), nil)
	var got []wire.Message
	if err := wire.Unmarshal(e.expect(200, "GET", msg, sess, nil), &got); err != nil || len(got) != 1 || !bytes.Equal(got[0].Data, data) {
		t.Fatal(err, len(got))
	}
	ack := js(map[string]any{"blob_ids": []wire.Bytes{blob}})
	e.expect(204, "POST", a.path()+"/ack", sess, ack)
	e.expect(204, "POST", a.path()+"/ack", sess, ack)
	wire.Unmarshal(e.expect(200, "GET", msg, sess, nil), &got)
	if len(got) != 0 {
		t.Fatal("el mensaje debe desaparecer tras confirmarlo")
	}

	// Rotar el token corta a quien tenía el anterior.
	h := sha256.Sum256(b.send)
	e.expect(200, "PUT", a.path(), sess, js(map[string]any{"send_token_hash": wire.Bytes(h[:])}))
	e.expect(404, "PUT", put, a.token(), data)
	e.expect(204, "DELETE", a.path(), sess, nil)
	e.expect(404, "GET", msg, sess, nil)
	e.expect(400, "GET", "/v1/box/zzz/msg", sess, nil)
}

func TestSessionRejects(t *testing.T) {
	e := start(t, nil)
	m, other := newMailbox(), newMailbox()
	n := e.nonce()
	good := proof(testHost, n, m)
	e.expect(200, "POST", "/v1/session", "", good)
	e.expect(401, "POST", "/v1/session", "", good) // Nonce repetido.
	e.expect(401, "POST", "/v1/session", "", proof("otro.relay", e.nonce(), m))
	e.expect(401, "POST", "/v1/session", "", proof(testHost, random(32), m))
	n = e.nonce()
	forged := js(map[string]any{"nonce": wire.Bytes(n), "boxes": []auth.Proof{{
		PK:  wire.Bytes(other.sk.Public().(ed25519.PublicKey)),
		Sig: ed25519.Sign(m.sk, auth.SessionMessage(testHost, n, other.id))}}})
	e.expect(401, "POST", "/v1/session", "", forged)

	n = e.nonce()
	e.skew.Add(int64(31 * time.Second))
	e.expect(401, "POST", "/v1/session", "", proof(testHost, n, m)) // Nonce caducado.
	sess := e.login(m)
	e.create(sess, m)
	e.skew.Add(int64(16 * time.Minute))
	e.expect(401, "GET", m.path()+"/msg", sess, nil) // Sesión caducada.
}

type logClient struct {
	id   wire.ID
	read []byte
}

func newKey() ed25519.PrivateKey                  { _, sk, _ := ed25519.GenerateKey(nil); return sk }
func pub(sk ed25519.PrivateKey) ed25519.PublicKey { return sk.Public().(ed25519.PublicKey) }

func (e *env) createLog(sess string, sk ed25519.PrivateKey) logClient {
	e.t.Helper()
	l := logClient{wire.ID(random(32)), random(32)}
	h := sha256.Sum256(l.read)
	e.expect(201, "POST", "/v1/log", sess, js(map[string]any{"log_id": wire.Bytes(l.id[:]), "epoch": 0,
		"write_pk": wire.Bytes(pub(sk)), "read_token_hash": wire.Bytes(h[:])}))
	return l
}

func (l logClient) entry(host string, epoch uint64, sk, next ed25519.PrivateKey) []byte {
	data := random(200)
	b, _ := wire.Marshal(wire.LogAppend{Data: data, NextWritePK: pub(next),
		Sig: ed25519.Sign(sk, auth.AppendMessage(host, l.id, epoch, data, pub(next)))})
	return b
}
func (l logClient) at(epoch uint64) string { return fmt.Sprintf("/v1/log/%s/%d", l.id, epoch) }

func TestLogOneCommitPerEpoch(t *testing.T) {
	e := start(t, nil)
	k0 := newKey()
	l := e.createLog(e.login(newMailbox()), k0)
	keys, bodies := make([]ed25519.PrivateKey, 100), make([][]byte, 100)
	for i := range keys {
		keys[i] = newKey()
		bodies[i] = l.entry(testHost, 0, k0, keys[i])
	}
	var wins, conflicts atomic.Int32
	var winner atomic.Int32
	var wg sync.WaitGroup
	for i := range bodies {
		wg.Go(func() {
			switch st, _ := e.do("PUT", l.at(0), "", bodies[i]); st {
			case 201:
				wins.Add(1)
				winner.Store(int32(i))
			case 409:
				conflicts.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 || conflicts.Load() != 99 {
		t.Fatal(wins.Load(), conflicts.Load())
	}
	w := winner.Load()
	e.expect(200, "PUT", l.at(0), "", bodies[w])
	next := newKey()
	// La clave anterior (p. ej. de un miembro eliminado) ya no escribe.
	e.expect(403, "PUT", l.at(1), "", l.entry(testHost, 1, k0, next))
	e.expect(403, "PUT", l.at(1), "", l.entry("otro.relay", 1, keys[w], next))
	e.expect(409, "PUT", l.at(2), "", l.entry(testHost, 2, keys[w], next))
	e.expect(201, "PUT", l.at(1), "", l.entry(testHost, 1, keys[w], next))

	path := "/v1/log/" + l.id.String()
	e.expect(404, "GET", path, wire.Encode(random(32)), nil)
	var page wire.LogPage
	if err := wire.Unmarshal(e.expect(200, "GET", path, wire.Encode(l.read), nil), &page); err != nil {
		t.Fatal(err)
	}
	if page.Epoch != 2 || len(page.Entries) != 2 || page.Entries[1].Epoch != 1 {
		t.Fatal(page.Epoch, len(page.Entries))
	}
}

func TestKeyPackagesAndAccessCode(t *testing.T) {
	e := start(t, func(c *Config) { c.AccessCode = "abc"; c.Limits.KeyPackagesPerHour = 2 })
	m := newMailbox()
	sess := e.login(m)
	h := sha256.Sum256(m.send)
	cfg := js(map[string]any{"send_token_hash": wire.Bytes(h[:])})
	e.expect(403, "PUT", m.path(), sess, cfg)
	e.expect(201, "PUT", m.path(), sess, cfg, "X-Access-Code", "abc")
	e.expect(200, "PUT", m.path(), sess, cfg)
	kps, _ := wire.Marshal([]wire.KeyPackage{{Data: []byte("a")}})
	e.expect(204, "PUT", m.path()+"/kp", sess, kps)
	if b := e.expect(200, "GET", m.path()+"/kp", sess, nil); !strings.Contains(string(b), `"remaining":1`) {
		t.Fatal(string(b))
	}
	if b := e.expect(200, "POST", m.path()+"/kp/take", m.token(), nil); string(b) != "a" {
		t.Fatal(string(b))
	}
	e.expect(410, "POST", m.path()+"/kp/take", m.token(), nil)
	e.expect(429, "POST", m.path()+"/kp/take", m.token(), nil)
}

// ---- WebSocket ----

type ws struct {
	t testing.TB
	c *websocket.Conn
}

func (e *env) ws(sess string) ws {
	e.t.Helper()
	c, _, err := websocket.Dial(context.Background(), e.url+"/v1/listen", nil)
	if err != nil {
		e.t.Fatal(err)
	}
	c.SetReadLimit(1 << 20)
	e.t.Cleanup(func() { c.CloseNow() })
	w := ws{e.t, c}
	w.send(wire.Frame{Type: "auth", Session: sess})
	return w
}
func (w ws) send(f wire.Frame) {
	b, _ := wire.Marshal(f)
	w.c.Write(context.Background(), websocket.MessageBinary, b)
}
func (w ws) recv(d time.Duration) (f wire.Frame, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	_, b, err := w.c.Read(ctx)
	if err == nil {
		err = wire.Unmarshal(b, &f)
	}
	return
}
func (w ws) next(typ string) wire.Frame {
	w.t.Helper()
	f, err := w.recv(10 * time.Second)
	if err != nil || f.Type != typ {
		w.t.Fatalf("se esperaba %q: %q %v", typ, f.Type, err)
	}
	return f
}
func (w ws) ack(f wire.Frame) {
	w.send(wire.Frame{Type: "ack", MailboxID: f.MailboxID, BlobIDs: [][]byte{f.BlobID}})
}

// Depósitos concurrentes con la apertura: cada uno llega exactamente una vez.
func TestWebSocketNoGapNoDuplicate(t *testing.T) {
	e := start(t, nil)
	a, b := newMailbox(), newMailbox()
	sess := e.login(a, b)
	e.create(sess, a)
	e.create(sess, b)
	const total = 300
	var wg sync.WaitGroup
	for g := range 6 {
		wg.Go(func() {
			for i := range total / 6 {
				e.deposit([]mailbox{a, b}[(g+i)%2], 1024)
			}
		})
	}
	w := e.ws(sess)
	w.next("ready")
	seen, last := map[string]bool{}, map[string]uint64{}
	for len(seen) < total {
		f := w.next("msg")
		k := string(f.MailboxID)
		if seen[k+string(f.BlobID)] || f.Seq <= last[k] {
			t.Fatal("duplicado o desordenado")
		}
		seen[k+string(f.BlobID)], last[k] = true, f.Seq
		w.ack(f)
	}
	wg.Wait()
	if f, err := w.recv(200 * time.Millisecond); err == nil {
		t.Fatal("mensaje de más", f.Seq)
	}
}

func TestWebSocketWindowAndRedelivery(t *testing.T) {
	e := start(t, nil)
	m := newMailbox()
	sess := e.login(m)
	e.create(sess, m)
	for range windowMsgs + 1 {
		e.deposit(m, 1024)
	}
	w := e.ws(sess)
	w.next("ready")
	first := w.next("msg")
	for range windowMsgs - 1 {
		w.next("msg")
	}
	// recv cancelado cierra la conexión, así que se confirma antes y se
	// comprueba que el mensaje 65 solo llega gracias a la confirmación.
	time.Sleep(100 * time.Millisecond)
	w.ack(first)
	if f := w.next("msg"); f.Seq != windowMsgs+1 {
		t.Fatal(f.Seq)
	}
	w.c.CloseNow()
	w = e.ws(sess) // Lo no confirmado se vuelve a entregar.
	w.next("ready")
	if f := w.next("msg"); f.Seq != 2 {
		t.Fatal(f.Seq)
	}
}

func TestWebSocketWindowHolds(t *testing.T) {
	e := start(t, nil)
	m := newMailbox()
	sess := e.login(m)
	e.create(sess, m)
	for range windowMsgs + 5 {
		e.deposit(m, 1024)
	}
	w := e.ws(sess)
	w.next("ready")
	for range windowMsgs {
		w.next("msg")
	}
	if _, err := w.recv(300 * time.Millisecond); err == nil {
		t.Fatal("se superó la ventana sin confirmar")
	}
}

func TestWebSocketAuth(t *testing.T) {
	e := start(t, nil)
	m, other := newMailbox(), newMailbox()
	for _, w := range []ws{e.ws("mal"), func() ws {
		w := e.ws(e.login(m))
		w.next("ready")
		w.send(wire.Frame{Type: "ack", MailboxID: other.id[:], BlobIDs: [][]byte{random(16)}})
		return w
	}()} {
		_, err := w.recv(5 * time.Second)
		if c := websocket.CloseStatus(err); c != closeAuth && c != websocket.StatusInternalError {
			t.Fatal(err)
		}
	}
}

func TestPush(t *testing.T) {
	hits := make(chan string, 10)
	gw := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		hits <- string(b)
	}))
	defer gw.Close()
	e := start(t, func(c *Config) { c.PushGateways = []string{gw.URL} })
	m, silent := newMailbox(), newMailbox()
	sess := e.login(m, silent)
	e.create(sess, m)
	e.create(sess, silent)
	target := js(map[string]string{"type": "gateway", "url": gw.URL, "handle": "h1"})
	e.expect(401, "PUT", m.path()+"/push", "", target)
	e.expect(400, "PUT", m.path()+"/push", sess, js(map[string]string{"type": "gateway", "url": "https://otra", "handle": "h"}))
	e.expect(400, "PUT", m.path()+"/push", sess, js(map[string]string{"type": "unifiedpush", "url": "https://example.org"}))
	e.expect(204, "PUT", m.path()+"/push", sess, target)
	quiet := func() {
		e.expect(201, "PUT", m.path()+"/msg/"+wire.Encode(random(16)), m.token(), random(1024), "X-Push", "none")
	}
	none := func() {
		t.Helper()
		select {
		case h := <-hits:
			t.Fatal("aviso inesperado", h)
		case <-time.After(150 * time.Millisecond):
		}
	}
	quiet()
	e.deposit(silent, 1024)
	none()
	w := e.ws(sess)
	w.next("ready")
	e.deposit(silent, 1024)
	none()
	// Confirmado por la conexión: no hay nada que avisar al cerrarla.
	e.deposit(m, 1024)
	for range 4 {
		w.ack(w.next("msg"))
	}
	time.Sleep(50 * time.Millisecond)
	w.c.CloseNow()
	none()
	// Entregado a una conexión que se corta sin confirmar: hay que avisar.
	w = e.ws(sess)
	w.next("ready")
	e.deposit(m, 1024)
	none()
	w.c.CloseNow()
	select {
	case h := <-hits:
		if h != `{"handle":"h1"}` {
			t.Fatal(h)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("falta el aviso")
	}
	e.expect(204, "DELETE", m.path()+"/push", sess, nil)
}

func TestIPKey(t *testing.T) {
	s := &Server{cfg: Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}}
	for _, c := range [][3]string{
		{"1.2.3.4:5", "9.9.9.9", "1.2.3.4"}, // Cliente directo: cabecera ignorada.
		{"10.0.0.1:5", "6.6.6.6, 9.9.9.9", "9.9.9.9"},
		{"10.0.0.1:5", "9.9.9.9, 10.0.0.2", "9.9.9.9"},
		{"10.0.0.1:5", "", "10.0.0.1"},
		{"[2001:db8:1:2:3::4]:5", "", "2001:db8:1:2::/64"},
		{"[::ffff:1.2.3.4]:5", "", "1.2.3.4"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c[0]
		r.Header.Set("X-Forwarded-For", c[1])
		if got := s.ip(r); got != c[2] {
			t.Errorf("%v → %s", c, got)
		}
	}
}

func TestRateLimit(t *testing.T) {
	e := start(t, func(c *Config) { c.Limits.DepositsPerMinBox = 3 })
	m := newMailbox()
	e.create(e.login(m), m)
	for range 3 {
		e.deposit(m, 1024)
	}
	e.expect(429, "PUT", m.path()+"/msg/"+wire.Encode(random(16)), m.token(), random(1024))
}

type syncBuf struct {
	mu sync.Mutex
	bytes.Buffer
}

func (b *syncBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.Buffer.Write(p)
}

func TestLogsHaveNoIdentifiers(t *testing.T) {
	var buf syncBuf
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(old)
	e := start(t, nil)
	m := newMailbox()
	sess := e.login(m)
	e.create(sess, m)
	blob := e.deposit(m, 1024)
	e.do("GET", "/ruta-secreta/"+m.id.String(), sess, nil)
	rec := httptest.NewRecorder()
	e.srv.Internal().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	buf.mu.Lock()
	out := buf.String() + rec.Body.String()
	buf.mu.Unlock()
	if !strings.Contains(out, "/v1/box/{id}/msg/{blob}") {
		t.Fatal("falta la plantilla de ruta")
	}
	for _, s := range []string{m.id.String(), sess, m.token(), wire.Encode(blob), "127.0.0.1", "ruta-secreta"} {
		if strings.Contains(out, s) {
			t.Errorf("filtrado en registros: %s", s)
		}
	}
}

// Ningún cuerpo arbitrario debe provocar un 5xx.
func FuzzBodies(f *testing.F) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	e := start(f, nil)
	m := newMailbox()
	sess := e.login(m)
	e.create(sess, m)
	k := newKey()
	l := e.createLog(sess, k)
	h := e.srv.Handler()
	routes := [][2]string{{"POST", "/v1/session"}, {"PUT", m.path()}, {"POST", m.path() + "/ack"},
		{"PUT", m.path() + "/kp"}, {"POST", "/v1/log"}, {"PUT", l.at(0)}}
	f.Add(byte(0), proof(testHost, random(32), m))
	f.Add(byte(2), []byte(`{"blob_ids":["AAAAAAAAAAAAAAAAAAAAAA"]}`))
	f.Add(byte(5), l.entry(testHost, 0, newKey(), k))
	f.Fuzz(func(t *testing.T, which byte, body []byte) {
		rt := routes[int(which)%len(routes)]
		r := httptest.NewRequest(rt[0], rt[1], bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+sess)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code >= 500 && w.Code != 507 {
			t.Fatal(rt, w.Code)
		}
	})
}

func FuzzFrame(f *testing.F) {
	b, _ := wire.Marshal(wire.Frame{Type: "ack", MailboxID: random(32), BlobIDs: [][]byte{random(16)}})
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		var fr wire.Frame
		if wire.Unmarshal(b, &fr) == nil {
			if _, err := wire.Marshal(fr); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestBlobs(t *testing.T) {
	e := start(t, nil)
	m, other := newMailbox(), newMailbox()
	sess := e.login(m)
	e.create(sess, m)
	id, del, data := random(32), random(32), random(100_000)
	h := sha256.Sum256(del)
	path := "/v1/blob/" + wire.Encode(id)
	put := path + "?box=" + m.id.String()
	hdr := []string{"X-Delete-Token-Hash", wire.Encode(h[:])}

	e.expect(401, "PUT", put, "", data, hdr...)
	e.expect(400, "PUT", path, sess, data, hdr...)
	e.expect(400, "PUT", put, sess, data)
	e.expect(400, "PUT", put, sess, nil, hdr...)
	e.expect(403, "PUT", path+"?box="+other.id.String(), sess, data, hdr...)
	e.expect(413, "PUT", put, sess, make([]byte, MaxBlob+1), hdr...)
	e.expect(404, "GET", path, "", nil)
	e.expect(201, "PUT", put, sess, data, hdr...)
	e.expect(200, "PUT", put, sess, data, hdr...)
	e.expect(409, "PUT", put, sess, data[1:], hdr...)

	if got := e.expect(200, "GET", path, "", nil); !bytes.Equal(got, data) {
		t.Fatal("contenido distinto")
	}
	if got := e.expect(206, "GET", path, "", nil, "Range", "bytes=10-19"); !bytes.Equal(got, data[10:20]) {
		t.Fatal("rango incorrecto")
	}
	e.expect(404, "DELETE", path, wire.Encode(random(32)), nil)
	e.expect(204, "DELETE", path, wire.Encode(del), nil)
	e.expect(404, "GET", path, "", nil)
}

func TestBlobUploadsPerIP(t *testing.T) {
	e := start(t, nil)
	m := newMailbox()
	sess := e.login(m)
	e.create(sess, m)
	del := wire.Encode(random(32))
	// Dos subidas a medias ocupan todo el cupo de esta IP.
	var held []*io.PipeWriter
	done := make(chan int, 2)
	for range 2 {
		pr, pw := io.Pipe()
		held = append(held, pw)
		r, _ := http.NewRequest("PUT", e.url+"/v1/blob/"+wire.Encode(random(32))+"?box="+m.id.String(), pr)
		r.Header.Set("Authorization", "Bearer "+sess)
		r.Header.Set("X-Delete-Token-Hash", del)
		go func() {
			resp, err := http.DefaultClient.Do(r)
			if err != nil {
				done <- 0
				return
			}
			resp.Body.Close()
			done <- resp.StatusCode
		}()
		pw.Write([]byte("x"))
	}
	put := func() int {
		c, _ := e.do("PUT", "/v1/blob/"+wire.Encode(random(32))+"?box="+m.id.String(), sess, []byte("y"), "X-Delete-Token-Hash", del)
		return c
	}
	for i := 0; put() != 429; i++ {
		if i > 200 {
			t.Fatal("el límite no se aplica")
		}
		time.Sleep(5 * time.Millisecond)
	}
	for _, w := range held {
		w.Close()
		if c := <-done; c != 201 {
			t.Fatal(c)
		}
	}
	if c := put(); c != 201 {
		t.Fatal("el cupo no se libera", c)
	}
}
