package gateway

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakeNotifier struct {
	got []string
	err error
}

func (f *fakeNotifier) Ping(_ context.Context, t string) error {
	f.got = append(f.got, t)
	return f.err
}

func post(h http.Handler, path string, v any) *httptest.ResponseRecorder {
	b, _ := json.Marshal(v)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", path, strings.NewReader(string(b))))
	return w
}

func TestHandles(t *testing.T) {
	n := &fakeNotifier{}
	g, err := New(make([]byte, 32), n)
	if err != nil {
		t.Fatal(err)
	}
	h := g.Handler()
	handles := func(tok string, c int) (out struct{ Handles []string }) {
		json.Unmarshal(post(h, "/v1/handles", map[string]any{"token": tok, "count": c}).Body.Bytes(), &out)
		return
	}
	a, b := handles("corto", 2).Handles, handles(strings.Repeat("x", 400), 1).Handles
	if len(a) != 2 || a[0] == a[1] || len(a[0]) != len(b[0]) {
		t.Fatal("los handles deben ser distintos y de igual longitud")
	}
	push := func(s string) int { return post(h, "/v1/push", map[string]string{"handle": s}).Code }
	if push(a[0]) != 204 || push(a[1]) != 204 || n.got[0] != "corto" || n.got[1] != "corto" {
		t.Fatal(n.got)
	}
	if push(a[0][:len(a[0])-2]+"AA") != 410 || push("") != 410 {
		t.Fatal("handle falso")
	}
	n.err = ErrGone
	if push(a[0]) != 410 {
		t.Fatal("dispositivo desaparecido")
	}
	g.now = func() time.Time { return time.Now().Add(HandleTTL + time.Hour) }
	n.got = nil
	if push(a[0]) != 410 || n.got != nil {
		t.Fatal("handle caducado")
	}
	for _, bad := range []any{map[string]any{"token": "", "count": 1}, map[string]any{"token": "x", "count": 1000}, 3} {
		if c := post(h, "/v1/handles", bad).Code; c != 400 {
			t.Fatal(c)
		}
	}
}

func TestFCM(t *testing.T) {
	reply, code := "{}", 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/v1/projects/p/messages:send" || !strings.Contains(string(b), `"token":"tok"`) ||
			!strings.Contains(string(b), `"priority":"HIGH"`) || strings.Contains(string(b), "notification") {
			t.Error(r.URL.Path, string(b))
		}
		w.WriteHeader(code)
		io.WriteString(w, reply)
	}))
	defer srv.Close()
	f := FCM{srv.Client(), "p", srv.URL}
	if err := f.Ping(t.Context(), "tok"); err != nil {
		t.Fatal(err)
	}
	reply, code = `{"error":{"status":"NOT_FOUND"}}`, 404
	if err := f.Ping(t.Context(), "tok"); err == nil || err == ErrGone {
		t.Fatal("un proyecto mal configurado no elimina dispositivos", err)
	}
	reply = `{"error":{"details":[{"errorCode":"UNREGISTERED"}]}}`
	if err := f.Ping(t.Context(), "tok"); err != ErrGone {
		t.Fatal(err)
	}
}
