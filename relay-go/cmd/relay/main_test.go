package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/SirMcOne/mexenger/relay-go/internal/auth"
	"github.com/SirMcOne/mexenger/relay-go/internal/wire"
)

// El binario de pruebas se reejecuta como relay real.
func TestMain(m *testing.M) {
	if os.Getenv("RELAY_CHILD") == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func launch(t *testing.T, dir string) (*exec.Cmd, string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	c := exec.Command(os.Args[0], "-host", "h", "-listen", addr, "-internal", "", "-data", dir)
	c.Env = append(os.Environ(), "RELAY_CHILD=1")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	for range 100 {
		if r, err := http.Get("http://" + addr + "/v1/info"); err == nil {
			r.Body.Close()
			return c, "http://" + addr
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("el relay no arrancó")
	return nil, ""
}

func call(method, url, tok string, body []byte) (int, []byte) {
	r, _ := http.NewRequest(method, url, bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func login(t *testing.T, url string, sk ed25519.PrivateKey) string {
	t.Helper()
	var ch struct{ Nonce wire.Bytes }
	_, b := call("POST", url+"/v1/challenge", "", nil)
	json.Unmarshal(b, &ch)
	pk := sk.Public().(ed25519.PublicKey)
	in, _ := json.Marshal(map[string]any{"nonce": ch.Nonce, "boxes": []auth.Proof{{PK: wire.Bytes(pk),
		Sig: ed25519.Sign(sk, auth.SessionMessage("h", ch.Nonce, auth.MailboxID(pk)))}}})
	st, b := call("POST", url+"/v1/session", "", in)
	var out struct{ Session string }
	json.Unmarshal(b, &out)
	if st != 200 {
		t.Fatal(st, string(b))
	}
	return out.Session
}

// Todo 201 sobrevive a kill -9 en mitad de los depósitos.
func TestKillKeepsAcknowledgedDeposits(t *testing.T) {
	dir := t.TempDir()
	cmd, url := launch(t, dir)
	pk, sk, _ := ed25519.GenerateKey(nil)
	send := make([]byte, 32)
	rand.Read(send)
	h := sha256.Sum256(send)
	id := auth.MailboxID(pk)
	box := "/v1/box/" + id.String()
	cfg, _ := json.Marshal(map[string]any{"send_token_hash": wire.Bytes(h[:])})
	if st, b := call("PUT", url+box, login(t, url, sk), cfg); st != 201 {
		t.Fatal(st, string(b))
	}
	var mu sync.Mutex
	saved := map[string][]byte{}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				blob, data := make([]byte, 16), make([]byte, 1024)
				rand.Read(blob)
				rand.Read(data)
				st, _ := call("PUT", url+box+"/msg/"+wire.Encode(blob), wire.Encode(send), data)
				if st != 201 {
					return // Proceso muerto o límite alcanzado.
				}
				mu.Lock()
				saved[string(blob)] = data
				n := len(saved)
				mu.Unlock()
				if n == 50 {
					cmd.Process.Signal(syscall.SIGKILL)
				}
			}
		})
	}
	wg.Wait()
	cmd.Wait()
	if len(saved) < 50 {
		t.Fatal("no hubo suficientes depósitos", len(saved))
	}
	cmd, url = launch(t, dir)
	st, b := call("GET", url+box+"/msg?limit=1000", login(t, url, sk), nil)
	var got []wire.Message
	if err := wire.Unmarshal(b, &got); st != 200 || err != nil {
		t.Fatal(st, err)
	}
	found := map[string][]byte{}
	for _, m := range got {
		found[string(m.BlobID)] = m.Data
	}
	for k, v := range saved {
		if !bytes.Equal(found[k], v) {
			t.Fatal("se perdió un depósito confirmado")
		}
	}
	cmd.Process.Signal(syscall.SIGTERM)
	if err := cmd.Wait(); err != nil {
		t.Fatal("cierre ordenado:", err)
	}
}
