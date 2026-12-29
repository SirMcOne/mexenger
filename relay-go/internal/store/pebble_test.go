package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/SirMcOne/mexenger/relay-go/internal/wire"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); defer c.mu.Unlock(); c.t = c.t.Add(d) }

const day = 24 * time.Hour

func open(t *testing.T, edit func(*Options)) (*Pebble, *clock, string) {
	t.Helper()
	c := &clock{t: time.Now()}
	opt := DefaultOptions()
	opt.Now = c.now
	if edit != nil {
		edit(&opt)
	}
	dir := t.TempDir()
	p, err := OpenPebble(dir, opt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p, c, dir
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func want(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("error = %v, se esperaba %v", err, target)
	}
}

var box, tok = wire.ID{1}, wire.Hash{2}

func dep(t *testing.T, p *Pebble, n byte, data []byte) {
	t.Helper()
	ok, err := p.Deposit(box, tok, wire.BlobID{n}, data)
	must(t, err)
	if !ok {
		t.Fatal("se esperaba un depósito nuevo")
	}
}
func list(t *testing.T, p *Pebble, after uint64, limit, bytes int) []wire.Message {
	t.Helper()
	m, err := p.List(box, after, limit, bytes)
	must(t, err)
	return m
}

func TestDepositListAck(t *testing.T) {
	p, _, _ := open(t, func(o *Options) { o.MaxMessages = 3 })
	_, err := p.PutBox(box, tok)
	must(t, err)
	_, err = p.Deposit(box, wire.Hash{9}, wire.BlobID{1}, []byte("x"))
	want(t, err, ErrNotFound)
	dep(t, p, 1, []byte("uno"))
	if again, err := p.Deposit(box, tok, wire.BlobID{1}, []byte("uno")); again || err != nil {
		t.Fatal("un reintento idéntico debe ser inocuo", again, err)
	}
	_, err = p.Deposit(box, tok, wire.BlobID{1}, []byte("otro"))
	want(t, err, ErrConflict)
	dep(t, p, 2, []byte("dos"))
	dep(t, p, 3, []byte("tres"))
	_, err = p.Deposit(box, tok, wire.BlobID{4}, []byte("x"))
	want(t, err, ErrFull)

	if m := list(t, p, 0, 10, 1); len(m) != 1 || m[0].Seq != 1 {
		t.Fatal("debe devolver al menos uno", m)
	}
	if m := list(t, p, 1, 10, 100); len(m) != 2 || string(m[0].Data) != "dos" {
		t.Fatal(m)
	}
	must(t, p.Ack(box, []wire.BlobID{{1}, {1}, {2}, {99}}))
	must(t, p.Ack(box, []wire.BlobID{{1}}))
	if m := list(t, p, 0, 10, 100); len(m) != 1 || m[0].Seq != 3 {
		t.Fatal(m)
	}
	r, err := p.box(box)
	must(t, err)
	if r.Count != 1 || r.Bytes != 4 {
		t.Fatalf("contadores descuadrados: %+v", r)
	}
	dep(t, p, 4, []byte("x"))
	if m := list(t, p, 3, 10, 100); len(m) != 1 || m[0].Seq != 4 {
		t.Fatal("seq no debe reutilizarse", m)
	}
}

func TestExpiry(t *testing.T) {
	p, c, _ := open(t, nil)
	_, err := p.PutBox(box, tok)
	must(t, err)
	dep(t, p, 1, []byte("viejo"))
	c.add(13 * day)
	dep(t, p, 2, []byte("nuevo"))
	c.add(2 * day)
	if m := list(t, p, 0, 10, 100); len(m) != 1 || string(m[0].Data) != "nuevo" {
		t.Fatal("lo caducado no se lee aunque no se haya barrido", m)
	}
	_, err = p.Sweep(context.Background())
	must(t, err)
	r, _ := p.box(box)
	if r.Count != 1 || r.Bytes != 5 {
		t.Fatalf("%+v", r)
	}
	c.add(100 * day)
	must(t, p.TouchBox(box)) // Aplaza la caducidad por inactividad.
	c.add(100 * day)
	_, err = p.Sweep(context.Background())
	must(t, err)
	if ok, _ := p.BoxExists(box); !ok {
		t.Fatal("un buzón en uso no caduca")
	}
	c.add(100 * day)
	if ok, _ := p.BoxExists(box); ok {
		t.Fatal("un buzón abandonado caduca")
	}
	_, err = p.Sweep(context.Background())
	must(t, err)
	it, err := p.db.NewIter(nil)
	must(t, err)
	defer it.Close()
	for it.First(); it.Valid(); it.Next() {
		t.Errorf("clave huérfana %q", it.Key()[:1])
	}
}

func TestStaleExpiryIndexKeepsRecreatedBox(t *testing.T) {
	p, c, _ := open(t, nil)
	_, err := p.PutBox(box, tok)
	must(t, err)
	dep(t, p, 1, []byte("a"))
	must(t, p.DeleteBox(box))
	c.add(10 * day)
	_, err = p.PutBox(box, tok)
	must(t, err)
	dep(t, p, 1, []byte("b"))
	c.add(5 * day)
	_, err = p.Sweep(context.Background())
	must(t, err)
	if m := list(t, p, 0, 10, 100); len(m) != 1 {
		t.Fatal("el índice antiguo borró un mensaje vigente")
	}
}

func TestKeyPackagesTakenOnce(t *testing.T) {
	p, _, _ := open(t, nil)
	_, err := p.PutBox(box, tok)
	must(t, err)
	_, err = p.TakeKeyPackage(box, tok)
	want(t, err, ErrGone)
	kps := []wire.KeyPackage{{Data: []byte("último"), LastResort: true}}
	for i := range 50 {
		kps = append(kps, wire.KeyPackage{Data: []byte{byte(i)}})
	}
	must(t, p.AddKeyPackages(box, kps))
	var mu sync.Mutex
	seen := map[string]int{}
	var wg sync.WaitGroup
	for range 60 {
		wg.Go(func() {
			d, err := p.TakeKeyPackage(box, tok)
			if err != nil {
				t.Error(err)
			}
			mu.Lock()
			seen[string(d)]++
			mu.Unlock()
		})
	}
	wg.Wait()
	for k, n := range seen {
		if k != "último" && n != 1 {
			t.Errorf("KeyPackage entregado %d veces", n)
		}
	}
	if len(seen) != 51 || seen["último"] != 10 {
		t.Fatal(len(seen), seen["último"])
	}
}

func TestLogExpiryKeepsHead(t *testing.T) {
	p, c, _ := open(t, nil)
	id, yes := wire.ID{7}, func([]byte) bool { return true }
	_, err := p.CreateLog(id, 5, []byte("pk5"), tok)
	must(t, err)
	e := wire.LogAppend{Data: []byte("c5"), NextWritePK: []byte("pk6"), Sig: []byte("s")}
	_, _, err = p.AppendLog(id, 5, e, func([]byte) bool { return false })
	want(t, err, ErrDenied)
	cur, created, err := p.AppendLog(id, 5, e, yes)
	if cur != 6 || !created || err != nil {
		t.Fatal(cur, created, err)
	}
	if cur, created, err = p.AppendLog(id, 5, e, yes); cur != 6 || created || err != nil {
		t.Fatal("reintento", cur, created, err)
	}
	_, _, err = p.AppendLog(id, 7, e, yes)
	want(t, err, ErrConflict)
	c.add(31 * day)
	_, err = p.Sweep(context.Background())
	must(t, err)
	_, err = p.ReadLog(id, tok, 5, 1000)
	want(t, err, ErrGone)
	page, err := p.ReadLog(id, tok, 6, 1000)
	if err != nil || page.Epoch != 6 || len(page.Entries) != 0 {
		t.Fatal(page, err)
	}
	_, _, err = p.AppendLog(id, 5, e, yes)
	want(t, err, ErrConflict)
	_, _, err = p.AppendLog(id, 6, e, func(pk []byte) bool { return string(pk) == "pk6" })
	must(t, err)
}

// contains busca bytes en todos los archivos, incluidos los WAL.
func contains(t *testing.T, dir string, needle []byte) (found string) {
	t.Helper()
	must(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		b, err := os.ReadFile(path)
		if err == nil && bytes.Contains(b, needle) {
			found = filepath.Base(path)
		}
		return nil
	}))
	return
}

func TestPurgeErasesFromDisk(t *testing.T) {
	p, _, dir := open(t, nil)
	_, err := p.PutBox(box, tok)
	must(t, err)
	data := make([]byte, 1024)
	rand.Read(data)
	dep(t, p, 1, data)
	if contains(t, dir, data[:32]) == "" {
		t.Fatal("la prueba no detecta los datos")
	}
	must(t, p.db.Flush()) // Copia en SST y WAL reciclable.
	must(t, p.Ack(box, []wire.BlobID{{1}}))
	must(t, p.Purge(context.Background()))
	var where string
	for range 100 { // Pebble borra los archivos obsoletos en segundo plano.
		if where = contains(t, dir, data[:32]); where == "" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("los datos siguen en", where)
}

// verify se bloquea dentro de la sección crítica para ensanchar la carrera.
func TestAppendLogIsExclusive(t *testing.T) {
	p, _, _ := open(t, nil)
	id := wire.ID{7}
	_, err := p.CreateLog(id, 0, []byte("pk0"), tok)
	must(t, err)
	slow := func([]byte) bool { time.Sleep(5 * time.Millisecond); return true }
	var mu sync.Mutex
	wins := 0
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			e := wire.LogAppend{Data: []byte{byte(i)}, NextWritePK: []byte("pk1"), Sig: []byte("s")}
			if _, created, _ := p.AppendLog(id, 0, e, slow); created {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d commits aceptados en el mismo epoch", wins)
	}
}

func blobFiles(t *testing.T, dir string) (n int) {
	t.Helper()
	must(t, filepath.WalkDir(filepath.Join(dir, "blobs"), func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			n++
		}
		return err
	}))
	return
}

func TestBlobs(t *testing.T) {
	c, dir, opt := &clock{t: time.Now()}, t.TempDir(), DefaultOptions()
	opt.Now, opt.MaxBlobBytes, opt.MaxBlobTotal = c.now, 10, 15
	p, err := OpenPebble(dir, opt)
	must(t, err)
	other := wire.ID{7}
	for _, b := range []wire.ID{box, other} {
		_, err := p.PutBox(b, tok)
		must(t, err)
	}
	put := func(b wire.ID, n byte, data string) (bool, error) {
		return p.PutBlob(b, wire.ID{n}, wire.Hash{5}, []byte(data))
	}
	read := func(n byte) string {
		f, err := p.OpenBlob(wire.ID{n})
		must(t, err)
		defer f.Close()
		b, err := io.ReadAll(f)
		must(t, err)
		return string(b)
	}
	if ok, err := put(box, 1, "12345678"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, err := put(box, 1, "12345678"); ok || err != nil {
		t.Fatal("un reintento idéntico debe ser inocuo", ok, err)
	}
	_, err = put(box, 1, "otro")
	want(t, err, ErrConflict)
	_, err = put(box, 2, "abc")
	want(t, err, ErrFull) // Cuota del buzón.
	_, err = put(other, 2, "12345678")
	want(t, err, ErrFull) // Cuota total.
	_, err = put(wire.ID{99}, 2, "x")
	want(t, err, ErrNotFound)
	if n := blobFiles(t, dir); n != 1 || read(1) != "12345678" {
		t.Fatal("sobran archivos", n)
	}
	want(t, p.DeleteBlob(wire.ID{1}, wire.Hash{6}), ErrNotFound)
	must(t, p.DeleteBlob(wire.ID{1}, wire.Hash{5}))
	_, err = p.OpenBlob(wire.ID{1})
	want(t, err, ErrNotFound)

	// Subirlo otra vez renueva el plazo; sin eso, caduca y libera la cuota.
	_, err = put(box, 3, "1234567890")
	must(t, err)
	_, err = put(other, 4, "12345")
	must(t, err)
	c.add(10 * day)
	_, err = put(box, 3, "1234567890")
	must(t, err)
	c.add(6 * day)
	_, err = p.OpenBlob(wire.ID{4})
	want(t, err, ErrNotFound)
	_, err = p.Sweep(context.Background())
	must(t, err)
	if read(3) != "1234567890" || blobFiles(t, dir) != 1 || p.blobBytes != 10 {
		t.Fatal("la caducidad no cuadra", blobFiles(t, dir), p.blobBytes)
	}

	// Un arranque recuenta y elimina los restos de un cierre brusco.
	must(t, os.WriteFile(filepath.Join(dir, "blobs", "00", "tmp-1"), []byte("x"), 0o600))
	must(t, os.WriteFile(p.blobPath(wire.ID{8}), []byte("x"), 0o600))
	must(t, p.Close())
	p2, err := OpenPebble(dir, p.opt)
	must(t, err)
	defer p2.Close()
	if blobFiles(t, dir) != 1 || p2.blobBytes != 10 {
		t.Fatal("restos tras arrancar", blobFiles(t, dir), p2.blobBytes)
	}
	// Borrar el buzón no deja la cuenta descuadrada.
	must(t, p2.DeleteBox(box))
	_, err = p2.PutBox(box, tok)
	must(t, err)
	must(t, p2.DeleteBlob(wire.ID{3}, wire.Hash{5}))
	r, err := p2.box(box)
	must(t, err)
	if r.Blobs != 0 || p2.blobBytes != 0 {
		t.Fatal("contadores descuadrados", r.Blobs, p2.blobBytes)
	}
}

func TestBlobQuotaIsAtomic(t *testing.T) {
	p, _, dir := open(t, func(o *Options) { o.MaxBlobBytes = 100 })
	_, err := p.PutBox(box, tok)
	must(t, err)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := range 40 {
		wg.Go(func() {
			if made, err := p.PutBlob(box, wire.ID{byte(i)}, wire.Hash{}, make([]byte, 10)); made && err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if ok != 10 || blobFiles(t, dir) != 10 || p.blobBytes != 100 {
		t.Fatal(ok, blobFiles(t, dir), p.blobBytes)
	}
}
