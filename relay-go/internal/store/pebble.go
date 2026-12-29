package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/cockroachdb/pebble/v2"
	"github.com/cockroachdb/pebble/v2/vfs"

	"github.com/SirMcOne/mexenger/relay-go/internal/wire"
)

// Prefijos de clave. Todos los componentes son de ancho fijo.
const (
	pBox   = 'b' // box            → boxRec
	pMsg   = 'm' // box seq        → expira(8) blob(16) datos
	pIdem  = 'i' // box blob       → seq(8) hash(32)
	pKP    = 'k' // box n          → expira(8) datos
	pLast  = 'r' // box            → datos (last_resort)
	pLog   = 'l' // log            → logRec
	pEntry = 'e' // log epoch      → entryRec
	pBlob  = 'f' // blob           → blobRec
	pExp   = 'x' // expira clave   → vacío
)

const memTables = 2

type boxRec struct {
	Token   []byte `cbor:"t"`
	NextSeq uint64 `cbor:"s"`
	Count   uint32 `cbor:"c"`
	Bytes   uint64 `cbor:"b"`
	NextKP  uint64 `cbor:"n"`
	KPs     uint32 `cbor:"k"`
	Expires int64  `cbor:"x"`
	Push    []byte `cbor:"p,omitempty"`
	Blobs   uint64 `cbor:"f,omitempty"` // Bytes de blobs activos.
}

type logRec struct {
	Epoch   uint64 `cbor:"e"`
	WritePK []byte `cbor:"w"`
	Token   []byte `cbor:"t"`
	Expires int64  `cbor:"x"`
}

type entryRec struct {
	wire.LogAppend
	Expires int64 `cbor:"x"`
}

type Pebble struct {
	db    *pebble.DB
	opt   Options
	boxes [256]sync.Mutex // Por el primer byte del ID.
	logs  [256]sync.Mutex
	blobs [256]sync.Mutex // Se toma antes que el del buzón.
	purge sync.Mutex

	blobDir   string
	blobMu    sync.Mutex
	blobBytes uint64 // Total en disco.
}

var _ Store = (*Pebble)(nil)

// noReuseFS evita que un WAL reciclado conserve mensajes ya borrados.
type noReuseFS struct{ vfs.FS }

func (f noReuseFS) ReuseForWrite(old, name string, c vfs.DiskWriteCategory) (vfs.File, error) {
	if err := f.FS.Remove(old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return f.FS.Create(name, c)
}

// quietLogger descarta el detalle interno, que podría incluir claves.
type quietLogger struct{}

func (quietLogger) Infof(string, ...any)  {}
func (quietLogger) Errorf(string, ...any) { slog.Error("error interno de almacenamiento") }
func (quietLogger) Fatalf(string, ...any) {
	slog.Error("error fatal de almacenamiento")
	os.Exit(1)
}

func OpenPebble(dir string, opt Options) (*Pebble, error) {
	db, err := pebble.Open(dir, &pebble.Options{
		FS:                          noReuseFS{vfs.Default},
		Logger:                      quietLogger{},
		FormatMajorVersion:          pebble.FormatNewest,
		MemTableSize:                16 << 20,
		MemTableStopWritesThreshold: memTables,
	})
	if err != nil {
		return nil, err
	}
	p := &Pebble{db: db, opt: opt, blobDir: filepath.Join(dir, "blobs")}
	if err := p.recoverBlobs(); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return p, nil
}

func (p *Pebble) Close() error { return p.db.Close() }

func key(prefix byte, id wire.ID, rest ...byte) []byte {
	return append(append(append(make([]byte, 0, 49), prefix), id[:]...), rest...)
}
func u64(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
func expKey(at int64, k []byte) []byte {
	return append(append([]byte{pExp}, u64(uint64(at))...), k...)
}

func (p *Pebble) nowMS() int64                   { return p.opt.Now().UnixMilli() }
func (p *Pebble) expiry(ttl time.Duration) int64 { return p.opt.Now().Add(ttl).UnixMilli() }
func sameHash(a []byte, b wire.Hash) bool        { return subtle.ConstantTimeCompare(a, b[:]) == 1 }
func lock(l *[256]sync.Mutex, id wire.ID) func() { m := &l[id[0]]; m.Lock(); return m.Unlock }

// batch acumula el primer error para comprobarlo una vez.
type batch struct {
	*pebble.Batch
	err error
}

func (p *Pebble) batch() *batch { return &batch{Batch: p.db.NewBatch()} }
func (b *batch) set(k, v []byte) {
	if b.err == nil {
		b.err = b.Set(k, v, nil)
	}
}
func (b *batch) del(k []byte) {
	if b.err == nil {
		b.err = b.Delete(k, nil)
	}
}
func (b *batch) delPrefix(prefix byte, id wire.ID) {
	if b.err == nil {
		b.err = b.DeleteRange(key(prefix, id), upper(key(prefix, id)), nil)
	}
}
func (b *batch) put(k []byte, v any) {
	if b.err != nil {
		return
	}
	var raw []byte
	if raw, b.err = wire.Marshal(v); b.err == nil {
		b.set(k, raw)
	}
}
func (b *batch) commit() error {
	if b.err != nil {
		return b.err
	}
	return b.Commit(pebble.Sync)
}

// upper devuelve la primera clave posterior a todas las que empiezan por k.
func upper(k []byte) []byte {
	u := bytes.Clone(k)
	for i := len(u) - 1; i >= 0; i-- {
		if u[i]++; u[i] != 0 {
			return u[:i+1]
		}
	}
	return nil
}

func (p *Pebble) get(k []byte) ([]byte, error) {
	v, c, err := p.db.Get(k)
	if errors.Is(err, pebble.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return bytes.Clone(v), nil
}

func (p *Pebble) load(k []byte, dst any) error {
	raw, err := p.get(k)
	if err != nil {
		return err
	}
	return wire.Unmarshal(raw, dst)
}

func (p *Pebble) box(id wire.ID) (r boxRec, err error) {
	if err = p.load(key(pBox, id), &r); err == nil && r.Expires <= p.nowMS() {
		err = ErrNotFound
	}
	return
}

func (p *Pebble) boxWithToken(id wire.ID, tok wire.Hash) (boxRec, error) {
	r, err := p.box(id)
	if err == nil && !sameHash(r.Token, tok) {
		err = ErrNotFound
	}
	return r, err
}

func (p *Pebble) log(id wire.ID) (r logRec, err error) {
	if err = p.load(key(pLog, id), &r); err == nil && r.Expires <= p.nowMS() {
		err = ErrNotFound
	}
	return
}

// renew aplaza la caducidad por inactividad, como máximo una vez al día.
func (p *Pebble) renew(b *batch, k []byte, expires *int64) bool {
	next := p.expiry(p.opt.IdleTTL)
	if next-*expires < (24 * time.Hour).Milliseconds() {
		return false
	}
	if *expires != 0 {
		b.del(expKey(*expires, k))
	}
	*expires = next
	b.set(expKey(next, k), nil)
	return true
}

// ---- Buzones ----

func (p *Pebble) BoxExists(id wire.ID) (bool, error) {
	_, err := p.box(id)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

func (p *Pebble) PutBox(id wire.ID, tok wire.Hash) (bool, error) {
	defer lock(&p.boxes, id)()
	b := p.batch()
	defer b.Close()
	r, err := p.box(id)
	created := errors.Is(err, ErrNotFound)
	if err != nil && !created {
		return false, err
	}
	if created {
		p.wipeBox(b, id) // Restos de un buzón caducado sin barrer.
		r = boxRec{NextSeq: 1, NextKP: 1}
	}
	r.Token = tok[:]
	p.renew(b, key(pBox, id), &r.Expires)
	b.put(key(pBox, id), r)
	return created, b.commit()
}

func (p *Pebble) wipeBox(b *batch, id wire.ID) {
	for _, x := range []byte{pBox, pMsg, pIdem, pKP, pLast} {
		b.delPrefix(x, id)
	}
}

func (p *Pebble) DeleteBox(id wire.ID) error {
	defer lock(&p.boxes, id)()
	b := p.batch()
	defer b.Close()
	p.wipeBox(b, id)
	return b.commit()
}

func (p *Pebble) TouchBox(id wire.ID) error {
	defer lock(&p.boxes, id)()
	r, err := p.box(id)
	if errors.Is(err, ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	b := p.batch()
	defer b.Close()
	if !p.renew(b, key(pBox, id), &r.Expires) {
		return nil
	}
	b.put(key(pBox, id), r)
	return b.commit()
}

func (p *Pebble) SetPush(id wire.ID, target []byte) error {
	return p.updatePush(id, target, func([]byte) bool { return true })
}

func (p *Pebble) ClearPush(id wire.ID, old []byte) error {
	return p.updatePush(id, nil, func(cur []byte) bool { return bytes.Equal(cur, old) })
}

func (p *Pebble) updatePush(id wire.ID, target []byte, when func([]byte) bool) error {
	defer lock(&p.boxes, id)()
	r, err := p.box(id)
	if err != nil || !when(r.Push) {
		return err
	}
	r.Push = target
	b := p.batch()
	defer b.Close()
	b.put(key(pBox, id), r)
	return b.commit()
}

func (p *Pebble) Push(id wire.ID) ([]byte, error) {
	r, err := p.box(id)
	return r.Push, err
}

func (p *Pebble) CheckSendToken(id wire.ID, tok wire.Hash) error {
	_, err := p.boxWithToken(id, tok)
	return err
}

func (p *Pebble) Deposit(id wire.ID, tok wire.Hash, blob wire.BlobID, data []byte) (bool, error) {
	defer lock(&p.boxes, id)()
	r, err := p.boxWithToken(id, tok)
	if err != nil {
		return false, err
	}
	h := sha256.Sum256(data)
	switch old, err := p.get(key(pIdem, id, blob[:]...)); {
	case err == nil:
		if bytes.Equal(old[8:], h[:]) {
			return false, nil
		}
		return false, ErrConflict
	case !errors.Is(err, ErrNotFound):
		return false, err
	}
	if r.Count >= p.opt.MaxMessages || r.Bytes+uint64(len(data)) > p.opt.MaxBytes {
		return false, ErrFull
	}
	b := p.batch()
	defer b.Close()
	seq, exp := u64(r.NextSeq), p.expiry(p.opt.MessageTTL)
	mk := key(pMsg, id, seq...)
	val := make([]byte, 0, 24+len(data))
	val = append(append(append(val, u64(uint64(exp))...), blob[:]...), data...)
	b.set(mk, val)
	b.set(key(pIdem, id, blob[:]...), append(seq, h[:]...))
	b.set(expKey(exp, mk), nil)
	r.NextSeq++
	r.Count++
	r.Bytes += uint64(len(data))
	b.put(key(pBox, id), r)
	return true, b.commit()
}

func (p *Pebble) List(id wire.ID, after uint64, limit, maxBytes int) ([]wire.Message, error) {
	if _, err := p.box(id); err != nil {
		return nil, err
	}
	out := []wire.Message{}
	if after == math.MaxUint64 || limit <= 0 {
		return out, nil
	}
	it, err := p.db.NewIter(&pebble.IterOptions{
		LowerBound: key(pMsg, id, u64(after+1)...), UpperBound: upper(key(pMsg, id))})
	if err != nil {
		return nil, err
	}
	defer it.Close()
	now, total := p.nowMS(), 0
	for it.First(); it.Valid() && len(out) < limit; it.Next() {
		v, err := it.ValueAndErr()
		if err != nil {
			return nil, err
		}
		if int64(binary.BigEndian.Uint64(v)) <= now {
			continue
		}
		if total += len(v) - 24; total > maxBytes && len(out) > 0 {
			break
		}
		out = append(out, wire.Message{Seq: binary.BigEndian.Uint64(it.Key()[33:]),
			BlobID: bytes.Clone(v[8:24]), Data: bytes.Clone(v[24:])})
	}
	return out, it.Error()
}

func (p *Pebble) Ack(id wire.ID, blobs []wire.BlobID) error {
	defer lock(&p.boxes, id)()
	r, err := p.box(id)
	if err != nil {
		return err
	}
	b := p.batch()
	defer b.Close()
	seen := map[wire.BlobID]bool{}
	for _, blob := range blobs {
		if seen[blob] {
			continue
		}
		seen[blob] = true
		idem, err := p.get(key(pIdem, id, blob[:]...))
		if errors.Is(err, ErrNotFound) {
			continue
		} else if err != nil {
			return err
		}
		if err := p.dropMessage(b, &r, id, idem[:8]); err != nil {
			return err
		}
	}
	if b.Empty() {
		return b.err
	}
	b.put(key(pBox, id), r)
	return b.commit()
}

func (p *Pebble) dropMessage(b *batch, r *boxRec, id wire.ID, seq []byte) error {
	mk := key(pMsg, id, seq...)
	v, err := p.get(mk)
	if err != nil {
		return err
	}
	b.del(mk)
	b.del(key(pIdem, id, v[8:24]...))
	b.del(expKey(int64(binary.BigEndian.Uint64(v)), mk))
	r.Count--
	r.Bytes -= uint64(len(v) - 24)
	return nil
}

// ---- KeyPackages ----

func (p *Pebble) AddKeyPackages(id wire.ID, kps []wire.KeyPackage) error {
	defer lock(&p.boxes, id)()
	r, err := p.box(id)
	if err != nil {
		return err
	}
	b := p.batch()
	defer b.Close()
	exp := p.expiry(p.opt.KeyPackageTTL)
	for _, kp := range kps {
		if kp.LastResort {
			b.set(key(pLast, id), kp.Data)
			continue
		}
		if r.KPs >= p.opt.MaxKP {
			return ErrFull
		}
		k := key(pKP, id, u64(r.NextKP)...)
		b.set(k, append(u64(uint64(exp)), kp.Data...))
		b.set(expKey(exp, k), nil)
		r.NextKP++
		r.KPs++
	}
	b.put(key(pBox, id), r)
	return b.commit()
}

func (p *Pebble) CountKeyPackages(id wire.ID) (uint32, error) {
	r, err := p.box(id)
	return r.KPs, err
}

func (p *Pebble) TakeKeyPackage(id wire.ID, tok wire.Hash) ([]byte, error) {
	defer lock(&p.boxes, id)()
	r, err := p.boxWithToken(id, tok)
	if err != nil {
		return nil, err
	}
	it, err := p.db.NewIter(&pebble.IterOptions{
		LowerBound: key(pKP, id), UpperBound: upper(key(pKP, id))})
	if err != nil {
		return nil, err
	}
	defer it.Close()
	for it.First(); it.Valid(); it.Next() {
		v, err := it.ValueAndErr()
		if err != nil {
			return nil, err
		}
		exp := int64(binary.BigEndian.Uint64(v))
		if exp <= p.nowMS() {
			continue
		}
		data, k := bytes.Clone(v[8:]), bytes.Clone(it.Key())
		b := p.batch()
		defer b.Close()
		b.del(k)
		b.del(expKey(exp, k))
		r.KPs--
		b.put(key(pBox, id), r)
		return data, b.commit()
	}
	if err := it.Error(); err != nil {
		return nil, err
	}
	data, err := p.get(key(pLast, id))
	if errors.Is(err, ErrNotFound) {
		return nil, ErrGone
	}
	return data, err
}

// ---- Log de commits ----

func (p *Pebble) CreateLog(id wire.ID, epoch uint64, writePK []byte, tok wire.Hash) (bool, error) {
	defer lock(&p.logs, id)()
	switch r, err := p.log(id); {
	case err == nil:
		if r.Epoch == epoch && bytes.Equal(r.WritePK, writePK) && sameHash(r.Token, tok) {
			return false, nil
		}
		return false, ErrConflict
	case !errors.Is(err, ErrNotFound):
		return false, err
	}
	b := p.batch()
	defer b.Close()
	b.delPrefix(pEntry, id)
	r := logRec{Epoch: epoch, WritePK: writePK, Token: tok[:]}
	p.renew(b, key(pLog, id), &r.Expires)
	b.put(key(pLog, id), r)
	return true, b.commit()
}

func (p *Pebble) AppendLog(id wire.ID, epoch uint64, e wire.LogAppend, verify func([]byte) bool) (uint64, bool, error) {
	defer lock(&p.logs, id)()
	r, err := p.log(id)
	if err != nil {
		return 0, false, err
	}
	ek := key(pEntry, id, u64(epoch)...)
	var old entryRec
	switch err := p.load(ek, &old); {
	case err == nil:
		if bytes.Equal(old.Data, e.Data) && bytes.Equal(old.NextWritePK, e.NextWritePK) && bytes.Equal(old.Sig, e.Sig) {
			return r.Epoch, false, nil
		}
		return r.Epoch, false, ErrConflict
	case !errors.Is(err, ErrNotFound):
		return 0, false, err
	}
	if epoch != r.Epoch || epoch == math.MaxUint64 {
		return r.Epoch, false, ErrConflict
	}
	if !verify(r.WritePK) {
		return r.Epoch, false, ErrDenied
	}
	b := p.batch()
	defer b.Close()
	exp := p.expiry(p.opt.LogTTL)
	b.put(ek, entryRec{e, exp})
	b.set(expKey(exp, ek), nil)
	r.Epoch++
	r.WritePK = e.NextWritePK
	p.renew(b, key(pLog, id), &r.Expires)
	b.put(key(pLog, id), r)
	return r.Epoch, true, b.commit()
}

func (p *Pebble) ReadLog(id wire.ID, tok wire.Hash, from uint64, maxBytes int) (wire.LogPage, error) {
	defer lock(&p.logs, id)()
	r, err := p.log(id)
	if err != nil {
		return wire.LogPage{}, err
	}
	if !sameHash(r.Token, tok) {
		return wire.LogPage{}, ErrNotFound
	}
	b := p.batch()
	defer b.Close()
	if p.renew(b, key(pLog, id), &r.Expires) {
		b.put(key(pLog, id), r)
		if err := b.commit(); err != nil {
			return wire.LogPage{}, err
		}
	}
	page := wire.LogPage{Epoch: r.Epoch, Entries: []wire.LogEntry{}}
	for total := 0; from < r.Epoch && len(page.Entries) < 1000; from++ {
		var e entryRec
		err := p.load(key(pEntry, id, u64(from)...), &e)
		if errors.Is(err, ErrNotFound) || err == nil && e.Expires <= p.nowMS() {
			return wire.LogPage{}, ErrGone
		} else if err != nil {
			return wire.LogPage{}, err
		}
		if total += len(e.Data); total > maxBytes && len(page.Entries) > 0 {
			break
		}
		page.Entries = append(page.Entries, wire.LogEntry{Epoch: from, Data: e.Data, NextWritePK: e.NextWritePK, Sig: e.Sig})
	}
	return page, nil
}

// ---- Mantenimiento ----

// Sweep elimina lo caducado siguiendo el índice de caducidad.
func (p *Pebble) Sweep(ctx context.Context) (int, error) {
	n, from := 0, []byte{pExp}
	end := expKey(p.nowMS()+1, nil)
	for {
		keys, err := p.expired(from, end, 500)
		if err != nil || len(keys) == 0 {
			return n, err
		}
		for _, k := range keys {
			if err := ctx.Err(); err != nil {
				return n, err
			}
			if err := p.expire(k); err != nil {
				return n, err
			}
			n++
		}
		from = append(keys[len(keys)-1], 0)
	}
}

func (p *Pebble) expired(from, end []byte, limit int) ([][]byte, error) {
	it, err := p.db.NewIter(&pebble.IterOptions{LowerBound: from, UpperBound: end})
	if err != nil {
		return nil, err
	}
	defer it.Close()
	var keys [][]byte
	for it.First(); it.Valid() && len(keys) < limit; it.Next() {
		keys = append(keys, bytes.Clone(it.Key()))
	}
	return keys, it.Error()
}

// expire vuelve a leer el registro: el índice puede haber quedado obsoleto.
func (p *Pebble) expire(xk []byte) error {
	k := xk[9:]
	id := wire.ID(k[1:33])
	if k[0] == pBlob {
		return p.expireBlob(id, xk)
	}
	locks := &p.boxes
	if k[0] == pLog || k[0] == pEntry {
		locks = &p.logs
	}
	defer lock(locks, id)()
	b := p.batch()
	defer b.Close()
	b.del(xk)
	now := p.nowMS()
	raw, err := p.get(k)
	if errors.Is(err, ErrNotFound) {
		return b.commit()
	} else if err != nil {
		return err
	}
	switch k[0] {
	case pBox:
		var r boxRec
		if err := wire.Unmarshal(raw, &r); err != nil {
			return err
		}
		if r.Expires <= now {
			p.wipeBox(b, id)
		}
	case pLog:
		var r logRec
		if err := wire.Unmarshal(raw, &r); err != nil {
			return err
		}
		if r.Expires <= now {
			b.del(k)
			b.delPrefix(pEntry, id)
		}
	case pEntry:
		var e entryRec
		if err := wire.Unmarshal(raw, &e); err != nil {
			return err
		}
		if e.Expires <= now {
			b.del(k)
		}
	case pMsg, pKP:
		if int64(binary.BigEndian.Uint64(raw)) > now {
			break
		}
		var r boxRec
		if err := p.load(key(pBox, id), &r); err != nil {
			return err
		}
		if k[0] == pMsg {
			if err := p.dropMessage(b, &r, id, k[33:]); err != nil {
				return err
			}
		} else {
			b.del(k)
			r.KPs--
		}
		b.put(key(pBox, id), r)
	}
	return b.commit()
}

// Purge rota los WAL hasta expulsar los reciclados y compacta todo.
func (p *Pebble) Purge(ctx context.Context) error {
	p.purge.Lock()
	defer p.purge.Unlock()
	for range memTables + 2 {
		if err := p.db.Set([]byte{'z'}, nil, pebble.Sync); err != nil {
			return err
		}
		if err := p.db.Flush(); err != nil {
			return err
		}
	}
	return p.db.Compact(ctx, []byte{0}, []byte{0xff}, true)
}
