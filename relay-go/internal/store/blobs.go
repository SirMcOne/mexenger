package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/cockroachdb/pebble/v2"

	"github.com/SirMcOne/mexenger/relay-go/internal/wire"
)

// Los blobs son archivos; Pebble guarda su registro. Un archivo sin registro
// es un resto de un cierre brusco y se elimina al arrancar.

type blobRec struct {
	Box     []byte `cbor:"b"` // Buzón al que se carga la cuota.
	Size    uint64 `cbor:"s"`
	Hash    []byte `cbor:"h"`
	Delete  []byte `cbor:"d"`
	Expires int64  `cbor:"x"`
}

const tmpPrefix = "tmp-"

func (p *Pebble) blobPath(id wire.ID) string {
	n := hex.EncodeToString(id[:])
	return filepath.Join(p.blobDir, n[:2], n)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// recoverBlobs prepara las carpetas, suma lo ocupado y elimina restos.
func (p *Pebble) recoverBlobs() error {
	for i := range 256 {
		if err := os.MkdirAll(filepath.Join(p.blobDir, hex.EncodeToString([]byte{byte(i)})), 0o700); err != nil {
			return err
		}
	}
	if err := syncDir(p.blobDir); err != nil {
		return err
	}
	return filepath.WalkDir(p.blobDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if b, err := hex.DecodeString(d.Name()); err == nil && len(b) == 32 {
			var r blobRec
			switch err := p.load(key(pBlob, wire.ID(b)), &r); {
			case err == nil:
				p.blobBytes += r.Size
				return nil
			case !errors.Is(err, ErrNotFound):
				return err
			}
		}
		return os.Remove(path)
	})
}

func (p *Pebble) blob(id wire.ID) (r blobRec, err error) {
	if err = p.load(key(pBlob, id), &r); err == nil && r.Expires <= p.nowMS() {
		err = ErrNotFound
	}
	return
}

func (p *Pebble) PutBlob(box, id wire.ID, del wire.Hash, data []byte) (bool, error) {
	defer lock(&p.blobs, id)()
	h, size := sha256.Sum256(data), uint64(len(data))
	bk := key(pBlob, id)
	switch r, err := p.blob(id); {
	case err == nil:
		if !bytes.Equal(r.Hash, h[:]) {
			return false, ErrConflict
		}
		// Quien vuelve a subirlo lo necesita todo el plazo.
		b := p.batch()
		defer b.Close()
		b.del(expKey(r.Expires, bk))
		r.Expires = p.expiry(p.opt.BlobTTL)
		b.set(expKey(r.Expires, bk), nil)
		b.put(bk, r)
		return false, b.commit()
	case !errors.Is(err, ErrNotFound):
		return false, err
	}
	if err := p.dropBlob(id); err != nil { // Caducado y aún sin barrer.
		return false, err
	}

	// Reservar antes de escribir: las subidas simultáneas no exceden la cuota.
	if err := p.chargeBlob(box, size); err != nil {
		return false, err
	}
	done := false
	defer func() {
		if !done {
			p.refundBlob(size)
		}
	}()
	path := p.blobPath(id)
	if err := writeFile(path, data); err != nil {
		return false, err
	}
	err := func() error {
		defer lock(&p.boxes, box)()
		b := p.batch()
		defer b.Close()
		r, err := p.box(box)
		if err != nil {
			return err
		}
		if r.Blobs+size > p.opt.MaxBlobBytes {
			return ErrFull
		}
		r.Blobs += size
		b.put(key(pBox, box), r)
		rec := blobRec{Box: box[:], Size: size, Hash: h[:], Delete: del[:], Expires: p.expiry(p.opt.BlobTTL)}
		b.put(bk, rec)
		b.set(expKey(rec.Expires, bk), nil)
		return b.commit()
	}()
	if err != nil {
		os.Remove(path)
		return false, err
	}
	done = true
	return true, nil
}

// chargeBlob reserva espacio total y rechaza pronto un buzón lleno.
func (p *Pebble) chargeBlob(box wire.ID, size uint64) error {
	r, err := p.box(box)
	if err != nil {
		return err
	}
	p.blobMu.Lock()
	defer p.blobMu.Unlock()
	if r.Blobs+size > p.opt.MaxBlobBytes || p.blobBytes+size > p.opt.MaxBlobTotal {
		return ErrFull
	}
	p.blobBytes += size
	return nil
}

func (p *Pebble) refundBlob(size uint64) {
	p.blobMu.Lock()
	defer p.blobMu.Unlock()
	p.blobBytes -= min(size, p.blobBytes)
}

func writeFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, tmpPrefix)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close()); err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
		return err
	}
	return syncDir(dir)
}

func (p *Pebble) OpenBlob(id wire.ID) (*os.File, error) {
	defer lock(&p.blobs, id)()
	if _, err := p.blob(id); err != nil {
		return nil, err
	}
	return os.Open(p.blobPath(id))
}

func (p *Pebble) DeleteBlob(id wire.ID, del wire.Hash) error {
	defer lock(&p.blobs, id)()
	r, err := p.blob(id)
	if err != nil {
		return err
	}
	if !sameHash(r.Delete, del) {
		return ErrNotFound
	}
	return p.dropBlob(id)
}

// dropBlob elimina registro y archivo, exista o no. Con el blob bloqueado.
func (p *Pebble) dropBlob(id wire.ID) error {
	bk := key(pBlob, id)
	var r blobRec
	if err := p.load(bk, &r); errors.Is(err, ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	box := wire.ID(r.Box)
	err := func() error {
		defer lock(&p.boxes, box)()
		b := p.batch()
		defer b.Close()
		b.del(bk)
		b.del(expKey(r.Expires, bk))
		var owner boxRec
		if err := p.load(key(pBox, box), &owner); err == nil {
			// El buzón pudo borrarse y volver a crearse con la cuenta a cero.
			owner.Blobs -= min(r.Size, owner.Blobs)
			b.put(key(pBox, box), owner)
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		return b.commit()
	}()
	if err != nil {
		return err
	}
	p.refundBlob(r.Size)
	if err := os.Remove(p.blobPath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (p *Pebble) expireBlob(id wire.ID, xk []byte) error {
	defer lock(&p.blobs, id)()
	if _, err := p.blob(id); errors.Is(err, ErrNotFound) {
		if err := p.dropBlob(id); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	return p.db.Delete(xk, pebble.Sync)
}
