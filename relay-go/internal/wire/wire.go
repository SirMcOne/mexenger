// Package wire define los tipos y la codificación compartidos por la API.
package wire

import (
	"encoding/base64"
	"encoding/json"
	"errors"

	"github.com/fxamacker/cbor/v2"
)

// ID identifica buzones y logs. BlobID identifica un depósito.
type (
	ID     [32]byte
	BlobID [16]byte
	Hash   [32]byte
)

var errLength = errors.New("longitud incorrecta")

func parse(dst []byte, s string) error {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return err
	}
	if len(b) != len(dst) {
		return errLength
	}
	copy(dst, b)
	return nil
}

func ParseID(s string) (id ID, err error)         { err = parse(id[:], s); return }
func ParseBlobID(s string) (id BlobID, err error) { err = parse(id[:], s); return }
func ParseHash(s string) (h Hash, err error)      { err = parse(h[:], s); return }
func (id ID) String() string                      { return Encode(id[:]) }
func (id BlobID) String() string                  { return Encode(id[:]) }
func Encode(b []byte) string                      { return base64.RawURLEncoding.EncodeToString(b) }

// Bytes se representa en JSON como base64url sin relleno.
type Bytes []byte

func (b Bytes) MarshalJSON() ([]byte, error) { return json.Marshal(Encode(b)) }
func (b *Bytes) UnmarshalJSON(p []byte) error {
	var s string
	if err := json.Unmarshal(p, &s); err != nil {
		return err
	}
	v, err := base64.RawURLEncoding.Strict().DecodeString(s)
	*b = v
	return err
}

var enc = func() cbor.EncMode {
	m, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	return m
}()

var dec = func() cbor.DecMode {
	m, err := cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            cbor.TagsForbidden,
		MaxNestedLevels:   8,
		MaxArrayElements:  1024,
		MaxMapPairs:       32,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}()

// Marshal produce CBOR determinista (RFC 8949 §4.2).
func Marshal(v any) ([]byte, error)   { return enc.Marshal(v) }
func Unmarshal(b []byte, v any) error { return dec.Unmarshal(b, v) }

// Message es un sobre almacenado.
type Message struct {
	Seq    uint64 `cbor:"seq"`
	BlobID []byte `cbor:"blob_id"`
	Data   []byte `cbor:"data"`
}

// LogAppend es el cuerpo de una escritura en el log.
type LogAppend struct {
	Data        []byte `cbor:"data"`
	NextWritePK []byte `cbor:"next_write_pk"`
	Sig         []byte `cbor:"sig"`
}

type LogEntry struct {
	Epoch       uint64 `cbor:"epoch"`
	Data        []byte `cbor:"data"`
	NextWritePK []byte `cbor:"next_write_pk"`
	Sig         []byte `cbor:"sig"`
}

type LogPage struct {
	Epoch   uint64     `cbor:"epoch"`
	Entries []LogEntry `cbor:"entries"`
}

type KeyPackage struct {
	Data       []byte `cbor:"data"`
	LastResort bool   `cbor:"last_resort"`
}

// Frame es cualquier mensaje del WebSocket.
type Frame struct {
	Type      string   `cbor:"type"`
	Session   string   `cbor:"session,omitempty"`
	MailboxID []byte   `cbor:"mailbox_id,omitempty"`
	Seq       uint64   `cbor:"seq,omitempty"`
	BlobID    []byte   `cbor:"blob_id,omitempty"`
	Data      []byte   `cbor:"data,omitempty"`
	BlobIDs   [][]byte `cbor:"blob_ids,omitempty"`
	Error     string   `cbor:"error,omitempty"`
}
