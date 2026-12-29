// Package store guarda datos opacos y temporales.
package store

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/SirMcOne/mexenger/relay-go/internal/wire"
)

var (
	ErrNotFound = errors.New("no existe") // También token incorrecto.
	ErrConflict = errors.New("contenido distinto")
	ErrFull     = errors.New("cuota agotada")
	ErrGone     = errors.New("ya no está disponible")
	ErrDenied   = errors.New("firma incorrecta")
)

type Options struct {
	MessageTTL    time.Duration
	BlobTTL       time.Duration
	LogTTL        time.Duration
	KeyPackageTTL time.Duration
	IdleTTL       time.Duration // Buzones y logs sin uso.
	MaxMessages   uint32
	MaxBytes      uint64
	MaxKP         uint32
	MaxBlobBytes  uint64 // Por buzón.
	MaxBlobTotal  uint64
	Now           func() time.Time
}

func DefaultOptions() Options {
	const day = 24 * time.Hour
	return Options{
		MessageTTL: 14 * day, LogTTL: 30 * day, KeyPackageTTL: 60 * day, IdleTTL: 180 * day,
		MaxMessages: 2000, MaxBytes: 64 << 20, MaxKP: 100,
		// Un día más que el mensaje que lo menciona.
		BlobTTL: 15 * day, MaxBlobBytes: 500 << 20, MaxBlobTotal: 20 << 30, Now: time.Now,
	}
}

// Store permite sustituir Pebble. Toda escritura es durable al retornar.
type Store interface {
	BoxExists(box wire.ID) (bool, error)
	PutBox(box wire.ID, sendTokenHash wire.Hash) (created bool, err error)
	DeleteBox(box wire.ID) error
	TouchBox(box wire.ID) error
	// Push guarda un destino de avisos opaco. nil lo elimina.
	SetPush(box wire.ID, target []byte) error
	Push(box wire.ID) ([]byte, error)
	// ClearPush solo elimina el destino si no ha cambiado.
	ClearPush(box wire.ID, old []byte) error
	CheckSendToken(box wire.ID, sendTokenHash wire.Hash) error

	// Deposit devuelve false si ya existía un depósito idéntico.
	Deposit(box wire.ID, sendTokenHash wire.Hash, blob wire.BlobID, data []byte) (bool, error)
	// List devuelve mensajes con seq > after. Si hay alguno, incluye al
	// menos uno aunque supere maxBytes.
	List(box wire.ID, after uint64, limit, maxBytes int) ([]wire.Message, error)
	Ack(box wire.ID, blobs []wire.BlobID) error

	// PutBlob carga el tamaño al buzón. Devuelve false si ya existía idéntico.
	PutBlob(box, id wire.ID, deleteTokenHash wire.Hash, data []byte) (bool, error)
	OpenBlob(id wire.ID) (*os.File, error)
	DeleteBlob(id wire.ID, deleteTokenHash wire.Hash) error

	AddKeyPackages(box wire.ID, kps []wire.KeyPackage) error
	CountKeyPackages(box wire.ID) (uint32, error)
	TakeKeyPackage(box wire.ID, sendTokenHash wire.Hash) ([]byte, error)

	CreateLog(log wire.ID, epoch uint64, writePK []byte, readTokenHash wire.Hash) (bool, error)
	// AppendLog admite una sola entrada por epoch. Devuelve el epoch vigente.
	AppendLog(log wire.ID, epoch uint64, e wire.LogAppend, verify func(writePK []byte) bool) (current uint64, created bool, err error)
	ReadLog(log wire.ID, readTokenHash wire.Hash, from uint64, maxBytes int) (wire.LogPage, error)

	Sweep(ctx context.Context) (int, error)
	// Purge elimina físicamente lo ya borrado.
	Purge(ctx context.Context) error
	Close() error
}
