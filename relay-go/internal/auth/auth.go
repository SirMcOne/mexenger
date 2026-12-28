// Package auth prueba la posesión de buzones sin cuentas de usuario.
package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"sync"
	"time"

	"github.com/SirMcOne/mexenger/relay-go/internal/wire"
)

const (
	NonceTTL   = 30 * time.Second
	SessionTTL = 15 * time.Minute
	MaxBoxes   = 256

	maxNonces   = 100_000
	maxSessions = 100_000
)

var (
	ErrDenied = errors.New("autenticación rechazada")
	ErrBusy   = errors.New("demasiadas autenticaciones pendientes")
)

func labelled(label string, fields ...any) []byte {
	b, err := wire.Marshal(fields)
	if err != nil {
		panic(err) // Solo se codifican tipos básicos.
	}
	return append(append([]byte(label), 0), b...)
}

// MailboxID deriva el identificador de un buzón de su clave pública.
func MailboxID(pk ed25519.PublicKey) wire.ID {
	return sha256.Sum256(append([]byte("mx/box/v1\x00"), pk...))
}

// SessionMessage es lo que firma cada buzón al abrir una sesión.
func SessionMessage(host string, nonce []byte, box wire.ID) []byte {
	return labelled("mx/relay-auth/v1", host, nonce, box[:])
}

// AppendMessage es lo que firma quien escribe la entrada de un epoch.
func AppendMessage(host string, log wire.ID, epoch uint64, data, nextPK []byte) []byte {
	h := sha256.Sum256(data)
	return labelled("mx/log-append/v1", host, log[:], epoch, h[:], nextPK)
}

type Proof struct {
	PK  wire.Bytes `json:"bk_pub"`
	Sig wire.Bytes `json:"sig"`
}

type Session struct {
	Boxes   map[wire.ID]struct{}
	Expires time.Time
}

func (s *Session) Owns(id wire.ID) bool { _, ok := s.Boxes[id]; return ok }

// Manager guarda nonces y sesiones solo en memoria.
type Manager struct {
	host string
	now  func() time.Time

	mu       sync.Mutex
	nonces   map[wire.Hash]time.Time
	sessions map[wire.Hash]*Session
}

func NewManager(host string, now func() time.Time) *Manager {
	return &Manager{host: host, now: now,
		nonces: map[wire.Hash]time.Time{}, sessions: map[wire.Hash]*Session{}}
}

func (m *Manager) Challenge() ([]byte, time.Time, error) {
	var n wire.Hash
	rand.Read(n[:])
	exp := m.now().Add(NonceTTL)
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.nonces) >= maxNonces {
		return nil, time.Time{}, ErrBusy
	}
	m.nonces[n] = exp
	return n[:], exp, nil
}

// Open consume el nonce aunque las pruebas resulten inválidas.
func (m *Manager) Open(nonce []byte, proofs []Proof) (string, *Session, error) {
	if len(nonce) != 32 || len(proofs) == 0 || len(proofs) > MaxBoxes {
		return "", nil, ErrDenied
	}
	n := wire.Hash(nonce)
	m.mu.Lock()
	exp, ok := m.nonces[n]
	delete(m.nonces, n)
	m.mu.Unlock()
	if !ok || !m.now().Before(exp) {
		return "", nil, ErrDenied
	}
	s := &Session{Boxes: make(map[wire.ID]struct{}, len(proofs)), Expires: m.now().Add(SessionTTL)}
	for _, p := range proofs {
		if len(p.PK) != ed25519.PublicKeySize {
			return "", nil, ErrDenied
		}
		id := MailboxID(ed25519.PublicKey(p.PK))
		if !ed25519.Verify(ed25519.PublicKey(p.PK), SessionMessage(m.host, nonce, id), p.Sig) {
			return "", nil, ErrDenied
		}
		s.Boxes[id] = struct{}{}
	}
	var tok [32]byte
	rand.Read(tok[:])
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.sessions) >= maxSessions {
		return "", nil, ErrBusy
	}
	m.sessions[sha256.Sum256(tok[:])] = s
	return wire.Encode(tok[:]), s, nil
}

func (m *Manager) Session(token string) (*Session, bool) {
	raw, err := wire.ParseHash(token)
	if err != nil {
		return nil, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[sha256.Sum256(raw[:])]
	if !ok || !m.now().Before(s.Expires) {
		return nil, false
	}
	return s, true
}

// Sweep elimina nonces y sesiones caducados.
func (m *Manager) Sweep() {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, exp := range m.nonces {
		if !now.Before(exp) {
			delete(m.nonces, k)
		}
	}
	for k, s := range m.sessions {
		if !now.Before(s.Expires) {
			delete(m.sessions, k)
		}
	}
}
