package api

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/SirMcOne/mexenger/relay-go/internal/auth"
	"github.com/SirMcOne/mexenger/relay-go/internal/store"
	"github.com/SirMcOne/mexenger/relay-go/internal/wire"
)

const (
	windowMsgs   = 64
	windowBytes  = 4 << 20
	authTimeout  = 10 * time.Second
	writeTimeout = 15 * time.Second
	pingEvery    = 30 * time.Second

	closeAuth websocket.StatusCode = 4401
)

// hub avisa de que un buzón cambió. No transporta datos: cada conexión lee
// del almacén a partir de su cursor, así que no hay pérdidas ni duplicados
// entre lo pendiente y lo nuevo.
type hub struct {
	mu   sync.Mutex
	subs map[wire.ID]map[*sub]struct{}
	n    int
	// loud guarda los mensajes que merecen aviso y se confiaron a una
	// conexión. Si esta se corta sin confirmarlos, hay que avisar.
	loud map[wire.ID]map[wire.BlobID]struct{}
	push func(wire.ID)
}

type sub struct {
	wake  chan struct{}
	boxes map[wire.ID]struct{}
	dirty map[wire.ID]struct{}
}

func newHub() *hub {
	return &hub{subs: map[wire.ID]map[*sub]struct{}{}, loud: map[wire.ID]map[wire.BlobID]struct{}{}}
}

func (h *hub) len() int { h.mu.Lock(); defer h.mu.Unlock(); return h.n }

func (h *hub) add() *sub {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.n++
	return &sub{wake: make(chan struct{}, 1), dirty: map[wire.ID]struct{}{}}
}

// set sustituye los buzones suscritos y los marca para lectura.
func (h *hub) set(s *sub, boxes map[wire.ID]struct{}) {
	h.mu.Lock()
	defer h.mu.Unlock()
	old := s.boxes
	h.detach(s)
	defer h.orphans(old)
	s.boxes = boxes
	for id := range boxes {
		if h.subs[id] == nil {
			h.subs[id] = map[*sub]struct{}{}
		}
		h.subs[id][s] = struct{}{}
		s.dirty[id] = struct{}{}
	}
}

func (h *hub) detach(s *sub) {
	for id := range s.boxes {
		if delete(h.subs[id], s); len(h.subs[id]) == 0 {
			delete(h.subs, id)
		}
	}
	clear(s.dirty)
}

func (h *hub) remove(s *sub) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.detach(s)
	h.orphans(s.boxes)
	h.n--
}

// orphans avisa de lo que quedó sin confirmar en buzones ya sin conexión.
func (h *hub) orphans(boxes map[wire.ID]struct{}) {
	for id := range boxes {
		if len(h.subs[id]) == 0 && h.loud[id] != nil {
			delete(h.loud, id)
			h.push(id)
		}
	}
}

// alert avisa del mensaje, o lo deja a cargo de la conexión abierta.
func (h *hub) alert(id wire.ID, blob wire.BlobID) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.subs[id]) == 0 {
		h.push(id)
		return
	}
	if h.loud[id] == nil {
		h.loud[id] = map[wire.BlobID]struct{}{}
	}
	if len(h.loud[id]) < windowMsgs { // Con uno pendiente basta para avisar.
		h.loud[id][blob] = struct{}{}
	}
}

func (h *hub) acked(id wire.ID, blobs []wire.BlobID) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, b := range blobs {
		delete(h.loud[id], b)
	}
	if len(h.loud[id]) == 0 {
		delete(h.loud, id)
	}
}

// active indica si alguna conexión recibirá lo que llegue al buzón.
func (h *hub) active(id wire.ID) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs[id]) > 0
}

func (h *hub) notify(id wire.ID) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subs[id] {
		s.dirty[id] = struct{}{}
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
}

// take vacía los pendientes de s y los añade a dst.
func (h *hub) take(s *sub, dst map[wire.ID]struct{}) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id := range s.dirty {
		dst[id] = struct{}{}
	}
	clear(s.dirty)
}

type inflight struct {
	box  wire.ID
	blob wire.BlobID
}

type wsConn struct {
	s       *Server
	c       *websocket.Conn
	sub     *sub
	sess    *auth.Session
	dirty   map[wire.ID]struct{}
	cursor  map[wire.ID]uint64
	unacked map[inflight]int
	bytes   int
}

var errSession = errors.New("sesión no válida")

func (s *Server) listen(w http.ResponseWriter, r *http.Request) error {
	s.wsMu.Lock()
	if s.ctx.Err() != nil {
		s.wsMu.Unlock()
		return apiError{503, "shutting_down"}
	}
	s.wg.Add(1)
	s.wsMu.Unlock()
	defer s.wg.Done()

	ip := s.ip(r)
	if !s.lim.ws.acquire(ip) {
		return errRateLimited
	}
	defer s.lim.ws.release(ip)

	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return nil // Accept ya respondió.
	}
	defer c.CloseNow()
	c.SetReadLimit(maxControl)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	defer context.AfterFunc(s.ctx, cancel)()

	conn := &wsConn{s: s, c: c, sub: s.hub.add(), dirty: map[wire.ID]struct{}{},
		cursor: map[wire.ID]uint64{}, unacked: map[inflight]int{}}
	defer s.hub.remove(conn.sub)

	frames := make(chan wire.Frame)
	go func() {
		defer cancel()
		for {
			typ, b, err := c.Read(ctx)
			if err != nil {
				return
			}
			var f wire.Frame
			if typ != websocket.MessageBinary || wire.Unmarshal(b, &f) != nil {
				c.Close(websocket.StatusUnsupportedData, "bad_frame")
				return
			}
			select {
			case frames <- f:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		t := time.NewTicker(pingEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				pctx, done := context.WithTimeout(ctx, pingEvery)
				err := c.Ping(pctx)
				done()
				if err != nil {
					cancel()
					return
				}
			}
		}
	}()

	switch err := conn.run(ctx, frames); {
	case errors.Is(err, errSession):
		c.Close(closeAuth, "unauthorized")
	case s.ctx.Err() != nil:
		c.Close(websocket.StatusGoingAway, "")
	case err != nil && ctx.Err() == nil:
		c.Close(websocket.StatusInternalError, classify(err).code)
	}
	return nil
}

func (c *wsConn) run(ctx context.Context, frames <-chan wire.Frame) error {
	expiry := time.NewTimer(authTimeout)
	defer expiry.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-expiry.C:
			return errSession
		case <-c.sub.wake:
		case f := <-frames:
			switch {
			case f.Type == "auth":
				sess, ok := c.s.auth.Session(f.Session)
				if !ok {
					return errSession
				}
				c.sess = sess
				c.s.hub.set(c.sub, sess.Boxes)
				clear(c.dirty)
				expiry.Reset(sess.Expires.Sub(c.s.cfg.Now()))
				if err := c.write(ctx, wire.Frame{Type: "ready"}); err != nil {
					return err
				}
			case c.sess == nil:
				return errSession
			case f.Type == "ack":
				if err := c.ack(f); err != nil {
					return err
				}
			default:
				return errBadRequest
			}
		}
		if err := c.flush(ctx); err != nil {
			return err
		}
	}
}

func (c *wsConn) ack(f wire.Frame) error {
	ids, err := blobIDs(f.BlobIDs)
	if err != nil {
		return err
	}
	if len(f.MailboxID) != 32 {
		return errBadRequest
	}
	box := wire.ID(f.MailboxID)
	if !c.sess.Owns(box) {
		return errForbidden
	}
	if err := c.s.store.Ack(box, ids); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	c.s.hub.acked(box, ids)
	for _, id := range ids {
		k := inflight{box, id}
		c.bytes -= c.unacked[k]
		delete(c.unacked, k)
	}
	return nil
}

// flush envía lo pendiente hasta llenar la ventana sin confirmar.
func (c *wsConn) flush(ctx context.Context) error {
	c.s.hub.take(c.sub, c.dirty)
	for box := range c.dirty {
		for {
			room, space := windowMsgs-len(c.unacked), windowBytes-c.bytes
			if room <= 0 || space < MaxEnvelope {
				return nil // "dirty" se conserva hasta la próxima confirmación.
			}
			msgs, err := c.s.store.List(box, c.cursor[box], room, space)
			if errors.Is(err, store.ErrNotFound) {
				delete(c.cursor, box) // Si se vuelve a crear, seq empieza de nuevo.
			} else if err != nil {
				return err
			}
			if len(msgs) == 0 {
				delete(c.dirty, box)
				break
			}
			for _, m := range msgs {
				if err := c.write(ctx, wire.Frame{Type: "msg", MailboxID: box[:], Seq: m.Seq, BlobID: m.BlobID, Data: m.Data}); err != nil {
					return err
				}
				c.cursor[box] = m.Seq
				c.unacked[inflight{box, wire.BlobID(m.BlobID)}] = len(m.Data)
				c.bytes += len(m.Data)
			}
		}
	}
	return nil
}

func (c *wsConn) write(ctx context.Context, f wire.Frame) error {
	b, err := wire.Marshal(f)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	return c.c.Write(ctx, websocket.MessageBinary, b)
}
