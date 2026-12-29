package api

import (
	"io"
	"net/http"
	"time"

	"github.com/SirMcOne/mexenger/relay-go/internal/wire"
)

// MaxBlob es un trozo de 4 MiB más su cifrado.
const MaxBlob = 4<<20 + 64

// Un trozo por una conexión lenta tarda más que cualquier otra petición.
const blobTimeout = 6 * time.Minute

func extend(w http.ResponseWriter) {
	c, t := http.NewResponseController(w), time.Now().Add(blobTimeout)
	_ = c.SetReadDeadline(t)
	_ = c.SetWriteDeadline(t)
}

// putBlob carga la cuota al buzón ?box=, que debe pertenecer a la sesión.
func (s *Server) putBlob(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	sess, ok := s.auth.Session(bearer(r))
	if !ok {
		return errUnauthorized
	}
	box, err := wire.ParseID(r.URL.Query().Get("box"))
	if err != nil {
		return errBadRequest
	}
	if !sess.Owns(box) {
		return errForbidden
	}
	del, err := wire.ParseHash(r.Header.Get("X-Delete-Token-Hash"))
	if err != nil {
		return errBadRequest
	}
	if !s.lim.blobIP.allow(s.ip(r)) {
		return errRateLimited
	}
	ip := s.ip(r)
	if !s.lim.uploads.acquire(ip) {
		return errRateLimited
	}
	defer s.lim.uploads.release(ip)
	select {
	case s.lim.slots <- struct{}{}:
		defer func() { <-s.lim.slots }()
	default:
		return apiError{503, "busy"}
	}
	extend(w)
	data, err := readBody(w, r, MaxBlob)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return errBadRequest
	}
	created, err := s.store.PutBlob(box, id, del, data)
	if err != nil {
		return err
	}
	w.WriteHeader(status(created))
	return nil
}

func (s *Server) getBlob(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	if !s.lim.blobIP.allow(s.ip(r)) {
		return errRateLimited
	}
	f, err := s.store.OpenBlob(id)
	if err != nil {
		return err
	}
	defer f.Close()
	extend(w)
	w.Header().Set("Content-Type", "application/octet-stream")
	// Sin fecha: no revela cuándo se subió.
	http.ServeContent(w, r, "", time.Time{}, io.ReadSeeker(f))
	return nil
}

func (s *Server) deleteBlob(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	tok, err := secretHash(r)
	if err != nil {
		return err
	}
	if err := s.store.DeleteBlob(id, tok); err != nil {
		return err
	}
	w.WriteHeader(204)
	return nil
}
