// Package api expone el relay por HTTP y WebSocket.
package api

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SirMcOne/mexenger/relay-go/internal/auth"
	"github.com/SirMcOne/mexenger/relay-go/internal/push"
	"github.com/SirMcOne/mexenger/relay-go/internal/store"
	"github.com/SirMcOne/mexenger/relay-go/internal/wire"
)

const (
	MaxEnvelope   = 256 << 10
	maxBatchBytes = 4 << 20
	maxKPSize     = 4 << 10
	maxControl    = 64 << 10
	Version       = "0.1.0"
)

type Config struct {
	Host           string // Nombre público incluido en las firmas.
	Name           string
	AccessCode     string // Si no está vacío, se exige para crear buzones y logs.
	TrustedProxies []netip.Prefix
	Now            func() time.Time
	Limits         Limits
	PushGateways   []string // Pasarelas admitidas, sin barra final.
	UnifiedPush    bool
}

type Server struct {
	cfg     Config
	store   store.Store
	auth    *auth.Manager
	hub     *hub
	lim     *limiters
	push    *push.Sender
	metrics metrics

	ctx    context.Context
	cancel context.CancelFunc
	wsMu   sync.Mutex // Ordena wg.Add frente a Close.
	wg     sync.WaitGroup
}

func New(cfg Config, st store.Store) *Server {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Limits == (Limits{}) {
		cfg.Limits = DefaultLimits()
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{cfg: cfg, store: st, auth: auth.NewManager(cfg.Host, cfg.Now),
		hub: newHub(), lim: newLimiters(cfg.Limits), ctx: ctx, cancel: cancel}
	s.push = push.New(st, cfg.PushGateways, cfg.UnifiedPush, s.hub.active)
	s.hub.push = s.push.Notify
	return s
}

// Close cierra los WebSocket y espera a que dejen de usar el almacén.
func (s *Server) Close() {
	s.wsMu.Lock()
	s.cancel()
	s.wsMu.Unlock()
	s.wg.Wait()
	s.push.Close()
}

// Sweep limpia el estado en memoria.
func (s *Server) Sweep() { s.auth.Sweep(); s.lim.sweep(); s.push.Sweep() }

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	h := func(pattern string, f func(http.ResponseWriter, *http.Request) error) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if err := f(w, r); err != nil {
				writeError(w, err)
			}
		})
	}
	h("GET /v1/info", s.info)
	h("POST /v1/challenge", s.challenge)
	h("POST /v1/session", s.session)
	h("GET /v1/listen", s.listen)

	h("PUT /v1/box/{id}", s.owned(s.putBox))
	h("DELETE /v1/box/{id}", s.owned(s.deleteBox))
	h("GET /v1/box/{id}/msg", s.owned(s.listMessages))
	h("POST /v1/box/{id}/ack", s.owned(s.ack))
	h("PUT /v1/box/{id}/push", s.owned(s.putPush))
	h("DELETE /v1/box/{id}/push", s.owned(s.deletePush))
	h("PUT /v1/box/{id}/kp", s.owned(s.putKeyPackages))
	h("GET /v1/box/{id}/kp", s.owned(s.countKeyPackages))
	h("PUT /v1/box/{id}/msg/{blob}", s.deposit)
	h("POST /v1/box/{id}/kp/take", s.takeKeyPackage)

	h("PUT /v1/blob/{id}", s.putBlob)
	h("GET /v1/blob/{id}", s.getBlob)
	h("DELETE /v1/blob/{id}", s.deleteBlob)

	h("POST /v1/log", s.createLog)
	h("GET /v1/log/{id}", s.readLog)
	h("PUT /v1/log/{id}/{epoch}", s.appendLog)
	return s.observe(s.limitIP(mux))
}

// ---- Errores ----

type apiError struct {
	status int
	code   string
}

func (e apiError) Error() string { return e.code }

var (
	errBadRequest   = apiError{400, "bad_request"}
	errUnauthorized = apiError{401, "unauthorized"}
	errForbidden    = apiError{403, "forbidden"}
	errNotFound     = apiError{404, "not_found"}
	errTooLarge     = apiError{413, "too_large"}
	errRateLimited  = apiError{429, "rate_limited"}
)

func classify(err error) apiError {
	var e apiError
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &e):
		return e
	case errors.As(err, &tooBig):
		return errTooLarge
	case errors.Is(err, push.ErrTarget):
		return apiError{400, "bad_push_target"}
	case errors.Is(err, store.ErrNotFound):
		return errNotFound
	case errors.Is(err, store.ErrConflict):
		return apiError{409, "conflict"}
	case errors.Is(err, store.ErrGone):
		return apiError{410, "gone"}
	case errors.Is(err, store.ErrFull):
		return apiError{507, "quota_exceeded"}
	case errors.Is(err, store.ErrDenied):
		return errForbidden
	case errors.Is(err, auth.ErrDenied):
		return errUnauthorized
	case errors.Is(err, auth.ErrBusy):
		return apiError{503, "busy"}
	}
	return apiError{500, "internal"}
}

func writeError(w http.ResponseWriter, err error) {
	e := classify(err)
	if e.status == 429 {
		w.Header().Set("Retry-After", "10")
	}
	writeJSON(w, e.status, map[string]string{"error": e.code})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeCBOR(w http.ResponseWriter, v any) error {
	b, err := wire.Marshal(v)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/cbor")
	w.Write(b)
	return nil
}

// ---- Entrada ----

func readBody(w http.ResponseWriter, r *http.Request, max int64) ([]byte, error) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, max))
	if err != nil && classify(err).status != 413 {
		return nil, errBadRequest // Conexión cortada o tiempo agotado.
	}
	return b, err
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) error {
	b, err := readBody(w, r, maxControl)
	if err != nil {
		return err
	}
	if json.Unmarshal(b, v) != nil {
		return errBadRequest
	}
	return nil
}

func bearer(r *http.Request) string {
	t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return ""
	}
	return t
}

// secretHash valida un token de 32 bytes y devuelve su hash.
func secretHash(r *http.Request) (wire.Hash, error) {
	t, err := wire.ParseHash(bearer(r))
	if err != nil {
		return wire.Hash{}, errNotFound
	}
	return sha256.Sum256(t[:]), nil
}

func pathID(r *http.Request) (wire.ID, error) {
	id, err := wire.ParseID(r.PathValue("id"))
	if err != nil {
		return id, errBadRequest
	}
	return id, nil
}

func (s *Server) owned(f func(http.ResponseWriter, *http.Request, wire.ID) error) func(http.ResponseWriter, *http.Request) error {
	return func(w http.ResponseWriter, r *http.Request) error {
		id, err := pathID(r)
		if err != nil {
			return err
		}
		sess, ok := s.auth.Session(bearer(r))
		if !ok {
			return errUnauthorized
		}
		if !sess.Owns(id) {
			return errForbidden
		}
		return f(w, r, id)
	}
}

func (s *Server) checkAccessCode(r *http.Request) error {
	if s.cfg.AccessCode == "" {
		return nil
	}
	a, b := sha256.Sum256([]byte(r.Header.Get("X-Access-Code"))), sha256.Sum256([]byte(s.cfg.AccessCode))
	if subtle.ConstantTimeCompare(a[:], b[:]) != 1 {
		return apiError{403, "access_code_required"}
	}
	return nil
}

// ---- Autenticación ----

func (s *Server) info(w http.ResponseWriter, _ *http.Request) error {
	writeJSON(w, 200, map[string]any{
		"version": Version, "name": s.cfg.Name, "relay_host": s.cfg.Host,
		"max_envelope": MaxEnvelope, "max_blob": MaxBlob, "access_code_required": s.cfg.AccessCode != "",
		"push_gateways": append([]string{}, s.cfg.PushGateways...), "unified_push": s.cfg.UnifiedPush,
	})
	return nil
}

func (s *Server) challenge(w http.ResponseWriter, r *http.Request) error {
	if !s.lim.auth.allow(s.ip(r)) {
		return errRateLimited
	}
	n, exp, err := s.auth.Challenge()
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"nonce": wire.Bytes(n), "expires_at": exp.UnixMilli()})
	return nil
}

func (s *Server) session(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Nonce wire.Bytes   `json:"nonce"`
		Boxes []auth.Proof `json:"boxes"`
	}
	if err := readJSON(w, r, &in); err != nil {
		return err
	}
	tok, sess, err := s.auth.Open(in.Nonce, in.Boxes)
	if err != nil {
		return err
	}
	for id := range sess.Boxes {
		if err := s.store.TouchBox(id); err != nil {
			return err
		}
	}
	writeJSON(w, 200, map[string]any{"session": tok, "expires_at": sess.Expires.UnixMilli()})
	return nil
}

// ---- Buzones ----

func (s *Server) putBox(w http.ResponseWriter, r *http.Request, id wire.ID) error {
	var in struct {
		Hash wire.Bytes `json:"send_token_hash"`
	}
	if err := readJSON(w, r, &in); err != nil {
		return err
	}
	if len(in.Hash) != 32 {
		return errBadRequest
	}
	exists, err := s.store.BoxExists(id)
	if err != nil {
		return err
	}
	if !exists {
		if err := s.checkAccessCode(r); err != nil {
			return err
		}
		if !s.lim.create.allow(s.ip(r)) {
			return errRateLimited
		}
	}
	created, err := s.store.PutBox(id, wire.Hash(in.Hash))
	if err != nil {
		return err
	}
	w.WriteHeader(status(created))
	return nil
}

func status(created bool) int {
	if created {
		return http.StatusCreated
	}
	return http.StatusOK
}

func (s *Server) deleteBox(w http.ResponseWriter, _ *http.Request, id wire.ID) error {
	if err := s.store.DeleteBox(id); err != nil {
		return err
	}
	w.WriteHeader(204)
	return nil
}

func (s *Server) putPush(w http.ResponseWriter, r *http.Request, id wire.ID) error {
	var t push.Target
	if err := readJSON(w, r, &t); err != nil {
		return err
	}
	if err := s.push.Check(t); err != nil {
		return err
	}
	raw, err := json.Marshal(t)
	if err != nil {
		return err
	}
	if err := s.store.SetPush(id, raw); err != nil {
		return err
	}
	w.WriteHeader(204)
	return nil
}

func (s *Server) deletePush(w http.ResponseWriter, _ *http.Request, id wire.ID) error {
	if err := s.store.SetPush(id, nil); err != nil {
		return err
	}
	w.WriteHeader(204)
	return nil
}

func validEnvelope(n int) bool {
	switch n {
	case 1 << 10, 4 << 10, 16 << 10, 64 << 10, MaxEnvelope:
		return true
	}
	return false
}

func (s *Server) deposit(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	blob, err := wire.ParseBlobID(r.PathValue("blob"))
	if err != nil {
		return errBadRequest
	}
	tok, err := secretHash(r)
	if err != nil {
		return err
	}
	if !s.lim.depositIP.allow(s.ip(r)) {
		return errRateLimited
	}
	if err := s.store.CheckSendToken(id, tok); err != nil {
		return err
	}
	if !s.lim.depositBox.allow(string(id[:])) {
		return errRateLimited
	}
	data, err := readBody(w, r, MaxEnvelope)
	if err != nil {
		return err
	}
	if !validEnvelope(len(data)) {
		return apiError{400, "bad_envelope_size"}
	}
	created, err := s.store.Deposit(id, tok, blob, data)
	if err != nil {
		return err
	}
	if created {
		if r.Header.Get("X-Push") != "none" {
			s.hub.alert(id, blob)
		}
		s.hub.notify(id)
	}
	w.WriteHeader(status(created))
	return nil
}

func queryUint(r *http.Request, name string, def uint64) (uint64, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		return 0, errBadRequest
	}
	return n, nil
}

func (s *Server) listMessages(w http.ResponseWriter, r *http.Request, id wire.ID) error {
	after, err := queryUint(r, "after", 0)
	if err != nil {
		return err
	}
	limit, err := queryUint(r, "limit", 100)
	if err != nil {
		return err
	}
	msgs, err := s.store.List(id, after, int(min(limit, 1000)), maxBatchBytes)
	if err != nil {
		return err
	}
	return writeCBOR(w, msgs)
}

func blobIDs(raw [][]byte) ([]wire.BlobID, error) {
	if len(raw) == 0 || len(raw) > 1000 {
		return nil, errBadRequest
	}
	out := make([]wire.BlobID, len(raw))
	for i, b := range raw {
		if len(b) != len(out[i]) {
			return nil, errBadRequest
		}
		out[i] = wire.BlobID(b)
	}
	return out, nil
}

func (s *Server) ack(w http.ResponseWriter, r *http.Request, id wire.ID) error {
	var in struct {
		IDs []wire.Bytes `json:"blob_ids"`
	}
	if err := readJSON(w, r, &in); err != nil {
		return err
	}
	raw := make([][]byte, len(in.IDs))
	for i, b := range in.IDs {
		raw[i] = b
	}
	ids, err := blobIDs(raw)
	if err != nil {
		return err
	}
	if err := s.store.Ack(id, ids); err != nil {
		return err
	}
	s.hub.acked(id, ids)
	w.WriteHeader(204)
	return nil
}

// ---- KeyPackages ----

func (s *Server) putKeyPackages(w http.ResponseWriter, r *http.Request, id wire.ID) error {
	b, err := readBody(w, r, 512<<10)
	if err != nil {
		return err
	}
	var kps []wire.KeyPackage
	if wire.Unmarshal(b, &kps) != nil || len(kps) == 0 || len(kps) > 101 {
		return errBadRequest
	}
	for _, kp := range kps {
		if len(kp.Data) == 0 || len(kp.Data) > maxKPSize {
			return errBadRequest
		}
	}
	if err := s.store.AddKeyPackages(id, kps); err != nil {
		return err
	}
	w.WriteHeader(204)
	return nil
}

func (s *Server) countKeyPackages(w http.ResponseWriter, _ *http.Request, id wire.ID) error {
	n, err := s.store.CountKeyPackages(id)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"remaining": n})
	return nil
}

func (s *Server) takeKeyPackage(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	tok, err := secretHash(r)
	if err != nil {
		return err
	}
	if err := s.store.CheckSendToken(id, tok); err != nil {
		return err
	}
	if !s.lim.take.allow(string(id[:])) {
		return errRateLimited
	}
	data, err := s.store.TakeKeyPackage(id, tok)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write(data)
	return nil
}

// ---- Log de commits ----

func (s *Server) createLog(w http.ResponseWriter, r *http.Request) error {
	if _, ok := s.auth.Session(bearer(r)); !ok {
		return errUnauthorized
	}
	var in struct {
		ID      wire.Bytes `json:"log_id"`
		Epoch   uint64     `json:"epoch"`
		WritePK wire.Bytes `json:"write_pk"`
		Hash    wire.Bytes `json:"read_token_hash"`
	}
	if err := readJSON(w, r, &in); err != nil {
		return err
	}
	if len(in.ID) != 32 || len(in.WritePK) != ed25519.PublicKeySize || len(in.Hash) != 32 || in.Epoch > math.MaxInt64 {
		return errBadRequest
	}
	if err := s.checkAccessCode(r); err != nil {
		return err
	}
	if !s.lim.create.allow(s.ip(r)) {
		return errRateLimited
	}
	created, err := s.store.CreateLog(wire.ID(in.ID), in.Epoch, in.WritePK, wire.Hash(in.Hash))
	if err != nil {
		return err
	}
	w.WriteHeader(status(created))
	return nil
}

func (s *Server) readLog(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	tok, err := secretHash(r)
	if err != nil {
		return err
	}
	from, err := queryUint(r, "from", 0)
	if err != nil {
		return err
	}
	page, err := s.store.ReadLog(id, tok, from, maxBatchBytes)
	if err != nil {
		return err
	}
	return writeCBOR(w, page)
}

func (s *Server) appendLog(w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r)
	if err != nil {
		return err
	}
	epoch, err := strconv.ParseUint(r.PathValue("epoch"), 10, 64)
	if err != nil {
		return errBadRequest
	}
	if !s.lim.depositIP.allow(s.ip(r)) {
		return errRateLimited
	}
	b, err := readBody(w, r, MaxEnvelope+1024)
	if err != nil {
		return err
	}
	var in wire.LogAppend
	if wire.Unmarshal(b, &in) != nil || len(in.Data) == 0 || len(in.Data) > MaxEnvelope ||
		len(in.NextWritePK) != ed25519.PublicKeySize || len(in.Sig) != ed25519.SignatureSize {
		return errBadRequest
	}
	cur, created, err := s.store.AppendLog(id, epoch, in, func(pk []byte) bool {
		return ed25519.Verify(pk, auth.AppendMessage(s.cfg.Host, id, epoch, in.Data, in.NextWritePK), in.Sig)
	})
	if errors.Is(err, store.ErrConflict) {
		writeJSON(w, 409, map[string]any{"error": "conflict", "epoch": cur})
		return nil
	}
	if err != nil {
		return err
	}
	writeJSON(w, status(created), map[string]any{"epoch": cur})
	return nil
}

// ---- Observabilidad: nunca rutas completas, IDs, tokens ni IP ----

type recorder struct {
	http.ResponseWriter
	status int
}

func (r *recorder) WriteHeader(c int) {
	if r.status == 0 {
		r.status = c
	}
	r.ResponseWriter.WriteHeader(c)
}
func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = 200
	}
	return r.ResponseWriter.Write(b)
}
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (s *Server) observe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &recorder{ResponseWriter: w}
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		defer func() {
			if recover() != nil {
				slog.Error("pánico en un manejador", "route", route(r))
				if rec.status == 0 {
					writeError(rec, errors.New("panic"))
				}
			}
			s.metrics.add(route(r), rec.status)
			slog.Info("petición", "route", route(r), "status", rec.status, "ms", time.Since(start).Milliseconds())
		}()
		next.ServeHTTP(rec, r)
	})
}

func route(r *http.Request) string {
	if r.Pattern == "" {
		return "otra"
	}
	return r.Pattern
}
