package api

import (
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Limits usa eventos por periodo; la ráfaga es el total del periodo.
type Limits struct {
	RequestsPerMinIP   int
	AuthPerMinIP       int
	DepositsPerMinIP   int
	DepositsPerMinBox  int
	CreatesPerDayIP    int
	KeyPackagesPerHour int
	WebSocketsPerIP    int
	BlobsPerMinIP      int
	UploadsPerIP       int // Simultáneas.
}

func DefaultLimits() Limits {
	return Limits{RequestsPerMinIP: 1200, AuthPerMinIP: 60, DepositsPerMinIP: 600,
		DepositsPerMinBox: 120, CreatesPerDayIP: 100, KeyPackagesPerHour: 10, WebSocketsPerIP: 20, BlobsPerMinIP: 300, UploadsPerIP: 8}
}

type bucket struct {
	*rate.Limiter
	used time.Time
}

// keyed mantiene un cubo por clave, solo en memoria.
type keyed struct {
	n      int
	period time.Duration
	mu     sync.Mutex
	m      map[string]*bucket
}

func newKeyed(n int, period time.Duration) *keyed {
	return &keyed{n: n, period: period, m: map[string]*bucket{}}
}

func (k *keyed) allow(key string) bool {
	now := time.Now()
	k.mu.Lock()
	defer k.mu.Unlock()
	b := k.m[key]
	if b == nil {
		b = &bucket{Limiter: rate.NewLimiter(rate.Limit(float64(k.n)/k.period.Seconds()), k.n)}
		k.m[key] = b
	}
	b.used = now
	return b.AllowN(now, 1)
}

// sweep descarta los cubos que ya se habrían rellenado por completo.
func (k *keyed) sweep() {
	k.mu.Lock()
	defer k.mu.Unlock()
	for key, b := range k.m {
		if time.Since(b.used) > k.period {
			delete(k.m, key)
		}
	}
}

type limiters struct {
	requests, auth, depositIP, depositBox, create, take, blobIP *keyed

	ws, uploads *counter
	// Cada subida ocupa hasta 4 MiB de memoria mientras llega.
	slots chan struct{}
}

func newLimiters(l Limits) *limiters {
	return &limiters{
		requests: newKeyed(l.RequestsPerMinIP, time.Minute), auth: newKeyed(l.AuthPerMinIP, time.Minute),
		depositIP: newKeyed(l.DepositsPerMinIP, time.Minute), depositBox: newKeyed(l.DepositsPerMinBox, time.Minute),
		create: newKeyed(l.CreatesPerDayIP, 24*time.Hour), take: newKeyed(l.KeyPackagesPerHour, time.Hour),
		blobIP: newKeyed(l.BlobsPerMinIP, time.Minute),
		ws:     newCounter(l.WebSocketsPerIP), uploads: newCounter(l.UploadsPerIP), slots: make(chan struct{}, 64),
	}
}

func (l *limiters) sweep() {
	for _, k := range []*keyed{l.requests, l.auth, l.depositIP, l.depositBox, l.create, l.take, l.blobIP} {
		k.sweep()
	}
}

// counter limita usos simultáneos por IP.
type counter struct {
	max int
	mu  sync.Mutex
	m   map[string]int
}

func newCounter(max int) *counter { return &counter{max: max, m: map[string]int{}} }

func (c *counter) acquire(ip string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m[ip] >= c.max {
		return false
	}
	c.m[ip]++
	return true
}

func (c *counter) release(ip string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m[ip]--; c.m[ip] <= 0 {
		delete(c.m, ip)
	}
}

func (s *Server) limitIP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.lim.requests.allow(s.ip(r)) {
			writeError(w, errRateLimited)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ip devuelve la clave de límite: IPv4 completa o prefijo IPv6 /64.
// X-Forwarded-For se recorre desde el final, saltando proxies de confianza.
func (s *Server) ip(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return "desconocida"
	}
	addr := ap.Addr().Unmap()
	if s.trusted(addr) {
		hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		for i := len(hops) - 1; i >= 0; i-- {
			a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
			if err != nil {
				break
			}
			if addr = a.Unmap(); !s.trusted(addr) {
				break
			}
		}
	}
	if addr.Is6() {
		p, _ := addr.WithZone("").Prefix(64)
		return p.String()
	}
	return addr.String()
}

func (s *Server) trusted(a netip.Addr) bool {
	for _, p := range s.cfg.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// metrics cuenta respuestas por plantilla de ruta y estado.
type metrics struct {
	mu sync.Mutex
	m  map[string]uint64
}

func (m *metrics) add(route string, status int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.m == nil {
		m.m = map[string]uint64{}
	}
	m.m[fmt.Sprintf("route=%q,status=\"%d\"", route, status)]++
}

func (m *metrics) write(w io.Writer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := make([]string, 0, len(m.m))
	for k := range m.m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Fprintln(w, "# TYPE relay_responses_total counter")
	for _, k := range keys {
		fmt.Fprintf(w, "relay_responses_total{%s} %d\n", k, m.m[k])
	}
}

// Internal sirve salud y métricas; no debe exponerse a Internet.
func (s *Server) Internal() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		s.metrics.write(w)
		fmt.Fprintf(w, "# TYPE relay_websockets gauge\nrelay_websockets %d\n", s.hub.len())
	})
	return mux
}
