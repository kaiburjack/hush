// Package server wires the HTTP API, authentication, static frontend and
// background jobs together.
package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/HBTGmbH/hush/internal/auth"
	"github.com/HBTGmbH/hush/internal/blob"
	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/logging"
	"github.com/HBTGmbH/hush/internal/mail"
	"github.com/HBTGmbH/hush/internal/metrics"
	"github.com/HBTGmbH/hush/internal/store"
)

type Server struct {
	cfg     config.Config
	store   store.Store
	blobs   blob.Store // nil when files are disabled
	bus     *events.Bus
	auth    *auth.Auth
	metrics *metrics.Metrics
	static  fs.FS
	index   []byte
	indexA  *staticAsset
	// prerender: the prerendered first views (prerender.go); nil: the plain shell.
	prerender *prerendered
	assets    map[string]*staticAsset
	// buildID identifies the embedded UI bundle (X-Hush-Build, /api/config).
	buildID string
	// htmlCC: the shell's Cache-Control on ID-free pages; idCC on every
	// other page (private, never stored by shared caches).
	htmlCC, idCC string
	mux          *http.ServeMux
	// patterns: every pattern registered on mux, in order (routes).
	patterns []string
	handler  http.Handler
	// limiter: state-changing / credentialed requests; reqLimiter: every
	// API request; tokenLimit: per API token (all nil when rate limiting
	// is off).
	limiter    *clientLimiter
	reqLimiter *clientLimiter
	tokenLimit map[string]*ipLimiter
	// transfers caps concurrent file transfers per client.
	transfers *transferSlots
	// public: embedded files outside assets/ (favicon…); brand: /branding/.
	public map[string]*staticAsset
	brand  *branding
	// notReady / draining: graceful-shutdown phases (see cmd/hush).
	notReady, draining atomic.Bool
	// piiRoot keys sealed personal data: auth.session_key, or a random
	// per-process key when unset.
	piiRoot []byte
	// auditLimit bounds denial events per client (always on).
	auditLimit *auditLimiter
	trusted    []netip.Prefix
	// clientIPCfg: where the client address comes from (client_ip.*).
	clientIPCfg clientIPConfig
	baseURL     string
	mailer      mail.Sender
	ownMail     *mail.Mailer   // closed by Close when the server created it
	bg          sync.WaitGroup // background work (email-code processing)
	// uploads: file uploads in progress on this instance, by secret ID.
	uploadsMu sync.Mutex
	uploads   map[string]*uploadAttempt
	// anonConfig: the /api/config document for signed-out callers.
	anonConfigOnce sync.Once
	anonConfig     []byte
	// inflight counts requests whose handlers are running (WaitIdle).
	inflight atomic.Int64
	// storeLog / revocationLog sample error lines during a store outage
	// (one line per interval, with the count of suppressed ones).
	storeLog, revocationLog *logging.Sampler
	// totalFullLog samples "max_total_bytes reached" (one line a minute).
	totalFullLog *logging.Sampler
	// detachedRetries and minTransferGrace default to the package values
	// (tests shorten them per instance).
	detachedRetries  []time.Duration
	minTransferGrace time.Duration
}

type Options struct {
	Config  config.Config
	Store   store.Store
	Blobs   blob.Store
	Bus     *events.Bus
	Metrics *metrics.Metrics // optional
	Static  fs.FS            // built frontend
	BaseURL string           // external origin, e.g. https://secrets.example.com
	// Mailer sends notifications; when nil and smtp is configured, the
	// server creates one (and Close stops it).
	Mailer mail.Sender
}

func New(o Options) (*Server, error) {
	s := &Server{
		cfg: o.Config, store: o.Store, blobs: o.Blobs, bus: o.Bus, metrics: o.Metrics,
		static: o.Static, baseURL: strings.TrimRight(o.BaseURL, "/"), mux: http.NewServeMux(),
		detachedRetries: detachedRetries[:], minTransferGrace: minTransferGrace,
	}
	// One canonical origin (lower-case scheme and host, no path or default
	// port) for the secure flag, HSTS, origin checks and links (V1).
	if c, err := config.CanonicalOrigin(o.BaseURL); err == nil {
		s.baseURL = c
	}
	if s.bus == nil {
		s.bus = &events.Bus{}
	}
	if !s.cfg.Files.Enabled {
		s.blobs = nil
	}
	var err error
	s.trusted, err = parseCIDRs(s.cfg.TrustedProxies)
	if err != nil {
		return nil, err
	}
	s.clientIPCfg = newClientIPConfig(s.cfg.ClientIP)
	s.piiRoot = []byte(s.cfg.Auth.SessionKey)
	if len(s.piiRoot) == 0 {
		s.piiRoot = make([]byte, 32)
		rand.Read(s.piiRoot)
	}
	s.auth, err = auth.New(s.cfg.Auth, s.baseURL, s.emit, revocations{st: s.store, log: &logging.Sampler{}})
	if err != nil {
		return nil, err
	}
	s.auth.SetSecureFunc(s.secureRequest)
	s.auth.SetFrontend(s.cfg.FrontendURL, s.cfg.CORSOrigins(), s.cfg.CrossSiteOrigin() != "")
	s.configWarnings()
	s.mailer = o.Mailer
	if s.mailer == nil && s.cfg.SMTP.Enabled() {
		m := mail.New(s.cfg.SMTP, s.cfg.Theme.AppName)
		if s.metrics != nil {
			m.OnResult = s.metrics.EmailResult
		}
		s.mailer, s.ownMail = m, m
	}
	s.setupLimiters()
	if dir := s.cfg.Theme.AssetsDir; dir != "" {
		s.brand = newBranding(dir, s.cfg.Theme.AssetsMaxAge.D())
	}
	s.htmlCC, s.idCC = htmlCacheControls(s.cfg.HTTP.HTMLCacheControl)
	if s.static != nil {
		if s.assets, err = loadAssets(s.static); err != nil {
			return nil, err
		}
		s.buildID = buildID(s.assets)
		s.index, err = s.renderIndex()
		if err != nil {
			return nil, err
		}
		s.indexA = newStaticAsset("index.html", s.index)
		s.indexA.ctype = "text/html; charset=utf-8"
		if s.prerender, err = s.loadPrerender(s.static, s.index); err != nil {
			return nil, err
		}
		s.prerenderCacheWarning()
		if s.public, err = loadPublicFiles(s.static); err != nil {
			return nil, err
		}
		if s.public[manifestFile], err = s.webManifestAsset(); err != nil {
			return nil, err
		}
		s.stampServiceWorker()
	} else {
		s.buildID = buildID(nil)
	}
	s.storeLog, s.revocationLog, s.totalFullLog = &logging.Sampler{}, &logging.Sampler{}, &logging.Sampler{Interval: time.Minute}
	s.routes()
	// rateLimit runs before deadlines: a refused request (a flood) costs no
	// deadline timers.
	s.handler = s.requestID(s.recoverer(s.securityHeaders(s.observe(s.drainClose(s.cors(s.mockGuard(s.rateLimit(s.deadlines(s.csrf(s.auth.Middleware(s.tokenRateLimit(s.requireAll(s.mux)))))))))))))
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.handler.ServeHTTP(w, r) }

// Auth exposes the authenticator (startup checks).
func (s *Server) Auth() *auth.Auth { return s.auth }

// WaitIdle waits until no request handler is running, or ctx ends; it
// reports whether the server went idle. Shutdown calls it after the HTTP
// server stopped (or cut its connections), so that handlers still finishing
// detached cleanup don't find the store closed under them.
func (s *Server) WaitIdle(ctx context.Context) bool {
	t := time.NewTicker(5 * time.Millisecond)
	defer t.Stop()
	for s.inflight.Load() > 0 {
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
		}
	}
	return true
}

// Close waits for background work and stops a server-owned mailer.
func (s *Server) Close() {
	s.bg.Wait()
	if s.ownMail != nil {
		s.ownMail.Close()
	}
}

// routeMux registers handlers on a ServeMux and records their patterns,
// which a ServeMux cannot list (the OpenAPI contract test compares them
// with docs/openapi.yaml).
type routeMux struct {
	*http.ServeMux
	patterns []string
}

func (m *routeMux) Handle(pattern string, h http.Handler) {
	m.patterns = append(m.patterns, pattern)
	m.ServeMux.Handle(pattern, h)
}

func (m *routeMux) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	m.patterns = append(m.patterns, pattern)
	m.ServeMux.HandleFunc(pattern, h)
}

func (s *Server) routes() {
	m := &routeMux{ServeMux: s.mux}
	defer func() { s.patterns = m.patterns }()
	m.HandleFunc("GET /livez", s.live)
	m.HandleFunc("GET /healthz", s.health)
	m.HandleFunc("GET /readyz", s.ready)
	m.HandleFunc("GET /api/config", s.getConfig)
	m.HandleFunc("GET /api/me", s.getMe)

	m.HandleFunc("POST /api/secrets", s.createSecret)
	m.HandleFunc("GET /api/secrets/{id}", withID(s.secretStatus))
	m.HandleFunc("DELETE /api/secrets/{id}", withID(s.deleteByUploadToken))
	m.HandleFunc("POST /api/secrets/{id}/open", withID(s.openSecret))
	m.HandleFunc("POST /api/secrets/{id}/code", withID(s.requestCode))
	m.HandleFunc("POST /api/secrets/{id}/code/verify", withID(s.verifyCode))
	m.HandleFunc("PUT /api/secrets/{id}/file", withID(s.uploadFile))
	m.HandleFunc("GET /api/secrets/{id}/file", withID(s.downloadFile))

	m.HandleFunc("GET /api/receipts", s.getReceipt)
	m.HandleFunc("DELETE /api/receipts", s.revokeByReceipt)

	m.HandleFunc("POST /api/requests", s.createRequest)
	m.HandleFunc("GET /api/requests/{id}", withID(s.getRequest))
	m.HandleFunc("POST /api/requests/{id}/response", withID(s.respondRequest))
	m.HandleFunc("GET /api/requests/{id}/response", withID(s.getRequestResponse))
	m.HandleFunc("DELETE /api/requests/{id}", withID(s.cancelRequest))
	m.HandleFunc("PUT /api/requests/{id}/key", withID(s.replaceRequestKey))

	m.HandleFunc("GET /api/me/secrets", s.mySecrets)
	m.HandleFunc("DELETE /api/me/secrets/{id}", withID(s.myRevokeSecret))
	m.HandleFunc("GET /api/me/requests", s.myRequests)
	m.HandleFunc("DELETE /api/me/requests/{id}", withID(s.myCancelRequest))

	m.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		apiError(w, http.StatusNotFound, "not_found", "unknown endpoint")
	})

	if s.metrics != nil && s.cfg.Metrics.Enabled && s.cfg.Metrics.Addr == "" {
		m.Handle("GET /metrics", s.metrics.Handler())
	}
	if s.brand != nil {
		m.Handle("GET /branding/", s.brand)
	}
	s.auth.Routes(m)
	m.HandleFunc("/", s.spa)
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", ccNoStore)
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		apiError(w, http.StatusServiceUnavailable, "unavailable", "database unavailable") // sets Retry-After
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok")) // a failed write means the prober is gone
}

// live answers GET /livez, the liveness probe: 200 whenever the process
// serves HTTP, without touching the store. /healthz pings the store, so as
// a liveness probe a store outage would restart every instance at once
// (and restarts cannot fix the store); it stays for health checks that
// should notice one. /livez stays 200 during shutdown too, so the drain is
// not cut short by a restart.
func (s *Server) live(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", ccNoStore)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok")) // a failed write means the prober is gone
}

// ---- lifecycle (graceful shutdown) ----

// ready reports readiness: GET /readyz answers 503 {"status":"draining"}
// once shutdown has begun, so load balancers stop routing here, while
// /livez (liveness) stays green so orchestrators don't kill us.
func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", ccNoStore)
	if s.notReady.Load() {
		w.Header().Set("Retry-After", "5")
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "draining",
			"code": "unavailable", "error": "the server is shutting down; retry shortly"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// SetNotReady flips /readyz to 503 (shutdown phase 0).
func (s *Server) SetNotReady() { s.notReady.Store(true) }

// StartDrain makes every HTTP/1.x response carry "Connection: close", so
// each client closes its connection after its next response (shutdown
// phase 2). Idle connections are left for the clients to close.
func (s *Server) StartDrain() { s.draining.Store(true) }

func (s *Server) drainClose(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.draining.Load() && r.ProtoMajor == 1 {
			w.Header().Set("Connection", "close")
		}
		next.ServeHTTP(w, r)
	})
}

// ---- events ----

// emit records an event about request r (never nil). The event outlives the
// request: its context keeps r's values but not its cancellation.
func (s *Server) emit(r *http.Request, e events.Event) {
	ctx := context.WithoutCancel(r.Context())
	e = s.eventMeta(r, e)
	if e.Type == events.AccessDenied || e.Type == events.AuthLoginDenied {
		if !s.auditLimit.allow(limitKey(e.IP), time.Now(), func(key string, n int) {
			s.bus.Emit(ctx, events.Event{Type: events.AuditSuppressed, Actor: "system", IP: key,
				Details: map[string]any{"suppressed": n, "window": "1m"}})
		}) {
			return
		}
	}
	s.auditLimit.flush(time.Now(), func(key string, n int) {
		s.bus.Emit(ctx, events.Event{Type: events.AuditSuppressed, Actor: "system", IP: key,
			Details: map[string]any{"suppressed": n, "window": "1m"}})
	})
	s.bus.Emit(ctx, e)
}

// eventMeta fills in request metadata (IP, user agent, actor) without
// emitting, for events emitted later from background work.
func (s *Server) eventMeta(r *http.Request, e events.Event) events.Event {
	if r != nil {
		e.IP = s.clientIP(r)
		e.UserAgent = r.UserAgent()
		if e.Actor == "" {
			if u := s.auth.Caller(r); u != nil {
				if u.Service {
					e.Actor = u.ID
				} else {
					e.Actor = u.Email
				}
			}
		}
	}
	return e
}

// ---- helpers ----

// storeFailure answers a lookup/update error that is not "not found" and
// reports whether it did. Only store.ErrNotFound may become a 404: a
// transient storage outage is never reported as a missing or expired
// record (Yopass does the same).
func (s *Server) storeFailure(w http.ResponseWriter, r *http.Request, err error) bool {
	if err == nil || errors.Is(err, store.ErrNotFound) {
		return false
	}
	if s.clientGone(r, err) {
		// Not an outage: the client went away and its context was
		// cancelled. Recorded as 499 in metrics and the access log.
		apiError(w, http.StatusServiceUnavailable, "unavailable", "request cancelled")
		return true
	}
	var ce *corruptError
	switch {
	case errors.As(err, &ce):
		s.quarantine(r.Context(), ce)
		apiError(w, http.StatusInternalServerError, "internal", "internal error")
	case errors.Is(err, store.ErrStorageFull):
		slog.ErrorContext(r.Context(), "store: storage full", "err", err)
		apiError(w, http.StatusInsufficientStorage, "storage_full", "storage is full; try again later")
	case errors.Is(err, store.ErrOutcomeUnknown):
		slog.ErrorContext(r.Context(), "store: outcome unknown", "err", err)
		w.Header().Set("Retry-After", "5")
		apiError(w, http.StatusServiceUnavailable, "outcome_unknown", "the storage backend failed mid-request; the change may or may not have been applied")
	default:
		s.logStoreUnavailable(r.Context(), err)
		w.Header().Set("Retry-After", "5")
		apiError(w, http.StatusServiceUnavailable, "unavailable", "storage is temporarily unavailable; try again shortly")
	}
	return true
}

// logStoreUnavailable logs a store outage at most once per interval.
func (s *Server) logStoreUnavailable(ctx context.Context, err error) {
	if ok, n := s.storeLog.Allow(time.Now()); ok {
		slog.ErrorContext(ctx, "store unavailable", "err", err, "suppressed", n)
	}
}

// clientGone reports whether err is the cancellation of r's context by a
// client that went away; it then marks the request (status 499 in metrics
// and the access log) and logs at Debug only.
func (s *Server) clientGone(r *http.Request, err error) bool {
	if r == nil || !errors.Is(err, context.Canceled) || r.Context().Err() == nil {
		return false
	}
	if ri := infoOf(r); ri != nil {
		ri.clientClosed.Store(true)
	}
	slog.DebugContext(r.Context(), "client closed the request", "err", err)
	return true
}

// corruptError is a stored record that no longer decodes.
type corruptError struct {
	kind store.Kind
	id   string
	err  error
}

func (e *corruptError) Error() string {
	return "corrupt " + string(e.kind) + " record: " + e.err.Error()
}
func (e *corruptError) Unwrap() error { return e.err }

// quarantine logs a corrupt record and expires it at once, so the next
// request answers 404 instead of 500 forever, and the sweeper removes it
// (and a secret's blob).
func (s *Server) quarantine(ctx context.Context, ce *corruptError) {
	slog.ErrorContext(ctx, "corrupt record: expiring it", "kind", ce.kind, "id", events.Fingerprint(ce.id), "err", scrubID(ce.err, ce.id))
	_, err := s.store.Update(context.WithoutCancel(ctx), ce.kind, ce.id, func(rec store.Record) (*store.Record, error) {
		rec.ExpiresAt = store.Now()
		return &rec, nil
	})
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		slog.ErrorContext(ctx, "corrupt record: could not expire it", "kind", ce.kind, "id", events.Fingerprint(ce.id), "err", scrubID(err, ce.id))
	}
}

type apiErr struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

func apiError(w http.ResponseWriter, status int, code, msg string) {
	if status == http.StatusServiceUnavailable && w.Header().Get("Retry-After") == "" {
		w.Header().Set("Retry-After", "5")
	}
	writeJSON(w, status, apiErr{Error: msg, Code: code})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Debug("write json", "err", err)
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, limit int64, dst any) bool {
	if !jsonContentType(r.Header.Get("Content-Type")) {
		apiError(w, http.StatusUnsupportedMediaType, "bad_request", "expected application/json")
		return false
	}
	if r.ContentLength > limit {
		// Declared too large: refuse before reading any of it, and close the
		// connection rather than drain the rest (a large-body flood then
		// costs no reads).
		w.Header().Set("Connection", "close")
		apiError(w, http.StatusRequestEntityTooLarge, "too_large", "request body too large")
		return false
	}
	data, err := readBody(http.MaxBytesReader(w, r.Body, limit), r.ContentLength)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			apiError(w, http.StatusRequestEntityTooLarge, "too_large", "request body too large")
		} else {
			apiError(w, http.StatusBadRequest, "bad_request", "could not read the request body")
		}
		return false
	}
	if err := strictScan(data, jsonFieldNames(dst)); err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", jsonErrorMessage(err))
		return false
	}
	if err := strictUnmarshal(data, dst); err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", jsonErrorMessage(err))
		return false
	}
	return true
}

// jsonErrorMessage turns a decode error into a client message that names
// fields by their JSON tag only: encoding/json's own messages include Go
// type and struct names ("Go struct field createSecretReq.expiresIn").
func jsonErrorMessage(err error) string {
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) && te.Field != "" {
		return "invalid value for field " + strconv.Quote(events.Clip(te.Field, 64))
	}
	if errors.Is(err, errTrailing) {
		return "trailing data after the JSON body"
	}
	if strings.HasPrefix(err.Error(), "duplicate field ") {
		return err.Error()
	}
	if f, ok := strings.CutPrefix(err.Error(), "json: unknown field "); ok {
		if name, err := strconv.Unquote(f); err == nil {
			return "unknown field " + strconv.Quote(events.Clip(name, 64))
		}
		return "unknown field"
	}
	return "invalid JSON body"
}

// scrubID renders err for logs with any occurrence of the given IDs (blob
// keys and file paths echo them) replaced by their fingerprints.
func scrubID(err error, ids ...string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	for _, id := range ids {
		if id != "" {
			msg = strings.ReplaceAll(msg, id, "~"+events.Fingerprint(id))
		}
	}
	return msg
}

// validID matches every secret and request ID (and nothing a path could
// smuggle): 8-64 base64url characters.
var validID = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)

// withID answers 404 for a malformed {id} before the handler runs (V6).
func withID(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !validID.MatchString(r.PathValue("id")) {
			apiError(w, http.StatusNotFound, "not_found", "not found")
			return
		}
		h(w, r)
	}
}

// mockGuard: with auth.mock, the fake IdP and the /auth/ endpoints answer
// only direct loopback requests for the public_url host. Config checks
// alone can't rule out a same-host reverse proxy forwarding to it (V2).
func (s *Server) mockGuard(next http.Handler) http.Handler {
	if !s.cfg.Auth.Mock || !s.cfg.Auth.Enabled {
		return next
	}
	var host string
	if u, err := url.Parse(s.baseURL); err == nil {
		host = u.Host
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/mock-oidc/") || p == "/mock-oidc" || strings.HasPrefix(p, "/auth/") {
			peer, _, _ := net.SplitHostPort(r.RemoteAddr)
			ip := net.ParseIP(peer)
			proxied := false
			for k := range r.Header {
				if k == "Forwarded" || k == "X-Real-Ip" || strings.HasPrefix(k, "X-Forwarded-") {
					proxied = true
				}
			}
			if ip == nil || !ip.IsLoopback() || proxied || !strings.EqualFold(r.Host, host) {
				slog.Warn("auth.mock: refused a non-local request", "path", events.Clip(events.RedactPath(p), 128))
				http.Error(w, "the mock identity provider only answers direct local requests", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// limitKey buckets IPv6 clients by /64, since one host usually controls a
// whole /64 and could otherwise rotate addresses to dodge the limit.
func limitKey(ip string) string {
	p := net.ParseIP(ip)
	if p == nil || p.To4() != nil {
		return ip
	}
	return p.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// revocations stores logged-out session IDs in the record store, so logout
// applies across replicas (Yopass: "session-revoked/" records).
type revocations struct {
	st  store.Store
	log *logging.Sampler // lookup failures: one line per interval
}

func (v revocations) Revoke(ctx context.Context, sid string, until time.Time) error {
	if !until.After(store.Now()) {
		return nil
	}
	err := v.st.Create(ctx, store.Record{Kind: store.KindRevokedSession, ID: sid, Data: []byte("{}"), ExpiresAt: until})
	if errors.Is(err, store.ErrExists) {
		return nil
	}
	return err
}

func (v revocations) Revoked(ctx context.Context, sid string) bool {
	_, err := v.st.Get(ctx, store.KindRevokedSession, sid)
	if errors.Is(err, store.ErrNotFound) {
		return false
	}
	if err != nil && ctx.Err() == nil {
		if ok, n := v.log.Allow(time.Now()); ok {
			slog.ErrorContext(ctx, "session revocation lookup", "err", err, "suppressed", n)
		}
	}
	return true // found, or unknown: fail closed
}

// ---- middleware ----

// ---- request IDs ----

// reqInfo is per-request state shared by the middleware.
type reqInfo struct {
	id string
	// ip: the client address, resolved once (see clientIP).
	ip string
	// clientClosed: a handler saw the client's context cancelled (499).
	clientClosed atomic.Bool
}

type reqInfoKey struct{}

func infoOf(r *http.Request) *reqInfo {
	ri, _ := r.Context().Value(reqInfoKey{}).(*reqInfo)
	return ri
}

// validRequestID bounds an X-Request-ID accepted from a trusted proxy.
var validRequestID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

// requestID gives every request an ID: a trusted proxy's valid
// X-Request-ID, else a random one. It is echoed in the X-Request-ID
// response header and logged (access log, error lines) as request_id,
// so a user's report can be matched to the server's log. It also counts
// running handlers for WaitIdle.
func (s *Server) requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.inflight.Add(1)
		defer s.inflight.Add(-1)
		id := ""
		if v := r.Header.Get("X-Request-ID"); v != "" && validRequestID.MatchString(v) && s.peerTrusted(r) {
			id = v
		}
		if id == "" {
			b := make([]byte, 12)
			rand.Read(b)
			id = b64u.EncodeToString(b)
		}
		w.Header().Set("X-Request-ID", id)
		ctx := context.WithValue(logging.WithRequestID(r.Context(), id), reqInfoKey{}, &reqInfo{id: id, ip: s.resolveClientIP(r)})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// headerTracker notes whether the response has started.
type headerTracker struct {
	http.ResponseWriter
	started bool
}

func (t *headerTracker) WriteHeader(code int) {
	if code >= 200 { // 1xx responses don't commit the status
		t.started = true
	}
	t.ResponseWriter.WriteHeader(code)
}

func (t *headerTracker) Write(b []byte) (int, error) {
	t.started = true
	return t.ResponseWriter.Write(b)
}

func (t *headerTracker) Unwrap() http.ResponseWriter { return t.ResponseWriter }

// recoverer turns a handler panic into a logged error (with the stack) and
// a 500, counted in metrics and the access log. If the response had already
// started, nothing can be appended to it: the connection is aborted
// (http.ErrAbortHandler) so the client sees a truncated response.
func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		tw := &headerTracker{ResponseWriter: w}
		defer s.recovered(w, r, tw, start)
		next.ServeHTTP(tw, r)
	})
}

// recovered is recoverer's deferred half (it must call recover itself).
func (s *Server) recovered(w http.ResponseWriter, r *http.Request, tw *headerTracker, start time.Time) {
	v := recover()
	if v == nil {
		return
	}
	if err, ok := v.(error); ok && errors.Is(err, http.ErrAbortHandler) {
		panic(v)
	}
	slog.ErrorContext(r.Context(), "panic", "err", v, "path", events.Clip(events.RedactPath(r.URL.Path), events.MaxFieldBytes),
		"stack", string(debug.Stack()))
	s.record(r, http.StatusInternalServerError, start, 0)
	if tw.started {
		panic(http.ErrAbortHandler)
	}
	w.Header().Del("Set-Cookie")
	if w.Header().Get("Cache-Control") == "" || cacheable(w.Header().Get("Cache-Control")) {
		w.Header().Set("Cache-Control", ccNoStore)
	}
	apiError(w, http.StatusInternalServerError, "internal", "internal error")
}

// Content-Security-Policy variants. htmlCSP governs the SPA shell (and
// the mock IdP pages); every non-HTML response gets minimalCSP, so a JSON
// error or download opened directly is inert; /branding/ (operator files,
// possibly SVG) is sandboxed.
const (
	minimalCSP  = "default-src 'none'; frame-ancestors 'none'; sandbox"
	brandingCSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; sandbox"
)

var inlineStyleRe = regexp.MustCompile(`(?s)<style[^>]*>(.*?)</style>`)

func (s *Server) externalImageHosts() []string {
	var out []string
	for _, u := range []string{s.cfg.Theme.LogoURL, s.cfg.Theme.FaviconURL} {
		if pu, err := url.Parse(u); err == nil && pu.Scheme == "https" && pu.Host != "" {
			out = append(out, "https://"+pu.Host)
		}
	}
	return out
}

func (s *Server) csp() string {
	img := "'self' data: blob:"
	for _, h := range s.externalImageHosts() {
		img += " " + h
	}
	// No 'unsafe-inline': React style props use CSSOM (allowed) and custom
	// CSS is a <link>; any inline <style> in the shell is listed by hash.
	style := "'self'"
	for _, m := range inlineStyleRe.FindAllSubmatch(s.index, -1) {
		sum := sha256.Sum256(m[1])
		style += " 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	}
	// form-action also covers redirects after a form submission (Chrome):
	// allow the IdP origin so a form-triggered sign-in/out redirect to it works.
	form := "'self'"
	if a := s.cfg.Auth; a.Enabled && !a.Mock {
		if pu, err := url.Parse(a.Issuer); err == nil && pu.Scheme != "" && pu.Host != "" {
			if o := pu.Scheme + "://" + pu.Host; !strings.HasPrefix(s.baseURL, o) {
				form += " " + o
			}
		}
	}
	// The asset origin serves the bundle (scripts, styles) and the passphrase
	// word list, which the app fetch()es as data (connect-src).
	script, connect := "'self'", "'self'"
	if s.prerender != nil { // prerendered pages: the boot script and the inlined stylesheet
		script += " " + s.prerender.scriptCSP
		for _, h := range s.prerender.styleCSP {
			style += " " + h
		}
	}
	if o := s.assetsOrigin(); o != "" {
		script += " " + o
		style += " " + o
		connect += " " + o
	}
	csp := "default-src 'self'; script-src " + script + "; style-src " + style + "; img-src " + img +
		"; connect-src " + connect + "; font-src 'self'; object-src 'none'; base-uri 'none'; form-action " + form +
		"; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types " + swPolicy
	if strings.HasPrefix(s.baseURL, "https://") {
		csp += "; upgrade-insecure-requests"
	}
	return csp + s.cspReport()
}

// assetsOrigin is http.assets_url's origin ("" when unset): the only
// other source of scripts, styles and fetched assets (the word list). An origin, not a path: CSP ignores
// paths after a redirect anyway, and Subresource Integrity, not the
// source list, is what vouches for the files.
func (s *Server) assetsOrigin() string {
	u, err := url.Parse(s.cfg.HTTP.AssetsURL)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func (s *Server) cspReport() string {
	if u := s.cfg.HTTP.CSPReportURI; u != "" {
		return "; report-uri " + u + "; report-to csp"
	}
	return ""
}

// idFreePages are the SPA routes whose URL carries no secret, request or
// inbox ID (see web/src/App.tsx).
var idFreePages = map[string]bool{"/": true, "/index.html": true, "/receipt": true, "/request": true,
	"/dashboard": true, "/receipts": true, "/help": true}

// cspReportable reports whether responses for path p may ask for CSP
// violation reports. A report's document-uri is the page's URL, and on
// /s/<id>, /r/<id>, /inbox/<id> or an API path with an ID that is a bearer
// capability: it must never reach a report collector (often a third-party
// service). Unknown paths are treated as carrying an ID.
func cspReportable(p string) bool {
	switch {
	case idFreePages[strings.TrimSuffix(p, "/")] || p == "/":
		return true
	case strings.HasPrefix(p, "/api/secrets/") || strings.HasPrefix(p, "/api/requests/") ||
		strings.HasPrefix(p, "/api/me/secrets/") || strings.HasPrefix(p, "/api/me/requests/"):
		return false
	}
	return minimalCSPPath(p) || strings.HasPrefix(p, "/branding/") || strings.HasPrefix(p, "/mock-oidc")
}

// permissionsPolicy denies every powerful feature; only clipboard-write
// (copy buttons) is allowed for our own origin. Only tokens Chrome
// recognises (unknown ones log console warnings). bluetooth and web-share
// are known to Chrome on macOS, Windows, ChromeOS and Android, not on Linux
// desktop, which warns about them; they stay to deny the APIs where they
// exist (the e2e suite tolerates exactly those two warnings on Linux).
const permissionsPolicy = "accelerometer=(), autoplay=(), bluetooth=(), browsing-topics=(), camera=(), " +
	"clipboard-write=(self), display-capture=(), encrypted-media=(), fullscreen=(), gamepad=(), geolocation=(), gyroscope=(), hid=(), " +
	"idle-detection=(), local-fonts=(), magnetometer=(), microphone=(), midi=(), payment=(), picture-in-picture=(), " +
	"publickey-credentials-get=(), screen-wake-lock=(), serial=(), speaker-selection=(), usb=(), web-share=(), xr-spatial-tracking=()"

// minimalCSPPath: responses under these paths are never HTML documents.
func minimalCSPPath(p string) bool {
	for _, pre := range []string{"/api/", "/auth/", "/assets/"} {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return p == "/livez" || p == "/healthz" || p == "/readyz" || p == "/metrics"
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	report := s.cspReport()
	htmlCSP := s.csp()
	htmlQuiet := strings.TrimSuffix(htmlCSP, report)
	minimal, brand := minimalCSP+report, brandingCSP+report
	httpsBase := strings.HasPrefix(s.baseURL, "https://")
	hstsVal := "max-age=63072000"
	if s.cfg.HTTP.HSTSIncludeSubdomains {
		hstsVal += "; includeSubDomains"
	}
	if s.cfg.HTTP.HSTSPreload {
		hstsVal += "; preload"
	}
	coep := "require-corp"
	if len(s.externalImageHosts()) > 0 {
		coep = "credentialless" // external logo/favicon without CORP headers
	}
	// A UI on another origin loads /branding/ files (logo, custom CSS) as
	// no-cors subresources: CORP same-origin would block them.
	var brandCORPV []string
	switch {
	case len(s.cfg.CORSOrigins()) == 0:
	case s.cfg.CrossSiteOrigin() != "":
		brandCORPV = []string{"cross-origin"}[:1:1]
	default:
		brandCORPV = []string{"same-site"}[:1:1]
	}
	// Header values are shared, capacity-capped slices: no allocation per
	// response (an Add on one of these copies; nothing writes them in place).
	one := func(v string) []string { return []string{v}[:1:1] }
	fixed := [][2]string{{"Referrer-Policy", "no-referrer"}, {"X-Content-Type-Options", "nosniff"},
		{"X-Frame-Options", "DENY"}, {"Cross-Origin-Opener-Policy", "same-origin"},
		{"Cross-Origin-Resource-Policy", "same-origin"}, {"Cross-Origin-Embedder-Policy", coep},
		{"Origin-Agent-Cluster", "?1"}, {"X-Permitted-Cross-Domain-Policies", "none"},
		{"X-DNS-Prefetch-Control", "off"}, {"Permissions-Policy", permissionsPolicy}}
	fixedKeys, fixedVals := make([]string, len(fixed)), make([][]string, len(fixed))
	for i, kv := range fixed {
		fixedKeys[i], fixedVals[i] = http.CanonicalHeaderKey(kv[0]), one(kv[1])
	}
	brandV, minimalV, minimalQuietV, htmlV, htmlQuietV := one(brand), one(minimal), one(minimalCSP), one(htmlCSP), one(htmlQuiet)
	reportingV, hstsV, ccAPIV := one(`csp="`+s.cfg.HTTP.CSPReportURI+`"`), one(hstsVal), one(ccAPI)
	integrityV, buildV := one(integrityPolicy), one(s.buildID)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		p := r.URL.Path
		reportable := report != "" && cspReportable(p)
		minimalHere := minimal
		switch {
		case strings.HasPrefix(p, "/branding/"):
			h["Content-Security-Policy"] = brandV
		case minimalCSPPath(p):
			if reportable {
				h["Content-Security-Policy"] = minimalV
			} else {
				minimalHere = minimalCSP
				h["Content-Security-Policy"] = minimalQuietV
			}
		case reportable:
			h["Content-Security-Policy"] = htmlV
			h["Integrity-Policy"] = integrityV
		default:
			minimalHere = minimalCSP
			h["Content-Security-Policy"] = htmlQuietV
			h["Integrity-Policy"] = integrityV
		}
		if reportable {
			h["Reporting-Endpoints"] = reportingV
		}
		for i, k := range fixedKeys {
			h[k] = fixedVals[i]
		}
		if brandCORPV != nil && strings.HasPrefix(p, "/branding/") {
			h["Cross-Origin-Resource-Policy"] = brandCORPV
		}
		// HSTS only on a request that really arrived over HTTPS (TLS here or
		// a trusted proxy saying so) for an https public_url.
		if httpsBase && s.secureRequest(r) {
			h["Strict-Transport-Security"] = hstsV
		}
		if strings.HasPrefix(p, "/api/") || strings.HasPrefix(p, "/auth/") {
			// no-transform: no intermediary may compress API JSON (BREACH).
			h["Cache-Control"] = ccAPIV
		}
		if strings.HasPrefix(p, "/api/") {
			h[buildHeader] = buildV
		}
		// Hard rule: a response for a path that may carry an ID is never
		// stored by a shared cache (cacheGuard enforces it on the way out).
		brandPath := s.brandingPath(p)
		idPath := !brandPath && !s.idFreePath(p)
		if idPath {
			h["Cdn-Cache-Control"] = noStoreV
			h["Surrogate-Control"] = noStoreV
		}
		next.ServeHTTP(&cacheGuard{ResponseWriter: w, minimalCSP: minimalHere, idPath: idPath, brandPath: brandPath}, r)
	})
}

// csrf requires a custom header on state-changing API calls. Browsers cannot
// add custom headers cross-origin without a CORS preflight, which only the
// listed UI origins pass (see cors).
func (s *Server) csrf(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") && r.Method != http.MethodGet && r.Method != http.MethodHead &&
			(r.Header.Get("X-Hush-Client") == "" || r.Header.Get("Origin") == "null") {
			s.emit(r, events.Event{Type: events.AccessDenied, Details: map[string]any{"reason": "csrf", "path": r.URL.Path}})
			apiError(w, http.StatusForbidden, "forbidden", "missing X-Hush-Client header")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) rateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.reqLimiter != nil && s.requestLimited(r) {
			if ok, wait := s.reqLimiter.allow(s.clientIP(r)); !ok {
				tooMany(w, wait)
				return
			}
		}
		if s.limiter != nil && rateLimited(r) {
			if ok, wait := s.limiter.allow(s.clientIP(r)); !ok {
				tooMany(w, wait)
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), chargedKey{}, true))
		}
		next.ServeHTTP(w, r)
	})
}

// requestLimited: the general per-client budget covers every /api/ and
// /auth/ request (secret status and open included). Static assets and SPA
// pages are exempt (cheap, cached, precompressed); health probes are exempt
// for loopback and trusted proxies only.
func (s *Server) requestLimited(r *http.Request) bool {
	p := r.URL.Path
	switch {
	case strings.HasPrefix(p, "/api/") || strings.HasPrefix(p, "/auth/"):
		return true
	case p == "/livez" || p == "/healthz" || p == "/readyz":
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		ip := net.ParseIP(host)
		return !(ip != nil && ip.IsLoopback()) && !s.isTrusted(host)
	}
	return false
}

// rateLimited reports whether a request counts against the per-IP limit up
// front: every state-changing API/auth call; any API/auth call presenting
// credentials (bad bearer tokens are audited, so guessing must cost); and
// the login endpoints, which reach out to the identity provider. Requests
// later rejected by CSRF/auth checks still count, so rejected requests can't
// flood the audit log either. require_for_all 401s are charged where they
// happen (requireAll).
func rateLimited(r *http.Request) bool {
	p := r.URL.Path
	api := strings.HasPrefix(p, "/api/") || strings.HasPrefix(p, "/auth/")
	switch {
	case !api:
		return false
	case r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions:
		return true
	case r.Header.Get("Authorization") != "":
		return true
	case p == "/auth/login" || p == "/auth/callback":
		return true
	}
	return false
}

type chargedKey struct{}

// chargeRejected counts a rejected request that wasn't counted up front; it
// reports false when the client is over its limit (answer 429, don't audit).
func (s *Server) chargeRejected(w http.ResponseWriter, r *http.Request) bool {
	if s.limiter == nil || r.Context().Value(chargedKey{}) != nil {
		return true
	}
	ok, wait := s.limiter.allow(s.clientIP(r))
	if !ok {
		tooMany(w, wait)
	}
	return ok
}

// tooMany answers 429 with Retry-After: when the client's next token is
// available, rounded up to whole seconds (at least 1). It is the flood
// path, so the body and common header values are precomputed.
func tooMany(w http.ResponseWriter, wait time.Duration) {
	secs := max(int64((wait+time.Second-1)/time.Second), 1)
	h := w.Header()
	if secs < int64(len(retryAfterVals)) {
		h["Retry-After"] = retryAfterVals[secs]
	} else {
		h.Set("Retry-After", strconv.FormatInt(secs, 10))
	}
	h["Content-Type"] = ctJSONVal
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write(body429) // a failed write means the client is gone
}

// Precomputed 429 response parts. The value slices are shared between
// responses: capacity-capped, so an Add copies instead of writing into them.
var (
	body429        = mustJSONLine(apiErr{Error: "too many requests, slow down", Code: "rate_limited"})
	ctJSONVal      = []string{"application/json; charset=utf-8"}[:1:1]
	retryAfterVals = func() [][]string {
		v := make([][]string, 121)
		for i := range v {
			v[i] = []string{strconv.Itoa(i)}[:1:1]
		}
		return v
	}()
)

// mustJSONLine encodes v like writeJSON does (with a trailing newline).
func mustJSONLine(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return append(b, '\n')
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// statusClientClosed is recorded (never sent) when the client went away
// before its request was answered (nginx's 499).
const statusClientClosed = 499

func (s *Server) observe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Without metrics and below Debug nothing uses the route or the
		// status: skip the recorder and the second mux lookup.
		if s.metrics == nil && !slog.Default().Enabled(r.Context(), slog.LevelDebug) {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		if ri := infoOf(r); ri != nil && ri.clientClosed.Load() {
			status = statusClientClosed
		}
		s.record(r, status, start, rec.bytes)
	})
}

// record counts a finished request in metrics and writes the access log
// line (Debug): method, route pattern (never the path or query: IDs and
// OIDC codes), status, duration, bytes and request_id; the client IP only
// with audit.log_ip.
func (s *Server) record(r *http.Request, status int, start time.Time, bytes int64) {
	_, pattern := s.mux.Handler(r)
	if s.metrics != nil {
		s.metrics.ObserveHTTP(pattern, r.Method, status, time.Since(start).Seconds())
	}
	if !slog.Default().Enabled(r.Context(), slog.LevelDebug) {
		return
	}
	attrs := []any{"method", r.Method, "route", pattern, "status", status, "dur", time.Since(start), "bytes", bytes}
	if s.cfg.Audit.LogIP {
		attrs = append(attrs, "ip", s.clientIP(r))
	}
	slog.DebugContext(r.Context(), "http", attrs...)
}

// ---- rate limiter ----

// ---- static frontend ----

var (
	titleRe          = regexp.MustCompile(`(?s)<title>.*?</title>`)
	appleTouchIconRe = regexp.MustCompile(`(?is)<link\b[^>]*\brel\s*=\s*"apple-touch-icon"[^>]*>`)
)

func (s *Server) renderIndex() ([]byte, error) {
	b, err := fs.ReadFile(s.static, "index.html")
	if err != nil {
		return nil, fmt.Errorf("frontend not built (web/dist/index.html missing): %w", err)
	}
	t := s.cfg.Theme
	b = titleRe.ReplaceAll(b, []byte("<title>"+htmlEscape(t.AppName)+"</title>"))
	var head bytes.Buffer
	if t.FaviconURL != "" {
		fav := htmlEscape(s.brandingURL(t.FaviconURL))
		fmt.Fprintf(&head, `<link rel="icon" href="%s">`, fav)
		// Also the home screen icon (iOS; the manifest's for the others).
		b = appleTouchIconRe.ReplaceAll(b, []byte(`<link rel="apple-touch-icon" href="`+fav+`">`))
	}
	if t.CustomCSS != "" && t.AssetsDir != "" {
		fmt.Fprintf(&head, `<link rel="stylesheet" href="%s">`, htmlEscape(s.brandingURL("/branding/"+strings.TrimPrefix(t.CustomCSS, "/"))))
	}
	if t.PrimaryColor != "" {
		fmt.Fprintf(&head, `<meta name="theme-color" content="%s">`, htmlEscape(t.PrimaryColor))
	}
	// The bundle this page runs; the UI compares it with X-Hush-Build. The
	// Vite build writes the same tag (for a separately hosted UI): keep it
	// when it agrees, else serve ours, which matches the header.
	b = s.buildMeta(b, &head)
	b = bytes.Replace(b, []byte("</head>"), append(head.Bytes(), []byte("</head>")...), 1)
	// Subresource Integrity on every bundle tag, and the asset origin.
	return rewriteAssetTags(b, s.assets, s.cfg.HTTP.AssetsURL)
}

// buildMetaRe matches a <meta name="hush-build"> tag; buildContentRe its content.
var (
	buildMetaRe    = regexp.MustCompile(`(?is)<meta\b[^>]*\bname\s*=\s*"hush-build"[^>]*>`)
	buildContentRe = regexp.MustCompile(`(?is)\scontent\s*=\s*"([^"]*)"`)
)

// buildMeta makes index.html name s.buildID exactly once: the build's own
// tag (web/vite.config.ts, the same algorithm) is kept when it agrees; one
// that disagrees (dist/assets changed after the build?) is replaced, with a
// warning; without one, the tag is added to head.
func (s *Server) buildMeta(b []byte, head *bytes.Buffer) []byte {
	tags := buildMetaRe.FindAll(b, -1)
	if len(tags) == 0 {
		fmt.Fprintf(head, `<meta name="hush-build" content="%s">`, s.buildID)
		return b
	}
	own := []byte(`<meta name="hush-build" content="` + s.buildID + `">`)
	first := true
	return buildMetaRe.ReplaceAllFunc(b, func(tag []byte) []byte {
		if !first {
			return nil // one tag only
		}
		first = false
		if m := buildContentRe.FindSubmatch(tag); len(m) == 2 && string(m[1]) == s.buildID {
			return tag
		}
		slog.Warn("index.html names another UI build than its assets/ files; serving the computed one (was web/dist changed after the build?)",
			"index_build", string(tag), "build", s.buildID)
		return own
	})
}

func (s *Server) spa(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.static == nil && s.cfg.FrontendURL == "" {
		http.NotFound(w, r)
		return
	}
	p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if p == offlineFile && s.prerender != nil && s.prerender.offline != nil {
		// A page (with the pages' CSP), the same for everyone.
		w.Header().Set("Cache-Control", ccRevalidate)
		s.prerender.offline.serve(w, r, p)
		return
	}
	if p != "" && p != "index.html" {
		if a := s.assets[p]; a != nil {
			w.Header().Set("Cache-Control", ccImmutable)
			a.serve(w, r, p)
			return
		}
		if a := s.public[p]; a != nil {
			w.Header().Set("Cache-Control", ccRevalidate)
			w.Header().Del("Integrity-Policy") // not a page
			csp := minimalCSP
			if p == swFile {
				csp = swCSP
			}
			if cspReportable(r.URL.Path) {
				csp += s.cspReport()
			}
			w.Header().Set("Content-Security-Policy", csp)
			a.serve(w, r, p)
			return
		}
		if path.Ext(p) != "" { // missing asset: real 404, not the SPA
			// Never cached: mid-deploy an old instance may 404 a new asset.
			w.Header().Set("Cache-Control", ccNoStore)
			http.NotFound(w, r)
			return
		}
	}
	// With frontend_url the UI lives there: its pages redirect.
	if s.toFrontend(w, r) {
		return
	}
	// For signed-out visitors the page is the same for everyone: on ID-free
	// pages shared caches may store it (http.html_cache_control,
	// html_cdn_max_age); on every other page, never. A signed-in visitor's
	// prerendered page names them: private (servePrerendered).
	idFree := s.idFreePath(r.URL.Path)
	cc := s.idCC
	if idFree {
		cc = s.htmlCC
	}
	if s.servePrerendered(w, r, cc, idFree) {
		return
	}
	w.Header().Set("Cache-Control", cc)
	if idFree {
		s.htmlCDNHeaders(w.Header())
	}
	s.indexA.serve(w, r, "index.html")
}

func htmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;").Replace(s)
}
