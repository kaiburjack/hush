// Command hush runs the Hush secret-sharing server.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/HBTGmbH/hush/internal/audit"
	"github.com/HBTGmbH/hush/internal/blob"
	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/connlimit"
	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/logging"
	"github.com/HBTGmbH/hush/internal/mail"
	"github.com/HBTGmbH/hush/internal/metrics"
	"github.com/HBTGmbH/hush/internal/proxyprotocol"
	"github.com/HBTGmbH/hush/internal/sandbox"
	"github.com/HBTGmbH/hush/internal/server"
	"github.com/HBTGmbH/hush/internal/store"
	"github.com/HBTGmbH/hush/internal/webhook"
	"github.com/HBTGmbH/hush/web"
)

// version is the release version, set at build time with
// -ldflags "-X main.version=1.2.3" (release builds and the Dockerfile).
var version = "dev"

func main() {
	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	os.Exit(run(os.Args[1:], runOpts{sigs: sigs, sandbox: true}))
}

// runOpts are the process's dependencies, injectable by tests (which must
// never signal the test process itself).
type runOpts struct {
	sigs     <-chan os.Signal
	hardExit func(code int) // second signal; default os.Exit
	// openStore and openBlobs default to the configured backends.
	openStore func(config.Database) (store.Store, error)
	openBlobs func(config.Files, *blob.Namer) (blob.Store, error)
	static    fs.FS          // default web.Dist()
	listening func(net.Addr) // called once the listener is open
	mailer    *mail.Mailer   // default: from smtp config
	sweep     time.Duration  // sweeper interval (default 30s)
	stdout    io.Writer      // -health-check and -version output (default os.Stdout)
	// handler wraps the server's handler (tests add slow endpoints).
	handler func(http.Handler) http.Handler
	// log receives this package's operational logs (default: slog.Default()
	// as of runConfig, i.e. after run has configured it).
	log *slog.Logger
	// startupBackoff and evictMinIdle default to the package values.
	startupBackoff [2]time.Duration
	evictMinIdle   time.Duration
	// sandbox applies the process sandbox (security.*) once every listener
	// is bound. Only main sets it: it cannot be undone, so a test process
	// that starts servers in-process must never apply it.
	sandbox bool
}

func (o *runOpts) defaults() {
	if o.hardExit == nil {
		o.hardExit = os.Exit
	}
	if o.openStore == nil {
		o.openStore = openStore
	}
	if o.openBlobs == nil {
		o.openBlobs = blob.New
	}
	if o.static == nil {
		o.static = web.Dist()
	}
	if o.sweep == 0 {
		o.sweep = 30 * time.Second
	}
	if o.stdout == nil {
		o.stdout = os.Stdout
	}
	if o.startupBackoff == [2]time.Duration{} {
		o.startupBackoff = startupBackoff
	}
	if o.evictMinIdle == 0 {
		o.evictMinIdle = evictMinIdle
	}
}

// run returns the process exit code.
func run(args []string, o runOpts) int {
	o.defaults()
	fl := flag.NewFlagSet("hush", flag.ContinueOnError)
	cfgPath := fl.String("config", os.Getenv("HUSH_CONFIG"), "path to YAML config file")
	debug := fl.Bool("debug", false, "verbose logging (overrides log_level)")
	health := fl.Bool("health-check", false, "check database and file storage connectivity and exit (0 = healthy)")
	showVersion := fl.Bool("version", false, "print the version and exit")
	exportDir := fl.String("export-assets", "", "write the UI's hashed /assets/ files and a manifest.json to this directory (for http.assets_url) and exit")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		_, _ = fmt.Fprintln(o.stdout, "hush", version)
		return 0
	}

	// Operational logs go to stderr; the audit log (NDJSON) defaults to stdout.
	// Until the config is loaded: text, or HUSH_LOG_FORMAT if valid.
	var level slog.LevelVar
	format := logging.FormatText
	if os.Getenv("HUSH_LOG_FORMAT") == logging.FormatJSON {
		format = logging.FormatJSON
	}
	slog.SetDefault(logging.New(os.Stderr, format, &level))

	if *exportDir != "" {
		// No config, storage or sandbox: runs before any of them, so it
		// can write to a mounted directory in the scratch image.
		return exportAssets(*exportDir, o)
	}

	if *health {
		if err := healthCheck(*cfgPath, o); err != nil {
			slog.Error("unhealthy", "err", err)
			return 1
		}
		_, _ = fmt.Fprintln(o.stdout, "ok")
		return 0
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		slog.Error("fatal", "err", fmt.Errorf("config: %w", err))
		return 1
	}
	_ = level.UnmarshalText([]byte(cfg.LogLevel)) // validated by config
	if *debug {
		level.Set(slog.LevelDebug)
	}
	if cfg.LogFormat != format {
		slog.SetDefault(logging.New(os.Stderr, cfg.LogFormat, &level))
	}
	return runConfig(cfg, o)
}

// app is a running server and the resources it owns.
type app struct {
	cfg     config.Config
	log     *slog.Logger
	srv     *server.Server
	hs      *http.Server
	conns   *connTracker
	st      store.Store
	al      *audit.Logger
	mailer  *mail.Mailer
	hooks   *webhook.Dispatcher
	ms      *http.Server
	stopBG  context.CancelFunc
	sweeper chan struct{} // closed when the sweeper has returned
}

// runConfig starts Hush with cfg, serves until a signal arrives, then shuts
// down gracefully. It returns the exit code.
func runConfig(cfg config.Config, o runOpts) int {
	o.defaults()
	if o.log == nil {
		o.log = slog.Default()
	}
	a, ln, err := start(cfg, o)
	if err != nil {
		o.log.Error("fatal", "err", err)
		return 1
	}
	errc := make(chan error, 1)
	go func() { errc <- serve(a.hs, ln, cfg.TLS) }()
	if o.listening != nil {
		o.listening(ln.Addr())
	}
	select {
	case err := <-errc:
		o.log.Error("server stopped", "err", err)
		ctx, cancel := context.WithTimeout(context.Background(), cfg.HTTP.ShutdownTimeout.D())
		defer cancel()
		a.closeBackground(ctx)
		return 1
	case sig := <-o.sigs:
		o.log.Info("shutdown: signal received", "signal", sig.String())
	}
	return a.shutdown(o, errc)
}

// start opens every resource (retrying network backends for up to
// startup_timeout) and returns the app and its listener.
func start(cfg config.Config, o runOpts) (a *app, ln net.Listener, err error) {
	self := &app{cfg: cfg, log: o.log, conns: newConnTracker()}
	a = self
	defer func() {
		if err != nil {
			self.closeBackground(context.Background())
		}
	}()
	startupCtx, cancel := context.WithTimeout(context.Background(), cfg.StartupTimeout.D())
	defer cancel()
	err = retryStartup(startupCtx, a.log, o.startupBackoff, "database ("+cfg.Database.Driver+")", networkStore(cfg.Database), func(context.Context) error {
		st, oerr := o.openStore(cfg.Database)
		if oerr == nil {
			a.st = st
		}
		return oerr
	})
	if err != nil {
		return nil, nil, fmt.Errorf("database: %w", err)
	}
	var blobs blob.Store
	if cfg.Files.Enabled {
		// The file-naming key lives in the database (created on first use).
		var namer *blob.Namer
		err = retryStartup(startupCtx, a.log, o.startupBackoff, "file naming key ("+cfg.Database.Driver+")", networkStore(cfg.Database), func(ctx context.Context) error {
			cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			n, lerr := blob.LoadNamer(cctx, a.st)
			if lerr == nil {
				namer = n
			}
			return lerr
		})
		if err != nil {
			return a, nil, fmt.Errorf("files: %w", err)
		}
		if blobs, err = o.openBlobs(cfg.Files, namer); err != nil {
			return a, nil, fmt.Errorf("files: %w", err)
		}
		err = retryStartup(startupCtx, a.log, o.startupBackoff, "files ("+cfg.Files.Driver+")", cfg.Files.Driver == "s3", func(ctx context.Context) error {
			cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			return blobs.Check(cctx)
		})
		if err != nil {
			return a, nil, fmt.Errorf("files: %w", err)
		}
	}

	bus := &events.Bus{}
	var m *metrics.Metrics
	if cfg.Metrics.Enabled {
		m = metrics.New()
		bus.Subscribe(m)
	}
	if cfg.Audit.Enabled {
		if a.al, err = audit.OpenRotating(cfg.Audit.Output, cfg.Audit.LogIP, cfg.Audit.MaxSizeMB, cfg.Audit.MaxBackups); err != nil {
			return a, nil, err
		}
		bus.Subscribe(a.al)
	}
	if len(cfg.Webhooks) > 0 {
		a.hooks = webhook.NewDispatcher(cfg.Webhooks)
		if m != nil {
			a.hooks.OnOutcome = m.WebhookOutcome
		}
		bus.Subscribe(a.hooks)
	}

	baseURL := cfg.PublicURL
	if baseURL == "" {
		_, port, _ := net.SplitHostPort(cfg.Addr)
		scheme := "http"
		if cfg.TLS.Cert != "" {
			scheme = "https"
		}
		baseURL = scheme + "://localhost:" + port
	}
	a.mailer = o.mailer
	if a.mailer == nil && cfg.SMTP.Enabled() {
		a.mailer = mail.New(cfg.SMTP, cfg.Theme.AppName)
		if m != nil {
			a.mailer.OnResult = m.EmailResult
		}
	}
	opts := server.Options{Config: cfg, Store: a.st, Blobs: blobs, Bus: bus, Metrics: m, Static: o.static, BaseURL: baseURL}
	if a.mailer != nil {
		opts.Mailer = a.mailer
	}
	if a.srv, err = server.New(opts); err != nil {
		return a, nil, err
	}
	if cfg.Auth.LogoutRedirect {
		cctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		cerr := a.srv.Auth().CheckLogoutEndpoint(cctx)
		cancel()
		if cerr != nil {
			return a, nil, cerr
		}
	}

	var bound []net.Addr      // every listener, for the sandbox's TCP bind rules
	var opened []net.Listener // closed again if start fails before serving
	defer func() {
		if err != nil {
			for _, l := range opened {
				_ = l.Close()
			}
		}
	}()
	var mln net.Listener
	if m != nil && cfg.Metrics.Addr != "" {
		a.ms = newHTTPServer(cfg.Metrics.Addr, m.ListenerHandler(), cfg.HTTP)
		// The metrics listener has no per-request deadlines: bound it fully.
		a.ms.ReadTimeout, a.ms.WriteTimeout = cfg.HTTP.APIReadTimeout.D(), cfg.HTTP.APIWriteTimeout.D()
		if mln, err = listenTCP(cfg.Metrics.Addr); err != nil {
			return a, nil, fmt.Errorf("metrics listener: %w", err)
		}
		bound, opened = append(bound, mln.Addr()), append(opened, mln)
	}

	var h http.Handler = a.srv
	if o.handler != nil {
		h = o.handler(h)
	}
	a.hs = newHTTPServer(cfg.Addr, h, cfg.HTTP)
	a.hs.ConnState = a.conns.track
	if cfg.TLS.Cert != "" {
		// Loaded now, not by ServeTLS: the sandbox below hides the files.
		cert, cerr := tls.LoadX509KeyPair(cfg.TLS.Cert, cfg.TLS.Key)
		if cerr != nil {
			return a, nil, fmt.Errorf("tls: %w", cerr)
		}
		a.hs.TLSConfig.Certificates = []tls.Certificate{cert}
	}
	cl, err := listen(cfg, a.log)
	if err != nil {
		return a, nil, err
	}
	installEviction(cl, a.conns, exemptNets(cfg), o.evictMinIdle)
	ln = withProxyProtocol(cl, a.hs, cfg)
	bound, opened = append(bound, cl.Addr()), append(opened, cl)

	// Every listener is bound and nothing is served or swept yet: sandbox
	// the process, then start the background work.
	var sb sandbox.Result
	if o.sandbox {
		p, perr := sandbox.FromConfig(cfg, bound...)
		if perr != nil {
			return a, nil, fmt.Errorf("sandbox: %w", perr)
		}
		if sb, err = sandbox.Apply(p, a.log); err != nil {
			return a, nil, fmt.Errorf("sandbox: %w", err)
		}
	}
	bg, stop := context.WithCancel(context.Background())
	a.stopBG, a.sweeper = stop, make(chan struct{})
	go func() {
		defer close(a.sweeper)
		a.srv.RunSweeper(bg, o.sweep)
	}()
	if mln != nil {
		a.log.Info("metrics listening", "addr", mln.Addr().String()) // before "hush listening"
		go func() {
			if serr := a.ms.Serve(mln); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
				a.log.Error("metrics server", "err", serr)
			}
		}()
	}
	a.log.Info("hush listening", startupSummary(a.log, cfg, ln.Addr().String(), baseURL, sb)...)
	return a, ln, nil
}

// withProxyProtocol wraps the capped listener with PROXY protocol handling
// when proxy_protocol.enabled (TCP -> PROXY -> TLS -> HTTP): a header is
// honoured (or required) from proxy_protocol.trusted peers only, and the
// client it names is then subject to max_connections_per_ip. The metrics
// listener never speaks PROXY (scrapers connect directly).
func withProxyProtocol(cl *connlimit.Listener, hs *http.Server, cfg config.Config) net.Listener {
	pp := cfg.ProxyProtocol
	if !pp.Enabled {
		return cl
	}
	hs.ConnContext = proxyprotocol.ConnContext
	return proxyprotocol.NewListener(cl, proxyprotocol.Config{
		Trusted:       connlimit.ExemptNets(trustedNets(pp.Trusted)),
		Required:      pp.Required,
		HeaderTimeout: pp.HeaderTimeout.D(),
		Admit:         connlimit.Rekey,
	})
}

// exemptNets are the peers exempt from max_connections_per_ip and evicted
// last: trusted_proxies and, with proxy_protocol.enabled, the load
// balancers in proxy_protocol.trusted (each carries many users).
func exemptNets(cfg config.Config) []*net.IPNet {
	nets := trustedNets(cfg.TrustedProxies)
	if cfg.ProxyProtocol.Enabled {
		nets = append(nets, trustedNets(cfg.ProxyProtocol.Trusted)...)
	}
	return nets
}

// startupSummary describes the running configuration for the startup log
// line. Never URLs or paths that could carry credentials: webhooks are
// counted, the database and object store named by driver.
func startupSummary(log *slog.Logger, cfg config.Config, addr, baseURL string, sb sandbox.Result) []any {
	files := "disabled"
	if cfg.Files.Enabled {
		files = cfg.Files.Driver
	}
	auditTo := "disabled"
	if cfg.Audit.Enabled {
		switch audit.Stream(cfg.Audit.Output) {
		case os.Stdout:
			auditTo = "stdout"
		case os.Stderr:
			auditTo = "stderr"
		default:
			auditTo = "file"
		}
	}
	metricsAt := "disabled"
	if cfg.Metrics.Enabled {
		metricsAt = "/metrics"
		if cfg.Metrics.Addr != "" {
			metricsAt = cfg.Metrics.Addr
		}
	}
	return []any{"version", version, "addr", addr, "url", baseURL, "database", cfg.Database.Driver, "files", files,
		"auth", cfg.Auth.Enabled, "readOnly", cfg.ReadOnly, "tls", cfg.TLS.Cert != "",
		"audit", auditTo, "metrics", metricsAt, "webhooks", len(cfg.Webhooks), "proxy_protocol", onOff(cfg.ProxyProtocol.Enabled),
		"log_level", effectiveLevel(log), "log_format", cfg.LogFormat, "sandbox", sb.String()}
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// effectiveLevel is the lowest level log (the default logger in production)
// writes (log_level, or debug with -debug).
func effectiveLevel(log *slog.Logger) string {
	for _, l := range []slog.Level{slog.LevelDebug, slog.LevelInfo, slog.LevelWarn} {
		if log.Enabled(context.Background(), l) {
			return strings.ToLower(l.String())
		}
	}
	return "error"
}

// installEviction makes ln, at max_connections, close the longest-idle
// keep-alive connection (idle >= minIdle) instead of refusing the new
// one: idle sockets must not lock new users out. idle_timeout stays long
// (it must exceed browser and proxy idle times). Connections from exempt
// peers (trusted proxies, PROXY protocol load balancers) go last.
func installEviction(ln *connlimit.Listener, t *connTracker, exempt []*net.IPNet, minIdle time.Duration) {
	keep := evictLast(exempt)
	ln.Evict = func() bool { return t.evictIdle(minIdle, keep) }
}

// evictLast reports whether a connection's TCP peer is exempt (evicted
// only when no other idle connection qualifies).
func evictLast(exempt []*net.IPNet) func(net.Conn) bool {
	ex := connlimit.ExemptNets(exempt)
	return func(c net.Conn) bool {
		ip := connIP(c)
		return ex != nil && ip != nil && ex(ip)
	}
}

// evictMinIdle: only a connection idle at least this long is evicted at
// the max_connections cap (one between two requests of a page load is not).
const evictMinIdle = time.Second

// connIP returns the TCP peer address of a connection (nil if not IP):
// for a PROXY protocol connection the load balancer, not the client.
func connIP(c net.Conn) net.IP {
	addr := c.RemoteAddr
	if pc := proxyprotocol.Unwrap(c); pc != nil {
		addr = pc.PeerAddr
	}
	if a, ok := addr().(*net.TCPAddr); ok {
		return a.IP
	}
	return nil
}

// trustedNets parses trusted_proxies (validated at load) as prefixes.
func trustedNets(list []string) []*net.IPNet {
	var nets []*net.IPNet
	for _, p := range list {
		p = strings.TrimSpace(p)
		if !strings.Contains(p, "/") {
			if ip := net.ParseIP(p); ip != nil && ip.To4() != nil {
				p += "/32"
			} else {
				p += "/128"
			}
		}
		if _, n, perr := net.ParseCIDR(p); perr == nil {
			nets = append(nets, n)
		}
	}
	return nets
}

// networkStore reports whether the database is reached over the network
// (and so is worth retrying at startup).
func networkStore(c config.Database) bool { return c.Driver == "redis" }

func newHTTPServer(addr string, h http.Handler, hc config.HTTP) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: hc.ReadHeaderTimeout.D(),
		IdleTimeout:       hc.IdleTimeout.D(),
		MaxHeaderBytes:    16 << 10,
		// Concurrent streams per HTTP/2 connection (Go's default is 250).
		HTTP2: &http.HTTP2Config{MaxConcurrentStreams: hc.MaxConcurrentStreams},
		// Body read/write deadlines are set per request (internal/server/deadlines.go):
		// fixed for API calls, progress-based for file transfers.
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		// Accept errors (e.g. EMFILE) at Warn, per-connection noise (TLS
		// handshakes from scanners) at Debug.
		ErrorLog: logging.HTTPErrorLog(),
	}
}

// serve runs hs on ln, over TLS when a certificate is configured (loaded
// into hs.TLSConfig by start, or else read from t's files here).
func serve(hs *http.Server, ln net.Listener, t config.TLS) error {
	switch {
	case hs.TLSConfig != nil && len(hs.TLSConfig.Certificates) > 0:
		return hs.ServeTLS(ln, "", "")
	case t.Cert != "":
		return hs.ServeTLS(ln, t.Cert, t.Key)
	}
	return hs.Serve(ln)
}

// healthCheck loads the config and checks the store and the file storage
// once each (Docker HEALTHCHECK: no retries).
func healthCheck(cfgPath string, o runOpts) error {
	o.defaults()
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	st, err := o.openStore(cfg.Database)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer func() { _ = st.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := st.Ping(ctx); err != nil {
		return fmt.Errorf("database: %w", err)
	}
	if cfg.Files.Enabled {
		b, err := o.openBlobs(cfg.Files, nil) // Check needs no naming key
		if err != nil {
			return fmt.Errorf("files: %w", err)
		}
		if err := b.Check(ctx); err != nil {
			return fmt.Errorf("files: %w", err)
		}
	}
	return nil
}

func openStore(c config.Database) (store.Store, error) {
	switch c.Driver {
	case "sqlite":
		return store.OpenSQLite(c.Path)
	case "redis":
		return store.OpenRedisWith(store.RedisOptions{URL: c.URL, Username: c.Username, Password: c.Password,
			SentinelUsername: c.SentinelUsername, SentinelPassword: c.SentinelPassword,
			Prefix: c.Prefix, ConnMaxIdleTime: c.ConnMaxIdleTime.D()})
	case "memory":
		slog.Warn("using in-memory database: all secrets are lost on restart")
		return store.NewMemory(), nil
	}
	return nil, fmt.Errorf("unknown driver %q", c.Driver)
}

// listenTCP opens a plain TCP listener. Not Multipath TCP (net.Listen's
// default since Go 1.24): the sandbox's Landlock bind rule covers only
// classic TCP, and its seccomp filter refuses MPTCP sockets altogether.
func listenTCP(addr string) (net.Listener, error) {
	var lc net.ListenConfig
	lc.SetMultipathTCP(false)
	return lc.Listen(context.Background(), "tcp", addr)
}

// listen opens the main listener with the connection caps
// (http.max_connections, clamped below the open-file limit, and
// http.max_connections_per_ip; trusted proxies and PROXY protocol load
// balancers are exempt from the latter).
func listen(cfg config.Config, log *slog.Logger) (*connlimit.Listener, error) {
	maxConns := cfg.HTTP.MaxConnections
	clamped, limit, err := connlimit.ClampToFileLimit(maxConns)
	switch {
	case err != nil:
		log.Warn("could not read the open-file limit", "err", err)
	case clamped < maxConns:
		log.Warn("http.max_connections exceeds the open-file limit (minus headroom); clamped",
			"configured", maxConns, "clamped", clamped, "nofile", limit)
		maxConns = clamped
	}
	ln, err := listenTCP(cfg.Addr)
	if err != nil {
		return nil, err
	}
	// Trusted proxies and load balancers carry many users: exempt from the
	// per-IP cap (a PROXY client is checked once its header is read).
	return connlimit.NewListener(ln, maxConns, cfg.HTTP.MaxConnectionsPerIP, connlimit.ExemptNets(exemptNets(cfg))), nil
}

// exportAssets runs -export-assets (exit 0 on success, 1 on any problem).
func exportAssets(dir string, o runOpts) int {
	m, err := server.ExportAssets(o.static, dir, version)
	if err != nil {
		slog.Error("export-assets failed", "dir", dir, "err", err)
		return 1
	}
	_, _ = fmt.Fprintf(o.stdout, "exported %d files to %s (version %s, build %s)\n", len(m.Files), dir, m.Version, m.Build)
	return 0
}
