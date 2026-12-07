// Package config loads Hush configuration from a YAML file (with ${ENV}
// expansion) and a handful of environment-variable overrides.
package config

import (
	"bytes"
	"cmp"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/net/http/httpguts"
)

// MaxSecretBytesCap bounds limits.max_secret_bytes (request body limits
// derived from it must not overflow or allow huge JSON bodies).
const MaxSecretBytesCap = 1 << 20

// Duration is a time.Duration that unmarshals from strings like "24h" or "7d".
type Duration time.Duration

func (d Duration) D() time.Duration { return time.Duration(d) }

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return err
	}
	v, err := ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// ParseDuration extends time.ParseDuration with a "d" (day) and "w" (week) suffix.
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	for suffix, mult := range map[string]time.Duration{"d": 24 * time.Hour, "w": 7 * 24 * time.Hour} {
		if n, ok := strings.CutSuffix(s, suffix); ok {
			// ParseFloat (unlike Sscanf) rejects trailing garbage such as "7dd".
			v, err := strconv.ParseFloat(n, 64)
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || strings.ContainsAny(n, " \t") ||
				math.Abs(v*float64(mult)) > math.MaxInt64 {
				return 0, fmt.Errorf("invalid duration %q", s)
			}
			return time.Duration(v * float64(mult)), nil
		}
	}
	return time.ParseDuration(s)
}

type Config struct {
	Addr      string `yaml:"addr"`
	PublicURL string `yaml:"public_url"` // e.g. https://secrets.example.com (used for OIDC redirect)
	// TrustedProxies lists proxy IPs/CIDRs whose X-Forwarded-For and
	// X-Forwarded-Proto headers are honoured (Yopass: --trusted-proxies).
	// Headers are believed only when the direct peer is one of these.
	TrustedProxies []string `yaml:"trusted_proxies"`
	// ClientIP selects the request header that carries the real client
	// address (and scheme) when a trusted proxy forwards the request.
	ClientIP ClientIP `yaml:"client_ip"`
	// ProxyProtocol accepts PROXY protocol v1/v2 headers from L4 load
	// balancers (see docs/DESIGN.md "PROXY protocol").
	ProxyProtocol ProxyProtocol `yaml:"proxy_protocol"`
	ReadOnly      bool          `yaml:"read_only"`
	// LinksURL is the base for generated share links (split deployments,
	// Yopass --public-url). Default: public_url, else the browser origin.
	LinksURL string `yaml:"links_url"`
	// FrontendURL is the origin of a web UI hosted separately from the API
	// (a static host or CDN; docs/DESIGN.md "Cross-origin UI"; Yopass
	// --frontend-url). Sign-in and sign-out return there, mails and share
	// links point there, and the embedded UI redirects its pages there. Its
	// origin may call the API with credentials (CORS). Requires public_url
	// (the API's own origin).
	FrontendURL string `yaml:"frontend_url"`
	TLS         TLS    `yaml:"tls"`
	HTTP        HTTP   `yaml:"http"`
	// LogLevel: debug, info, warn or error (Yopass --log-level).
	LogLevel string `yaml:"log_level"`
	// LogFormat: text (logfmt-style key=value) or json (one object per
	// line) for the operational log on stderr; timestamps are UTC.
	LogFormat string `yaml:"log_format"`
	// StartupTimeout: how long to keep retrying the database and object
	// store at startup (containers starting in the wrong order) before failing.
	StartupTimeout Duration `yaml:"startup_timeout"`

	Database  Database  `yaml:"database"`
	Files     Files     `yaml:"files"`
	Limits    Limits    `yaml:"limits"`
	Auth      Auth      `yaml:"auth"`
	Theme     Theme     `yaml:"theme"`
	Audit     Audit     `yaml:"audit"`
	Receipts  Receipts  `yaml:"receipts"`
	Requests  Requests  `yaml:"requests"`
	Webhooks  []Webhook `yaml:"webhooks"`
	Metrics   Metrics   `yaml:"metrics"`
	RateLimit RateLimit `yaml:"rate_limit"`

	Policy               Policy               `yaml:"policy"`
	UI                   UI                   `yaml:"ui"`
	RestrictedRecipients RestrictedRecipients `yaml:"restricted_recipients"`
	SMTP                 SMTP                 `yaml:"smtp"`
	// Security toggles the sandbox the server applies to itself after
	// startup (docs/DESIGN.md "Process sandbox").
	Security Security `yaml:"security"`
}

// Security selects the layers of the self-applied process sandbox (Linux
// only; elsewhere they do nothing). Both default to on; turning one off is
// allowed but logs a warning at startup.
type Security struct {
	// Landlock restricts the file system to the paths Hush needs (and, on
	// newer kernels, TCP bind to the configured ports, abstract unix
	// sockets and signals). Best effort: older kernels get what they support.
	Landlock bool `yaml:"landlock"`
	// Seccomp makes execve/execveat fail with EPERM: no new programs can run.
	Seccomp bool `yaml:"seccomp"`
}

// HTTP holds connection timeouts and the shutdown budget. Every timeout is
// > 0 and bounded (0 never means "no timeout").
//
// Rule for reverse proxies and load balancers: idle_timeout must be LONGER
// than the idle timeout of whatever keeps pooled connections to Hush (nginx
// upstream keepalive_timeout, AWS ALB idle timeout, Traefik/Caddy/Envoy
// upstream idle timeouts). Otherwise Hush may close a connection at the
// moment the proxy reuses it, and users see sporadic 502s. Likewise
// transfer_idle_timeout should be >= the proxy's read/send timeouts.
type HTTP struct {
	// IdleTimeout closes keep-alive connections (HTTP/1.1 and HTTP/2) idle
	// this long. Default 10m: browsers keep idle sockets for about 300s
	// (Chromium), and the server must always time out strictly after its
	// clients, or it closes a socket the client is about to reuse.
	IdleTimeout Duration `yaml:"idle_timeout"`
	// ReadHeaderTimeout bounds reading request headers (and the TLS handshake).
	ReadHeaderTimeout Duration `yaml:"read_header_timeout"`
	// APIReadTimeout / APIWriteTimeout bound API requests (not file transfers).
	APIReadTimeout  Duration `yaml:"api_read_timeout"`
	APIWriteTimeout Duration `yaml:"api_write_timeout"`
	// TransferIdleTimeout aborts a file upload/download that makes no progress this long.
	TransferIdleTimeout Duration `yaml:"transfer_idle_timeout"`
	// ShutdownTimeout is the whole graceful-shutdown budget. Docker/Compose
	// stop_grace_period and Kubernetes terminationGracePeriodSeconds must be
	// longer (Docker's default is only 10s).
	ShutdownTimeout Duration `yaml:"shutdown_timeout"`
	// ShutdownDelay: after SIGTERM, keep serving normally while /readyz
	// reports 503 so load balancers stop sending traffic. May be 0.
	ShutdownDelay Duration `yaml:"shutdown_delay"`
	// ShutdownDrain: then answer with "Connection: close" so clients leave,
	// for up to this long (ends early when no connections remain). May be 0.
	// shutdown_delay + shutdown_drain must be < shutdown_timeout.
	ShutdownDrain Duration `yaml:"shutdown_drain"`
	// MaxConnections caps open client connections; MaxConnectionsPerIP caps
	// them per client address (trusted proxies are exempt). Connections over
	// a cap are closed immediately. max_connections is clamped below the
	// process's open-file limit at startup.
	MaxConnections      int `yaml:"max_connections"`
	MaxConnectionsPerIP int `yaml:"max_connections_per_ip"`
	// MaxConcurrentStreams caps concurrent HTTP/2 streams per connection
	// (1-1000).
	MaxConcurrentStreams int `yaml:"max_concurrent_streams"`
	// HTMLCDNMaxAge (> 0) adds CDN-Cache-Control / Surrogate-Control to the
	// HTML shell so an edge may serve it this long without revalidating
	// (browsers still revalidate). A deploy then needs a purge, or this
	// bounds how long the old shell is served.
	HTMLCDNMaxAge Duration `yaml:"html_cdn_max_age"`
	// HSTS (sent only for an https public_url on requests that arrived over
	// HTTPS): includeSubDomains by default; preload only when asked.
	HSTSIncludeSubdomains bool `yaml:"hsts_include_subdomains"`
	HSTSPreload           bool `yaml:"hsts_preload"`
	// CSPReportURI adds report-uri/report-to (Reporting-Endpoints) to every CSP.
	CSPReportURI string `yaml:"csp_report_uri"`
	// CORS lets web UIs on other origins call the API (see FrontendURL).
	CORS CORS `yaml:"cors"`
	// AssetsURL is a base URL (https://static.example.com/hush) where the
	// UI's hashed /assets/ files are also hosted, so a page from one version
	// still finds its files while instances of another version serve it
	// (docs/DESIGN.md "Rolling updates and the asset origin"). index.html
	// then loads them from <assets_url>/assets/; Hush keeps serving
	// /assets/ itself as well.
	AssetsURL string `yaml:"assets_url"`
	// HTMLCacheControl is the Cache-Control of the HTML shell (index.html
	// and every SPA route). Default "no-cache". Routes whose path carries an
	// ID get it without shared-cache caching (public -> private, no s-maxage).
	HTMLCacheControl string `yaml:"html_cache_control"`
}

// CORS lists the origins, besides frontend_url's, that may call the API
// with credentials. Each is an exact origin (scheme://host[:port]); "*" is
// refused, because session cookies are involved. Listed origins are
// first-party for the CSRF and cookie checks; all others stay blocked.
type CORS struct {
	AllowedOrigins []string `yaml:"allowed_origins"`
}

// ClientIP configures where the client address comes from behind a trusted
// reverse proxy or CDN (see docs/DESIGN.md "Client address").
type ClientIP struct {
	// Header carries the client address. X-Forwarded-For and Forwarded
	// (RFC 7239) are lists, walked right to left past trusted proxies; any
	// other header (X-Real-IP, CF-Connecting-IP, True-Client-IP, ...) is a
	// single value, which the proxy must overwrite, never pass through.
	Header string `yaml:"header"`
	// ProtoHeader carries the original scheme (https) for secure cookies
	// and HSTS. Empty: X-Forwarded-Proto, or the proto= parameter when
	// Header is Forwarded.
	ProtoHeader string `yaml:"proto_header"`
}

// ProxyProtocol configures PROXY protocol (v1 and v2) on the main listener:
// the client address that L4 load balancers (HAProxy in TCP mode, AWS NLB,
// nginx stream, ...) put in front of the TCP stream.
type ProxyProtocol struct {
	Enabled bool `yaml:"enabled"`
	// Trusted lists the load balancers (IPs or CIDRs) whose headers are
	// honoured. A header from any other peer closes the connection.
	// Required when enabled; the same breadth rules as trusted_proxies.
	Trusted []string `yaml:"trusted"`
	// Required: a trusted peer must send a header (a connection without one
	// is closed). false: optional, e.g. for health checks that send none.
	Required bool `yaml:"required"`
	// HeaderTimeout bounds receiving the header after accept (> 0, at most
	// http.read_header_timeout).
	HeaderTimeout Duration `yaml:"header_timeout"`
}

// DefaultClientIPHeader is client_ip.header's default.
const DefaultClientIPHeader = "X-Forwarded-For"

// EffectiveProtoHeader returns the header the scheme is read from
// (canonical form; "Forwarded" means its proto= parameter).
func (c ClientIP) EffectiveProtoHeader() string {
	if c.ProtoHeader != "" {
		return http.CanonicalHeaderKey(strings.TrimSpace(c.ProtoHeader))
	}
	if strings.EqualFold(strings.TrimSpace(c.Header), "Forwarded") {
		return "Forwarded"
	}
	return "X-Forwarded-Proto"
}

// TLS enables the built-in HTTPS listener (both or neither).
type TLS struct {
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

// Policy holds Yopass-style creation policies.
type Policy struct {
	MinExpiry           Duration `yaml:"min_expiry"`   // custom expiry lower bound (inclusive)
	ForceExpiry         Duration `yaml:"force_expiry"` // 0 = not forced
	DefaultOneTime      bool     `yaml:"default_one_time"`
	ForceOneTime        bool     `yaml:"force_one_time"`
	ForceGeneratedKey   bool     `yaml:"force_generated_key"`
	DefaultReadReceipt  bool     `yaml:"default_read_receipt"`
	DisableOneClickLink bool     `yaml:"disable_one_click_link"`
	// PrefetchSecret (Yopass --prefetch-secret): when false, the status
	// endpoint answers 404 for every ID, so nobody can probe whether a
	// secret exists or is one-time without opening it.
	PrefetchSecret bool `yaml:"prefetch_secret"`
}

// UI toggles presentation features.
type UI struct {
	HelpPage         bool `yaml:"help_page"`
	ThemeSwitcher    bool `yaml:"theme_switcher"`
	LanguageSwitcher bool `yaml:"language_switcher"`
	HideAppName      bool `yaml:"hide_app_name"`
	// PasswordGenerator offers "Generate password" for the secret text and
	// the link password on the create page (docs/DESIGN.md §4.13).
	PasswordGenerator bool   `yaml:"password_generator"`
	PrivacyNoticeURL  string `yaml:"privacy_notice_url"`
	ImprintURL        string `yaml:"imprint_url"`
}

// RestrictedRecipients lets signed-in senders name the one person who may
// open a secret.
type RestrictedRecipients struct {
	Enabled    bool `yaml:"enabled"`
	EmailCodes bool `yaml:"email_codes"` // recipients outside allowed_domains prove their address by mail
}

// SMTP enables email notifications (and email codes) when Host is set.
type SMTP struct {
	Host         string `yaml:"host"`
	Port         int    `yaml:"port"` // 0 = by TLS mode: starttls 587, implicit 465, none 25
	User         string `yaml:"user"`
	Password     string `yaml:"password"`
	PasswordFile string `yaml:"password_file"`
	From         string `yaml:"from"`
	TLS          string `yaml:"tls"` // starttls | implicit | none
	// MaxPerMinute caps mails sent per minute (provider limits); 0 = unlimited.
	MaxPerMinute int `yaml:"max_per_minute"`
}

// Enabled reports whether mail is configured.
func (s SMTP) Enabled() bool { return s.Host != "" }

// EffectivePort returns the configured port or the default for the TLS mode.
func (s SMTP) EffectivePort() int {
	if s.Port != 0 {
		return s.Port
	}
	switch s.TLS {
	case "implicit":
		return 465
	case "none":
		return 25
	}
	return 587
}

type Database struct {
	Driver string `yaml:"driver"` // sqlite | redis | memory
	Path   string `yaml:"path"`   // sqlite file path
	// URL: redis://host:6379/0 (credentials better in username/password).
	// With a master_name query parameter the URL names Sentinels instead
	// (Yopass syntax): redis://[sentinel-user:sentinel-pass@]sentinel-1:26379/0
	// ?master_name=mymaster&addr=sentinel-2:26379&username=..&password=..
	URL    string `yaml:"url"`
	Prefix string `yaml:"prefix"` // redis key prefix
	// Username/Password authenticate against the Redis/Valkey server that
	// stores the data: they override the URL's userinfo, or with Sentinel
	// its username/password query parameters.
	Username     string `yaml:"username"`
	Password     string `yaml:"password"`
	PasswordFile string `yaml:"password_file"`
	// SentinelUsername/SentinelPassword authenticate against the Sentinels
	// (Sentinel URLs only); they override the URL's userinfo.
	SentinelUsername     string `yaml:"sentinel_username"`
	SentinelPassword     string `yaml:"sentinel_password"`
	SentinelPasswordFile string `yaml:"sentinel_password_file"`
	// ConnMaxIdleTime closes pooled Redis connections idle this long; keep
	// it below the server's idle timeout (Redis/Valkey "timeout").
	ConnMaxIdleTime Duration `yaml:"conn_max_idle_time"`
}

type Files struct {
	Enabled bool   `yaml:"enabled"`
	Driver  string `yaml:"driver"` // disk | s3
	Dir     string `yaml:"dir"`
	// MinFreeBytes: the disk driver refuses uploads (507) that would leave
	// less free space than this.
	MinFreeBytes int64 `yaml:"min_free_bytes"`
	// Sweep runs the periodic file sweep (every SweepInterval, and once at
	// startup): it deletes files whose secret is gone (a delete that failed
	// during an outage, a crash mid-upload) and migrates legacy file names.
	// Turn it off when S3 lifecycle rules remove old objects instead (it
	// needs one HEAD request per object). Files are still deleted when their
	// secret is opened, revoked or expires; record expiry, quota release and
	// the other sweeper work never stop.
	Sweep         bool     `yaml:"sweep"`
	SweepInterval Duration `yaml:"sweep_interval"`
	S3            S3       `yaml:"s3"`
}

type S3 struct {
	Endpoint      string `yaml:"endpoint"`
	Bucket        string `yaml:"bucket"`
	Region        string `yaml:"region"`
	AccessKey     string `yaml:"access_key"`
	SecretKey     string `yaml:"secret_key"`
	SecretKeyFile string `yaml:"secret_key_file"`
	UseSSL        bool   `yaml:"use_ssl"`
	Prefix        string `yaml:"prefix"`
}

// SMTP, S3, database and webhook secrets may also be read from files
// (Docker/Compose secrets): every secret value has a "*_file" twin; see
// resolveSecretFiles.

type Limits struct {
	// MaxSecretBytes caps a secret's encrypted envelope for signed-in
	// creators, API tokens and replies to a request.
	MaxSecretBytes int64 `yaml:"max_secret_bytes"`
	// MaxSecretBytesAnonymous caps it for signed-out creators (never above
	// max_secret_bytes: larger values are lowered to it).
	MaxSecretBytesAnonymous int64      `yaml:"max_secret_bytes_anonymous"`
	MaxFileBytes            int64      `yaml:"max_file_bytes"`
	Expiries                []Duration `yaml:"expiries"`
	DefaultExpiry           Duration   `yaml:"default_expiry"`
	MaxExpiry               Duration   `yaml:"max_expiry"`
	AllowCustomExpiry       bool       `yaml:"allow_custom_expiry"`
	// MaxConcurrentTransfersPerIP caps simultaneous file uploads+downloads
	// per client (IPv4 address or IPv6 /64); 0 = unlimited.
	MaxConcurrentTransfersPerIP int `yaml:"max_concurrent_transfers_per_ip"`
	// MinTransferBytesPerSec aborts a file transfer whose average rate after
	// 30 s is below this; 0 disables the check.
	MinTransferBytesPerSec int64 `yaml:"min_transfer_bytes_per_sec"`
	// MaxTotalBytes caps all stored (encrypted) bytes, text secrets and
	// files; 0 = unlimited. Creates over it get 507.
	MaxTotalBytes int64 `yaml:"max_total_bytes"`
	// BytesPerIPPerHour caps the bytes (text and declared file sizes) a
	// client may store per hour (and the same per signed-in owner or API
	// token); 0 = unlimited.
	BytesPerIPPerHour int64 `yaml:"bytes_per_ip_per_hour"`
	// BytesPerIPv6PrefixPerHour caps the same bytes for all clients in one
	// IPv6 /48 together (a host can rotate through the /64s of its /48);
	// 0 = unlimited.
	BytesPerIPv6PrefixPerHour int64 `yaml:"bytes_per_ipv6_48_per_hour"`
	// MaxLiveSecretsPerOwner / MaxLiveRequestsPerOwner cap unexpired
	// secrets and open requests per signed-in owner or token; 0 = unlimited.
	MaxLiveSecretsPerOwner  int `yaml:"max_live_secrets_per_owner"`
	MaxLiveRequestsPerOwner int `yaml:"max_live_requests_per_owner"`
	// UploadWindow: how long a file secret's file may take to arrive. Until
	// then its declared size is reserved; after the window an un-uploaded
	// secret is deleted (a request answered with a file reopens).
	UploadWindow Duration `yaml:"upload_window"`
}

type Auth struct {
	Enabled          bool     `yaml:"enabled"`
	RequireForCreate bool     `yaml:"require_for_create"`
	Issuer           string   `yaml:"issuer"`
	ClientID         string   `yaml:"client_id"`
	ClientSecret     string   `yaml:"client_secret"`
	ClientSecretFile string   `yaml:"client_secret_file"`
	Scopes           []string `yaml:"scopes"`
	AllowedDomains   []string `yaml:"allowed_domains"`
	AllowedEmails    []string `yaml:"allowed_emails"`
	RequireVerified  bool     `yaml:"require_verified_email"`
	// VerifiedEmailClaim names a provider-asserted verification claim (e.g.
	// Entra's "xms_edov") consulted only when the ID token has no
	// email_verified claim. Like email_verified it counts only when it is
	// JSON true or the string "true" (any case). It must never be a claim
	// the user can edit (email, name, preferred_username, ...): those are
	// refused at startup.
	VerifiedEmailClaim string   `yaml:"verified_email_claim"`
	SessionKey         string   `yaml:"session_key"` // >= 32 chars; random per process if empty
	SessionKeyFile     string   `yaml:"session_key_file"`
	SessionTTL         Duration `yaml:"session_ttl"`
	// RequireForAll requires sign-in for every user operation except
	// answering a secret request (implies RequireForCreate).
	RequireForAll bool `yaml:"require_for_all"`
	// APITokens are "name:secret" bearer tokens for machine clients.
	APITokens []string `yaml:"api_tokens"`
	// APITokensFile holds more tokens, one "name:secret" per line (blank
	// lines and lines starting with # are ignored).
	APITokensFile string `yaml:"api_tokens_file"`
	// LogoutRedirect also signs the user out at the IdP (RP-initiated logout).
	LogoutRedirect bool `yaml:"logout_redirect"`
	// Mock enables a built-in fake OIDC provider at /mock-oidc for local
	// development. NEVER enable in production.
	Mock bool `yaml:"mock"`
}

type Theme struct {
	AppName      string `yaml:"app_name"`
	LogoURL      string `yaml:"logo_url"`
	FaviconURL   string `yaml:"favicon_url"`
	PrimaryColor string `yaml:"primary_color"`
	AccentColor  string `yaml:"accent_color"`
	Mode         string `yaml:"mode"`       // system | light | dark
	CustomCSS    string `yaml:"custom_css"` // path relative to assets_dir, e.g. custom.css
	AssetsDir    string `yaml:"assets_dir"` // served at /branding/
	// AssetsMaxAge: browser/CDN freshness for unversioned /branding/ URLs
	// (0 = revalidate every time). URLs Hush emits carry ?v=<hash> and are
	// immutable regardless.
	AssetsMaxAge Duration `yaml:"assets_max_age"`
	Footer       string   `yaml:"footer"`
}

type Audit struct {
	Enabled bool   `yaml:"enabled"`
	Output  string `yaml:"output"` // "stdout", "stderr" or a file path
	LogIP   bool   `yaml:"log_ip"`
	// MaxSizeMB rotates a file output when it would exceed this size
	// (file -> file.1 -> ... file.<max_backups>); 0 = never rotate.
	MaxSizeMB  int `yaml:"max_size_mb"`
	MaxBackups int `yaml:"max_backups"`
}

type Receipts struct {
	Enabled   bool     `yaml:"enabled"`
	Retention Duration `yaml:"retention"`
}

type Requests struct {
	Enabled bool `yaml:"enabled"`
	// MaxNoteLength: Unicode code points of the note plaintext (encoded as
	// raw UTF-8 before encryption); 0 disables notes.
	MaxNoteLength int `yaml:"max_note_length"`
	// MaxLabelLength: Unicode code points of the label plaintext (1-1000).
	MaxLabelLength int `yaml:"max_label_length"`
}

type Webhook struct {
	// Name labels the endpoint in logs (the URL never appears there: it may
	// carry a token). Default: "webhook-<index>".
	Name       string   `yaml:"name"`
	URL        string   `yaml:"url"`
	Secret     string   `yaml:"secret"`
	SecretFile string   `yaml:"secret_file"`
	Events     []string `yaml:"events"` // empty = all webhook events
	// Insecure allows a plain http:// URL to a non-loopback host. TEST ONLY:
	// payloads would cross the network unencrypted.
	Insecure bool `yaml:"insecure"`
}

type Metrics struct {
	Enabled bool   `yaml:"enabled"`
	Addr    string `yaml:"addr"` // separate listener; empty = serve /metrics on main addr
}

type RateLimit struct {
	Enabled   bool    `yaml:"enabled"`
	PerMinute float64 `yaml:"per_minute"` // create operations per IP per minute
	Burst     int     `yaml:"burst"`
	// RequestsPerMinute/RequestsBurst: a second, generous per-client budget
	// for every /api/ and /auth/ request (GETs included).
	RequestsPerMinute float64 `yaml:"requests_per_minute"`
	RequestsBurst     int     `yaml:"requests_burst"`
	// MaxTrackedClients bounds limiter memory; at the cap the least
	// recently seen client is forgotten.
	MaxTrackedClients int `yaml:"max_tracked_clients"`
	// PrefixMultiplier: all clients in one IPv6 /48 (and, with
	// AggregateIPv4, one IPv4 /24) share a budget of this many clients.
	PrefixMultiplier int `yaml:"prefix_multiplier"`
	// AggregateIPv4 enables the /24 budget (off by default: NAT/CGNAT).
	AggregateIPv4 bool `yaml:"aggregate_ipv4"`
	// Tokens overrides the per-API-token budget (default per_minute/burst)
	// by token name.
	Tokens map[string]TokenRate `yaml:"tokens"`
}

// TokenRate is one API token's budget.
type TokenRate struct {
	PerMinute float64 `yaml:"per_minute"`
	Burst     int     `yaml:"burst"`
}

// Default returns a configuration suitable for local use.
func Default() Config {
	return Config{
		Addr:          ":1337",
		ClientIP:      ClientIP{Header: DefaultClientIPHeader},
		ProxyProtocol: ProxyProtocol{Required: true, HeaderTimeout: Duration(5 * time.Second)},
		Database:      Database{Driver: "sqlite", Path: "data/hush.db", Prefix: "hush:", ConnMaxIdleTime: Duration(4 * time.Minute)},
		HTTP: HTTP{
			IdleTimeout:           Duration(10 * time.Minute),
			ReadHeaderTimeout:     Duration(10 * time.Second),
			APIReadTimeout:        Duration(30 * time.Second),
			APIWriteTimeout:       Duration(60 * time.Second),
			TransferIdleTimeout:   Duration(60 * time.Second),
			ShutdownTimeout:       Duration(30 * time.Second),
			ShutdownDelay:         Duration(5 * time.Second),
			ShutdownDrain:         Duration(15 * time.Second),
			MaxConnections:        2048,
			MaxConnectionsPerIP:   64,
			MaxConcurrentStreams:  100,
			HSTSIncludeSubdomains: true,
			HTMLCacheControl:      "no-cache",
		},
		LogLevel:       "info",
		LogFormat:      "text",
		StartupTimeout: Duration(60 * time.Second),
		Files: Files{Enabled: true, Driver: "disk", Dir: "data/files", MinFreeBytes: 1 << 30,
			Sweep: true, SweepInterval: Duration(time.Hour)},
		Limits: Limits{
			MaxSecretBytes:          1 << 20,
			MaxSecretBytesAnonymous: 64 << 10,
			MaxFileBytes:            100 << 20,
			Expiries:                []Duration{Duration(time.Hour), Duration(24 * time.Hour), Duration(7 * 24 * time.Hour)},
			DefaultExpiry:           Duration(24 * time.Hour),
			MaxExpiry:               Duration(30 * 24 * time.Hour),
			AllowCustomExpiry:       true,

			MaxConcurrentTransfersPerIP: 8,
			MinTransferBytesPerSec:      1024,
			BytesPerIPPerHour:           1 << 30,
			BytesPerIPv6PrefixPerHour:   4 << 30,
			UploadWindow:                Duration(time.Hour),
			MaxLiveSecretsPerOwner:      1000,
			MaxLiveRequestsPerOwner:     100,
		},
		Auth: Auth{
			RequireForCreate: true,
			Scopes:           []string{"openid", "email", "profile"},
			RequireVerified:  true,
			SessionTTL:       Duration(12 * time.Hour),
		},
		Theme:    Theme{AppName: "Hush", PrimaryColor: "#3b5bdb", AccentColor: "#0ca678", Mode: "system"},
		Audit:    Audit{Enabled: true, Output: "stdout", LogIP: true, MaxSizeMB: 100, MaxBackups: 5},
		Receipts: Receipts{Enabled: true, Retention: Duration(7 * 24 * time.Hour)},
		Requests: Requests{Enabled: true, MaxNoteLength: 1000, MaxLabelLength: 100},
		Policy:   Policy{MinExpiry: Duration(time.Minute), DefaultOneTime: true, DefaultReadReceipt: true, PrefetchSecret: true},
		UI:       UI{HelpPage: true, ThemeSwitcher: true, LanguageSwitcher: true, PasswordGenerator: true},
		SMTP:     SMTP{TLS: "starttls", MaxPerMinute: 60},
		Security: Security{Landlock: true, Seccomp: true},
		Metrics:  Metrics{Enabled: false},
		RateLimit: RateLimit{Enabled: true, PerMinute: 30, Burst: 10, RequestsPerMinute: 600, RequestsBurst: 120,
			MaxTrackedClients: 100_000, PrefixMultiplier: 8},
	}
}

var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// Load reads the YAML file at path (if non-empty), expanding ${VAR}
// references, then applies HUSH_* environment overrides and validates.
func Load(path string) (Config, error) {
	return LoadWithEnv(path, os.LookupEnv)
}

// LoadWithEnv is Load with the environment read through lookup (with
// os.LookupEnv's contract) instead of the process environment.
func LoadWithEnv(path string, lookup func(string) (string, bool)) (Config, error) {
	return loader{lookup: lookup, warn: warnSecretFile, dockerDir: dockerSecretsDir}.load(path)
}

// loader holds Load's environment: variable lookup, how unsafe secret file
// permissions are reported, and the Docker secrets directory.
type loader struct {
	lookup    func(string) (string, bool)
	warn      func(path string, mode os.FileMode)
	dockerDir string
}

func (l loader) load(path string) (Config, error) {
	cfg := Default()
	if path != "" {
		raw, err := os.ReadFile(path) //nolint:gosec // G304: the config path is chosen by the operator (-config flag), not by request input
		if err != nil {
			return cfg, err
		}
		var doc yaml.Node
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			return cfg, fmt.Errorf("parse %s: %w", path, scrubYAMLError(err))
		}
		// Expand ${VAR} inside parsed scalar values only, so an environment
		// value can never inject YAML structure, and comments are ignored.
		var missing []string
		var walk func(n *yaml.Node)
		walk = func(n *yaml.Node) {
			if n.Kind == yaml.ScalarNode && strings.Contains(n.Value, "${") {
				n.Value = envRef.ReplaceAllStringFunc(n.Value, func(m string) string {
					name := envRef.FindStringSubmatch(m)[1]
					v, ok := l.lookup(name)
					if !ok {
						missing = append(missing, name)
					}
					return v
				})
				if n.Style == 0 {
					n.Tag = "" // re-resolve (e.g. "${PORT}" -> int)
				}
			}
			for _, c := range n.Content {
				walk(c)
			}
		}
		walk(&doc)
		if len(missing) > 0 {
			return cfg, fmt.Errorf("config references unset environment variables: %s", strings.Join(missing, ", "))
		}
		if len(doc.Content) > 0 {
			out, err := yaml.Marshal(&doc)
			if err != nil {
				return cfg, err
			}
			dec := yaml.NewDecoder(bytes.NewReader(out))
			dec.KnownFields(true) // catch typos and removed keys (e.g. trust_proxy)
			if err := dec.Decode(&cfg); err != nil {
				return cfg, fmt.Errorf("parse %s: %w", path, scrubYAMLError(err))
			}
		}
	}
	if err := applyEnv(&cfg, l.lookup); err != nil {
		return cfg, err
	}
	if err := l.resolveSecretFiles(&cfg); err != nil {
		return cfg, err
	}
	if err := cfg.absPaths(); err != nil {
		return cfg, err
	}
	// Validate normalises fields (e.g. public_url) in place: validate
	// first, then return the normalised value (the order of evaluation
	// within one return statement is unspecified).
	err := cfg.Validate()
	return cfg, err
}

// yamlQuoted matches the values yaml.v3 quotes in its error messages
// ("cannot unmarshal !!str `ci:APIT...` into []string").
var yamlQuoted = regexp.MustCompile("`[^`]*`")

// scrubYAMLError removes quoted values from a YAML error: they may be the
// start of a secret (an API token or password in the wrong place). Line
// numbers and types stay, which is enough to find the mistake.
func scrubYAMLError(err error) error {
	msg := yamlQuoted.ReplaceAllString(err.Error(), "(value not shown)")
	if msg == err.Error() {
		return err
	}
	return errors.New(msg)
}

// absPaths resolves a relative database.path and files.dir against the
// working directory, once at startup: logs and the process sandbox then
// see the real directories. The defaults (data/hush.db, data/files) thus
// land in ./data, and in /data in the container image (working directory /).
func (c *Config) absPaths() error {
	for _, p := range []*string{&c.Database.Path, &c.Files.Dir} {
		if *p == "" || *p == ":memory:" || filepath.IsAbs(*p) {
			continue
		}
		a, err := filepath.Abs(*p)
		if err != nil {
			return fmt.Errorf("resolve %s: %w", *p, err)
		}
		*p = a
	}
	return nil
}

func applyEnv(c *Config, lookup func(string) (string, bool)) error {
	var errs []error
	dur := func(name string, dst *Duration) {
		if v, ok := lookup(name); ok {
			d, err := ParseDuration(v)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: invalid duration", name))
				return
			}
			*dst = Duration(d)
		}
	}
	dur("HUSH_HTTP_IDLE_TIMEOUT", &c.HTTP.IdleTimeout)
	dur("HUSH_HTTP_READ_HEADER_TIMEOUT", &c.HTTP.ReadHeaderTimeout)
	dur("HUSH_HTTP_API_READ_TIMEOUT", &c.HTTP.APIReadTimeout)
	dur("HUSH_HTTP_API_WRITE_TIMEOUT", &c.HTTP.APIWriteTimeout)
	dur("HUSH_HTTP_TRANSFER_IDLE_TIMEOUT", &c.HTTP.TransferIdleTimeout)
	dur("HUSH_HTTP_SHUTDOWN_TIMEOUT", &c.HTTP.ShutdownTimeout)
	dur("HUSH_HTTP_SHUTDOWN_DELAY", &c.HTTP.ShutdownDelay)
	dur("HUSH_HTTP_SHUTDOWN_DRAIN", &c.HTTP.ShutdownDrain)
	dur("HUSH_DATABASE_CONN_MAX_IDLE_TIME", &c.Database.ConnMaxIdleTime)
	dur("HUSH_STARTUP_TIMEOUT", &c.StartupTimeout)
	dur("HUSH_LIMITS_UPLOAD_WINDOW", &c.Limits.UploadWindow)
	dur("HUSH_PROXY_PROTOCOL_HEADER_TIMEOUT", &c.ProxyProtocol.HeaderTimeout)
	dur("HUSH_FILES_SWEEP_INTERVAL", &c.Files.SweepInterval)
	boolean := func(name string, dst *bool) {
		if v, ok := lookup(name); ok {
			b, err := strconv.ParseBool(v)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: must be true or false", name))
				return
			}
			*dst = b
		}
	}
	boolean("HUSH_POLICY_PREFETCH_SECRET", &c.Policy.PrefetchSecret)
	boolean("HUSH_PROXY_PROTOCOL_ENABLED", &c.ProxyProtocol.Enabled)
	boolean("HUSH_PROXY_PROTOCOL_REQUIRED", &c.ProxyProtocol.Required)
	boolean("HUSH_SECURITY_LANDLOCK", &c.Security.Landlock)
	boolean("HUSH_SECURITY_SECCOMP", &c.Security.Seccomp)
	boolean("HUSH_FILES_SWEEP", &c.Files.Sweep)
	// Lists as comma-separated values ("" clears them).
	list := func(name string, dst *[]string) {
		if v, ok := lookup(name); ok {
			*dst = nil
			for _, p := range strings.Split(v, ",") {
				if p = strings.TrimSpace(p); p != "" {
					*dst = append(*dst, p)
				}
			}
		}
	}
	list("HUSH_PROXY_PROTOCOL_TRUSTED", &c.ProxyProtocol.Trusted)
	list("HUSH_HTTP_CORS_ALLOWED_ORIGINS", &c.HTTP.CORS.AllowedOrigins)
	applyStringEnv(c, lookup)
	return errors.Join(errs...)
}

func applyStringEnv(c *Config, lookup func(string) (string, bool)) {
	set := func(name string, dst *string) {
		if v, ok := lookup(name); ok {
			*dst = v
		}
	}
	set("HUSH_ADDR", &c.Addr)
	set("HUSH_PUBLIC_URL", &c.PublicURL)
	set("HUSH_FRONTEND_URL", &c.FrontendURL)
	set("HUSH_HTTP_ASSETS_URL", &c.HTTP.AssetsURL)
	set("HUSH_HTTP_HTML_CACHE_CONTROL", &c.HTTP.HTMLCacheControl)
	set("HUSH_DATABASE_DRIVER", &c.Database.Driver)
	set("HUSH_DATABASE_PATH", &c.Database.Path)
	set("HUSH_DATABASE_URL", &c.Database.URL)
	set("HUSH_DATABASE_USERNAME", &c.Database.Username)
	set("HUSH_LOG_LEVEL", &c.LogLevel)
	set("HUSH_LOG_FORMAT", &c.LogFormat)
	set("HUSH_OIDC_CLIENT_SECRET", &c.Auth.ClientSecret)
	set("HUSH_SESSION_KEY", &c.Auth.SessionKey)
	set("HUSH_SMTP_PASSWORD", &c.SMTP.Password)
	set("HUSH_CLIENT_IP_HEADER", &c.ClientIP.Header)
	set("HUSH_CLIENT_IP_PROTO_HEADER", &c.ClientIP.ProtoHeader)
}

func (c *Config) Validate() error {
	var errs []error
	if !slices.Contains([]string{"sqlite", "redis", "memory"}, c.Database.Driver) {
		errs = append(errs, fmt.Errorf("database.driver must be sqlite, redis or memory"))
	}
	if c.Database.Driver == "redis" && c.Database.URL == "" {
		errs = append(errs, errors.New("database.url is required for redis"))
	} else if c.Database.Driver == "redis" {
		errs = append(errs, c.Database.validateRedisURL()...)
	}
	if d := c.Database.ConnMaxIdleTime.D(); d <= 0 || d > time.Hour {
		errs = append(errs, errors.New("database.conn_max_idle_time must be in (0, 1h]"))
	}
	errs = append(errs, c.HTTP.validate()...)
	if !slices.Contains([]string{"debug", "info", "warn", "error"}, c.LogLevel) {
		errs = append(errs, errors.New("log_level must be debug, info, warn or error"))
	}
	if !slices.Contains([]string{"text", "json"}, c.LogFormat) {
		errs = append(errs, errors.New("log_format must be text or json"))
	}
	if d := c.StartupTimeout.D(); d <= 0 || d > 10*time.Minute {
		errs = append(errs, errors.New("startup_timeout must be in (0, 10m]"))
	}
	if d := c.Theme.AssetsMaxAge.D(); d < 0 || d > 365*24*time.Hour {
		errs = append(errs, errors.New("theme.assets_max_age must be in [0, 8760h]"))
	}
	if c.Audit.MaxSizeMB < 0 || c.Audit.MaxBackups < 0 {
		errs = append(errs, errors.New("audit.max_size_mb and audit.max_backups must be >= 0"))
	}
	if c.Files.Enabled && !slices.Contains([]string{"disk", "s3"}, c.Files.Driver) {
		errs = append(errs, errors.New("files.driver must be disk or s3"))
	}
	if c.Files.Enabled && c.Files.Driver == "s3" && (c.Files.S3.Bucket == "" || c.Files.S3.Endpoint == "") {
		errs = append(errs, errors.New("files.s3.endpoint and files.s3.bucket are required"))
	}
	if c.Limits.MaxSecretBytes <= 0 {
		errs = append(errs, errors.New("limits.max_secret_bytes must be positive"))
	}
	if c.Limits.MaxFileBytes <= 0 {
		errs = append(errs, errors.New("limits.max_file_bytes must be positive"))
	}
	if len(c.Limits.Expiries) == 0 {
		errs = append(errs, errors.New("limits.expiries must not be empty"))
	}
	if !slices.IsSortedFunc(c.Limits.Expiries, cmp.Compare[Duration]) ||
		len(slices.Compact(slices.Clone(c.Limits.Expiries))) != len(c.Limits.Expiries) {
		errs = append(errs, errors.New("limits.expiries must be sorted ascending without duplicates"))
	}
	if d := c.Limits.DefaultExpiry.D(); d <= 0 || d > c.Limits.MaxExpiry.D() {
		errs = append(errs, errors.New("limits.default_expiry must be in (0, limits.max_expiry]"))
	} else if !c.Limits.AllowCustomExpiry && !slices.Contains(c.Limits.Expiries, c.Limits.DefaultExpiry) {
		errs = append(errs, errors.New("limits.default_expiry must be one of limits.expiries unless allow_custom_expiry is on"))
	}
	if c.Limits.MaxSecretBytes > MaxSecretBytesCap {
		errs = append(errs, fmt.Errorf("limits.max_secret_bytes must be at most %d (1 MiB)", MaxSecretBytesCap))
	}
	if c.Limits.MaxSecretBytesAnonymous <= 0 {
		errs = append(errs, errors.New("limits.max_secret_bytes_anonymous must be positive"))
	} else if c.Limits.MaxSecretBytes > 0 && c.Limits.MaxSecretBytesAnonymous > c.Limits.MaxSecretBytes {
		c.Limits.MaxSecretBytesAnonymous = c.Limits.MaxSecretBytes // never above the signed-in limit
	}
	if c.Receipts.Retention.D() < 0 {
		errs = append(errs, errors.New("receipts.retention must be >= 0"))
	}
	if c.Auth.SessionTTL.D() <= 0 {
		errs = append(errs, errors.New("auth.session_ttl must be > 0"))
	}
	if c.Database.Driver == "redis" && c.Database.Prefix == "" {
		errs = append(errs, errors.New("database.prefix must not be empty for redis (keys would collide with other applications)"))
	}
	if css := c.Theme.CustomCSS; css != "" && (strings.HasPrefix(css, "/") || filepath.IsAbs(css) || slices.Contains(strings.Split(filepath.ToSlash(css), "/"), "..")) {
		errs = append(errs, errors.New("theme.custom_css must be a relative path inside theme.assets_dir (no '..')"))
	}

	for _, e := range c.Limits.Expiries {
		if e.D() < c.Policy.MinExpiry.D() || e.D() > c.Limits.MaxExpiry.D() {
			errs = append(errs, fmt.Errorf("expiry %s outside [policy.min_expiry, max_expiry]", e.D()))
		}
	}
	if c.Auth.Enabled && !c.Auth.Mock {
		if c.Auth.Issuer == "" || c.Auth.ClientID == "" {
			errs = append(errs, errors.New("auth.issuer and auth.client_id are required when auth is enabled"))
		}
		if c.PublicURL == "" {
			errs = append(errs, errors.New("public_url is required when auth is enabled"))
		}
	}
	if c.Auth.Enabled && c.Auth.Mock {
		// The mock provider lets anyone sign in as anyone: only allow it on
		// loopback, reached directly (a same-host reverse proxy would expose it).
		host, _, err := net.SplitHostPort(c.Addr)
		if err != nil || !isLoopback(host) {
			errs = append(errs, errors.New("auth.mock requires addr to be bound to loopback (e.g. 127.0.0.1:1337)"))
		}
		if c.PublicURL == "" {
			errs = append(errs, errors.New("auth.mock requires a localhost public_url (http://localhost:PORT or http://127.0.0.1:PORT)"))
		} else if u, err := url.Parse(c.PublicURL); err != nil || !isLoopback(u.Hostname()) {
			errs = append(errs, errors.New("auth.mock requires a localhost public_url"))
		}
		if len(c.TrustedProxies) > 0 {
			errs = append(errs, errors.New("auth.mock cannot be combined with trusted_proxies (it must not be reachable through a proxy)"))
		}
		if c.ProxyProtocol.Enabled {
			errs = append(errs, errors.New("auth.mock cannot be combined with proxy_protocol.enabled (it must not be reachable through a load balancer)"))
		}
	}
	if rl := c.RateLimit; rl.Enabled {
		if rl.PerMinute <= 0 || rl.Burst <= 0 {
			errs = append(errs, errors.New("rate_limit.per_minute and rate_limit.burst must be positive when enabled"))
		}
		if rl.RequestsPerMinute <= 0 || rl.RequestsBurst <= 0 {
			errs = append(errs, errors.New("rate_limit.requests_per_minute and rate_limit.requests_burst must be positive when enabled"))
		}
		if rl.MaxTrackedClients < 1000 {
			errs = append(errs, errors.New("rate_limit.max_tracked_clients must be at least 1000"))
		}
		if rl.PrefixMultiplier < 1 {
			errs = append(errs, errors.New("rate_limit.prefix_multiplier must be at least 1"))
		}
		for name, tr := range rl.Tokens {
			if tr.PerMinute <= 0 || tr.Burst <= 0 {
				errs = append(errs, fmt.Errorf("rate_limit.tokens.%s: per_minute and burst must be positive", name))
			}
		}
	}
	if slices.Contains(userEditableClaims, strings.ToLower(strings.TrimSpace(c.Auth.VerifiedEmailClaim))) {
		errs = append(errs, fmt.Errorf("auth.verified_email_claim must not be %q: it must be a provider-asserted verification claim, not one users can edit", c.Auth.VerifiedEmailClaim))
	}
	if c.Auth.SessionKey != "" && len(c.Auth.SessionKey) < 32 {
		errs = append(errs, errors.New("auth.session_key must be at least 32 characters"))
	}
	if c.PublicURL != "" {
		if o, err := CanonicalOrigin(c.PublicURL); err != nil {
			errs = append(errs, fmt.Errorf("public_url: %w", err))
		} else {
			c.PublicURL = o
			if u, _ := url.Parse(o); c.Auth.Enabled && u.Scheme == "http" && !isLoopback(u.Hostname()) {
				errs = append(errs, errors.New("public_url must be https when auth is enabled (session cookies and the OIDC redirect would travel in cleartext)"))
			}
		}
	}
	for _, p := range c.TrustedProxies {
		if err := checkTrustedProxy(p); err != nil {
			errs = append(errs, err)
		}
	}
	errs = append(errs, c.ProxyProtocol.validate(c.HTTP.ReadHeaderTimeout.D())...)
	errs = append(errs, c.validateClientIP()...)
	if !slices.Contains([]string{"system", "light", "dark"}, c.Theme.Mode) {
		errs = append(errs, errors.New("theme.mode must be system, light or dark"))
	}
	for i, w := range c.Webhooks {
		// Never echo the URL: it may carry a token.
		if u, err := url.Parse(w.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errs = append(errs, fmt.Errorf("webhooks[%d].url must be an http(s) URL", i))
		} else if u.User != nil {
			errs = append(errs, fmt.Errorf("webhooks[%d].url must not contain credentials (user:password@); authenticate with the signature, or a token in the query", i))
		} else if u.Scheme == "http" && !isLoopback(u.Hostname()) && !w.Insecure {
			errs = append(errs, fmt.Errorf("webhooks[%d].url must be https (http is allowed only for loopback hosts, or with insecure: true for tests)", i))
		}
		if len(w.Secret) < 16 {
			errs = append(errs, fmt.Errorf("webhooks[%d].secret must be at least 16 characters", i))
		}
		if w.Name != "" && !tokenName.MatchString(w.Name) {
			errs = append(errs, fmt.Errorf("webhooks[%d].name must be 1-64 letters, digits, . _ -", i))
		}
	}
	errs = append(errs, c.validateParity()...)
	errs = append(errs, c.validateFrontend()...)
	errs = append(errs, c.validateAssets()...)
	if d := c.Files.SweepInterval.D(); c.Files.Sweep && (d < time.Minute || d > 24*time.Hour) {
		errs = append(errs, errors.New("files.sweep_interval must be in [1m, 24h] (turn the sweep off with files.sweep: false)"))
	}
	return errors.Join(errs...)
}

var tokenName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// APIToken is a parsed auth.api_tokens entry.
type APIToken struct{ Name, Secret string }

// ParseAPITokens splits "name:secret" entries.
func ParseAPITokens(list []string) ([]APIToken, error) {
	var out []APIToken
	names, secrets := map[string]bool{}, map[string]bool{}
	for i, t := range list {
		name, secret, ok := strings.Cut(strings.TrimSpace(t), ":")
		if !ok || !tokenName.MatchString(name) {
			return nil, fmt.Errorf("auth.api_tokens[%d] must be name:secret with a name of letters, digits, . _ -", i)
		}
		if len(secret) < 16 {
			return nil, fmt.Errorf("auth.api_tokens[%d] (%s): secret must be at least 16 characters", i, name)
		}
		if names[name] || secrets[secret] {
			return nil, fmt.Errorf("auth.api_tokens[%d] (%s): duplicate name or secret", i, name)
		}
		names[name], secrets[secret] = true, true
		out = append(out, APIToken{Name: name, Secret: secret})
	}
	return out, nil
}

func (h HTTP) validate() []error {
	var errs []error
	for _, b := range []struct {
		name string
		v    Duration
		max  time.Duration
	}{
		{"idle_timeout", h.IdleTimeout, time.Hour},
		{"read_header_timeout", h.ReadHeaderTimeout, 5 * time.Minute},
		{"api_read_timeout", h.APIReadTimeout, 10 * time.Minute},
		{"api_write_timeout", h.APIWriteTimeout, 10 * time.Minute},
		{"transfer_idle_timeout", h.TransferIdleTimeout, time.Hour},
		{"shutdown_timeout", h.ShutdownTimeout, 10 * time.Minute},
	} {
		if b.v.D() <= 0 || b.v.D() > b.max {
			errs = append(errs, fmt.Errorf("http.%s must be in (0, %s]", b.name, b.max))
		}
	}
	if h.HSTSPreload && !h.HSTSIncludeSubdomains {
		errs = append(errs, errors.New("http.hsts_preload requires http.hsts_include_subdomains"))
	}
	if u := h.CSPReportURI; u != "" {
		pu, err := url.Parse(u)
		if err != nil || strings.ContainsAny(u, "\" \t\r\n;,") || !(pu.Scheme == "https" && pu.Host != "" || pu.Scheme == "" && strings.HasPrefix(u, "/") && !strings.HasPrefix(u, "//")) {
			errs = append(errs, errors.New("http.csp_report_uri must be an https URL or an absolute path"))
		}
	}
	if d := h.HTMLCDNMaxAge.D(); d < 0 || d > 24*time.Hour {
		errs = append(errs, errors.New("http.html_cdn_max_age must be in [0, 24h]"))
	}
	if h.MaxConcurrentStreams < 1 || h.MaxConcurrentStreams > 1000 {
		errs = append(errs, errors.New("http.max_concurrent_streams must be 1-1000"))
	}
	if h.MaxConnections < 1 || h.MaxConnectionsPerIP < 1 || h.MaxConnectionsPerIP > h.MaxConnections {
		errs = append(errs, errors.New("http.max_connections and http.max_connections_per_ip must be positive, per-IP <= total"))
	}
	if h.ShutdownDelay.D() < 0 || h.ShutdownDrain.D() < 0 {
		errs = append(errs, errors.New("http.shutdown_delay and http.shutdown_drain must be >= 0"))
	} else if h.ShutdownDelay.D()+h.ShutdownDrain.D() >= h.ShutdownTimeout.D() {
		errs = append(errs, errors.New("http.shutdown_delay + http.shutdown_drain must be less than http.shutdown_timeout"))
	}
	return errs
}

// CanonicalOrigin validates an origin URL (public_url, links_url) and
// returns it as "scheme://host[:port]": scheme http or https (any case in,
// lower case out), a host (lower-cased), no user info, no path other than
// "/", no query or fragment, and no default port (:443 for https, :80 for
// http), so every comparison with a browser Origin is exact.
func CanonicalOrigin(s string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		return "", errors.New("must be an absolute http(s) URL")
	}
	scheme := strings.ToLower(u.Scheme)
	switch {
	case scheme != "http" && scheme != "https" || u.Host == "" || u.Opaque != "":
		return "", errors.New("must be an absolute http(s) URL")
	case u.User != nil:
		return "", errors.New("must not contain a user name or password")
	case u.Path != "" && u.Path != "/" || u.RawPath != "":
		return "", errors.New("must not have a path (Hush is served at the root of its origin)")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(s, "#"):
		return "", errors.New("must not have a query or fragment")
	}
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if host == "" || strings.HasSuffix(u.Host, ":") {
		return "", errors.New("must have a host")
	}
	if port == "443" && scheme == "https" || port == "80" && scheme == "http" {
		return "", fmt.Errorf("must not include the default port :%s", port)
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return "", errors.New("has an invalid port")
		}
		host += ":" + port
	}
	return scheme + "://" + host, nil
}

func absHTTPURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// AllowedExpiry reports whether d is an allowed lifetime under the limits
// and policy (presets, or custom within [min_expiry, max_expiry]).
func (c *Config) AllowedExpiry(d time.Duration) bool {
	if f := c.Policy.ForceExpiry.D(); f > 0 {
		return d == f
	}
	if d < c.Policy.MinExpiry.D() { // presets too (V13)
		return false
	}
	if slices.ContainsFunc(c.Limits.Expiries, func(e Duration) bool { return e.D() == d }) {
		return true
	}
	return c.Limits.AllowCustomExpiry && d <= c.Limits.MaxExpiry.D()
}

func (c *Config) validateParity() []error {
	var errs []error
	add := func(e error) { errs = append(errs, e) }
	if c.LinksURL != "" {
		if o, err := CanonicalOrigin(c.LinksURL); err != nil {
			add(fmt.Errorf("links_url: %w", err))
		} else {
			c.LinksURL = o
		}
	}
	if (c.TLS.Cert == "") != (c.TLS.Key == "") {
		add(errors.New("tls.cert and tls.key must be set together"))
	} else if c.TLS.Cert != "" {
		missing := false
		for _, f := range []string{c.TLS.Cert, c.TLS.Key} {
			if _, err := os.Stat(f); err != nil {
				add(fmt.Errorf("tls: %w", err))
				missing = true
			}
		}
		// Load the pair now: a mismatched or unreadable key fails at
		// startup, not at the first handshake.
		if !missing {
			if _, err := tls.LoadX509KeyPair(c.TLS.Cert, c.TLS.Key); err != nil {
				add(fmt.Errorf("tls.cert / tls.key: %w", err))
			}
		}
	}
	p := c.Policy
	if p.MinExpiry.D() < time.Minute || p.MinExpiry.D() > c.Limits.MaxExpiry.D() {
		add(errors.New("policy.min_expiry must be in [1m, limits.max_expiry] (Yopass's minimum is one minute)"))
	}
	if f := p.ForceExpiry.D(); f < 0 || f > c.Limits.MaxExpiry.D() {
		add(errors.New("policy.force_expiry must be in [0, limits.max_expiry]"))
	} else if f > 0 && !slices.ContainsFunc(c.Limits.Expiries, func(e Duration) bool { return e.D() == f }) &&
		!(c.Limits.AllowCustomExpiry && f >= p.MinExpiry.D()) {
		add(errors.New("policy.force_expiry must be one of limits.expiries, or custom expiry must be allowed"))
	}
	for name, u := range map[string]string{"ui.privacy_notice_url": c.UI.PrivacyNoticeURL, "ui.imprint_url": c.UI.ImprintURL} {
		if u != "" && !absHTTPURL(u) {
			add(fmt.Errorf("%s must be an absolute http(s) URL", name))
		}
	}
	a := c.Auth
	if a.RequireForAll && !a.Enabled {
		add(errors.New("auth.require_for_all requires auth.enabled"))
	}
	if a.LogoutRedirect && !a.Enabled {
		add(errors.New("auth.logout_redirect requires auth.enabled"))
	}
	if len(a.APITokens) > 0 {
		if _, err := ParseAPITokens(a.APITokens); err != nil {
			add(err)
		}
		if !a.Enabled || !(a.RequireForCreate || a.RequireForAll) {
			add(errors.New("auth.api_tokens require auth.enabled with require_for_create or require_for_all (otherwise creation is open anyway)"))
		}
	}
	// Features that encrypt stored addresses need a stable key and verified
	// addresses (Yopass: --oidc-session-key and verified email).
	needsIdentity := func(feature string) {
		if !a.Enabled {
			add(fmt.Errorf("%s requires auth.enabled", feature))
		}
		if a.SessionKey == "" {
			add(fmt.Errorf("%s requires a fixed auth.session_key", feature))
		}
		if !a.RequireVerified {
			add(fmt.Errorf("%s cannot be combined with auth.require_verified_email: false (use verified_email_claim)", feature))
		}
	}
	rr := c.RestrictedRecipients
	if rr.Enabled {
		needsIdentity("restricted_recipients")
	}
	if rr.EmailCodes {
		if !rr.Enabled {
			add(errors.New("restricted_recipients.email_codes requires restricted_recipients.enabled"))
		}
		if !c.SMTP.Enabled() {
			add(errors.New("restricted_recipients.email_codes requires smtp.host"))
		}
		if len(a.AllowedDomains) == 0 {
			add(errors.New("restricted_recipients.email_codes requires auth.allowed_domains"))
		}
	}
	m := c.SMTP
	if m.Enabled() {
		needsIdentity("smtp (email notifications)")
		if _, err := mail.ParseAddress(m.From); err != nil || strings.ContainsAny(m.From, "\r\n") {
			add(errors.New("smtp.from must be a valid email address"))
		}
		if m.Port < 0 || m.Port > 65535 {
			add(errors.New("smtp.port must be 0-65535"))
		}
		if strings.ContainsAny(m.Host, " /:\r\n") {
			add(errors.New("smtp.host must be a host name"))
		}
		if m.TLS == "none" && (m.User != "" || m.Password != "") && !isLoopback(m.Host) {
			add(errors.New("smtp.tls: none cannot be combined with smtp.user/password (credentials would be sent in cleartext) unless smtp.host is loopback"))
		}
	}
	if m.MaxPerMinute < 0 {
		add(errors.New("smtp.max_per_minute must be >= 0 (0 = unlimited)"))
	}
	if !slices.Contains([]string{"starttls", "implicit", "none"}, m.TLS) {
		add(errors.New("smtp.tls must be starttls, implicit or none"))
	}
	if d := c.Limits.UploadWindow.D(); d <= 0 || d > c.Limits.MaxExpiry.D() {
		add(errors.New("limits.upload_window must be in (0, limits.max_expiry]"))
	}
	if n := c.Requests.MaxLabelLength; n < 1 || n > 1000 {
		add(errors.New("requests.max_label_length must be 1-1000"))
	}
	if n := c.Requests.MaxNoteLength; n < 0 || n > 10000 {
		add(errors.New("requests.max_note_length must be 0-10000"))
	}
	if c.Limits.MaxConcurrentTransfersPerIP < 0 {
		add(errors.New("limits.max_concurrent_transfers_per_ip must be >= 0 (0 = unlimited)"))
	}
	if c.Limits.MinTransferBytesPerSec < 0 {
		add(errors.New("limits.min_transfer_bytes_per_sec must be >= 0 (0 = disabled)"))
	}
	if c.Limits.MaxTotalBytes < 0 || c.Limits.BytesPerIPPerHour < 0 || c.Limits.BytesPerIPv6PrefixPerHour < 0 || c.Limits.MaxLiveSecretsPerOwner < 0 || c.Limits.MaxLiveRequestsPerOwner < 0 {
		add(errors.New("limits.max_total_bytes, bytes_per_ip_per_hour, bytes_per_ipv6_48_per_hour, max_live_secrets_per_owner and max_live_requests_per_owner must be >= 0 (0 = unlimited)"))
	}
	if c.Files.MinFreeBytes < 0 {
		add(errors.New("files.min_free_bytes must be >= 0"))
	}
	return errs
}

// forbiddenClientIPHeaders can never carry the client address: they hold
// credentials, describe the body, or are hop-by-hop (consumed by the
// nearest proxy).
var forbiddenClientIPHeaders = []string{"Host", "Cookie", "Set-Cookie", "Authorization", "Proxy-Authorization",
	"Proxy-Authenticate", "Connection", "Keep-Alive", "Te", "Trailer", "Transfer-Encoding", "Upgrade", "Proxy-Connection"}

// validateClientIP checks client_ip.header and proto_header.
func (c *Config) validateClientIP() []error {
	var errs []error
	check := func(key, v string) bool {
		name := http.CanonicalHeaderKey(strings.TrimSpace(v))
		switch {
		case !httpguts.ValidHeaderFieldName(name):
			errs = append(errs, fmt.Errorf("client_ip.%s must be an HTTP header name", key))
		case slices.Contains(forbiddenClientIPHeaders, name) || strings.HasPrefix(name, "Content-"):
			errs = append(errs, fmt.Errorf("client_ip.%s must not be %s (credentials, body or hop-by-hop header)", key, name))
		default:
			return true
		}
		return false
	}
	hdr := c.ClientIP.Header
	if strings.TrimSpace(hdr) == "" {
		errs = append(errs, errors.New("client_ip.header must not be empty"))
	} else if check("header", hdr) && !strings.EqualFold(strings.TrimSpace(hdr), DefaultClientIPHeader) && len(c.TrustedProxies) == 0 {
		errs = append(errs, fmt.Errorf("client_ip.header %s is set but trusted_proxies is empty: the header would never be used "+
			"(it is believed only from trusted proxies), and trusting it from everyone would let clients pick their own IP; "+
			"list the proxies in front of Hush in trusted_proxies", http.CanonicalHeaderKey(strings.TrimSpace(hdr))))
	}
	if p := c.ClientIP.ProtoHeader; p != "" {
		if check("proto_header", p) && !strings.EqualFold(strings.TrimSpace(p), "X-Forwarded-Proto") && len(c.TrustedProxies) == 0 {
			errs = append(errs, errors.New("client_ip.proto_header is set but trusted_proxies is empty: it would never be used"))
		}
	}
	return errs
}

// userEditableClaims are ID-token claims users (or anyone) can set; none of
// them proves that an address was verified.
var userEditableClaims = []string{"email", "name", "preferred_username", "given_name", "family_name",
	"nickname", "upn", "unique_name", "sub"}

// validate checks proxy_protocol (the timeout only when enabled: it is
// bounded by http.read_header_timeout, which may be lowered without it).
func (p ProxyProtocol) validate(readHeaderTimeout time.Duration) []error {
	var errs []error
	for _, t := range p.Trusted {
		if err := checkCIDR("proxy_protocol.trusted", t); err != nil {
			errs = append(errs, err)
		}
	}
	if !p.Enabled {
		return errs
	}
	if len(p.Trusted) == 0 {
		errs = append(errs, errors.New("proxy_protocol.trusted must list the load balancers (IPs or CIDRs) when proxy_protocol.enabled is set"))
	}
	if d := p.HeaderTimeout.D(); d <= 0 || d > readHeaderTimeout {
		errs = append(errs, fmt.Errorf("proxy_protocol.header_timeout must be in (0, http.read_header_timeout (%s)]", readHeaderTimeout))
	}
	return errs
}

// checkTrustedProxy rejects entries that would let (nearly) anyone spoof
// X-Forwarded-For: the whole address space or very wide prefixes.
func checkTrustedProxy(p string) error { return checkCIDR("trusted_proxies", p) }

// checkCIDR checks one entry of the list key (an address or a CIDR no
// wider than IPv4 /8 or IPv6 /32).
func checkCIDR(key, p string) error {
	p = strings.TrimSpace(p)
	if !strings.Contains(p, "/") {
		if net.ParseIP(p) == nil {
			return fmt.Errorf("%s: %q is not an IP address or CIDR", key, p)
		}
		return nil
	}
	ip, n, err := net.ParseCIDR(p)
	if err != nil {
		return fmt.Errorf("%s: %q is not an IP address or CIDR", key, p)
	}
	ones, bits := n.Mask.Size()
	if bits == 128 && ip.To4() != nil {
		ones -= 96 // IPv4-mapped (::ffff:a.b.c.d/n)
	}
	if ip.To4() != nil && ones < 8 {
		return fmt.Errorf("%s: %q is too broad (IPv4 prefixes must be /8 or longer)", key, p)
	}
	if ip.To4() == nil && ones < 32 {
		return fmt.Errorf("%s: %q is too broad (IPv6 prefixes must be /32 or longer)", key, p)
	}
	return nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
