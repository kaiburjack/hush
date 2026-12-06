package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSameSite(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		a, b string
		same bool
	}{
		{"https://ui.example.com", "https://api.example.com", true},
		{"https://example.com", "https://api.example.com:8443", true},
		{"https://ui.example.co.uk", "https://api.example.co.uk", true},
		{"https://ui.example.org", "https://api.example.com", false},
		{"http://ui.example.com", "https://api.example.com", false}, // schemeful
		{"https://a.github.io", "https://b.github.io", false},       // public suffix (private section)
		{"https://github.io", "https://github.io", true},
		{"http://localhost:5173", "http://localhost:1337", true},
		{"http://localhost:5173", "http://127.0.0.1:1337", false},
		{"http://127.0.0.1:5173", "http://127.0.0.1:1337", true},
		{"http://[::1]:5173", "http://[::1]:1337", true},
		{"https://UI.Example.COM", "https://api.example.com", true},
		{"%zz", "https://api.example.com", false},
		{"https://api.example.com", "%zz", false},
	} {
		if got := SameSite(tc.a, tc.b); got != tc.same {
			t.Errorf("SameSite(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.same)
		}
	}
}

func frontendCfg(mut func(*Config)) *Config {
	c := Default()
	c.PublicURL = "https://api.example.com"
	mut(&c)
	return &c
}

func TestFrontendValidation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		mut  func(*Config)
		want string // "" = valid
	}{
		{"same-site UI", func(c *Config) { c.FrontendURL = "https://ui.example.com/" }, ""},
		{"cross-site UI over https", func(c *Config) { c.FrontendURL = "https://ui.example.org" }, ""},
		{"wildcard", func(c *Config) { c.HTTP.CORS.AllowedOrigins = []string{"*"} }, `"*" is not allowed`},
		{"null", func(c *Config) { c.HTTP.CORS.AllowedOrigins = []string{"null"} }, `"null"`},
		{"plain http origin", func(c *Config) { c.HTTP.CORS.AllowedOrigins = []string{"http://ui.example.com"} }, "must be https"},
		{"plain http frontend", func(c *Config) { c.FrontendURL = "http://ui.example.com" }, "frontend_url: must be https"},
		{"path", func(c *Config) { c.FrontendURL = "https://ui.example.com/app" }, "must not have a path"},
		{"origin with path", func(c *Config) { c.HTTP.CORS.AllowedOrigins = []string{"https://x.example.com/a"} }, "allowed_origins[0]: must not have a path"},
		{"same as public_url", func(c *Config) { c.FrontendURL = "HTTPS://API.example.com/" }, ""},
		{"without public_url", func(c *Config) { c.PublicURL, c.FrontendURL = "", "https://ui.example.com" }, "require public_url"},
		{"cors without public_url", func(c *Config) { c.PublicURL, c.HTTP.CORS.AllowedOrigins = "", []string{"https://ui.example.com"} }, "require public_url"},
		{"cross-site needs https API", func(c *Config) {
			c.PublicURL, c.FrontendURL = "http://127.0.0.1:1337", "http://localhost:5173"
		}, "cross-site to public_url"},
		{"same-site loopback dev", func(c *Config) {
			c.PublicURL, c.FrontendURL = "http://localhost:1337", "http://localhost:5173"
		}, ""},
	} {
		c := frontendCfg(tc.mut)
		err := c.Validate()
		if tc.name == "same as public_url" {
			// Normalised first (case, trailing slash): then it is public_url.
			if err == nil || !strings.Contains(err.Error(), "frontend_url must differ from public_url") {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: got %v, want an error containing %q", tc.name, err, tc.want)
		}
	}
}

func TestCORSOriginsNormalised(t *testing.T) {
	t.Parallel()

	c := frontendCfg(func(c *Config) {
		c.FrontendURL = "HTTPS://UI.example.com/"
		c.HTTP.CORS.AllowedOrigins = []string{" https://ui.example.com ", "https://Admin.Example.org/", "https://admin.example.org"}
	})
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"https://ui.example.com", "https://admin.example.org"}; !slices.Equal(c.CORSOrigins(), want) {
		t.Errorf("CORSOrigins = %q, want %q", c.CORSOrigins(), want)
	}
	if got := c.CrossSiteOrigin(); got != "https://admin.example.org" {
		t.Errorf("CrossSiteOrigin = %q", got)
	}
	c.HTTP.CORS.AllowedOrigins = nil
	if got := c.CrossSiteOrigin(); got != "" {
		t.Errorf("same-site UI reported cross-site: %q", got)
	}
}

func TestFrontendAndSweepEnv(t *testing.T) {
	t.Parallel()

	env := testEnv{}
	env.set("HUSH_PUBLIC_URL", "https://api.example.com")
	env.set("HUSH_FRONTEND_URL", "https://ui.example.com")
	env.set("HUSH_HTTP_CORS_ALLOWED_ORIGINS", "https://a.example.com, ,https://b.example.com")
	env.set("HUSH_FILES_SWEEP", "false")
	env.set("HUSH_FILES_SWEEP_INTERVAL", "15m")
	c, err := env.load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.FrontendURL != "https://ui.example.com" || !slices.Equal(c.HTTP.CORS.AllowedOrigins, []string{"https://a.example.com", "https://b.example.com"}) ||
		c.Files.Sweep || c.Files.SweepInterval.D() != 15*time.Minute {
		t.Fatalf("env not applied: %q %q %v %v", c.FrontendURL, c.HTTP.CORS.AllowedOrigins, c.Files.Sweep, c.Files.SweepInterval)
	}
	env.set("HUSH_FILES_SWEEP", "maybe")
	if _, err := env.load(""); err == nil || !strings.Contains(err.Error(), "HUSH_FILES_SWEEP") {
		t.Fatalf("bad bool: %v", err)
	}
}

func TestFileSweepDefaultsAndBounds(t *testing.T) {
	t.Parallel()

	d := Default()
	if !d.Files.Sweep || d.Files.SweepInterval.D() != time.Hour {
		t.Fatalf("defaults: %v %v", d.Files.Sweep, d.Files.SweepInterval)
	}
	for iv, ok := range map[time.Duration]bool{0: false, 30 * time.Second: false, time.Minute: true, 6 * time.Hour: true, 24 * time.Hour: true, 25 * time.Hour: false} {
		c := Default()
		c.Files.SweepInterval = Duration(iv)
		if err := c.Validate(); (err == nil) != ok {
			t.Errorf("sweep_interval %v: %v", iv, err)
		}
	}
	// Off is valid with any interval value the operator left in place.
	c := Default()
	c.Files.Sweep, c.Files.SweepInterval = false, 0
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
}

func TestLifecycleDays(t *testing.T) {
	t.Parallel()

	for maxExp, want := range map[time.Duration]int{
		7 * 24 * time.Hour:  8, // 7d + 1h grace, rounded up
		30 * 24 * time.Hour: 31,
		23 * time.Hour:      1,
		time.Hour:           1,
	} {
		if got := LifecycleDays(maxExp); got != want {
			t.Errorf("LifecycleDays(%v) = %d, want %d", maxExp, got, want)
		}
	}
}
