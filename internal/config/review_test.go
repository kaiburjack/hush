package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeKeyPair writes a self-signed certificate and its key.
func writeKeyPair(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "hush test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cert, keyf := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writeFile(t, cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	writeFile(t, keyf, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600)
	return cert, keyf
}

// review6 L9: a certificate whose key does not match fails validation.
func TestTLSKeyPairMismatchFailsAtStartup(t *testing.T) {
	t.Parallel()

	cert, _ := writeKeyPair(t)
	_, other := writeKeyPair(t)
	c := Default()
	c.TLS.Cert, c.TLS.Key = cert, other
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "tls.cert / tls.key") {
		t.Fatalf("mismatched pair: err = %v", err)
	}
	garbage := filepath.Join(t.TempDir(), "k.pem")
	writeFile(t, garbage, []byte("x"), 0o600)
	c.TLS.Key = garbage
	if err := c.Validate(); err == nil {
		t.Fatal("unparsable key accepted")
	}
}

// review5 L10: yaml.v3 type errors quote the start of the offending value;
// it may be a secret in the wrong place, so it is never echoed.
func TestYAMLErrorsHideValues(t *testing.T) {
	t.Parallel()

	for i, doc := range []string{
		"auth:\n  api_tokens: \"ci:APITOKENMARK0123456789\"\n",
		"smtp:\n  password: [PWMARK1, PWMARK2]\n",
		"log_level: !!binary PWMARKxyz\n",
	} {
		p := filepath.Join(t.TempDir(), "c.yaml")
		writeFile(t, p, []byte(doc), 0o600)
		_, err := Load(p)
		if err == nil {
			t.Fatalf("doc %d: no error", i)
		}
		for _, m := range []string{"APIT", "ci:A", "PWMA"} {
			if strings.Contains(err.Error(), m) {
				t.Errorf("doc %d: error echoes the value: %v", i, err)
			}
		}
		if !strings.Contains(err.Error(), "line ") && i == 0 {
			t.Errorf("doc %d: the line number should stay: %v", i, err)
		}
	}
}

// review5 H1: webhook URLs with credentials are refused (net/http rewrites
// userinfo in errors, so redaction by string replacement can't be relied on),
// and names are validated.
func TestWebhookURLCredentialsRejected(t *testing.T) {
	t.Parallel()

	c := Default()
	c.Webhooks = []Webhook{{URL: "https://user:PWMARK@hooks.example.com/x", Secret: strings.Repeat("s", 16)}} //nolint:gosec // G101: a fake credential, the point of the test
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "must not contain credentials") {
		t.Fatalf("userinfo accepted: %v", err)
	}
	if strings.Contains(err.Error(), "PWMARK") {
		t.Fatalf("error echoes the URL: %v", err)
	}
	c.Webhooks = []Webhook{{Name: "bad name!", URL: "https://hooks.example.com/x", Secret: strings.Repeat("s", 16)}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "webhooks[0].name") {
		t.Fatalf("bad name accepted: %v", err)
	}
	c.Webhooks[0].Name = "slack-ops"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestLogFormatAndUploadWindow(t *testing.T) {
	t.Parallel()

	env := testEnv{}
	c := Default()
	if c.LogFormat != "text" || c.Limits.UploadWindow.D() != time.Hour {
		t.Fatalf("defaults: %q %v", c.LogFormat, c.Limits.UploadWindow)
	}
	c.LogFormat = "xml"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "log_format") {
		t.Fatalf("log_format: %v", err)
	}
	for _, d := range []time.Duration{0, -time.Second, 365 * 24 * time.Hour} {
		c := Default()
		c.Limits.UploadWindow = Duration(d)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "limits.upload_window") {
			t.Fatalf("window %v: %v", d, err)
		}
	}
	env.set("HUSH_LOG_FORMAT", "json")
	env.set("HUSH_LIMITS_UPLOAD_WINDOW", "30m")
	got, err := env.load("")
	if err != nil {
		t.Fatal(err)
	}
	if got.LogFormat != "json" || got.Limits.UploadWindow.D() != 30*time.Minute {
		t.Fatalf("env: %q %v", got.LogFormat, got.Limits.UploadWindow)
	}
}

// The default paths (data/hush.db, data/files) resolve against the working
// directory at load (in the image: /data), and paths in the config file
// take effect: nothing in the image's environment overrides them.
func TestDefaultPathsResolveAgainstWorkingDir(t *testing.T) {
	t.Parallel()

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	env := testEnv{}
	c, err := env.load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Database.Path != filepath.Join(wd, "data", "hush.db") || c.Files.Dir != filepath.Join(wd, "data", "files") {
		t.Fatalf("defaults resolved to %q, %q", c.Database.Path, c.Files.Dir)
	}
	f := filepath.Join(t.TempDir(), "hush.yaml")
	if err = os.WriteFile(f, []byte("database:\n  path: /srv/hush/hush.db\nfiles:\n  dir: rel/files\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err = env.load(f); err != nil {
		t.Fatal(err)
	}
	if c.Database.Path != "/srv/hush/hush.db" || c.Files.Dir != filepath.Join(wd, "rel", "files") {
		t.Fatalf("configured paths: %q, %q", c.Database.Path, c.Files.Dir)
	}
}
