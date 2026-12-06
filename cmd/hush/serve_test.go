package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
)

// selfSigned writes a cert/key pair for 127.0.0.1 and returns their paths
// and a pool trusting the cert.
func selfSigned(t *testing.T) (string, string, *x509.CertPool) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "hush test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	dir := t.TempDir()
	cert, keyf := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyf, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return cert, keyf, pool
}

func startServe(t *testing.T, tc config.TLS) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := newHTTPServer(ln.Addr().String(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			_, _ = io.WriteString(w, "tls")
			return
		}
		_, _ = io.WriteString(w, "plain")
	}), config.Default().HTTP)
	go func() { _ = serve(hs, ln, tc) }()
	t.Cleanup(func() { _ = hs.Close() })
	return ln.Addr().String()
}

func TestServeTLS(t *testing.T) {
	t.Parallel()

	cert, key, pool := selfSigned(t)
	addr := startServe(t, config.TLS{Cert: cert, Key: key})
	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	res, err := httpGet(cl, "https://"+addr+"/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if string(b) != "tls" || res.TLS == nil || res.TLS.Version < tls.VersionTLS12 {
		t.Fatalf("got %q %+v", b, res.TLS)
	}
	// TLS 1.1 and plain HTTP are refused.
	old := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MaxVersion: tls.VersionTLS11}}} //nolint:gosec // G402: deliberately old TLS to test it is refused
	if res, err := httpGet(old, "https://"+addr+"/"); err == nil {
		_ = res.Body.Close()
		t.Fatal("TLS 1.1 accepted")
	}
	if res, err := httpGet(http.DefaultClient, "http://"+addr+"/"); err == nil {
		b, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if string(b) == "plain" {
			t.Fatal("plain HTTP served on the TLS listener")
		}
	}
}

func TestServePlain(t *testing.T) {
	t.Parallel()

	addr := startServe(t, config.TLS{})
	res, err := httpGet(http.DefaultClient, "http://"+addr+"/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if string(b) != "plain" {
		t.Fatalf("%q", b)
	}
}

func TestServeTLSBadKey(t *testing.T) {
	t.Parallel()

	cert, _, _ := selfSigned(t)
	_, other, _ := selfSigned(t)
	ln, _ := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	hs := newHTTPServer(ln.Addr().String(), http.NotFoundHandler(), config.Default().HTTP)
	if err := serve(hs, ln, config.TLS{Cert: cert, Key: other}); err == nil {
		t.Fatal("mismatched key accepted")
	}
}

func TestHealthCheck(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	files := "files:\n  dir: " + filepath.Join(dir, "files") + "\n"
	ro := filepath.Join(dir, "ro")
	if err := os.Mkdir(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := []struct {
		name string
		cfg  string
		ok   bool
	}{
		{"sqlite", write("ok.yaml", files+"database:\n  driver: sqlite\n  path: "+filepath.Join(dir, "h.db")+"\n"), true},
		{"memory", write("mem.yaml", files+"database:\n  driver: memory\n"), true},
		{"files disabled", write("nofiles.yaml", "files:\n  enabled: false\ndatabase:\n  driver: memory\n"), true},
		{"files dir not writable", write("ro.yaml", "files:\n  dir: "+ro+"\ndatabase:\n  driver: memory\n"), false},
		{"unreachable s3", write("s3.yaml", "files:\n  driver: s3\n  s3:\n    endpoint: 127.0.0.1:1\n    bucket: b\ndatabase:\n  driver: memory\n"), false},
		{"unreachable redis", write("redis.yaml", files+"database:\n  driver: redis\n  url: redis://127.0.0.1:1\n"), false},
		{"invalid config", write("bad.yaml", "database:\n  driver: mysql\n"), false},
		{"missing file", filepath.Join(dir, "nope.yaml"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if tc.name == "files dir not writable" && os.Geteuid() == 0 {
				t.Skip("root ignores directory permissions, so the directory is writable")
			}
			if err := healthCheck(tc.cfg, runOpts{}); (err == nil) != tc.ok {
				t.Fatalf("healthCheck: %v", err)
			}
		})
	}
}
