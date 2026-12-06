package config

import (
	"os"
	"path/filepath"
	"testing"
)

// New keys of the DoS work: defaults, YAML names and validation.
func TestDoSKeys(t *testing.T) {
	t.Parallel()

	d := Default()
	if d.HTTP.MaxConcurrentStreams != 100 || d.Limits.MaxSecretBytesAnonymous != 64<<10 ||
		d.ClientIP.Header != "X-Forwarded-For" || d.ClientIP.EffectiveProtoHeader() != "X-Forwarded-Proto" {
		t.Fatalf("defaults %+v %+v %+v", d.HTTP, d.Limits, d.ClientIP)
	}
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(`database: {driver: memory}
trusted_proxies: ["10.0.0.0/8"]
client_ip: {header: forwarded}
http: {max_concurrent_streams: 50}
limits: {max_secret_bytes: 2048, max_secret_bytes_anonymous: 4096}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.HTTP.MaxConcurrentStreams != 50 || c.ClientIP.EffectiveProtoHeader() != "Forwarded" ||
		c.Limits.MaxSecretBytesAnonymous != 2048 { // lowered to max_secret_bytes
		t.Fatalf("%+v %+v %+v", c.HTTP, c.ClientIP, c.Limits)
	}
	for _, n := range []int{0, 1001} {
		c := Default()
		c.HTTP.MaxConcurrentStreams = n
		if c.Validate() == nil {
			t.Errorf("max_concurrent_streams %d accepted", n)
		}
	}
}
