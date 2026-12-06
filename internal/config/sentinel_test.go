package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func redisCfg(url string) Config {
	c := Default()
	c.Database.Driver, c.Database.URL = "redis", url
	return c
}

func TestSentinelURLValidation(t *testing.T) {
	t.Parallel()

	for _, ok := range []string{
		"redis://sentinel-1:26379/0?master_name=mymaster&addr=sentinel-2:26379&addr=sentinel-3:26379",
		"rediss://u:hunter2@sentinel-1:26379/0?master_name=mymaster&username=hush&password=hunter3",
		"redis://[fd00::1]:26379?master_name=m&addr=[fd00::2]:26379",
		"redis://valkey:6379/0",
	} {
		c := redisCfg(ok)
		if err := c.Validate(); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for bad, want := range map[string]string{
		"redis://u:hunter2@s1:26379/0?master_name=":                        "master_name",
		"redis://u:hunter2@s1:26379/0?master_name=a&master_name=b":         "master_name",
		"redis://u:hunter2@s1/0?master_name=m":                             "first Sentinel",
		"redis://u:hunter2@s1:26379/0?master_name=m&addr=s2":               "addr parameter 1",
		"redis://u:hunter2@s1:26379/0?master_name=m&addr=:1":               "addr parameter 1",
		"redis://u:hunter2@s1:26379/0?master_name=m&replica_only=true":     "replica_only",
		"redis://u:hunter2@s1:26379/0?master_name=m&route_by_latency=true": "route_by_latency",
		"redis://u:hunter2@s1:26379/0?master_name=m&route_randomly=1":      "route_randomly",
		"redis://u:hunter2@s1:26379/0/1?master_name=m":                     "database number",
	} {
		c := redisCfg(bad)
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%q: %v (want %q)", bad, err, want)
		}
	}
	c := redisCfg("redis://valkey:6379/0")
	c.Database.SentinelPassword = "x"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "sentinel") {
		t.Errorf("sentinel_password without master_name: %v", err)
	}
}

// database.sentinel_password_file is read like the other *_file secrets,
// and conflicts with an inline value.
func TestSentinelPasswordFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	pw := filepath.Join(dir, "sentinel_pw")
	if err := os.WriteFile(pw, []byte("s3nt1nel\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "hush.yaml")
	yml := "database:\n  driver: redis\n  url: redis://s1:26379/0?master_name=m\n  sentinel_username: sent\n  sentinel_password_file: " + pw + "\n"
	if err := os.WriteFile(cfgPath, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := testEnv{}.load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if c.Database.SentinelPassword != "s3nt1nel" || c.Database.SentinelUsername != "sent" {
		t.Fatalf("%+v", c.Database)
	}
	if err := os.WriteFile(cfgPath, []byte(yml+"  sentinel_password: inline\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (testEnv{}).load(cfgPath); err == nil || !strings.Contains(err.Error(), "database.sentinel_password and database.sentinel_password_file") {
		t.Fatalf("both set: %v", err)
	}
}
