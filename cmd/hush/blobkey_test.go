package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/HBTGmbH/hush/internal/config"
)

// hushCall makes one API request against a running server.
func hushCall(t *testing.T, method, url string, body io.Reader, hdr ...string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Hush-Client", "1")
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

// The file-naming key lives in the database: after a restart (SQLite or
// Redis), files uploaded before it are still found.
func TestNamingKeySurvivesRestart(t *testing.T) {
	t.Parallel()

	mr := miniredis.RunT(t)
	dbs := map[string]config.Database{
		"sqlite": {Driver: "sqlite", Path: filepath.Join(t.TempDir(), "h.db"), ConnMaxIdleTime: config.Duration(time.Minute)},
		"redis":  {Driver: "redis", URL: "redis://" + mr.Addr(), Prefix: "hush:", ConnMaxIdleTime: config.Duration(time.Minute)},
	}
	for name, db := range dbs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg := testConfig(t, 5*time.Second, 0, 0)
			cfg.Database = db
			cfg.RateLimit.Enabled = false
			if err := cfg.Validate(); err != nil {
				t.Fatal(err)
			}
			o := runOpts{openStore: openStore}
			payload := bytes.Repeat([]byte("e"), 64)

			r := startRun(t, cfg, o)
			base := "http://" + r.addr
			body, _ := json.Marshal(map[string]any{"ciphertext": randEnvelope(64), "expiresIn": 3600, "hasFile": true, "fileSize": len(payload)})
			code, b := hushCall(t, "POST", base+"/api/secrets", bytes.NewReader(body), "Content-Type", "application/json")
			if code != 201 {
				t.Fatalf("create %d %s", code, b)
			}
			var c struct {
				ID          string `json:"id"`
				UploadToken string `json:"uploadToken"`
			}
			if err := json.Unmarshal(b, &c); err != nil {
				t.Fatal(err)
			}
			if up, ub := hushCall(t, "PUT", base+"/api/secrets/"+c.ID+"/file", bytes.NewReader(payload), "X-Upload-Token", c.UploadToken); up != 204 {
				t.Fatalf("upload %d %s", up, ub)
			}
			r.signal()
			if exit := r.wait(t, 10*time.Second); exit != 0 {
				t.Fatalf("exit %d", exit)
			}
			files, err := os.ReadDir(cfg.Files.Dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range files {
				if strings.Contains(f.Name(), c.ID) {
					t.Fatalf("file named after the ID: %s", f.Name())
				}
			}

			r = startRun(t, cfg, o)
			base = "http://" + r.addr
			code, b = hushCall(t, "POST", base+"/api/secrets/"+c.ID+"/open", nil)
			if code != 200 {
				t.Fatalf("open after restart %d %s", code, b)
			}
			var op struct {
				DownloadURL   string `json:"downloadUrl"`
				DownloadToken string `json:"downloadToken"`
			}
			if err := json.Unmarshal(b, &op); err != nil {
				t.Fatal(err)
			}
			code, got := hushCall(t, "GET", base+op.DownloadURL, nil, "X-Download-Token", op.DownloadToken)
			if code != 200 || !bytes.Equal(got, payload) {
				t.Fatalf("download after restart %d (%d bytes)", code, len(got))
			}
		})
	}
}
