package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
)

func createFile(t *testing.T, e *env, oneTime bool, size int) createSecretResp {
	t.Helper()
	r := e.do("POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600, "oneTime": oneTime, "hasFile": true, "fileSize": size})
	if r.status != 201 {
		t.Fatalf("create: %d %s", r.status, r.body)
	}
	var c createSecretResp
	r.json(&c)
	return c
}

func TestUploadMatrix(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	payload := []byte("0123456789abcdef0123456789abcdef")
	c := createFile(t, e, false, len(payload))
	url := "/api/secrets/" + c.ID + "/file"

	var st secretStatusResp
	e.do("GET", "/api/secrets/"+c.ID, nil).json(&st)
	if st.Ready || !st.HasFile || st.FileSize != int64(len(payload)) {
		t.Fatalf("pending status %+v", st)
	}
	cases := []struct {
		name   string
		body   []byte
		tok    string
		status int
	}{
		{"no token", payload, "", 404},
		{"wrong token", payload, "nope", 404},
		{"short body", payload[:10], *c.UploadToken, 400},
		{"long body", append(append([]byte{}, payload...), 'x'), *c.UploadToken, 400},
		{"empty body", nil, *c.UploadToken, 400},
	}
	for _, tc := range cases {
		r := e.do("PUT", url, tc.body, "X-Upload-Token", tc.tok)
		if tc.body == nil {
			r = e.raw("PUT", url, nil, "application/octet-stream", "X-Upload-Token", tc.tok)
		}
		if r.status != tc.status {
			t.Errorf("%s: %d %s", tc.name, r.status, r.body)
		}
	}
	// Failed attempts reverted to pending, so the real upload still works.
	if r := e.do("PUT", url, payload, "X-Upload-Token", *c.UploadToken); r.status != 204 {
		t.Fatalf("upload after failures: %d %s", r.status, r.body)
	}
	if r := e.do("PUT", url, payload, "X-Upload-Token", *c.UploadToken); r.status != 409 || !strings.Contains(string(r.body), "already_uploaded") {
		t.Fatalf("double upload: %d %s", r.status, r.body)
	}
	e.do("GET", "/api/secrets/"+c.ID, nil).json(&st)
	if !st.Ready {
		t.Fatal("not ready after upload")
	}
	// A text secret has no file to upload.
	txt := createText(e, false)
	if r := e.do("PUT", "/api/secrets/"+txt.ID+"/file", payload, "X-Upload-Token", "x"); r.status != 404 {
		t.Fatalf("upload to text secret: %d", r.status)
	}
	if r := e.do("GET", "/api/secrets/"+txt.ID+"/file", nil); r.status != 404 {
		t.Fatalf("download from text secret: %d", r.status)
	}
	if n := e.count(events.SecretFileUploaded, nil); n != 1 {
		t.Fatalf("upload events %d", n)
	}
}

func TestConcurrentUploadsOnlyOneProceeds(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	payload := bytes.Repeat([]byte{7}, 256<<10)
	c := createFile(t, e, true, len(payload))
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := e.do("PUT", "/api/secrets/"+c.ID+"/file", payload, "X-Upload-Token", *c.UploadToken)
			mu.Lock()
			codes[r.status]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if codes[204] != 1 {
		t.Fatalf("codes %v", codes)
	}
	o, _ := e.open(c.ID)
	if d := e.do("GET", *o.DownloadURL, nil, "X-Download-Token", *o.DownloadToken); !bytes.Equal(d.body, payload) {
		t.Fatal("stored file corrupted by concurrent uploads")
	}
}

func TestUploadAfterRevokeAndRevokeDuringPending(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	payload := []byte("0123456789abcdef0123456789abcdef")
	c := createFile(t, e, false, len(payload))
	if r := e.do("DELETE", "/api/receipts", nil, "X-Receipt-Token", *c.ReceiptToken); r.status != 204 {
		t.Fatalf("revoke %d", r.status)
	}
	if r := e.do("PUT", "/api/secrets/"+c.ID+"/file", payload, "X-Upload-Token", *c.UploadToken); r.status != 404 {
		t.Fatalf("upload after revoke: %d", r.status)
	}
	if _, _, err := e.blobs.Get(context.Background(), c.ID); err == nil {
		t.Fatal("blob stored for a revoked secret")
	}
}

func TestRevokeDeletesBlob(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	c := uploadFlow(t, e, false, []byte("0123456789abcdef-encrypted-bytes"))
	e.do("DELETE", "/api/receipts", nil, "X-Receipt-Token", *c.ReceiptToken)
	if _, _, err := e.blobs.Get(context.Background(), c.ID); err == nil {
		t.Fatal("blob survived revoke")
	}
	if n := e.count(events.SecretDeleted, func(ev events.Event) bool { return ev.Details["reason"] == events.ReasonRevoked }); n != 1 {
		t.Fatalf("revoke events %d", n)
	}
}

func TestOneTimeFileClaimIsExclusive(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	c := uploadFlow(t, e, true, []byte("0123456789abcdef-encrypted-bytes"))
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	var winner openResp
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			o, code := e.open(c.ID)
			mu.Lock()
			codes[code]++
			if code == 200 {
				winner = o
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	if codes[200] != 1 || codes[404] != 9 {
		t.Fatalf("open codes %v", codes)
	}
	// While claimed, the secret looks gone to everyone else.
	if r := e.do("GET", "/api/secrets/"+c.ID, nil); r.status != 404 {
		t.Fatalf("status of claimed secret: %d", r.status)
	}
	if winner.DownloadToken == nil {
		t.Fatal("no token")
	}
}

func TestOneTimeFileConcurrentDownloadsDeliverOnce(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	payload := make([]byte, 2<<20)
	rand.Read(payload)
	c := uploadFlow(t, e, true, payload)
	o, _ := e.open(c.ID)
	var wg sync.WaitGroup
	var mu sync.Mutex
	full := 0
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := e.do("GET", *o.DownloadURL, nil, "X-Download-Token", *o.DownloadToken)
			if d.status == 200 && bytes.Equal(d.body, payload) {
				mu.Lock()
				full++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if full != 1 {
		t.Fatalf("single-use download token delivered the file %d times", full)
	}
	if n := e.count(events.SecretDeleted, func(ev events.Event) bool { return ev.SecretFingerprint == events.Fingerprint(c.ID) }); n != 1 {
		t.Fatalf("burn events %d", n)
	}
}

func TestAbortedOneTimeDownloadBurns(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	payload := make([]byte, 8<<20)
	c := uploadFlow(t, e, true, payload)
	o, _ := e.open(c.ID)
	conn := dialRaw(t, e)
	writeRaw(t, conn, "GET %s HTTP/1.1\r\nHost: x\r\nX-Download-Token: %s\r\n\r\n", *o.DownloadURL, *o.DownloadToken)
	// Read the head by hand: closing an http.Response body would drain it,
	// and this recipient must vanish mid-body.
	br := bufio.NewReader(conn)
	if status, err := br.ReadString('\n'); err != nil || !strings.HasPrefix(status, "HTTP/1.1 200 ") {
		t.Fatalf("download start: %q %v", status, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	if _, err := io.CopyN(io.Discard, br, 1024); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil { // recipient's tab crashes mid-download
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for e.count(events.SecretDeleted, func(ev events.Event) bool { return ev.SecretFingerprint == events.Fingerprint(c.ID) }) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("aborted download did not finish the one-time secret")
		}
		time.Sleep(10 * time.Millisecond)
	}
	ev := e.audit.events()
	for _, x := range ev {
		if x.Type == events.SecretDeleted && x.SecretFingerprint == events.Fingerprint(c.ID) && x.Details["complete"] != false {
			t.Fatalf("aborted download reported complete: %+v", x.Details)
		}
	}
	if d := e.do("GET", *o.DownloadURL, nil, "X-Download-Token", *o.DownloadToken); d.status != 404 {
		t.Fatalf("retry after abort: %d", d.status)
	}
	if rc := e.receipt(*c.ReceiptToken); rc.Status != statusBurned {
		t.Fatalf("receipt %+v", rc)
	}
}

func TestDownloadAfterExpiry(t *testing.T) {
	// Not parallel: pins the global store.Now clock.
	e := newEnv(t, nil)
	c := uploadFlow(t, e, false, []byte("0123456789abcdef-encrypted-bytes"))
	o, _ := e.open(c.ID)
	setNow(t, time.Now().Add(2*time.Hour))
	if d := e.do("GET", *o.DownloadURL, nil, "X-Download-Token", *o.DownloadToken); d.status != 404 {
		t.Fatalf("download after expiry: %d", d.status)
	}
}

func TestMultiViewTokenStableAndHeadOnly(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	payload := []byte("0123456789abcdef-encrypted-bytes")
	c := uploadFlow(t, e, false, payload)
	o1, _ := e.open(c.ID)
	o2, _ := e.open(c.ID)
	if *o1.DownloadToken != *o2.DownloadToken {
		t.Fatal("multi-view token should be stable for the secret's life")
	}
	other := uploadFlow(t, e, false, payload)
	o3, _ := e.open(other.ID)
	if r := e.do("GET", *o1.DownloadURL, nil, "X-Download-Token", *o3.DownloadToken); r.status != 404 {
		t.Fatalf("token of another secret accepted: %d", r.status)
	}
	h := e.do("HEAD", *o1.DownloadURL, nil, "X-Download-Token", *o1.DownloadToken)
	if h.status != 200 || h.header.Get("Content-Length") != fmt.Sprint(len(payload)) || len(h.body) != 0 {
		t.Fatalf("HEAD %d %v", h.status, h.header)
	}
	if h.header.Get("Content-Type") != "application/octet-stream" {
		t.Fatal("content type")
	}
	if rc := e.receipt(*c.ReceiptToken); rc.Views != 2 {
		t.Fatalf("HEAD/downloads must not count as views: %+v", rc)
	}
}

func TestMultiViewDownloadNotReady(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	c := createFile(t, e, false, 32)
	// Without the download token nothing is revealed, not even the state.
	if r := e.do("GET", "/api/secrets/"+c.ID+"/file", nil, "X-Download-Token", "x"); r.status != 404 {
		t.Fatalf("download with a wrong token: %d", r.status)
	}
	// A token holder racing the upload (the status is pending) gets 409.
	mutateSecret(t, e, c.ID, func(sr *secretRec) { sr.DownloadToken = "tok-0123456789" })
	if r := e.do("GET", "/api/secrets/"+c.ID+"/file", nil, "X-Download-Token", "tok-0123456789"); r.status != 409 {
		t.Fatalf("download before upload: %d", r.status)
	}
}

func TestTransferIdleDeadline(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.HTTP.TransferIdleTimeout = config.Duration(300 * time.Millisecond) })
	payload := []byte(strings.Repeat("z", 64))
	c := createFile(t, e, false, len(payload))
	conn := dialRaw(t, e)
	writeRaw(t, conn, "PUT /api/secrets/%s/file HTTP/1.1\r\nHost: x\r\nX-Hush-Client: 1\r\nX-Upload-Token: %s\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n%s",
		c.ID, *c.UploadToken, len(payload), payload[:10])
	// Keep trickling for a bit: progress extends the deadline...
	for range 3 {
		time.Sleep(150 * time.Millisecond)
		if _, err := conn.Write(payload[10:12]); err != nil {
			t.Fatalf("connection cut while making progress: %v", err)
		}
	}
	// ...then stall: the server must give up.
	start := time.Now()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, conn) // ends with EOF (the server hung up) or the deadline, checked below
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("stalled upload held for %v", d)
	}
	// The failed upload reverted to pending, so a proper upload still works.
	deadline := time.Now().Add(3 * time.Second)
	for {
		r := e.do("PUT", "/api/secrets/"+c.ID+"/file", payload, "X-Upload-Token", *c.UploadToken)
		if r.status == 204 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("re-upload after stall: %d %s", r.status, r.body)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestFileLimitBoundaries(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.Limits.MaxFileBytes = 1000 })
	for size, want := range map[int]int{16: 201, 1000: 201, 1001: 413, 15: 400, 0: 400, -1: 400} {
		r := e.do("POST", "/api/secrets", map[string]any{"ciphertext": envelope(false, 64), "expiresIn": 3600, "hasFile": true, "fileSize": size})
		if r.status != want {
			t.Errorf("fileSize %d: %d", size, r.status)
		}
	}
}

func TestOneTimeDownloadRetryableWhenBlobMissing(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	payload := []byte("0123456789abcdef-encrypted-bytes")
	c := uploadFlow(t, e, true, payload)
	o, _ := e.open(c.ID)
	// Simulate a storage outage: the blob is temporarily unavailable.
	dir := e.srv.cfg.Files.Dir
	name := onlyStored(t, dir)
	if err := os.Rename(filepath.Join(dir, name), filepath.Join(dir, "moved-away")); err != nil {
		t.Fatal(err)
	}
	if d := e.do("GET", *o.DownloadURL, nil, "X-Download-Token", *o.DownloadToken); d.status != 404 {
		t.Fatalf("download with missing blob: %d", d.status)
	}
	if err := os.Rename(filepath.Join(dir, "moved-away"), filepath.Join(dir, name)); err != nil {
		t.Fatal(err)
	}
	if d := e.do("GET", *o.DownloadURL, nil, "X-Download-Token", *o.DownloadToken); d.status != 200 || !bytes.Equal(d.body, payload) {
		t.Fatalf("retry after outage: %d", d.status)
	}
}
