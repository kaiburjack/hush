package server

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
)

// fileState reads a secret's file state straight from the store.
func fileState(t *testing.T, e *env, id string) string {
	t.Helper()
	sr, _, err := e.srv.loadSecret(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return sr.FileState
}

// startUpload sends a PUT's headers and the first half of the body on a raw
// connection and waits until the server marked the upload as in progress.
func startUpload(t *testing.T, e *env, c createSecretResp, payload []byte) net.Conn {
	t.Helper()
	var d net.Dialer
	conn, err := d.DialContext(t.Context(), "tcp", e.ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() }) // best effort: most tests close it themselves
	if _, err := fmt.Fprintf(conn, "PUT /api/secrets/%s/file HTTP/1.1\r\nHost: x\r\nX-Hush-Client: 1\r\nX-Upload-Token: %s\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n",
		c.ID, *c.UploadToken, len(payload)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(payload[:len(payload)/2]); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for fileState(t, e, c.ID) != fileUploading {
		if time.Now().After(deadline) {
			t.Fatal("upload never started")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return conn
}

// A client that aborts mid-body (tab closed, fetch aborted) and retries at
// once gets through: the abandoned attempt never blocks the retry.
func TestUploadAbortedMidBodyThenImmediateRetry(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	payload := make([]byte, 1<<20)
	c := createFile(t, e, false, len(payload))
	conn := startUpload(t, e, c, payload)
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	r := e.do("PUT", "/api/secrets/"+c.ID+"/file", payload, "X-Upload-Token", *c.UploadToken)
	if r.status != 204 {
		t.Fatalf("immediate retry: %d %s", r.status, r.body)
	}
	if st := fileState(t, e, c.ID); st != fileReady {
		t.Fatalf("state %q", st)
	}
}

// A cancelled attempt whose connection the server cannot see close (e.g. a
// proxy keeps it open) is superseded by the uploader's retry instead of
// holding the secret in "uploading" until the idle timeout.
func TestUploadRetrySupersedesStalledAttempt(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	payload := make([]byte, 1<<20)
	c := createFile(t, e, false, len(payload))
	conn := startUpload(t, e, c, payload) // stays open, sends nothing more
	start := time.Now()
	r := e.do("PUT", "/api/secrets/"+c.ID+"/file", payload, "X-Upload-Token", *c.UploadToken)
	if r.status != 204 {
		t.Fatalf("retry: %d %s", r.status, r.body)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("retry waited %v for the stalled attempt", d)
	}
	// The stalled attempt was ended.
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	for {
		if _, err := conn.Read(buf); err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatal("superseded attempt kept its connection")
			}
			break
		}
	}
	if st := fileState(t, e, c.ID); st != fileReady {
		t.Fatalf("state %q", st)
	}
}

// 409s say which conflict it is: an upload in progress (elsewhere: another
// replica, or one this instance cannot supersede) or a file already uploaded.
func TestUploadConflictCodes(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	payload := []byte("0123456789abcdef")
	c := createFile(t, e, false, len(payload))
	mutateSecret(t, e, c.ID, func(sr *secretRec) { // no local attempt: another instance's, recent
		sr.FileState, sr.UploadAttempt, sr.UploadProgress = fileUploading, "other", time.Now()
	})
	r := e.do("PUT", "/api/secrets/"+c.ID+"/file", payload, "X-Upload-Token", *c.UploadToken)
	if r.status != 409 || !bytes.Contains(r.body, []byte(`"code":"upload_in_progress"`)) || r.header.Get("Retry-After") == "" {
		t.Fatalf("in progress: %d %v %s", r.status, r.header, r.body)
	}
	mutateSecret(t, e, c.ID, func(sr *secretRec) { sr.FileState = fileReady }) // upload hash still set
	r = e.do("PUT", "/api/secrets/"+c.ID+"/file", payload, "X-Upload-Token", *c.UploadToken)
	if r.status != 409 || !bytes.Contains(r.body, []byte(`"code":"already_uploaded"`)) {
		t.Fatalf("already uploaded: %d %s", r.status, r.body)
	}
}

// trickle is an upload body that sends one byte every gap.
type trickle struct {
	data []byte
	gap  time.Duration
}

func (b *trickle) Read(p []byte) (int, error) {
	if len(b.data) == 0 {
		return 0, io.EOF
	}
	time.Sleep(b.gap)
	p[0], b.data = b.data[0], b.data[1:]
	return 1, nil
}

// A slow but progressing upload that runs longer than
// http.transfer_idle_timeout is not taken over by a second PUT on another
// instance (sharing the store): the takeover counts from the attempt's last
// progress, not its start, so there are never two writers.
func TestSlowUploadNotTakenOverElsewhere(t *testing.T) {
	t.Parallel()

	for name, mk := range storeBackends() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			st := mk(t)
			shared := func(c *config.Config) { c.HTTP.TransferIdleTimeout = config.Duration(400 * time.Millisecond) }
			a, b := newEnvWith(t, st, shared), newEnvWith(t, st, shared)
			payload := bytes.Repeat([]byte("s"), 30) // 1.5 s at a byte per 50 ms
			c := createFile(t, a, false, len(payload))
			req, err := http.NewRequestWithContext(t.Context(), "PUT", a.ts.URL+"/api/secrets/"+c.ID+"/file", &trickle{data: payload, gap: 50 * time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			req.ContentLength = int64(len(payload))
			req.Header.Set("X-Hush-Client", "1")
			req.Header.Set("X-Upload-Token", *c.UploadToken)
			slow := make(chan int, 1)
			go func() {
				res, err := a.client.Do(req)
				if err != nil {
					t.Errorf("slow upload: %v", err)
					slow <- 0
					return
				}
				_ = res.Body.Close() // the status is what counts
				slow <- res.StatusCode
			}()
			// Well past transfer_idle_timeout (and staleUploadAfter) since
			// the slow attempt started, while it is still sending.
			time.Sleep(900 * time.Millisecond)
			other := bytes.Repeat([]byte("o"), len(payload))
			if r := b.do("PUT", "/api/secrets/"+c.ID+"/file", other, "X-Upload-Token", *c.UploadToken); r.status != 409 || errCode(r) != "upload_in_progress" {
				t.Fatalf("second writer: %d %s", r.status, r.body)
			}
			if code := <-slow; code != 204 {
				t.Fatalf("slow upload: %d", code)
			}
			if got := a.download(c.ID); !bytes.Equal(got, payload) {
				t.Fatalf("stored %q", got)
			}
		})
	}
}

// An upload that keeps progressing for longer than
// http.transfer_idle_timeout gets its answer: the read progress also
// extends the write deadline, which used to expire during the upload and
// drop the 204 of a stored file.
func TestLongUploadGetsItsAnswer(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) { c.HTTP.TransferIdleTimeout = config.Duration(300 * time.Millisecond) })
	payload := bytes.Repeat([]byte("s"), 20) // 1 s at a byte per 50 ms
	c := createFile(t, e, false, len(payload))
	req, err := http.NewRequestWithContext(t.Context(), "PUT", e.ts.URL+"/api/secrets/"+c.ID+"/file", &trickle{data: payload, gap: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = int64(len(payload))
	req.Header.Set("X-Hush-Client", "1")
	req.Header.Set("X-Upload-Token", *c.UploadToken)
	res, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("no answer: %v (file state %s)", err, fileState(t, e, c.ID))
	}
	_ = res.Body.Close() // the status is what counts
	if res.StatusCode != 204 {
		t.Fatalf("status %d", res.StatusCode)
	}
}
