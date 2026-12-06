package server

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"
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
	mutateSecret(t, e, c.ID, func(sr *secretRec) { sr.FileState = fileUploading }) // no local attempt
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
