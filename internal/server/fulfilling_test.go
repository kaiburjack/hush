package server

// review6 M6: the "fulfilling" protocol. A request answered with a file is
// fulfilling until the file arrives, fulfilled afterwards, and reopened by
// the sweeper when the upload does not finish within
// limits.upload_window.

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/config"
	"github.com/HBTGmbH/hush/internal/events"
	"github.com/HBTGmbH/hush/internal/store"
)

type fileReply struct {
	SecretID    string
	UploadToken *string
}

func respondWithFile(t *testing.T, e *env, id string, size int) fileReply {
	t.Helper()
	r := respond(e, id, "hasFile", true, "fileSize", size)
	if r.status != 201 {
		t.Fatalf("respond with file: %d %s", r.status, r.body)
	}
	var fr fileReply
	r.json(&fr)
	if fr.UploadToken == nil {
		t.Fatal("no upload token")
	}
	return fr
}

type responseState struct {
	Status             string
	SecretID           *string
	EphemeralPublicKey *string
	FulfilledAt        *time.Time
}

func requestState(t *testing.T, e *env, cr createdReq) responseState {
	t.Helper()
	var st responseState
	r := e.do("GET", "/api/requests/"+cr.ID+"/response", nil, "X-Request-Token", cr.ManageToken)
	if r.status != 200 {
		t.Fatalf("response status: %d %s", r.status, r.body)
	}
	r.json(&st)
	var pub struct{ Status string }
	e.do("GET", "/api/requests/"+cr.ID, nil, replyAuth()...).json(&pub)
	if pub.Status != st.Status {
		t.Fatalf("public status %q != requester status %q", pub.Status, st.Status)
	}
	return st
}

func TestFileReplyIsFulfillingUntilUploaded(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	cr := createRequest(t, e)
	payload := []byte("encrypted-reply-file-0123456789")
	fr := respondWithFile(t, e, cr.ID, len(payload))
	st := requestState(t, e, cr)
	if st.Status != reqFulfilling || st.SecretID != nil || st.EphemeralPublicKey != nil || st.FulfilledAt != nil {
		t.Fatalf("while uploading: %+v", st)
	}
	// Further responses are refused as before.
	if r := respond(e, cr.ID); r.status != 409 || errCode(r) != "conflict" {
		t.Fatalf("second response while fulfilling: %d %s", r.status, r.body)
	}
	if r := e.do("PUT", "/api/secrets/"+fr.SecretID+"/file", payload, "X-Upload-Token", *fr.UploadToken); r.status != 204 {
		t.Fatalf("upload: %d %s", r.status, r.body)
	}
	st = requestState(t, e, cr)
	if st.Status != reqFulfilled || st.SecretID == nil || *st.SecretID != fr.SecretID || st.FulfilledAt == nil {
		t.Fatalf("after the upload: %+v", st)
	}
	if n := e.count(events.RequestFulfilled, nil); n != 1 {
		t.Fatalf("request.fulfilled events: %d", n)
	}
	// The reply secret got its full lifetime back (responseExpiresIn 3600).
	rec, err := e.st.Get(context.Background(), store.KindSecret, fr.SecretID)
	if err != nil || time.Until(rec.ExpiresAt) < 50*time.Minute || rec.Owner != "" {
		t.Fatalf("reply record: exp in %v owner %q err %v", time.Until(rec.ExpiresAt), rec.Owner, err)
	}
	// A retry with the same token after a lost 204 is told it's done.
	if r := e.do("PUT", "/api/secrets/"+fr.SecretID+"/file", payload, "X-Upload-Token", *fr.UploadToken); r.status != 409 || errCode(r) != "already_uploaded" {
		t.Fatalf("retry: %d %s", r.status, r.body)
	}
}

func TestTextReplyIsFulfilledAtOnce(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	cr := createRequest(t, e)
	if r := respond(e, cr.ID); r.status != 201 {
		t.Fatalf("respond: %d", r.status)
	}
	if st := requestState(t, e, cr); st.Status != reqFulfilled || st.SecretID == nil {
		t.Fatalf("%+v", st)
	}
}

func TestUnfinishedFileReplyReopensRequest(t *testing.T) {
	t.Parallel()

	e := newEnv(t, func(c *config.Config) {
		c.Limits.UploadWindow = config.Duration(time.Hour)
		c.Limits.MaxTotalBytes = 1 << 30
	})
	cr := createRequest(t, e)
	fr := respondWithFile(t, e, cr.ID, 1000)
	rec, err := e.st.Get(context.Background(), store.KindSecret, fr.SecretID)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(rec.ExpiresAt); d > time.Hour || d < 50*time.Minute {
		t.Fatalf("pending reply expires in %v, want the upload_window", d)
	}
	if q := quotaCounter(t, e.st); q != `{"n":1064}` { // the file and its 64-byte envelope
		t.Fatalf("reserved: %s", q)
	}
	// The window passes without the file.
	expireNow(t, e, store.KindSecret, fr.SecretID)
	e.srv.SweepOnce(context.Background())

	st := requestState(t, e, cr)
	if st.Status != reqOpen || st.SecretID != nil {
		t.Fatalf("after the window: %+v", st)
	}
	if n := e.count(events.RequestReopened, func(ev events.Event) bool {
		return ev.RequestFingerprint == events.Fingerprint(cr.ID) && ev.Details["reason"] == "reply_upload_timeout"
	}); n != 1 {
		t.Fatalf("request.reopened events: %d", n)
	}
	if q := quotaCounter(t, e.st); q != `{"n":0}` {
		t.Fatalf("quota after reopen: %s", q)
	}
	// The late upload is refused; a new reply (same key version) works.
	if r := e.do("PUT", "/api/secrets/"+fr.SecretID+"/file", bytes.Repeat([]byte("x"), 1000), "X-Upload-Token", *fr.UploadToken); r.status != 404 {
		t.Fatalf("late upload: %d %s", r.status, r.body)
	}
	if r := respond(e, cr.ID); r.status != 201 {
		t.Fatalf("respond after reopen: %d %s", r.status, r.body)
	}
	if st := requestState(t, e, cr); st.Status != reqFulfilled {
		t.Fatalf("%+v", st)
	}
}

// A request whose reply was uploaded but whose fulfilment update was lost
// (store failure after retries) is settled when next read.
func TestFulfillingSettledOnRead(t *testing.T) {
	t.Parallel()

	fs := &faultStore{Store: store.NewMemory()}
	e := newFaultEnv(t, fs, faultOpts{fastRetries: true})
	cr := createRequest(t, e)
	payload := []byte("encrypted-reply-file-0123456789")
	fr := respondWithFile(t, e, cr.ID, len(payload))
	failFulfilment(fs)
	if r := e.do("PUT", "/api/secrets/"+fr.SecretID+"/file", payload, "X-Upload-Token", *fr.UploadToken); r.status != 204 {
		t.Fatalf("upload: %d %s", r.status, r.body)
	}
	fs.set(func() { fs.failUpd = nil })
	rq, err := e.srv.loadRequest(context.Background(), cr.ID)
	if err != nil || rq.Status != reqFulfilling || !rq.ReplyStored {
		t.Fatalf("precondition: %v %v", rq, err)
	}
	if st := requestState(t, e, cr); st.Status != reqFulfilled || st.SecretID == nil {
		t.Fatalf("not settled: %+v", st)
	}
	if n := e.count(events.RequestFulfilled, nil); n != 1 {
		t.Fatalf("request.fulfilled events: %d", n)
	}
}

// failFulfilment makes request updates fail from the third on: after the
// reply's attach (1) and the stored-file mark (2), so the fulfilment after
// the upload is lost.
func failFulfilment(fs *faultStore) {
	fs.set(func() { fs.failUpd = func(k store.Kind, n int) bool { return k == store.KindRequest && n >= 3 } })
}

// A request whose fulfilment was lost and whose reply, once ready, is gone
// when the request is next read (expired and swept, or opened) is settled
// as fulfilled, not reopened: it was answered, and reopening it would let
// a second reply in. Only a reply that never got its file reopens it.
func TestFulfillingWithReadyReplyGoneIsNotReopened(t *testing.T) {
	t.Parallel()

	for _, how := range []string{"expired", "opened"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()

			fs := &faultStore{Store: store.NewMemory()}
			e := newFaultEnv(t, fs, faultOpts{fastRetries: true})
			cr := createRequest(t, e)
			payload := []byte("encrypted-reply-file-0123456789")
			fr := respondWithFile(t, e, cr.ID, len(payload))
			failFulfilment(fs)
			if r := e.do("PUT", "/api/secrets/"+fr.SecretID+"/file", payload, "X-Upload-Token", *fr.UploadToken); r.status != 204 {
				t.Fatalf("upload: %d %s", r.status, r.body)
			}
			if how == "expired" {
				expireNow(t, e, store.KindSecret, fr.SecretID)
				e.srv.SweepOnce(context.Background())
			} else {
				_ = e.download(fr.SecretID) // one-time: burned
			}
			if _, err := e.st.Get(context.Background(), store.KindSecret, fr.SecretID); err == nil {
				t.Fatal("reply still there")
			}
			fs.set(func() { fs.failUpd = nil })
			st := requestState(t, e, cr)
			if st.Status != reqFulfilled || st.SecretID == nil || *st.SecretID != fr.SecretID {
				t.Fatalf("after the reply is gone: %+v", st)
			}
			if r := respond(e, cr.ID); r.status != 409 {
				t.Fatalf("a second reply: %d %s", r.status, r.body)
			}
			if n := e.count(events.RequestReopened, nil); n != 0 {
				t.Fatalf("request.reopened events: %d", n)
			}
		})
	}
}

// A fulfilling request whose reply never got its file and is gone without
// the sweeper's reopen (a lost report) is reopened when next read.
func TestFulfillingWithUnstoredReplyGoneReopens(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	cr := createRequest(t, e)
	fr := respondWithFile(t, e, cr.ID, 100)
	if _, err := e.st.Delete(context.Background(), store.KindSecret, fr.SecretID); err != nil { // swept; report lost
		t.Fatal(err)
	}
	if st := requestState(t, e, cr); st.Status != reqOpen || st.SecretID != nil {
		t.Fatalf("%+v", st)
	}
	if r := respond(e, cr.ID); r.status != 201 {
		t.Fatalf("respond after reopen: %d %s", r.status, r.body)
	}
}

// When the stored-file mark cannot be written, the upload fails retryably
// (the reply must not become ready without it) and a retry succeeds.
func TestReplyStoredMarkFailureFailsUpload(t *testing.T) {
	t.Parallel()

	fs := &faultStore{Store: store.NewMemory()}
	e := newFaultEnv(t, fs, faultOpts{fastRetries: true})
	cr := createRequest(t, e)
	payload := []byte("encrypted-reply-file-0123456789")
	fr := respondWithFile(t, e, cr.ID, len(payload))
	fs.set(func() { fs.failUpd = func(k store.Kind, _ int) bool { return k == store.KindRequest } })
	r := e.do("PUT", "/api/secrets/"+fr.SecretID+"/file", payload, "X-Upload-Token", *fr.UploadToken)
	if r.status != 503 || errCode(r) != "unavailable" || r.header.Get("Retry-After") == "" {
		t.Fatalf("upload: %d %v %s", r.status, r.header, r.body)
	}
	if st := fileState(t, e, fr.SecretID); st != filePending {
		t.Fatalf("file state %q", st)
	}
	fs.set(func() { fs.failUpd = nil })
	if r := e.do("PUT", "/api/secrets/"+fr.SecretID+"/file", payload, "X-Upload-Token", *fr.UploadToken); r.status != 204 {
		t.Fatalf("retry: %d %s", r.status, r.body)
	}
	if st := requestState(t, e, cr); st.Status != reqFulfilled {
		t.Fatalf("%+v", st)
	}
}

// Cancelling a fulfilling request deletes the pending reply.
func TestCancelWhileFulfilling(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	cr := createRequest(t, e)
	fr := respondWithFile(t, e, cr.ID, 100)
	if r := e.do("DELETE", "/api/requests/"+cr.ID, nil, "X-Request-Token", cr.ManageToken); r.status != 204 {
		t.Fatalf("cancel: %d", r.status)
	}
	if _, err := e.st.Get(context.Background(), store.KindSecret, fr.SecretID); err == nil {
		t.Fatal("pending reply kept after cancel")
	}
}
