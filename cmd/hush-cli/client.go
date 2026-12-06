package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// client talks to the Hush API.
type client struct {
	base        string // e.g. https://hush.example.com (no trailing slash)
	token       string // API token, optional
	http        *http.Client
	tr          *http.Transport
	callTimeout time.Duration // whole JSON call
	idle        time.Duration // no progress on a body, or no response headers
	clk         clock
}

func newClient(base, token string) (*client, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(base), "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, usageErr("API URL %q must be an http(s) URL like https://hush.example.com, without credentials", redactURL(base))
	}
	if token != "" && u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return nil, usageErr("refusing to send the API token over plain http to %s: use https", termSafe(u.Host, false))
	}
	tr := newTransport(defaultIdleTimeout)
	return &client{
		base:        u.Scheme + "://" + u.Host + strings.TrimRight(u.EscapedPath(), "/"), // escaped: "%3F" must stay a path byte
		token:       token,
		tr:          tr,
		callTimeout: defaultCallTimeout,
		idle:        defaultIdleTimeout,
		clk:         realClock,
		http: &http.Client{
			Transport: tr,
			// Never follow redirects: they could carry the API token or
			// ciphertext somewhere unexpected.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func isLoopbackHost(h string) bool {
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// apiError is a non-2xx answer from the server.
type apiError struct {
	Status     int           `json:"-"` // from the HTTP status line, never the body
	Code       string        `json:"code"`
	Message    string        `json:"error"`
	RetryAfter time.Duration `json:"-"` // -1 if the server sent none
}

func (e *apiError) Error() string {
	msg := termSafe(e.Message, false)
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	ra := ""
	if e.RetryAfter >= 0 && (e.Status == http.StatusTooManyRequests || e.Status == http.StatusServiceUnavailable) {
		ra = fmt.Sprintf("; retry after %ds", secondsCeil(e.RetryAfter))
	}
	if e.Code != "" {
		return fmt.Sprintf("server: %s (%d %s)%s", msg, e.Status, termSafe(e.Code, false), ra)
	}
	return fmt.Sprintf("server: %s (%d)%s", msg, e.Status, ra)
}

// asCLI maps an API/network error to an exit code.
func asCLI(err error) error {
	var ae *apiError
	if errors.As(err, &ae) {
		if ae.Status == http.StatusUnauthorized || ae.Status == http.StatusForbidden {
			return &cliError{exitCrypto, ae.Error()}
		}
		return &cliError{exitServer, ae.Error()}
	}
	var ce *cliError
	if errors.As(err, &ce) {
		return err
	}
	if errors.Is(err, context.Canceled) {
		return err
	}
	return serverErr("%v", err)
}

type request struct {
	method  string
	path    string
	json    any       // JSON body
	body    io.Reader // raw body (with length)
	length  int64
	headers map[string]string
	retry   bool // idempotent read: may be retried (see retry.go)
}

// send performs one request. The response body (and a streamed request body)
// is aborted when it makes no progress for c.idle. It never retries: create,
// open (which burns a one-time secret) and uploads are not idempotent, and
// Go's transport itself only replays requests that were never written.
func (c *client) send(parent context.Context, r request) (*http.Response, error) {
	ctx, cancel := context.WithCancelCause(parent)
	var body io.Reader
	ct := ""
	if r.json != nil {
		b, err := json.Marshal(r.json)
		if err != nil {
			cancel(nil)
			return nil, err
		}
		body, ct = bytes.NewReader(b), "application/json"
	} else if r.body != nil {
		src := newIdleSource(r.body, c.idle, cancel)
		defer src.done() // the body is fully sent once the response arrives
		body, ct = src, "application/octet-stream"
	}
	req, err := http.NewRequestWithContext(ctx, r.method, c.base+r.path, body)
	if err != nil {
		cancel(nil)
		return nil, err
	}
	if r.body != nil {
		req.ContentLength = r.length
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "hush-cli/"+version)
	if r.method != http.MethodGet && r.method != http.MethodHead {
		req.Header.Set("X-Hush-Client", "cli")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	for k, v := range r.headers {
		req.Header.Set(k, v)
	}
	res, err := c.http.Do(req)
	if err != nil {
		cancel(nil)
		if parent.Err() != nil {
			return nil, parent.Err()
		}
		if errors.Is(context.Cause(ctx), errIdle) {
			return nil, serverErr("%s: %v: no progress for %v (raise with --idle-timeout)", c.base, errIdle, c.idle)
		}
		if strings.Contains(err.Error(), "timeout awaiting response headers") {
			return nil, serverErr("%s sent no response for %v (raise with --idle-timeout)", c.base, c.idle)
		}
		ce := serverErr("cannot reach %s: %v", c.base, unwrapURLError(err))
		if isRetryableNetErr(err) {
			return nil, &retryableErr{ce}
		}
		return nil, ce
	}
	res.Body = newIdleBody(ctx, res.Body, c.idle, cancel)
	if res.StatusCode >= 300 {
		defer func() { _ = res.Body.Close() }() // read side: the API error is what counts
		ae := &apiError{Status: res.StatusCode, RetryAfter: c.clk.parseRetryAfter(res.Header.Get("Retry-After"))}
		_ = json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(ae)
		if res.StatusCode < 400 {
			ae.Message = "unexpected redirect to " + redactURL(res.Header.Get("Location"))
		}
		return nil, ae
	}
	return res, nil
}

func unwrapURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// call sends a request and decodes a JSON answer into out (if non-nil).
// A JSON call (no streamed body) must finish within c.callTimeout as a whole,
// so a server trickling bytes cannot keep the CLI waiting forever.
func (c *client) call(parent context.Context, r request, out any) error {
	ctx := parent
	if r.body == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(parent, c.callTimeout)
		defer cancel()
	}
	var err error
	if r.retry && r.body == nil {
		err = c.clk.withRetries(ctx, parent, func() error { return c.callOnce(ctx, r, out) })
	} else {
		err = c.callOnce(ctx, r, out)
	}
	switch {
	case err == nil:
	case parent.Err() != nil:
		return parent.Err() // interrupted (Ctrl-C)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return serverErr("%s did not answer within %v (raise with --timeout)", c.base, c.callTimeout)
	}
	return err
}

func (c *client) callOnce(ctx context.Context, r request, out any) error {
	res, err := c.send(ctx, r)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }() // read side: decode errors are reported below
	if out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 16<<20)).Decode(out); err != nil {
		return serverErr("invalid answer from %s%s: %v", c.base, r.path, err)
	}
	return nil
}

// ---- API shapes (docs/DESIGN.md §2, §4) ----

type serverConfig struct {
	LinksURL *string `json:"linksUrl"`
	Auth     struct {
		Enabled          bool `json:"enabled"`
		RequireForCreate bool `json:"requireForCreate"`
	} `json:"auth"`
	Limits struct {
		MaxSecretBytes int64 `json:"maxSecretBytes"`
		// MaxSecretBytesSignedIn: the limit for request replies (and
		// signed-in creators); absent on older servers.
		MaxSecretBytesSignedIn int64   `json:"maxSecretBytesSignedIn"`
		MaxFileBytes           int64   `json:"maxFileBytes"`
		Expiries               []int64 `json:"expiries"`
		DefaultExpiry          int64   `json:"defaultExpiry"`
		MaxExpiry              int64   `json:"maxExpiry"`
		AllowCustomExpiry      bool    `json:"allowCustomExpiry"`
	} `json:"limits"`
	Policy *struct {
		MinExpiry          int64  `json:"minExpiry"`
		ForceExpiry        *int64 `json:"forceExpiry"`
		DefaultOneTime     *bool  `json:"defaultOneTime"`
		ForceOneTime       bool   `json:"forceOneTime"`
		DefaultReadReceipt *bool  `json:"defaultReadReceipt"`
	} `json:"policy"`
	Features struct {
		Files                bool `json:"files"`
		Receipts             bool `json:"receipts"`
		ReadOnly             bool `json:"readOnly"`
		RestrictedRecipients bool `json:"restrictedRecipients"`
		// Secret requests; nil when the server doesn't say.
		Requests       *bool `json:"requests"`
		MaxNoteLength  *int  `json:"maxNoteLength"`
		MaxLabelLength *int  `json:"maxLabelLength"`
	} `json:"features"`
}

type createSecretReq struct {
	Ciphertext        string  `json:"ciphertext"`
	ExpiresIn         int64   `json:"expiresIn"`
	OneTime           bool    `json:"oneTime"`
	PasswordProtected bool    `json:"passwordProtected"`
	HasFile           bool    `json:"hasFile"`
	FileSize          int64   `json:"fileSize"`
	Receipt           *bool   `json:"receipt,omitempty"`
	Recipient         *string `json:"recipient,omitempty"`
}

type createSecretResp struct {
	ID           string  `json:"id"`
	ExpiresAt    string  `json:"expiresAt"`
	ReceiptToken *string `json:"receiptToken"`
	UploadToken  *string `json:"uploadToken"`
	Restricted   bool    `json:"restricted"`
}

type secretStatus struct {
	ID                string `json:"id"`
	OneTime           bool   `json:"oneTime"`
	HasFile           bool   `json:"hasFile"`
	FileSize          int64  `json:"fileSize"`
	PasswordProtected bool   `json:"passwordProtected"`
	Ready             bool   `json:"ready"`
	Restricted        bool   `json:"restricted"`
	RequireAuth       bool   `json:"requireAuth"`
}

type openResp struct {
	Ciphertext        string  `json:"ciphertext"`
	OneTime           bool    `json:"oneTime"`
	HasFile           bool    `json:"hasFile"`
	FileSize          int64   `json:"fileSize"`
	PasswordProtected bool    `json:"passwordProtected"`
	DownloadURL       *string `json:"downloadUrl"`
	DownloadToken     *string `json:"downloadToken"`
}

// prefetchSecret reports whether the server answers status lookups
// (policy.prefetch_secret, default true). Accepted at the top level of
// /api/config or under "policy". A server without /api/config (404/405)
// predates the setting: prefetch is on.
func (c *client) prefetchSecret(ctx context.Context) (bool, error) {
	var raw struct {
		PrefetchSecret *bool `json:"prefetchSecret"`
		Policy         struct {
			PrefetchSecret *bool `json:"prefetchSecret"`
		} `json:"policy"`
	}
	if err := c.call(ctx, request{method: http.MethodGet, path: "/api/config", retry: true}, &raw); err != nil {
		var ae *apiError
		if errors.As(err, &ae) && (ae.Status == http.StatusNotFound || ae.Status == http.StatusMethodNotAllowed) {
			return true, nil
		}
		return false, asCLI(err)
	}
	for _, p := range []*bool{raw.PrefetchSecret, raw.Policy.PrefetchSecret} {
		if p != nil {
			return *p, nil
		}
	}
	return true, nil
}
