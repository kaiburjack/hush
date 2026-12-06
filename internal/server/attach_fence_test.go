package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/HBTGmbH/hush/internal/store"
)

// execHoldProxy forwards TCP to a Redis server, except for the first
// MULTI/EXEC that writes its armed key: that transaction is held back and
// the client's connection closed, so the client sees an unknown outcome
// while its EXEC is still in flight (a slow network, a stalled server).
// release delivers it later, on the connection that sent the WATCH.
type execHoldProxy struct {
	ln     net.Listener
	target string

	mu       sync.Mutex
	match    []byte // armed: the record key whose transaction is held
	held     []byte
	upstream net.Conn      // the held transaction's server connection
	released bool          // its replies are being collected
	replies  []byte        // what the server answered after release
	pong     chan struct{} // closed once the server answered the PING after the transaction
	heldDone chan struct{} // closed once a whole transaction is held
	conns    []net.Conn
}

func newExecHoldProxy(t *testing.T, target string) *execHoldProxy {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &execHoldProxy{ln: ln, target: target, pong: make(chan struct{}), heldDone: make(chan struct{})}
	t.Cleanup(func() {
		_ = ln.Close()
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, c := range p.conns {
			_ = c.Close()
		}
	})
	go p.serve()
	return p
}

func (p *execHoldProxy) arm(key string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.match = []byte(key)
}

// isHeld reports whether a transaction is held and not yet released.
func (p *execHoldProxy) isHeld() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.held != nil && !p.released
}

func (p *execHoldProxy) serve() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		s, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", p.target)
		if err != nil {
			_ = c.Close()
			continue
		}
		p.mu.Lock()
		p.conns = append(p.conns, c, s)
		p.mu.Unlock()
		go p.toClient(c, s)
		go p.toServer(c, s)
	}
}

func (p *execHoldProxy) toClient(c, s net.Conn) {
	buf := make([]byte, 64<<10)
	for {
		n, err := s.Read(buf)
		if n > 0 {
			_, _ = c.Write(buf[:n]) // the held connection's client is gone: ignored
			p.mu.Lock()
			if p.released && s == p.upstream {
				p.replies = append(p.replies, buf[:n]...)
				if bytes.Contains(p.replies, []byte("+PONG\r\n")) {
					select {
					case <-p.pong:
					default:
						close(p.pong)
					}
				}
			}
			p.mu.Unlock()
		}
		if err != nil {
			_ = c.Close()
			return
		}
	}
}

func (p *execHoldProxy) toServer(c, s net.Conn) {
	buf := make([]byte, 64<<10)
	holding := false
	for {
		n, err := c.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			p.mu.Lock()
			if !holding && p.match != nil && bytes.Contains(chunk, p.match) && bytes.Contains(bytes.ToLower(chunk), []byte("$5\r\nmulti\r\n")) {
				holding, p.match, p.upstream = true, nil, s
			}
			if holding {
				p.held = append(p.held, chunk...)
				done := bytes.HasSuffix(bytes.ToLower(p.held), []byte("$4\r\nexec\r\n"))
				p.mu.Unlock()
				if done {
					close(p.heldDone)
					_ = c.Close() // the client's EXEC reply never comes: outcome unknown
					return        // s stays open for release
				}
				continue
			}
			p.mu.Unlock()
			if _, werr := s.Write(chunk); werr != nil {
				return
			}
		}
		if err != nil {
			_ = s.Close()
			return
		}
	}
}

// release delivers the held transaction, followed by a PING on the same
// connection, and waits for the PONG: the server has then run the EXEC.
func (p *execHoldProxy) release() error {
	select {
	case <-p.heldDone:
	case <-time.After(5 * time.Second):
		return errors.New("no transaction was held")
	}
	p.mu.Lock()
	p.released = true
	s, held := p.upstream, p.held
	p.mu.Unlock()
	if _, err := s.Write(append(held, "*1\r\n$4\r\nPING\r\n"...)); err != nil {
		return err
	}
	select {
	case <-p.pong:
		return nil
	case <-time.After(5 * time.Second):
		return errors.New("the held transaction was not answered")
	}
}

// releaseOnFence releases the proxy's held attach right before the next
// request update (attachOutcome's fence): the delayed EXEC lands first.
type releaseOnFence struct {
	store.Store
	t    *testing.T
	p    *execHoldProxy
	done atomic.Bool
}

func (f *releaseOnFence) Update(ctx context.Context, k store.Kind, id string, fn store.UpdateFunc) (store.Record, error) {
	if k == store.KindRequest && f.p.isHeld() && f.done.CompareAndSwap(false, true) {
		if err := f.p.release(); err != nil {
			f.t.Error(err)
		}
	}
	return f.Store.Update(ctx, k, id, fn)
}

// A reply's attach (WATCH/MULTI/EXEC on its request) whose EXEC is only
// delayed: the responder is told "not stored" and the reply is deleted only
// if the EXEC can no longer land. Before, attachOutcome only read the
// request: found open, the reply was deleted, and the late EXEC (its WATCH
// still valid) then fulfilled the request with a reply that was gone.
func TestReplyAttachDelayedExecIsFenced(t *testing.T) {
	t.Parallel()

	targets := map[string]func(t *testing.T) *url.URL{
		"miniredis": func(t *testing.T) *url.URL {
			return &url.URL{Scheme: "redis", Host: miniredis.RunT(t).Addr()}
		},
	}
	if v := os.Getenv("HUSH_TEST_REDIS_URL"); v != "" {
		targets["valkey"] = func(t *testing.T) *url.URL {
			u, err := url.Parse(v)
			if err != nil {
				t.Fatal(err)
			}
			return u
		}
	}
	for name, target := range targets {
		for _, early := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/exec lands first=%v", name, early), func(t *testing.T) {
				t.Parallel()

				u := target(t)
				p := newExecHoldProxy(t, u.Host)
				via := *u
				via.Host = p.ln.Addr().String()
				rs, err := store.OpenRedis(via.String(), fmt.Sprintf("fence-%d:", time.Now().UnixNano()))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = rs.Close() })
				var st store.Store = rs
				if early {
					st = &releaseOnFence{Store: rs, t: t, p: p}
				}
				e := newEnvWith(t, st, nil)
				cr := createRequest(t, e)
				p.arm("rec:request:" + cr.ID)
				r := respond(e, cr.ID)
				load := func() *requestRec {
					rec, err := rs.Get(context.Background(), store.KindRequest, cr.ID)
					if err != nil {
						t.Fatal(err)
					}
					rq, err := decodeRec[requestRec](rec)
					if err != nil {
						t.Fatal(err)
					}
					return rq
				}
				replyExists := func(id string) bool {
					_, err := rs.Get(context.Background(), store.KindSecret, id)
					return err == nil
				}
				if early {
					// The fence saw the attach: success.
					if r.status != 201 {
						t.Fatalf("respond: %d %s", r.status, r.body)
					}
					var out struct{ SecretID string }
					r.json(&out)
					if rq := load(); rq.Status != reqFulfilled || rq.ResponseSecretID != out.SecretID || !replyExists(out.SecretID) {
						t.Fatalf("request %q, reply %v", rq.Status, replyExists(rq.ResponseSecretID))
					}
					return
				}
				if r.status != 503 || errCode(r) != "unavailable" {
					t.Fatalf("respond: %d %s", r.status, r.body)
				}
				if err := p.release(); err != nil { // the late EXEC: its WATCH must fail now
					t.Fatal(err)
				}
				if rq := load(); rq.Status != reqOpen || rq.ResponseSecretID != "" {
					t.Fatalf("the late attach landed: request %q with a reply that exists: %v", rq.Status, replyExists(rq.ResponseSecretID))
				}
				r = respond(e, cr.ID)
				if r.status != 201 {
					t.Fatalf("retry: %d %s", r.status, r.body)
				}
				var out struct{ SecretID string }
				r.json(&out)
				if rq := load(); rq.Status != reqFulfilled || rq.ResponseSecretID != out.SecretID || !replyExists(out.SecretID) {
					t.Fatalf("after the retry: request %q", rq.Status)
				}
			})
		}
	}
}
