package store

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

// dropProxy forwards to a Redis server. When the client->server stream
// contains trigger, it forwards those bytes and then cuts the connection
// before any reply comes back (for the first `times` occurrences).
type dropProxy struct {
	ln       net.Listener
	target   string
	trigger  []byte
	times    atomic.Int32
	triggers atomic.Int32 // how often trigger was seen
}

func newDropProxy(t *testing.T, target, trigger string, times int32) *dropProxy {
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &dropProxy{ln: ln, target: target, trigger: []byte(trigger)}
	p.times.Store(times)
	t.Cleanup(func() { _ = ln.Close() }) // best effort: only stops the accept loop
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.handle(c)
		}
	}()
	return p
}

func (p *dropProxy) handle(c net.Conn) {
	var d net.Dialer
	s, err := d.DialContext(context.Background(), "tcp", p.target)
	if err != nil {
		_ = c.Close() // best effort: the client sees the dropped connection
		return
	}
	var once sync.Once
	var dropping atomic.Bool
	// Dropping both sides is the proxy's job; their Close errors are moot.
	cut := func() { once.Do(func() { _ = c.Close(); _ = s.Close() }) }
	defer cut()
	go func() { // server -> client, unless this connection is being dropped
		defer cut()
		buf := make([]byte, 32<<10)
		for {
			n, err := s.Read(buf)
			if n > 0 && !dropping.Load() {
				if _, werr := c.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 32<<10)
	for {
		n, err := c.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			hit := bytes.Contains(bytes.ToUpper(chunk), p.trigger)
			if hit {
				p.triggers.Add(1)
			}
			if hit && p.times.Add(-1) >= 0 {
				dropping.Store(true)
				if _, werr := s.Write(chunk); werr != nil {
					return
				}
				time.Sleep(50 * time.Millisecond) // let the server apply it
				return                            // ...and drop its reply
			}
			if _, werr := s.Write(chunk); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (p *dropProxy) url() string { return "redis://" + p.ln.Addr().String() }

// R1: a transaction whose EXEC reply is lost is not re-sent, and the caller
// learns the outcome is unknown (the update was applied exactly once).
func TestRedisExecNotRetriedOutcomeUnknown(t *testing.T) {
	t.Parallel()

	mr := miniredis.RunT(t)
	direct, err := OpenRedis("redis://"+mr.Addr(), "t:")
	if err != nil {
		t.Fatal(err)
	}
	closeOnCleanup(t, direct)
	ctx := context.Background()
	mustCreate(t, direct, Record{Kind: KindSecret, ID: "hot", Data: []byte("0"), ExpiresAt: time.Now().Add(time.Hour)})

	p := newDropProxy(t, mr.Addr(), "EXEC", 1)
	r, err := OpenRedis(p.url(), "t:")
	if err != nil {
		t.Fatal(err)
	}
	closeOnCleanup(t, r)
	calls := 0
	_, err = r.Update(ctx, KindSecret, "hot", func(c Record) (*Record, error) {
		calls++
		n, _ := strconv.Atoi(string(c.Data))
		c.Data = []byte(strconv.Itoa(n + 1))
		return &c, nil
	})
	if !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("err = %v, want ErrOutcomeUnknown", err)
	}
	if calls != 1 || p.triggers.Load() != 1 {
		t.Fatalf("update fn ran %d times, EXEC sent %d times: retried", calls, p.triggers.Load())
	}
	got, _ := direct.Get(ctx, KindSecret, "hot")
	if string(got.Data) != "1" {
		t.Fatalf("value %s, want applied exactly once", got.Data)
	}
}

// R1: idempotent reads are retried after a dropped connection.
func TestRedisReadsRetried(t *testing.T) {
	t.Parallel()

	mr := miniredis.RunT(t)
	direct, err := OpenRedis("redis://"+mr.Addr(), "t:")
	if err != nil {
		t.Fatal(err)
	}
	closeOnCleanup(t, direct)
	ctx := context.Background()
	mustCreate(t, direct, Record{Kind: KindSecret, ID: "r1", Data: []byte("x"), ExpiresAt: time.Now().Add(time.Hour), Owner: "o"})

	p := newDropProxy(t, mr.Addr(), "HMGET", 2)
	r, err := OpenRedis(p.url(), "t:")
	if err != nil {
		t.Fatal(err)
	}
	closeOnCleanup(t, r)
	rec, err := r.Get(ctx, KindSecret, "r1")
	if err != nil || string(rec.Data) != "x" || p.triggers.Load() != 3 {
		t.Fatalf("Get: %v %q after %d attempts", err, rec.Data, p.triggers.Load())
	}
	p2 := newDropProxy(t, mr.Addr(), "SMEMBERS", 1)
	r2, err := OpenRedis(p2.url(), "t:")
	if err != nil {
		t.Fatal(err)
	}
	closeOnCleanup(t, r2)
	list, err := r2.ListByOwner(ctx, KindSecret, "o")
	if err != nil || len(list) != 1 {
		t.Fatalf("ListByOwner: %v %d", err, len(list))
	}
	// More failures than retries: the error surfaces.
	p3 := newDropProxy(t, mr.Addr(), "HMGET", 10)
	r3, err := OpenRedis(p3.url(), "t:")
	if err != nil {
		t.Fatal(err)
	}
	closeOnCleanup(t, r3)
	if _, err := r3.Get(ctx, KindSecret, "r1"); err == nil || p3.triggers.Load() != 1+readRetries {
		t.Fatalf("Get with a dead link: %v after %d attempts", err, p3.triggers.Load())
	}
}

func TestRedisClientOptionsExplicit(t *testing.T) {
	t.Parallel()

	opt, err := redisOptions(RedisOptions{URL: "redis://x:6379/0"})
	if err != nil {
		t.Fatal(err)
	}
	if opt.MaxRetries != -1 || opt.DialTimeout != 5*time.Second || opt.ReadTimeout != 3*time.Second ||
		opt.WriteTimeout != 3*time.Second || opt.PoolTimeout != 4*time.Second || !opt.ContextTimeoutEnabled {
		t.Fatalf("%+v", opt)
	}
}

func TestCountByOwner(t *testing.T) {
	t.Parallel()

	for name, mk := range backends() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			s := mk(t)
			ctx := context.Background()
			for i, own := range []string{"a", "a", "a", "b", ""} {
				mustCreate(t, s, Record{Kind: KindSecret, ID: "id" + strconv.Itoa(i), Data: []byte("x"), ExpiresAt: time.Now().Add(time.Hour), Owner: own})
			}
			mustCreate(t, s, Record{Kind: KindRequest, ID: "rq", Data: []byte("x"), ExpiresAt: time.Now().Add(time.Hour), Owner: "a"})
			oc, ok := s.(OwnerCounter)
			if !ok {
				t.Fatalf("%T does not implement OwnerCounter", s)
			}
			if n, err := oc.CountByOwner(ctx, KindSecret, "a"); err != nil || n != 3 {
				t.Fatalf("a: %d %v", n, err)
			}
			if n, _ := oc.CountByOwner(ctx, KindSecret, ""); n != 0 {
				t.Fatalf("empty owner counted %d", n)
			}
			mustDelete(t, s, KindSecret, "id0")
			if n, _ := oc.CountByOwner(ctx, KindSecret, "a"); n != 2 {
				t.Fatalf("after delete: %d", n)
			}
		})
	}
}

// L4: Redis at maxmemory (noeviction) maps to ErrStorageFull, never a generic error.
func TestRedisOOMIsStorageFull(t *testing.T) {
	t.Parallel()

	err := outcome(errors.New("OOM command not allowed when used memory > 'maxmemory'."))
	if !errors.Is(err, ErrStorageFull) {
		t.Fatalf("%v", err)
	}
	if errors.Is(outcome(errors.New("WRONGTYPE")), ErrStorageFull) || outcome(nil) != nil {
		t.Fatal("misclassified")
	}
}
