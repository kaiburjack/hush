package store

// Redis Sentinel integration test against real Valkey containers.
//
// It runs only with HUSH_TEST_SENTINEL=1 and needs podman (and the
// docker.io/valkey/valkey:8-alpine image, pulled on first use; override with
// HUSH_TEST_SENTINEL_IMAGE):
//
//	HUSH_TEST_SENTINEL=1 go test -race -count=1 -run TestSentinelFailover -v ./internal/store/
//
// It starts, on its own podman network, a password-protected primary, one
// replica and three password-protected Sentinels (quorum 2), all named
// hush-sentinel-test-<pid>-*, and removes exactly those containers and the
// network when it ends. The Sentinels announce container IPs, which the test
// process cannot reach on macOS (podman machine); every container publishes
// its port on 127.0.0.1, and the test's go-redis Dialer maps each container
// address to its published port. Everything else (URL parsing, credentials,
// the failover client, the store's scripts, WATCH/MULTI and pipelines) is
// the production code path.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	sentinelMaster = "mymaster"
	sentinelPrimPW = "prim-pw:/@x" //nolint:gosec // G101: throwaway test password (needs percent-encoding in the URL)
	sentinelSentPW = "sent-pw&?y"  //nolint:gosec // G101: throwaway test password
	sentinelImage  = "docker.io/valkey/valkey:8-alpine"
)

// podman runs one podman command and returns its trimmed output.
func podman(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "podman", args...).CombinedOutput() //nolint:gosec // G204: fixed binary; arguments built by this test
	if err != nil {
		t.Fatalf("podman %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

type sentinelEnv struct {
	t       *testing.T
	net     string
	mu      sync.Mutex
	hostFor map[string]string // container ip:port -> 127.0.0.1:published
	ips     map[string]string // container name -> IP
}

// run starts a detached container on the test network publishing port.
func (e *sentinelEnv) run(name string, port int, env []string, args ...string) {
	t := e.t
	image := os.Getenv("HUSH_TEST_SENTINEL_IMAGE")
	if image == "" {
		image = sentinelImage
	}
	full := []string{"run", "-d", "--name", name, "--network", e.net, "-p", "127.0.0.1::" + strconv.Itoa(port)}
	for _, kv := range env {
		full = append(full, "-e", kv)
	}
	podman(t, append(append(full, image), args...)...)
	ip := podman(t, "inspect", "-f", `{{(index .NetworkSettings.Networks "`+e.net+`").IPAddress}}`, name)
	pub := strings.Fields(podman(t, "port", name, strconv.Itoa(port)))
	if net.ParseIP(ip) == nil || len(pub) == 0 || !strings.HasPrefix(pub[0], "127.0.0.1:") {
		t.Fatalf("%s: ip %q published %q", name, ip, pub)
	}
	e.mu.Lock()
	e.hostFor[net.JoinHostPort(ip, strconv.Itoa(port))] = pub[0]
	e.ips[name] = ip
	e.mu.Unlock()
}

// dial maps container addresses to their published ports.
func (e *sentinelEnv) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	e.mu.Lock()
	if pub, ok := e.hostFor[addr]; ok {
		addr = pub
	}
	e.mu.Unlock()
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

func (e *sentinelEnv) addr(name string, port int) string {
	return net.JoinHostPort(e.ips[name], strconv.Itoa(port))
}

// node is a direct client for one Valkey node (role checks only).
func (e *sentinelEnv) node(name string) *redis.Client {
	return redis.NewClient(&redis.Options{Addr: e.addr(name, 6379), Password: sentinelPrimPW, Dialer: e.dial, MaxRetries: -1})
}

// eventually polls cond every 200 ms until it holds or timeout passes.
func eventually(t *testing.T, timeout time.Duration, what string, cond func() error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		err := cond()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %v", what, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func role(ctx context.Context, c *redis.Client) string {
	v, err := c.Do(ctx, "ROLE").Slice()
	if err != nil || len(v) == 0 {
		return fmt.Sprint("error: ", err)
	}
	return fmt.Sprint(v[0])
}

func TestSentinelFailover(t *testing.T) {
	// Not parallel: it owns containers and takes a while.
	if os.Getenv("HUSH_TEST_SENTINEL") == "" {
		t.Skip("set HUSH_TEST_SENTINEL=1 (needs podman) to run the Sentinel integration test")
	}
	if _, err := exec.LookPath("podman"); err != nil {
		t.Fatal("HUSH_TEST_SENTINEL is set but podman is not installed")
	}
	pre := fmt.Sprintf("hush-sentinel-test-%d", os.Getpid())
	e := &sentinelEnv{t: t, net: pre, hostFor: map[string]string{}, ips: map[string]string{}}
	primary, replica := pre+"-primary", pre+"-replica"
	sentinels := []string{pre + "-s1", pre + "-s2", pre + "-s3"}
	t.Cleanup(func() {
		// Exactly what this test started; failures are logged, not fatal.
		// (t.Context() is already cancelled when cleanups run.)
		cctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		args := append([]string{"rm", "-f", "-t", "0", primary, replica}, sentinels...)
		if out, err := exec.CommandContext(cctx, "podman", args...).CombinedOutput(); err != nil { //nolint:gosec // G204: fixed binary; names built by this test
			t.Logf("cleanup: podman rm: %v %s", err, out)
		}
		if out, err := exec.CommandContext(cctx, "podman", "network", "rm", "-f", pre).CombinedOutput(); err != nil { //nolint:gosec // G204: fixed binary; name built by this test
			t.Logf("cleanup: podman network rm: %v %s", err, out)
		}
	})
	podman(t, "network", "create", pre)

	nodeArgs := []string{"valkey-server", "--requirepass", sentinelPrimPW, "--masterauth", sentinelPrimPW, "--save", "", "--appendonly", "no"}
	e.run(primary, 6379, nil, nodeArgs...)
	e.run(replica, 6379, nil, append(nodeArgs, "--replicaof", e.ips[primary], "6379")...)
	conf := strings.Join([]string{
		"port 26379",
		"requirepass " + strconv.Quote(sentinelSentPW),
		"sentinel sentinel-pass " + strconv.Quote(sentinelSentPW),
		"sentinel monitor " + sentinelMaster + " " + e.ips[primary] + " 6379 2",
		"sentinel auth-pass " + sentinelMaster + " " + strconv.Quote(sentinelPrimPW),
		"sentinel down-after-milliseconds " + sentinelMaster + " 2000",
		"sentinel failover-timeout " + sentinelMaster + " 10000",
	}, "\n")
	for _, s := range sentinels {
		e.run(s, 26379, []string{"SENTINEL_CONF=" + conf},
			"sh", "-c", `printf '%s\n' "$SENTINEL_CONF" > /tmp/sentinel.conf && exec valkey-server /tmp/sentinel.conf --sentinel`)
	}

	ctx := context.Background()
	sc := redis.NewSentinelClient(&redis.Options{Addr: e.addr(sentinels[0], 26379), Password: sentinelSentPW, Dialer: e.dial, MaxRetries: -1})
	closeOnCleanup(t, sc)
	eventually(t, 60*time.Second, "sentinels see the replica and each other", func() error {
		reps, err := sc.Replicas(ctx, sentinelMaster).Result()
		if err != nil {
			return err
		}
		sens, err := sc.Sentinels(ctx, sentinelMaster).Result()
		if err != nil {
			return err
		}
		if len(reps) != 1 || len(sens) != 2 {
			return fmt.Errorf("%d replicas, %d other sentinels", len(reps), len(sens))
		}
		if fl := fmt.Sprint(reps[0]["flags"]); strings.Contains(fl, "down") || reps[0]["master-link-status"] != "ok" {
			return fmt.Errorf("replica %v", reps[0])
		}
		return nil
	})

	// The URL as an operator writes it: Sentinel credentials in the
	// userinfo, the primary's in the password parameter.
	u := fmt.Sprintf("redis://:%s@%s/0?master_name=%s&addr=%s&addr=%s&password=%s",
		url.PathEscape(sentinelSentPW), e.addr(sentinels[0], 26379), sentinelMaster,
		e.addr(sentinels[1], 26379), e.addr(sentinels[2], 26379), url.QueryEscape(sentinelPrimPW))
	opt, err := failoverOptions(RedisOptions{URL: u, ConnMaxIdleTime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if opt.SentinelPassword != sentinelSentPW || opt.Password != sentinelPrimPW || len(opt.SentinelAddrs) != 3 {
		t.Fatalf("parsed %+v", opt)
	}
	opt.Dialer = e.dial
	r := &Redis{c: redis.NewFailoverClient(opt), prefix: "st:", scanBatch: 1000}
	closeOnCleanup(t, r)
	if err := r.Ping(ctx); err != nil {
		t.Fatal(err)
	}

	// The store's operations through Sentinel: scripts (create, consume,
	// sweep), WATCH/MULTI (update), pipelines (scan), owner indexes.
	exp := time.Now().Add(time.Hour)
	mustCreate(t, r, Record{Kind: KindSecret, ID: "keep", Data: []byte("k"), ExpiresAt: exp, Owner: "o"})
	mustCreate(t, r, Record{Kind: KindSecret, ID: "burned", Data: []byte("b"), ExpiresAt: exp, Owner: "o"})
	mustCreate(t, r, Record{Kind: KindSecret, ID: "later", Data: []byte("l"), ExpiresAt: exp})
	mustCreate(t, r, Record{Kind: KindSecret, ID: "short", Data: []byte("s"), ExpiresAt: time.Now().Add(300 * time.Millisecond)})
	if err := r.Create(ctx, Record{Kind: KindSecret, ID: "keep", Data: []byte("x"), ExpiresAt: exp}); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate create: %v", err)
	}
	if got, err := r.Delete(ctx, KindSecret, "burned"); err != nil || string(got.Data) != "b" {
		t.Fatalf("consume: %v", err)
	}
	if _, err := r.Delete(ctx, KindSecret, "burned"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second consume: %v", err)
	}
	if _, err := r.Update(ctx, KindSecret, "keep", func(rec Record) (*Record, error) {
		rec.Data = []byte("k2")
		return &rec, nil
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := r.CountByOwner(ctx, KindSecret, "o"); err != nil || n != 1 {
		t.Fatalf("count: %d %v", n, err)
	}
	time.Sleep(400 * time.Millisecond)
	if swept, err := r.Sweep(ctx, time.Now(), 100); err != nil || len(swept) != 1 || swept[0].ID != "short" {
		t.Fatalf("sweep: %v %v", swept, err)
	}
	seen := 0
	if _, _, err := r.ScanSnapshot(ctx, KindQuota, "none", KindSecret, func(Record) error { seen++; return nil }); err != nil || seen != 2 {
		t.Fatalf("scan: %d %v", seen, err)
	}
	// Everything so far is on the replica before the failover (so the
	// consumed secret is gone there too).
	if n, err := r.c.Do(ctx, "WAIT", 1, 5000).Int(); err != nil || n != 1 {
		t.Fatalf("WAIT: %d %v", n, err)
	}

	// Traffic during the failover: each round creates a secret and consumes
	// it twice; the second consume must never succeed.
	var ok, failed, doubled atomic.Int64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			id := "traffic-" + strconv.Itoa(i)
			err := r.Create(cctx, Record{Kind: KindSecret, ID: id, Data: []byte(id), ExpiresAt: exp})
			if err == nil {
				var got Record
				if got, err = r.Delete(cctx, KindSecret, id); err == nil && string(got.Data) == id {
					if _, err2 := r.Delete(cctx, KindSecret, id); !errors.Is(err2, ErrNotFound) {
						doubled.Add(1)
					}
				}
			}
			cancel()
			if err != nil {
				failed.Add(1)
				time.Sleep(50 * time.Millisecond)
			} else {
				ok.Add(1)
			}
		}
	}()
	time.Sleep(500 * time.Millisecond)

	if err := sc.Failover(ctx, sentinelMaster).Err(); err != nil {
		t.Fatalf("SENTINEL FAILOVER: %v", err)
	}
	eventually(t, 60*time.Second, "sentinel promotes the replica", func() error {
		a, err := sc.GetMasterAddrByName(ctx, sentinelMaster).Result()
		if err != nil {
			return err
		}
		if net.JoinHostPort(a[0], a[1]) != e.addr(replica, 6379) {
			return fmt.Errorf("master still %v", a)
		}
		return nil
	})
	oldP, newP := e.node(primary), e.node(replica)
	closeOnCleanup(t, oldP)
	closeOnCleanup(t, newP)
	eventually(t, 60*time.Second, "old primary demoted, replica promoted", func() error {
		if a, b := role(ctx, oldP), role(ctx, newP); a != "slave" || b != "master" {
			return fmt.Errorf("old primary %s, new primary %s", a, b)
		}
		return nil
	})
	// Hush follows the new primary without a restart: new operations
	// succeed within a few seconds of the switch.
	before := ok.Load()
	eventually(t, 30*time.Second, "operations succeed on the new primary", func() error {
		if ok.Load() < before+20 {
			return fmt.Errorf("%d ok since the switch", ok.Load()-before)
		}
		return nil
	})
	close(stop)
	<-done
	t.Logf("traffic during failover: %d rounds ok, %d failed (in flight at the switch), %d double consumes", ok.Load(), failed.Load(), doubled.Load())
	if doubled.Load() != 0 {
		t.Fatalf("a one-time secret was consumed twice")
	}

	// The data survived on the new primary, the consumed secret stays gone,
	// and the scripts (not cached there yet: EVALSHA answers NOSCRIPT, go-redis
	// falls back to EVAL) and transactions work.
	if got, err := r.Get(ctx, KindSecret, "keep"); err != nil || string(got.Data) != "k2" {
		t.Fatalf("keep after failover: %q %v", got.Data, err)
	}
	if _, err := r.Get(ctx, KindSecret, "burned"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("consumed secret came back: %v", err)
	}
	if got, err := r.Delete(ctx, KindSecret, "later"); err != nil || string(got.Data) != "l" {
		t.Fatalf("consume after failover: %v", err)
	}
	if _, err := r.Delete(ctx, KindSecret, "later"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second consume after failover: %v", err)
	}
	mustCreate(t, r, Record{Kind: KindSecret, ID: "after", Data: []byte("a"), ExpiresAt: exp, Owner: "o"})
	if _, err := r.Update(ctx, KindSecret, "after", func(rec Record) (*Record, error) { return &rec, nil }); err != nil {
		t.Fatal(err)
	}
	if n, err := r.CountByOwner(ctx, KindSecret, "o"); err != nil || n != 2 {
		t.Fatalf("count after failover: %d %v", n, err)
	}
	if n, err := newP.Exists(ctx, "st:rec:secret:after").Result(); err != nil || n != 1 {
		t.Fatalf("written to the new primary: %d %v", n, err)
	}
	if err := r.Ping(ctx); err != nil {
		t.Fatal(err)
	}
}
