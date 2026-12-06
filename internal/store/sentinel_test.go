package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

// A Sentinel URL (master_name) maps onto go-redis failover options: the
// host and every addr are Sentinels, the userinfo authenticates against
// them, the username/password parameters against the primary.
func TestFailoverOptionsFromURL(t *testing.T) {
	t.Parallel()

	opt, err := failoverOptions(RedisOptions{ //nolint:gosec // G101: fake credentials
		URL:             "redis://sent:sentpw@sentinel-1:26379/2?master_name=mymaster&addr=sentinel-2:26379&addr=[fd00::3]:26380&username=hush&password=primarypw",
		ConnMaxIdleTime: 4 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if opt.MasterName != "mymaster" || opt.DB != 2 || opt.TLSConfig != nil ||
		strings.Join(opt.SentinelAddrs, ",") != "sentinel-1:26379,sentinel-2:26379,[fd00::3]:26380" ||
		opt.SentinelUsername != "sent" || opt.SentinelPassword != "sentpw" || opt.Username != "hush" || opt.Password != "primarypw" {
		t.Fatalf("%+v", opt)
	}
	if opt.MaxRetries != -1 || opt.DialTimeout != 5*time.Second || opt.ReadTimeout != 3*time.Second ||
		opt.WriteTimeout != 3*time.Second || opt.PoolTimeout != 4*time.Second || !opt.ContextTimeoutEnabled ||
		opt.ConnMaxIdleTime != 4*time.Minute || opt.ReplicaOnly || opt.RouteByLatency || opt.RouteRandomly {
		t.Fatalf("client settings: %+v", opt)
	}

	// database.username/password and sentinel_* override the URL.
	opt, err = failoverOptions(RedisOptions{URL: "rediss://a:b@s1:26379?master_name=m&username=u&password=p",
		Username: "cfg-user", Password: "cfg-pw", SentinelUsername: "cfg-sent", SentinelPassword: "cfg-sentpw"}) //nolint:gosec // G101: fake credentials
	if err != nil {
		t.Fatal(err)
	}
	if opt.Username != "cfg-user" || opt.Password != "cfg-pw" || opt.SentinelUsername != "cfg-sent" || opt.SentinelPassword != "cfg-sentpw" ||
		opt.TLSConfig == nil || opt.TLSConfig.ServerName != "s1" || opt.DB != 0 {
		t.Fatalf("overrides: %+v", opt)
	}
}

func TestFailoverOptionsRefused(t *testing.T) {
	t.Parallel()

	const base = "redis://:hunter2@s1:26379/0?master_name=m&password=primarypw"
	for _, k := range RefusedSentinelOptions {
		_, err := failoverOptions(RedisOptions{URL: base + "&" + k + "=true"})
		if err == nil || !strings.Contains(err.Error(), k) {
			t.Errorf("%s: %v", k, err)
		}
	}
	for _, bad := range []string{
		base + "&addr=nohostport",
		base + "&addr=:26379",
		base + "&pasword=typo",
		"redis://:hunter2@s1:26379/0/1?master_name=m&password=primarypw",
		"redis://:hunter2@s1:26379/x?master_name=m&password=primarypw",
		"http://:hunter2@s1:26379/0?master_name=m&password=primarypw",
	} {
		_, err := failoverOptions(RedisOptions{URL: bad})
		if err == nil || strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "primarypw") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	// The standalone parser never takes a Sentinel URL or Sentinel credentials.
	if _, err := redisOptions(RedisOptions{URL: base}); err == nil {
		t.Error("standalone options from a Sentinel URL")
	}
	if _, err := redisOptions(RedisOptions{URL: "redis://x:6379/0", SentinelPassword: "x"}); err == nil {
		t.Error("Sentinel password without master_name accepted")
	}
}

func TestRedactURLQueryPasswords(t *testing.T) {
	t.Parallel()

	got := RedactURL("redis://sent:hunter2@s1:26379/0?master_name=m&addr=s2:26379&username=hush&password=primarypw&sentinel_password=x2")
	for _, secret := range []string{"hunter2", "primarypw", "x2"} {
		if strings.Contains(got, secret) {
			t.Errorf("%q leaks %q", got, secret)
		}
	}
	for _, keep := range []string{"s1:26379", "master_name=m", "addr=s2%3A26379", "username=hush"} {
		if !strings.Contains(got, keep) {
			t.Errorf("%q lost %q", got, keep)
		}
	}
}

// A failing Sentinel lookup reports the redacted URL, never a password.
func TestOpenSentinelErrorRedacted(t *testing.T) {
	t.Parallel()

	_, err := OpenRedisWith(RedisOptions{URL: "redis://s:hunter2@127.0.0.1:1/0?master_name=m&addr=127.0.0.1:2&password=primarypw",
		SentinelPassword: "cfg-sentpw", Password: "cfg-pw"}) //nolint:gosec // G101: fake credentials
	if err == nil {
		t.Fatal("no error")
	}
	for _, secret := range []string{"hunter2", "primarypw", "cfg-sentpw", "cfg-pw"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error leaks %q: %v", secret, err)
		}
	}
	if !strings.Contains(err.Error(), "master_name=m") {
		t.Errorf("error lacks the redacted URL: %v", err)
	}
	if _, err := OpenRedisWith(RedisOptions{URL: "redis://s1:26379/0?master_name=m&route_randomly=true"}); err == nil {
		t.Error("route_randomly accepted")
	}
}

// Replies that refused a command (a demoted primary's READONLY after a
// failover, MASTERDOWN, LOADING, EXECABORT) ran nothing: they are never
// "outcome unknown", and a mutation is retried after them.
func TestRejectedReplies(t *testing.T) {
	t.Parallel()

	mr := miniredis.RunT(t)
	r, err := OpenRedis("redis://"+mr.Addr(), "t:")
	if err != nil {
		t.Fatal(err)
	}
	closeOnCleanup(t, r)
	ctx := context.Background()
	rec := Record{Kind: KindSecret, ID: "one", Data: []byte("x"), ExpiresAt: time.Now().Add(time.Hour)}
	for _, msg := range []string{"READONLY You can't write against a read only replica.", "MASTERDOWN Link with MASTER is down",
		"LOADING Redis is loading the dataset in memory", "EXECABORT Transaction discarded because of previous errors."} {
		mr.SetError(msg)
		cerr := r.Create(ctx, rec)
		if cerr == nil || !rejected(cerr) || errors.Is(cerr, ErrOutcomeUnknown) || transient(cerr) {
			t.Errorf("%s: %v (rejected=%v)", msg, cerr, rejected(cerr))
		}
		if _, derr := r.Delete(ctx, KindSecret, "one"); derr == nil || !rejected(derr) || errors.Is(outcome(derr), ErrOutcomeUnknown) {
			t.Errorf("%s: delete: %v", msg, derr)
		}
	}
	if rejected(nil) || rejected(ErrNotFound) {
		t.Error("misclassified a non-reply")
	}

	// A rejection that clears within the retry budget is retried: the
	// consume runs exactly once.
	mr.SetError("")
	if cerr := r.Create(ctx, rec); cerr != nil {
		t.Fatal(cerr)
	}
	mr.SetError("READONLY You can't write against a read only replica.")
	go func() { time.Sleep(5 * time.Millisecond); mr.SetError("") }()
	got, err := r.Delete(ctx, KindSecret, "one")
	if err != nil || string(got.Data) != "x" {
		t.Fatalf("delete after a cleared rejection: %v", err)
	}
	if _, err := r.Delete(ctx, KindSecret, "one"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
}
