package connlimit

import (
	"errors"
	"math"
	"testing"
)

func TestClampTo(t *testing.T) {
	t.Parallel()

	cases := []struct {
		max  int
		soft uint64
		want int
	}{
		{2048, 1 << 20, 2048},        // plenty of room
		{2048, 256, 192},             // headroom 64
		{2048, 1024, 922},            // headroom max(64, 102)
		{10000, 10240, 9216},         // 10% headroom
		{4096, 2400, 2160},           // 10% = 240
		{100, 256, 100},              // below the bound
		{2048, 64, 32},               // tiny limit: half
		{2048, 1, 1},                 // never zero
		{0, 256, 192},                // unlimited becomes the bound
		{2048, math.MaxUint64, 2048}, // RLIM_INFINITY
		{0, math.MaxUint64, 0},       // unlimited stays unlimited
		{2048, uint64(math.MaxInt32), 2048},
	}
	for _, tc := range cases {
		if got := clampTo(tc.max, tc.soft); got != tc.want {
			t.Errorf("clampTo(%d, %d) = %d, want %d", tc.max, tc.soft, got, tc.want)
		}
	}
}

func TestClampToFileLimitRaisesSoftLimit(t *testing.T) {
	t.Parallel()

	soft, hard := uint64(256), uint64(4096)
	get := func() (uint64, uint64, error) { return soft, hard, nil }
	raised := false
	raise := func() error { raised = true; soft = hard; return nil }

	clamped, limit, err := clampToFileLimit(2048, get, raise)
	if err != nil || !raised || limit != 4096 || clamped != 2048 {
		t.Fatalf("got %d, %d, %v (raised %v), want 2048, 4096, nil, true", clamped, limit, err, raised)
	}
}

func TestClampToFileLimitRaiseFails(t *testing.T) {
	t.Parallel()

	get := func() (uint64, uint64, error) { return 1024, 1 << 20, nil }
	raise := func() error { return errors.New("EPERM") }
	clamped, limit, err := clampToFileLimit(2048, get, raise)
	if err != nil || limit != 1024 || clamped != 922 {
		t.Fatalf("got %d, %d, %v, want 922, 1024, nil", clamped, limit, err)
	}
}

func TestClampToFileLimitNoRaiseWhenAtHard(t *testing.T) {
	t.Parallel()

	get := func() (uint64, uint64, error) { return 4096, 4096, nil }
	raise := func() error { t.Fatal("raise called at hard limit"); return nil }
	if clamped, limit, err := clampToFileLimit(2048, get, raise); err != nil || clamped != 2048 || limit != 4096 {
		t.Fatalf("got %d, %d, %v", clamped, limit, err)
	}
}

func TestClampToFileLimitGetError(t *testing.T) {
	t.Parallel()

	boom := errors.New("boom")
	get := func() (uint64, uint64, error) { return 0, 0, boom }
	clamped, limit, err := clampToFileLimit(2048, get, nil)
	if !errors.Is(err, boom) || clamped != 2048 || limit != 0 {
		t.Fatalf("got %d, %d, %v", clamped, limit, err)
	}
}

func TestClampToFileLimitReal(t *testing.T) {
	t.Parallel()

	clamped, limit, err := ClampToFileLimit(2048)
	if err != nil {
		t.Fatal(err)
	}
	if clamped < 1 || clamped > 2048 {
		t.Fatalf("clamped = %d", clamped)
	}
	t.Logf("RLIMIT_NOFILE soft = %d, clamped = %d", limit, clamped)
}
