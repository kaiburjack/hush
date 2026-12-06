package store

import (
	"context"
	"slices"
	"sync"
	"time"
)

type key struct {
	kind Kind
	id   string
}

// Memory is an in-process Store, useful for tests and ephemeral deployments.
type Memory struct {
	mu   sync.Mutex
	recs map[key]Record
}

func NewMemory() *Memory { return &Memory{recs: map[key]Record{}} }

func clone(r Record) Record {
	r.Data = slices.Clone(r.Data)
	return r
}

func (m *Memory) live(k key) (Record, bool) {
	r, ok := m.recs[k]
	if !ok || !Now().Before(r.ExpiresAt) {
		return Record{}, false
	}
	return r, true
}

func (m *Memory) Create(_ context.Context, r Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := key{r.Kind, r.ID}
	if _, ok := m.live(k); ok {
		return ErrExists
	}
	m.recs[k] = clone(r)
	return nil
}

func (m *Memory) Get(_ context.Context, kind Kind, id string) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.live(key{kind, id})
	if !ok {
		return Record{}, ErrNotFound
	}
	return clone(r), nil
}

func (m *Memory) Update(_ context.Context, kind Kind, id string, fn UpdateFunc) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := key{kind, id}
	cur, ok := m.live(k)
	if !ok {
		return Record{}, ErrNotFound
	}
	next, err := fn(clone(cur))
	if err != nil {
		return Record{}, err
	}
	if next == nil {
		delete(m.recs, k)
		return Record{}, nil
	}
	n := clone(*next)
	n.Kind, n.ID = kind, id
	m.recs[k] = n
	return clone(n), nil
}

func (m *Memory) Delete(_ context.Context, kind Kind, id string) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := key{kind, id}
	r, ok := m.live(k)
	if !ok {
		return Record{}, ErrNotFound
	}
	delete(m.recs, k)
	return r, nil
}

func (m *Memory) ListByOwner(_ context.Context, kind Kind, owner string) ([]Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Record
	for k, r := range m.recs {
		if k.kind == kind && r.Owner == owner && owner != "" && Now().Before(r.ExpiresAt) {
			out = append(out, clone(r))
		}
	}
	sortNewestFirst(out)
	if len(out) > ListLimit {
		out = out[:ListLimit]
	}
	return out, nil
}

func (m *Memory) CountByOwner(_ context.Context, kind Kind, owner string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for k, r := range m.recs {
		if k.kind == kind && r.Owner == owner && owner != "" && Now().Before(r.ExpiresAt) {
			n++
		}
	}
	return n, nil
}

func (m *Memory) Sweep(_ context.Context, now time.Time, limit int) ([]Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Record
	for k, r := range m.recs {
		if len(out) >= limit {
			break
		}
		if !now.Before(r.ExpiresAt) {
			out = append(out, r)
			delete(m.recs, k)
		}
	}
	return out, nil
}

// ScanSnapshot reads the reference record and copies the records of kind
// (expired-but-unswept ones included) under one lock, so both are as of
// one instant; fn runs on the copy without the lock held.
func (m *Memory) ScanSnapshot(ctx context.Context, refKind Kind, refID string, kind Kind, fn func(Record) error) (Record, bool, error) {
	m.mu.Lock()
	ref, found := m.live(key{refKind, refID})
	ref = clone(ref)
	var snap []Record
	for k, r := range m.recs {
		if k.kind == kind {
			snap = append(snap, clone(r))
		}
	}
	m.mu.Unlock()
	for _, r := range snap {
		if err := ctx.Err(); err != nil {
			return Record{}, false, err
		}
		if err := fn(r); err != nil {
			return Record{}, false, err
		}
	}
	return ref, found, nil
}

func (m *Memory) Ping(context.Context) error { return nil }
func (m *Memory) Close() error               { return nil }

func sortNewestFirst(rs []Record) {
	slices.SortFunc(rs, func(a, b Record) int { return b.ExpiresAt.Compare(a.ExpiresAt) })
}
