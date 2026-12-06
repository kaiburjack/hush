package store

import (
	"crypto/rand"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// BenchmarkSQLiteCreate: concurrent creates of records of 1 to 64 KiB
// (group-committed by the single writer), as a create load produces them.
func BenchmarkSQLiteCreate(b *testing.B) {
	for _, size := range []int{1 << 10, 8 << 10, 44 << 10, 88 << 10} {
		b.Run(fmt.Sprintf("%dKiB", size>>10), func(b *testing.B) {
			s, err := OpenSQLite(filepath.Join(b.TempDir(), "bench.db"))
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { _ = s.Close() })
			data := make([]byte, size)
			_, _ = rand.Read(data)
			exp := time.Now().Add(time.Hour)
			var seq atomic.Int64
			b.SetBytes(int64(size))
			b.SetParallelism(16) // many requests in flight, as under load
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					id := strconv.FormatInt(seq.Add(1), 36) + rand.Text()
					if err := s.Create(bg, Record{Kind: KindSecret, ID: id, Data: data, ExpiresAt: exp}); err != nil {
						b.Error(err)
						return
					}
				}
			})
		})
	}
}

// BenchmarkSQLiteMiss: lookups of absent IDs in a table holding 4000
// records of 1 KiB or 44 KiB (a 32 KiB secret's record).
func BenchmarkSQLiteMiss(b *testing.B) {
	for _, size := range []int{1 << 10, 44 << 10} {
		b.Run(fmt.Sprintf("%dKiB", size>>10), func(b *testing.B) {
			s, err := OpenSQLite(filepath.Join(b.TempDir(), "bench.db"))
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { _ = s.Close() })
			data := make([]byte, size)
			_, _ = rand.Read(data)
			exp := time.Now().Add(time.Hour)
			for range 4000 {
				if err := s.Create(bg, Record{Kind: KindSecret, ID: rand.Text(), Data: data, ExpiresAt: exp}); err != nil {
					b.Fatal(err)
				}
			}
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					if _, err := s.Get(bg, KindSecret, rand.Text()); !errors.Is(err, ErrNotFound) {
						b.Errorf("miss: %v", err)
						return
					}
				}
			})
		})
	}
}
