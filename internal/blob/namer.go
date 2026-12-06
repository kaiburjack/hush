package blob

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/HBTGmbH/hush/internal/store"
)

// KeySize is the length of the file-naming key in bytes.
const KeySize = 32

// keyedPrefix starts every keyed file name. '.' never occurs in a secret
// ID (checkID), so keyed and legacy (ID) names cannot collide.
const keyedPrefix = "f."

// nameDomain separates this HMAC use from any other use of the key.
const nameDomain = "hush-blob-v1\x00"

// Namer maps a secret ID to the name its file is stored under:
// "f." + hex(HMAC-SHA256(key, "hush-blob-v1\x00" + id)). Whoever can list
// the files directory or the bucket learns no IDs (an ID is enough to burn
// a one-time secret).
type Namer struct{ key []byte }

// NewNamer returns a Namer for a KeySize-byte key.
func NewNamer(key []byte) (*Namer, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("file naming key: want %d bytes, got %d", KeySize, len(key))
	}
	return &Namer{key: slices.Clone(key)}, nil
}

// Name returns the stored file name for id.
func (n *Namer) Name(id string) string {
	m := hmac.New(sha256.New, n.key)
	_, _ = m.Write([]byte(nameDomain)) // hash writes never fail
	_, _ = m.Write([]byte(id))
	return keyedPrefix + hex.EncodeToString(m.Sum(nil))
}

// isKeyedName reports whether name has the form Namer.Name produces.
func isKeyedName(name string) bool {
	if len(name) != len(keyedPrefix)+2*sha256.Size || name[:len(keyedPrefix)] != keyedPrefix {
		return false
	}
	for _, c := range name[len(keyedPrefix):] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// LoadNamer returns the Namer for the deployment's file-naming key, which
// lives in the record store (store.KindMeta, store.MetaBlobNameKey): it is
// generated once and shared by every instance on the same database. Safe
// to call from several instances at once: the first Create wins and the
// others read its key.
func LoadNamer(ctx context.Context, st store.Store) (*Namer, error) {
	key, err := store.GetOrCreateMeta(ctx, st, store.MetaBlobNameKey, func() ([]byte, error) {
		k := make([]byte, KeySize)
		_, err := rand.Read(k)
		return k, err
	})
	if err != nil {
		return nil, fmt.Errorf("file naming key: %w", err)
	}
	n, err := NewNamer(key)
	if err != nil {
		return nil, errors.Join(errors.New("the stored file naming key is corrupt"), err)
	}
	return n, nil
}
