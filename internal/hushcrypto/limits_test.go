package hushcrypto

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"runtime"
	"strings"
	"testing"
)

// review3 L5: the sender chooses chunkSize, and decryption allocates one
// chunk. Before the cap a payload with chunkSize 2^31-17 made the CLI
// allocate 2 GiB to decrypt a 20-byte stream.
func TestChunkSizeIsCapped(t *testing.T) {
	// Not parallel: measures process-wide allocation (runtime.ReadMemStats TotalAlloc), which parallel tests would inflate.
	payload := func(chunk float64) []byte {
		return []byte(fmt.Sprintf(`{"v":1,"type":"file","name":"a","mime":"b","size":1,"chunkSize":%.0f,"nonce":"AAAAAAAAAAA"}`, chunk))
	}
	if p, err := ParsePayload(payload(MaxChunkSize)); err != nil || !isChunkSize(p, MaxChunkSize) {
		t.Fatalf("MaxChunkSize rejected: %v", err)
	}
	for _, bad := range []float64{MaxChunkSize + 1, math.MaxInt32 - TagSize, math.MaxInt32, 1 << 40} {
		if _, err := ParsePayload(payload(bad)); !errors.Is(err, ErrMalformed) {
			t.Errorf("chunkSize %.0f accepted: %v", bad, err)
		}
	}
	if _, err := (FilePayload{ChunkSize: MaxChunkSize + 1, Nonce: "AAAAAAAAAAA"}).Marshal(); err == nil {
		t.Error("Marshal accepted an oversized chunk size")
	}

	key := bytes.Repeat([]byte{1}, 32)
	nonce := NewFileNonce()
	var enc bytes.Buffer
	if err := EncryptStream(&enc, strings.NewReader("tiny"), 4, key, nonce, 4); err != nil {
		t.Fatal(err)
	}
	if err := EncryptStream(&bytes.Buffer{}, strings.NewReader("tiny"), 4, key, nonce, MaxChunkSize+1); err == nil {
		t.Error("EncryptStream accepted an oversized chunk size")
	}
	var ms0, ms1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&ms0)
	for _, cs := range []int{MaxChunkSize + 1, math.MaxInt32 - TagSize} {
		if _, err := DecryptStream(&bytes.Buffer{}, bytes.NewReader(enc.Bytes()), key, nonce, cs); !errors.Is(err, ErrMalformed) {
			t.Errorf("DecryptStream chunkSize %d: %v", cs, err)
		}
	}
	runtime.ReadMemStats(&ms1)
	if d := ms1.TotalAlloc - ms0.TotalAlloc; d > 8<<20 {
		t.Errorf("rejecting a huge chunk size allocated %d MiB", d>>20)
	}
	// A legitimate stream still decrypts with any chunk size up to the cap:
	// the last (only) chunk is the same whatever the chunk size.
	var out bytes.Buffer
	if n, err := DecryptStream(&out, bytes.NewReader(enc.Bytes()), key, nonce, 4); err != nil || n != 4 || out.String() != "tiny" {
		t.Fatalf("%d %v %q", n, err, out.String())
	}
}

// V5: one strict base64url rule everywhere: alphabet only, no padding, no
// whitespace (not even surrounding), canonical spare bits.
func TestDecodeB64Strict(t *testing.T) {
	t.Parallel()

	k := bytes.Repeat([]byte{0}, 32)
	s := B64.EncodeToString(k) // 43 chars, the last carries 2 spare bits
	if b, err := DecodeB64Strict(s); err != nil || !bytes.Equal(b, k) {
		t.Fatalf("%q: %x %v", s, b, err)
	}
	for _, bad := range []string{
		s + "=", s + "===", " " + s + "\n", "\t" + s + "\r\n", s[:42] + "B", s[:42] + "D", // padding, whitespace, spare bits
		s[:10] + "\n" + s[10:], s[:10] + "\r\n" + s[10:], s[:10] + " " + s[10:], s[:10] + "\t" + s[10:],
		s[:10] + "=" + s[10:], "=" + s, s[:42] + "+", s[:42] + "/", s + "A" + "AA" + "\x00", "A", "AAAAA",
		"é" + s, s + "\u3000",
	} {
		if _, err := DecodeB64Strict(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func FuzzDecodeB64(f *testing.F) {
	for _, s := range []string{"aGk", "aGk=", " aGk \n", "a\nGk", "a+b/", "AAAAA", "", "aGl", "aGk\r", "aG\rk", "aGk+\n", "aG\x00k", "aGkx\n\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		b, err := DecodeB64Strict(s)
		// Same verdict and message as the per-byte reference rule.
		rb, rerr := decodeB64Reference(s)
		if (err == nil) != (rerr == nil) || err != nil && err.Error() != rerr.Error() || !bytes.Equal(b, rb) {
			t.Fatalf("%q: got %x, %v; reference %x, %v", s, b, err, rb, rerr)
		}
		if err != nil {
			return
		}
		if B64.EncodeToString(b) != s { // canonical: the only accepted spelling
			t.Fatalf("accepted non-canonical %q", s)
		}
	})
}

// decodeB64Reference is the straightforward form of DecodeB64Strict's rule:
// every byte checked against the alphabet, then a strict decode.
func decodeB64Reference(s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
			return nil, fmt.Errorf("invalid base64url character at offset %d", i)
		}
	}
	b, err := b64Strict.DecodeString(s)
	if err != nil {
		return nil, errors.New("invalid base64url (wrong length or non-canonical)")
	}
	return b, nil
}

// isChunkSize reports whether p is a file payload with chunk size n.
func isChunkSize(p any, n int) bool {
	fp, ok := p.(*FilePayload)
	return ok && fp.ChunkSize == n
}
