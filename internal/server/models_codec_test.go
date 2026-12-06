package server

import (
	"bytes"
	"testing"
	"time"

	"github.com/HBTGmbH/hush/internal/store"
)

// A secret's record keeps the ciphertext raw after its JSON metadata (no
// base64 inside JSON), and every field survives the round trip.
func TestSecretRecordCodec(t *testing.T) {
	t.Parallel()
	ct := bytes.Repeat([]byte{0x00, 0xff, '"', '\\', 0x80}, 1000)
	in := secretRec{Ciphertext: ct, OneTime: true, Password: true, HasFile: true, FileSize: 42, FileState: filePending,
		UploadHash: []byte{1, 2}, CreatedAt: time.Unix(1700000000, 0).UTC(), OwnerID: "o", ReceiptID: "r", Views: 3, Restricted: true, PII: []byte("sealed")}
	data := encodeRec(in)
	if !bytes.HasSuffix(data, ct) || bytes.Contains(data[:len(data)-len(ct)], []byte(`"c"`)) {
		t.Fatal("the ciphertext is not stored raw after the metadata")
	}
	out, err := decodeRec[secretRec](store.Record{Data: data})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Ciphertext, ct) || out.FileSize != 42 || !out.OneTime || !out.Password || out.Views != 3 ||
		!out.CreatedAt.Equal(in.CreatedAt) || string(out.PII) != "sealed" || out.OwnerID != "o" || out.ReceiptID != "r" {
		t.Fatalf("round trip: %+v", out)
	}
	if p := encodeRec(&in); !bytes.Equal(p, data) {
		t.Fatal("a pointer encodes differently")
	}
	// An empty ciphertext, and malformed records.
	if out, err := decodeRec[secretRec](store.Record{Data: encodeRec(secretRec{})}); err != nil || len(out.Ciphertext) != 0 {
		t.Fatalf("empty: %v %v", out, err)
	}
	for _, bad := range [][]byte{nil, {}, {0x80}, {5, '{', '}'}, {2, '{', 'x'}, {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}} {
		if _, err := decodeRec[secretRec](store.Record{Data: bad}); err == nil {
			t.Errorf("%x decoded", bad)
		}
	}
}
