package hushcrypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func textEnv(t *testing.T, text, password string) ([]byte, []byte) {
	t.Helper()
	k := NewLinkKey()
	p, err := TextPayload{Text: text}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	env, _, err := SealEnvelope(p, k, password)
	if err != nil {
		t.Fatal(err)
	}
	return env, k
}

func TestEnvelopeRoundTripAndHeader(t *testing.T) {
	t.Parallel()

	env, k := textEnv(t, "hello", "")
	if env[0] != Version || env[1] != 0 || len(env) != 2+IVSize+len(`{"v":1,"type":"text","text":"hello"}`)+TagSize {
		t.Fatalf("header/len: % x len=%d", env[:2], len(env))
	}
	plain, keys, err := OpenEnvelope(env, k, "")
	if err != nil || string(plain) != `{"v":1,"type":"text","text":"hello"}` || len(keys.Meta) != 32 || len(keys.File) != 32 {
		t.Fatalf("open: %q %v", plain, err)
	}
	if bytes.Equal(keys.Meta, keys.File) {
		t.Fatal("meta and file keys must differ")
	}
	// A password, if given for a no-password envelope, is ignored (like the browser).
	if _, _, err := OpenEnvelope(env, k, "unused"); err != nil {
		t.Fatal(err)
	}
}

func TestEnvelopePassword(t *testing.T) {
	t.Parallel()

	env, k := textEnv(t, "pw secret", "s3cret ✓")
	info, err := ParseEnvelope(env)
	if err != nil || !info.PasswordProtected || env[1] != FlagPassword {
		t.Fatalf("info %+v %v", info, err)
	}
	if _, _, err := OpenEnvelope(env, k, ""); !errors.Is(err, ErrPasswordRequired) {
		t.Fatalf("no password: %v", err)
	}
	if _, _, err := OpenEnvelope(env, k, "wrong"); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("wrong password: %v", err)
	}
	if _, _, err := OpenEnvelope(env, NewLinkKey(), "s3cret ✓"); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("wrong key: %v", err)
	}
	if _, _, err := OpenEnvelope(env, k, "s3cret ✓"); err != nil {
		t.Fatal(err)
	}
	// Stripping the password flag (and salt) can't downgrade: AAD covers the header.
	stripped := append([]byte{Version, 0}, env[2+SaltSize:]...)
	if _, _, err := OpenEnvelope(stripped, k, ""); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("flag strip: %v", err)
	}
}

func TestEnvelopeTamperAndMalformed(t *testing.T) {
	t.Parallel()

	env, k := textEnv(t, "integrity", "")
	for i := range env {
		bad := bytes.Clone(env)
		bad[i] ^= 0x01
		_, _, err := OpenEnvelope(bad, k, "")
		switch i {
		case 0:
			if !errors.Is(err, ErrUnsupportedVersion) {
				t.Fatalf("byte %d: %v", i, err)
			}
		case 1: // flag flip → now claims a password (and is too short / wrong)
			if err == nil {
				t.Fatalf("byte %d accepted", i)
			}
		default:
			if !errors.Is(err, ErrWrongKey) {
				t.Fatalf("byte %d: %v", i, err)
			}
		}
	}
	cases := map[string][]byte{
		"empty":         {},
		"one byte":      {1},
		"unknown flags": append([]byte{1, 0x80}, make([]byte, 40)...),
		"too short":     append([]byte{1, 0}, make([]byte, IVSize+TagSize-1)...),
		"too short pw":  append([]byte{1, 1}, make([]byte, SaltSize+IVSize+TagSize-1)...),
	}
	for name, b := range cases {
		if _, _, err := OpenEnvelope(b, k, "x"); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := OpenEnvelope(append([]byte{2, 0}, make([]byte, 40)...), k, ""); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatal(err)
	}
	if _, _, err := OpenEnvelope(env, k[:16], ""); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("short key: %v", err)
	}
	if _, _, err := SealEnvelope([]byte("x"), k[:31], ""); err == nil {
		t.Fatal("31-byte key accepted")
	}
	if _, err := DeriveKeys(k, "pw", []byte("short")); err == nil {
		t.Fatal("short salt accepted")
	}
	if _, _, err := SealEnvelopeWith(bytes.NewReader(make([]byte, 5)), []byte("x"), k, ""); err == nil {
		t.Fatal("short randomness accepted")
	}
	if _, _, err := SealEnvelopeWith(bytes.NewReader(nil), []byte("x"), k, "pw"); err == nil {
		t.Fatal("missing salt randomness accepted")
	}
}

func TestEnvelopesAreRandomized(t *testing.T) {
	t.Parallel()

	k := NewLinkKey()
	a, _, _ := SealEnvelope([]byte("same"), k, "")
	b, _, _ := SealEnvelope([]byte("same"), k, "")
	if bytes.Equal(a, b) {
		t.Fatal("IV reuse")
	}
	k1, k2 := NewLinkKey(), NewLinkKey()
	if len(k1) != len(k2) || len(k1) == 0 || bytes.Equal(k1, k2) {
		t.Fatalf("link keys not random: %x %x", k1, k2)
	}
	n1, n2 := NewFileNonce(), NewFileNonce()
	for _, n := range []string{n1, n2} {
		if _, err := decodeNonce(n); err != nil {
			t.Fatalf("file nonce %q: %v", n, err)
		}
	}
	if n1 == n2 {
		t.Fatalf("file nonces not random: %s", n1)
	}
}

func TestPayloadMarshalMatchesJSONSemantics(t *testing.T) {
	t.Parallel()

	texts := []string{"", "plain", "\"\\/", "\x00\x01\x1f\x7f", "\b\f\n\r\t", "<>&", "  ", "😀 Grüße", strings.Repeat("x", 5000)}
	for _, s := range texts {
		b, err := TextPayload{Text: s}.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		var back struct {
			V    int    `json:"v"`
			Type string `json:"type"`
			Text string `json:"text"`
		}
		if jerr := json.Unmarshal(b, &back); jerr != nil || back.Text != s || back.V != 1 || back.Type != "text" {
			t.Fatalf("%q: %s %v", s, b, jerr)
		}
		p, err := ParsePayload(b)
		if tp, ok := p.(*TextPayload); err != nil || !ok || tp.Text != s {
			t.Fatalf("parse %q: %+v %v", s, p, err)
		}
	}
	b, _ := TextPayload{Text: "a\x01\nb"}.Marshal()
	if string(b) != `{"v":1,"type":"text","text":"a\u0001\nb"}` {
		t.Fatalf("escapes: %s", b)
	}
	if _, err := (TextPayload{Text: "\xff"}).Marshal(); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
	f := FilePayload{Name: "a.pdf", Mime: "application/pdf", Size: 12, ChunkSize: 1 << 20, Nonce: "AAAAAAAAAAA"}
	fb, _ := f.Marshal()
	if string(fb) != `{"v":1,"type":"file","name":"a.pdf","mime":"application/pdf","size":12,"chunkSize":1048576,"nonce":"AAAAAAAAAAA"}` {
		t.Fatalf("file json: %s", fb)
	}
	f.Note = "note"
	fb, _ = f.Marshal()
	if !strings.HasSuffix(string(fb), `,"text":"note"}`) {
		t.Fatalf("note: %s", fb)
	}
	for _, bad := range []FilePayload{{Size: -1, ChunkSize: 1}, {ChunkSize: 0}, {Size: 1 << 54, ChunkSize: 1}, {Name: "\xff", ChunkSize: 1}} {
		if _, err := bad.Marshal(); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestParsePayloadRejects(t *testing.T) {
	t.Parallel()

	bad := []string{
		``, `null`, `[]`, `"x"`, `{}`, `{"v":2,"type":"text","text":"x"}`, `{"v":"1","type":"text","text":"x"}`,
		`{"v":1,"type":"text"}`, `{"v":1,"type":"text","text":5}`, `{"v":1,"type":"other","text":"x"}`,
		`{"v":1,"type":"file","name":"a","mime":"b","size":-1,"chunkSize":1,"nonce":"n"}`,
		`{"v":1,"type":"file","name":"a","mime":"b","size":1.5,"chunkSize":1,"nonce":"n"}`,
		`{"v":1,"type":"file","name":"a","mime":"b","size":1,"chunkSize":0,"nonce":"n"}`,
		`{"v":1,"type":"file","name":"a","mime":"b","size":1,"chunkSize":1,"nonce":"n","text":7}`,
		`{"v":1,"type":"file","name":"a","mime":"b","size":1e300,"chunkSize":1,"nonce":"n"}`,
		`{"v":1,"type":"file","name":1,"mime":"b","size":1,"chunkSize":1,"nonce":"n"}`,
	}
	for _, s := range bad {
		if _, err := ParsePayload([]byte(s)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
	p, err := ParsePayload([]byte(`{"v":1,"type":"file","name":"a","mime":"b","size":3,"chunkSize":2,"nonce":"n","text":"t"}`))
	if fp, ok := p.(*FilePayload); err != nil || !ok || fp.Note != "t" || fp.Size != 3 {
		t.Fatalf("%+v %v", p, err)
	}
}

// ParsePayload reads a payload like the web app's strict decoder: invalid
// UTF-8 is refused (it used to become U+FFFD), and members are read by exact
// name, a duplicate name (exact or in another case) being refused (Go's
// decoder took the last one).
func TestParsePayloadStrict(t *testing.T) {
	t.Parallel()

	bad := map[string]string{
		"invalid UTF-8 in a string": "{\"v\":1,\"type\":\"text\",\"text\":\"a\xffb\"}",
		"invalid UTF-8 outside":     "{\"v\":1,\"type\":\"text\",\"text\":\"ab\"}\xff",
		"duplicate name":            `{"v":1,"type":"text","text":"a","text":"b"}`,
		"case-variant name":         `{"v":1,"type":"text","text":"a","Text":"b"}`,
		"case-variant only":         `{"v":1,"type":"text","TEXT":"a"}`,
		"case-variant version":      `{"V":1,"type":"text","text":"a"}`,
		"duplicate type":            `{"v":1,"type":"file","type":"text","text":"a"}`,
		"trailing data":             `{"v":1,"type":"text","text":"a"} {}`,
		"two objects":               `{"v":1,"type":"text","text":"a"}{"v":1}`,
		"duplicate file size":       `{"v":1,"type":"file","name":"a","mime":"b","size":3,"size":4,"chunkSize":2,"nonce":"n"}`,
	}
	for name, s := range bad {
		if _, err := ParsePayload([]byte(s)); !errors.Is(err, ErrMalformed) && !errors.Is(err, ErrUnsupportedVersion) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A member in another case is not the member: no note.
	p, err := ParsePayload([]byte(`{"v":1,"type":"file","name":"a","mime":"b","size":3,"chunkSize":2,"nonce":"n","Text":"t"}`))
	if fp, ok := p.(*FilePayload); err != nil || !ok || fp.Note != "" {
		t.Fatalf("%+v %v", p, err)
	}
	p, err = ParsePayload([]byte(`{"v":1,"type":"text","text":"Grüße \u00e4 ✓"}`))
	if tp, ok := p.(*TextPayload); err != nil || !ok || tp.Text != "Grüße ä ✓" {
		t.Fatalf("%+v %v", p, err)
	}
}

func encryptAll(t *testing.T, plain []byte, chunk int) ([]byte, []byte, string) {
	t.Helper()
	key := NewLinkKey()
	nonce := NewFileNonce()
	var buf bytes.Buffer
	if err := EncryptStream(&buf, bytes.NewReader(plain), int64(len(plain)), key, nonce, chunk); err != nil {
		t.Fatal(err)
	}
	if int64(buf.Len()) != EncryptedSize(int64(len(plain)), chunk) {
		t.Fatalf("size %d != %d", buf.Len(), EncryptedSize(int64(len(plain)), chunk))
	}
	return buf.Bytes(), key, nonce
}

func TestFileStreamChunkBoundaries(t *testing.T) {
	t.Parallel()

	const chunk = 64
	for _, n := range []int{0, 1, chunk - 1, chunk, chunk + 1, 2*chunk - 1, 3 * chunk, 3*chunk + 5} {
		plain := make([]byte, n)
		rand.Read(plain)
		enc, key, nonce := encryptAll(t, plain, chunk)
		if want := ChunkCount(int64(n), chunk); int64(len(enc)-n) != want*TagSize {
			t.Fatalf("n=%d chunks", n)
		}
		for _, r := range []io.Reader{bytes.NewReader(enc), iotest.OneByteReader(bytes.NewReader(enc)), iotest.HalfReader(bytes.NewReader(enc))} {
			var out bytes.Buffer
			w, err := DecryptStream(&out, r, key, nonce, chunk)
			if err != nil || w != int64(n) || !bytes.Equal(out.Bytes(), plain) {
				t.Fatalf("n=%d: %v w=%d", n, err, w)
			}
		}
	}
}

func TestFileStreamDefaultChunkSize(t *testing.T) {
	t.Parallel()

	plain := make([]byte, 2*DefaultChunkSize+17)
	rand.Read(plain)
	enc, key, nonce := encryptAll(t, plain, DefaultChunkSize)
	var out bytes.Buffer
	if _, err := DecryptStream(&out, bytes.NewReader(enc), key, nonce, DefaultChunkSize); err != nil || !bytes.Equal(out.Bytes(), plain) {
		t.Fatal(err)
	}
}

func TestFileStreamAttacks(t *testing.T) {
	t.Parallel()

	const chunk = 32
	plain := make([]byte, 3*chunk) // exactly 3 full chunks
	rand.Read(plain)
	enc, key, nonce := encryptAll(t, plain, chunk)
	ec := chunk + TagSize
	dec := func(b []byte) error {
		_, err := DecryptStream(io.Discard, bytes.NewReader(b), key, nonce, chunk)
		return err
	}
	attacks := map[string][]byte{
		"truncated at chunk boundary": enc[:2*ec],
		"truncated mid chunk":         enc[:2*ec+10],
		"truncated to tag":            enc[:TagSize-1],
		"empty":                       {},
		"appended byte":               append(bytes.Clone(enc), 0),
		"appended chunk":              append(bytes.Clone(enc), enc[:ec]...),
		"swapped chunks":              append(append(bytes.Clone(enc[ec:2*ec]), enc[:ec]...), enc[2*ec:]...),
		"duplicated chunk":            append(append(bytes.Clone(enc[:ec]), enc[:ec]...), enc[2*ec:]...),
		"bit flip":                    func() []byte { b := bytes.Clone(enc); b[ec+3] ^= 1; return b }(),
	}
	for name, b := range attacks {
		if err := dec(b); !errors.Is(err, ErrWrongKey) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := DecryptStream(io.Discard, bytes.NewReader(enc), NewLinkKey(), nonce, chunk); !errors.Is(err, ErrWrongKey) {
		t.Errorf("wrong key: %v", err)
	}
	if _, err := DecryptStream(io.Discard, bytes.NewReader(enc), key, NewFileNonce(), chunk); !errors.Is(err, ErrWrongKey) {
		t.Errorf("wrong nonce: %v", err)
	}
	if _, err := DecryptStream(io.Discard, bytes.NewReader(enc), key, nonce, chunk+1); !errors.Is(err, ErrWrongKey) {
		t.Errorf("wrong chunk size: %v", err)
	}
	for _, bad := range []string{"", "AAAA", "!!!!!!!!!!!", "AAAAAAAAAAAAAAAA"} {
		if _, err := DecryptStream(io.Discard, bytes.NewReader(enc), key, bad, chunk); !errors.Is(err, ErrMalformed) {
			t.Errorf("nonce %q: %v", bad, err)
		}
	}
	if _, err := DecryptStream(io.Discard, bytes.NewReader(enc), key, nonce, 0); !errors.Is(err, ErrMalformed) {
		t.Error("zero chunk accepted")
	}
	// A read error is reported as such, not as tampering.
	boom := errors.New("boom")
	if _, err := DecryptStream(io.Discard, iotest.ErrReader(boom), key, nonce, chunk); !errors.Is(err, boom) {
		t.Errorf("read error: %v", err)
	}
}

func TestEncryptStreamSizeMismatch(t *testing.T) {
	t.Parallel()

	key, nonce := NewLinkKey(), NewFileNonce()
	if err := EncryptStream(io.Discard, bytes.NewReader(make([]byte, 9)), 10, key, nonce, 4); err == nil || !strings.Contains(err.Error(), "shorter") {
		t.Fatalf("short: %v", err)
	}
	if err := EncryptStream(io.Discard, bytes.NewReader(make([]byte, 11)), 10, key, nonce, 4); err == nil || !strings.Contains(err.Error(), "longer") {
		t.Fatalf("long: %v", err)
	}
	if err := EncryptStream(io.Discard, bytes.NewReader(nil), -1, key, nonce, 4); err == nil {
		t.Fatal("negative size")
	}
	if err := EncryptStream(io.Discard, bytes.NewReader(nil), 0, key, "bad", 4); err == nil {
		t.Fatal("bad nonce")
	}
	if err := EncryptStream(failWriter{}, bytes.NewReader([]byte("x")), 1, key, nonce, 4); err == nil {
		t.Fatal("write error swallowed")
	}
	if _, err := chunkIV(make([]byte, 8), 1<<32); err == nil {
		t.Fatal("chunk index overflow")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestDecodeB64(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{"aGk": "hi", "": ""} {
		got, err := DecodeB64(in)
		if err != nil || string(got) != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"a+b/", "@@@", "a", "aGk=", " aGk \n", "aGl"} {
		if _, err := DecodeB64(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestRequestKeys(t *testing.T) {
	t.Parallel()

	req, err := GenerateRequestKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pub := req.PublicKey()
	if RequestPublicKeySize != 1250 || len(pub) != RequestPublicKeySize || pub[0] != 0x02 {
		t.Fatalf("public key %d bytes, version %d", len(pub), pub[0])
	}
	der, _ := req.ECPKCS8()
	again, err := NewRequestPrivateKey(der, req.PQSeed())
	if err != nil || !bytes.Equal(again.PublicKey(), pub) {
		t.Fatalf("rebuilt key differs: %v", err)
	}
	k1, mat, err := CreateResponseKey(nil, "rid", pub)
	if err != nil {
		t.Fatal(err)
	}
	if ResponseKeyMaterialSize != 1154 || len(mat) != ResponseKeyMaterialSize || mat[0] != 0x02 {
		t.Fatalf("key material %d bytes", len(mat))
	}
	k2, err := RecoverResponseKey("rid", again, mat)
	if err != nil || !bytes.Equal(k1, k2) || len(k1) != LinkKeySize {
		t.Fatalf("mismatch %v", err)
	}
	if k3, _ := RecoverResponseKey("other", req, mat); bytes.Equal(k1, k3) {
		t.Fatal("request ID not bound into the key")
	}
	// Tampering with either half of the reply key material changes (or refuses) the key.
	pqTampered := bytes.Clone(mat)
	pqTampered[len(pqTampered)-5] ^= 1
	if k, err := RecoverResponseKey("rid", req, pqTampered); err != nil || bytes.Equal(k, k1) {
		t.Fatalf("tampered ML-KEM ciphertext: err=%v same=%v (want implicit rejection)", err, bytes.Equal(k, k1))
	}
	ecTampered := bytes.Clone(mat)
	ecTampered[40] ^= 1
	if _, err := RecoverResponseKey("rid", req, ecTampered); err == nil {
		t.Fatal("off-curve ephemeral key accepted")
	}
	// The wrong ML-KEM seed (right P-256 key) or the wrong P-256 key (right seed) can't recover it.
	other, _ := GenerateRequestKey(nil)
	for name, wrong := range map[string]*RequestPrivateKey{
		"wrong ML-KEM seed": {EC: req.EC, PQ: other.PQ, seed: other.seed},
		"wrong P-256 key":   {EC: other.EC, PQ: req.PQ, seed: req.seed},
	} {
		if k, _ := RecoverResponseKey("rid", wrong, mat); bytes.Equal(k, k1) {
			t.Fatalf("%s recovered the key", name)
		}
	}
	for name, bad := range map[string][]byte{
		"empty":       nil,
		"v1 P-256":    pub[1:66],
		"truncated":   pub[:len(pub)-1],
		"long":        append(bytes.Clone(pub), 0),
		"version 1":   append([]byte{1}, pub[1:]...),
		"version 3":   append([]byte{3}, pub[1:]...),
		"bad point":   func() []byte { b := bytes.Clone(pub); b[40] ^= 1; return b }(),
		"bad modulus": func() []byte { b := bytes.Clone(pub); b[66], b[67] = 0xff, 0xff; return b }(),
	} {
		if _, err := ParseRequestPublicKey(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, _, err := CreateResponseKey(nil, "rid", bad); err == nil {
			t.Errorf("%s: responder accepted", name)
		}
	}
	for name, bad := range map[string][]byte{
		"empty":     nil,
		"v1 P-256":  mat[1:66],
		"truncated": mat[:len(mat)-1],
		"version 1": append([]byte{1}, mat[1:]...),
	} {
		if _, err := RecoverResponseKey("rid", req, bad); err == nil {
			t.Errorf("material %s: accepted", name)
		}
	}
	if _, err := NewRequestPrivateKey([]byte("junk"), req.PQSeed()); err == nil {
		t.Fatal("junk private key accepted")
	}
	if _, err := NewRequestPrivateKey(der, req.PQSeed()[:32]); err == nil {
		t.Fatal("short seed accepted")
	}
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	xder, _ := x509.MarshalPKCS8PrivateKey(x)
	if _, err := ParsePrivateKeyPKCS8(xder); err == nil {
		t.Fatal("X25519 key accepted")
	}
	fp := Fingerprint(pub)
	if len(fp) != FingerprintChars || strings.ContainsAny(fp, "+/=") {
		t.Fatalf("fingerprint %q", fp)
	}
	// Swapping only one half of the public key changes the fingerprint.
	swapPQ := append(bytes.Clone(pub[:66]), other.PublicKey()[66:]...)
	swapEC := append(append([]byte{2}, other.PublicKey()[1:66]...), pub[66:]...)
	for _, k := range [][]byte{swapPQ, swapEC} {
		if _, err := ParseRequestPublicKey(k); err != nil {
			t.Fatal(err)
		}
		if FingerprintsMatch(fp, Fingerprint(k)) {
			t.Fatal("fingerprint ignores half of the key")
		}
	}
	if !FingerprintsMatch(fp, fp) || FingerprintsMatch(fp, fp[:42]+"x") || FingerprintsMatch(fp[:32], fp[:32]) {
		t.Fatal("fingerprint compare")
	}
}

func TestPasswordIsNFCNormalised(t *testing.T) {
	t.Parallel()

	nfc := "café Ångström"    // precomposed
	nfd := "café Ångström" // decomposed
	if nfc == nfd {
		t.Fatal("test strings must differ byte-wise")
	}
	for _, sealWith := range []string{nfc, nfd} {
		env, k := textEnv(t, "unicode password", sealWith)
		for _, openWith := range []string{nfc, nfd} {
			if _, _, err := OpenEnvelope(env, k, openWith); err != nil {
				t.Fatalf("sealed %q, opened %q: %v", sealWith, openWith, err)
			}
		}
	}
	salt := make([]byte, SaltSize)
	a, _ := DeriveKeys(make([]byte, 32), nfc, salt)
	b, _ := DeriveKeys(make([]byte, 32), nfd, salt)
	c, _ := DeriveKeys(make([]byte, 32), "cafe", salt)
	if !bytes.Equal(a.Meta, b.Meta) || bytes.Equal(a.Meta, c.Meta) {
		t.Fatal("NFC normalisation")
	}
}
