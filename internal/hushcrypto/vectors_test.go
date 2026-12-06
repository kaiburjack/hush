package hushcrypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// Vector files shared with web/src/crypto/vectors.test.ts.
const (
	tsVectors = "../../testdata/crypto-vectors.json"
	goVectors = "../../testdata/crypto-vectors-go.json"
)

type envelopeVector struct {
	Name     string  `json:"name"`
	LinkKey  string  `json:"linkKey"`
	Password *string `json:"password"`
	Random   string  `json:"random"`
	Payload  string  `json:"payload"`
	Envelope string  `json:"envelope"`
	// PasswordForms are byte-different but NFC-equivalent spellings of
	// Password that must open the envelope too (§1.1 NFC normalisation).
	PasswordForms []string `json:"passwordForms,omitempty"`
}

type fileVector struct {
	envelopeVector
	ChunkSize     int    `json:"chunkSize"`
	Nonce         string `json:"nonce"`
	Plaintext     string `json:"plaintext"`
	Stream        string `json:"stream"`
	EncryptedSize int64  `json:"encryptedSize"`
}

// requestVector is a hybrid P-256 + ML-KEM-768 exchange (§1.4) with every
// input fixed, so both the requester and the responder side are checkable.
type requestVector struct {
	Name                string `json:"name"`
	RequestID           string `json:"requestId"`
	ECPrivateKey        string `json:"ecPrivateKey"` // PKCS#8 P-256
	PQSeed              string `json:"pqSeed"`       // 64-byte d || z
	RequestPublicKey    string `json:"requestPublicKey"`
	EphemeralPrivateKey string `json:"ephemeralPrivateKey"` // PKCS#8 P-256
	EncapsRandom        string `json:"encapsRandom"`        // 32-byte ML-KEM.Encaps m
	ResponseKeyMaterial string `json:"responseKeyMaterial"`
	LinkKey             string `json:"linkKey"`
	Fingerprint         string `json:"fingerprint"`
}

// fixedEncaps is ML-KEM encapsulation with fixed randomness (test-only).
func fixedEncaps(random []byte) Encapsulator {
	return func(ek *mlkem.EncapsulationKey768) ([]byte, []byte, error) {
		return mlkemtest.Encapsulate768(ek, random)
	}
}

type vectorFile struct {
	Comment   string           `json:"comment"`
	Envelopes []envelopeVector `json:"envelopes"`
	Files     []fileVector     `json:"files"`
	Requests  []requestVector  `json:"requests"`
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := DecodeB64(s)
	if err != nil {
		t.Fatalf("b64 %q: %v", s, err)
	}
	return b
}

func pw(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func marshalPayload(t *testing.T, p any) []byte {
	t.Helper()
	var b []byte
	var err error
	switch p := p.(type) {
	case *TextPayload:
		b, err = p.Marshal()
	case *FilePayload:
		b, err = p.Marshal()
	}
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// checkEnvelope decrypts a vector, checks the JSON is reproduced exactly by
// the Go marshaller, and re-seals with the recorded randomness.
func checkEnvelope(t *testing.T, v envelopeVector) (any, Keys) {
	t.Helper()
	env := mustB64(t, v.Envelope)
	plain, keys, err := OpenEnvelope(env, mustB64(t, v.LinkKey), pw(v.Password))
	if err != nil {
		t.Fatalf("%s: open: %v", v.Name, err)
	}
	for _, form := range v.PasswordForms {
		if _, _, ferr := OpenEnvelope(env, mustB64(t, v.LinkKey), form); ferr != nil {
			t.Fatalf("%s: open with equivalent password %q: %v", v.Name, form, ferr)
		}
	}
	if string(plain) != v.Payload {
		t.Fatalf("%s: payload\n got %s\nwant %s", v.Name, plain, v.Payload)
	}
	p, err := ParsePayload(plain)
	if err != nil {
		t.Fatalf("%s: parse: %v", v.Name, err)
	}
	if got := marshalPayload(t, p); string(got) != v.Payload {
		t.Fatalf("%s: Go marshal differs from JSON.stringify\n got %s\nwant %s", v.Name, got, v.Payload)
	}
	for _, form := range append([]string{pw(v.Password)}, v.PasswordForms...) {
		again, _, err := SealEnvelopeWith(bytes.NewReader(mustB64(t, v.Random)), plain, mustB64(t, v.LinkKey), form)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(again, env) {
			t.Fatalf("%s: re-sealed envelope differs (password %q)", v.Name, form)
		}
	}
	return p, keys
}

func checkFile(t *testing.T, v fileVector) {
	t.Helper()
	p, keys := checkEnvelope(t, v.envelopeVector)
	meta, ok := p.(*FilePayload)
	if !ok || meta.Nonce != v.Nonce || meta.ChunkSize != v.ChunkSize {
		t.Fatalf("%s: file payload %+v", v.Name, p)
	}
	stream := mustB64(t, v.Stream)
	var out bytes.Buffer
	n, err := DecryptStream(&out, bytes.NewReader(stream), keys.File, meta.Nonce, meta.ChunkSize)
	if err != nil {
		t.Fatalf("%s: decrypt stream: %v", v.Name, err)
	}
	plain := mustB64(t, v.Plaintext)
	if n != meta.Size || !bytes.Equal(out.Bytes(), plain) {
		t.Fatalf("%s: plaintext mismatch", v.Name)
	}
	var enc bytes.Buffer
	if err := EncryptStream(&enc, bytes.NewReader(plain), int64(len(plain)), keys.File, meta.Nonce, meta.ChunkSize); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(enc.Bytes(), stream) || int64(enc.Len()) != v.EncryptedSize || EncryptedSize(int64(len(plain)), meta.ChunkSize) != v.EncryptedSize {
		t.Fatalf("%s: re-encrypted stream differs", v.Name)
	}
}

func checkRequest(t *testing.T, r requestVector) {
	t.Helper()
	priv, err := NewRequestPrivateKey(mustB64(t, r.ECPrivateKey), mustB64(t, r.PQSeed))
	if err != nil {
		t.Fatalf("%s: %v", r.Name, err)
	}
	if B64.EncodeToString(priv.PublicKey()) != r.RequestPublicKey {
		t.Fatalf("%s: public key mismatch", r.Name)
	}
	if Fingerprint(mustB64(t, r.RequestPublicKey)) != r.Fingerprint {
		t.Fatalf("%s: fingerprint mismatch", r.Name)
	}
	k, err := RecoverResponseKey(r.RequestID, priv, mustB64(t, r.ResponseKeyMaterial))
	if err != nil {
		t.Fatalf("%s: %v", r.Name, err)
	}
	if B64.EncodeToString(k) != r.LinkKey {
		t.Fatalf("%s: requester-side link key mismatch", r.Name)
	}
	eph, err := ParsePrivateKeyPKCS8(mustB64(t, r.EphemeralPrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	k2, mat, err := ResponseKeyWith(r.RequestID, mustB64(t, r.RequestPublicKey), eph, fixedEncaps(mustB64(t, r.EncapsRandom)))
	if err != nil {
		t.Fatal(err)
	}
	if B64.EncodeToString(mat) != r.ResponseKeyMaterial {
		t.Fatalf("%s: responder-side key material mismatch", r.Name)
	}
	if !bytes.Equal(k2, k) {
		t.Fatalf("%s: responder-side link key mismatch", r.Name)
	}
}

func TestTypeScriptVectors(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(tsVectors)
	if err != nil {
		t.Fatalf("%v (generate with: cd web && npx vitest run src/crypto/vectors.test.ts)", err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatal(err)
	}
	if len(vf.Envelopes) < 5 || len(vf.Files) < 4 || len(vf.Requests) < 1 {
		t.Fatalf("vector file is incomplete: %d/%d/%d", len(vf.Envelopes), len(vf.Files), len(vf.Requests))
	}
	for _, v := range vf.Envelopes {
		t.Run(v.Name, func(t *testing.T) {
			t.Parallel()
			checkEnvelope(t, v)
		})
	}
	for _, v := range vf.Files {
		t.Run(v.Name, func(t *testing.T) {
			t.Parallel()
			checkFile(t, v)
		})
	}
	for _, r := range vf.Requests {
		t.Run(r.Name, func(t *testing.T) {
			t.Parallel()
			checkRequest(t, r)
		})
	}
}

// fixedBytes matches the TypeScript generator's deterministic byte streams.
func fixedBytes(seed, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte((seed*31 + i*7 + (i >> 8)) & 0xff) // the generator's bytes wrap modulo 256
	}
	return out
}

func strp(s string) *string { return &s }

// generateGoVectors builds testdata/crypto-vectors-go.json deterministically.
func generateGoVectors(t *testing.T) vectorFile {
	t.Helper()
	vf := vectorFile{Comment: "Generated by internal/hushcrypto/vectors_test.go (UPDATE_VECTORS=1). Do not edit."}
	seal := func(name string, payload []byte, linkKey []byte, password *string, seed int) envelopeVector {
		n := 12
		if password != nil {
			n += SaltSize
		}
		random := fixedBytes(seed, n)
		env, _, err := SealEnvelopeWith(bytes.NewReader(random), payload, linkKey, pw(password))
		if err != nil {
			t.Fatal(err)
		}
		return envelopeVector{Name: name, LinkKey: B64.EncodeToString(linkKey), Password: password, Random: B64.EncodeToString(random), Payload: string(payload), Envelope: B64.EncodeToString(env)}
	}
	texts := []struct {
		name, text string
		password   *string
	}{
		{"go empty", "", nil},
		{"go unicode", "Grüße aus Go 🔑 — \"quoted\" \\ back\nslash\u0002 <tag>&amp;  ", nil},
		{"go password", "go secret", strp("Passwoerd-go")},
	}
	for i, tc := range texts {
		p, _ := TextPayload{Text: tc.text}.Marshal()
		vf.Envelopes = append(vf.Envelopes, seal(tc.name, p, fixedBytes(700+i, 32), tc.password, 800+i))
	}
	{
		// Sealed with the decomposed (NFD) spelling; the precomposed (NFC)
		// spelling must open it as well, in Go and in the browser.
		nfd, nfc := "cafe\u0301-A\u030a", "caf\u00e9-\u00c5"
		p, _ := TextPayload{Text: "nfc password"}.Marshal()
		ev := seal("go nfd password", p, fixedBytes(750, 32), &nfd, 850)
		ev.PasswordForms = []string{nfc}
		vf.Envelopes = append(vf.Envelopes, ev)
	}
	files := []struct {
		name            string
		size, chunkSize int
		note            string
		password        *string
	}{
		{"go file small", 3, 8, "", nil},
		{"go file exact", 24, 8, "drei Blöcke", nil},
		{"go file multi", 41, 8, "", nil},
		{"go file empty", 0, 8, "", nil},
		{"go file password", 17, 8, "pw", strp("file pw")},
	}
	for i, tc := range files {
		linkKey := fixedBytes(900+i, 32)
		plain := fixedBytes(1000+i, tc.size)
		nonce := B64.EncodeToString(fixedBytes(1100+i, FileNonceSize))
		meta := FilePayload{Name: "go-" + tc.name + ".bin", Mime: "application/x-test", Size: int64(tc.size), ChunkSize: tc.chunkSize, Nonce: nonce, Note: tc.note}
		pj, _ := meta.Marshal()
		ev := seal(tc.name, pj, linkKey, tc.password, 1200+i)
		var salt []byte
		if tc.password != nil {
			salt = mustB64(t, ev.Random)[:SaltSize]
		}
		keys, err := DeriveKeys(linkKey, pw(tc.password), salt)
		if err != nil {
			t.Fatal(err)
		}
		var stream bytes.Buffer
		if err := EncryptStream(&stream, bytes.NewReader(plain), int64(tc.size), keys.File, nonce, tc.chunkSize); err != nil {
			t.Fatal(err)
		}
		vf.Files = append(vf.Files, fileVector{envelopeVector: ev, ChunkSize: tc.chunkSize, Nonce: nonce,
			Plaintext: B64.EncodeToString(plain), Stream: B64.EncodeToString(stream.Bytes()), EncryptedSize: int64(stream.Len())})
	}
	for i, id := range []string{"go-request", "Q2xpLXJlcXVlc3QtMDAx"} {
		ec, err := ecdh.P256().NewPrivateKey(fixedBytes(1300+i, 32))
		if err != nil {
			t.Fatal(err)
		}
		priv, err := newRequestPrivateKey(ec, fixedBytes(1500+i, PQSeedSize))
		if err != nil {
			t.Fatal(err)
		}
		eph, err := ecdh.P256().NewPrivateKey(fixedBytes(1400+i, 32))
		if err != nil {
			t.Fatal(err)
		}
		random := fixedBytes(1600+i, 32)
		k, mat, err := ResponseKeyWith(id, priv.PublicKey(), eph, fixedEncaps(random))
		if err != nil {
			t.Fatal(err)
		}
		ecDER, _ := priv.ECPKCS8()
		ephDER, _ := x509.MarshalPKCS8PrivateKey(eph)
		vf.Requests = append(vf.Requests, requestVector{Name: "go " + id, RequestID: id,
			ECPrivateKey: B64.EncodeToString(ecDER), PQSeed: B64.EncodeToString(priv.PQSeed()),
			RequestPublicKey: B64.EncodeToString(priv.PublicKey()), EphemeralPrivateKey: B64.EncodeToString(ephDER),
			EncapsRandom: B64.EncodeToString(random), ResponseKeyMaterial: B64.EncodeToString(mat),
			LinkKey: B64.EncodeToString(k), Fingerprint: Fingerprint(priv.PublicKey())})
	}
	return vf
}

func TestGoVectors(t *testing.T) {
	t.Parallel()

	fresh := generateGoVectors(t)
	if os.Getenv("UPDATE_VECTORS") == "1" {
		b, err := json.MarshalIndent(fresh, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(goVectors), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goVectors, append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(goVectors)
	if err != nil {
		t.Fatalf("%v (generate with: UPDATE_VECTORS=1 go test ./internal/hushcrypto/)", err)
	}
	var committed vectorFile
	if err := json.Unmarshal(raw, &committed); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(fresh, committed) {
		t.Fatal("Go no longer reproduces testdata/crypto-vectors-go.json (regenerate only for an intentional format change)")
	}
	// The committed vectors also pass the same checks as the TypeScript ones.
	for _, v := range committed.Envelopes {
		checkEnvelope(t, v)
	}
	for _, v := range committed.Files {
		checkFile(t, v)
	}
	for _, r := range committed.Requests {
		checkRequest(t, r)
	}
}
