package server

import (
	"bytes"
	"strings"
	"testing"
)

// Hybrid request key validation (DESIGN §1.4 "Server validation").

func badRequestKeys(t *testing.T) map[string][]byte {
	t.Helper()
	good := rawRequestKey()
	if len(good) != 1250 || good[0] != 2 || !validRequestPublicKey(good) {
		t.Fatalf("fixture key %d bytes", len(good))
	}
	mod := func(f func(b []byte) []byte) []byte { return f(bytes.Clone(good)) }
	return map[string][]byte{
		"empty":             {},
		"v1 65-byte P-256":  good[1:66],
		"v1 with prefix":    append([]byte{4}, good[2:66]...),
		"one byte short":    good[:1249],
		"one byte long":     append(bytes.Clone(good), 0),
		"version 0":         mod(func(b []byte) []byte { b[0] = 0; return b }),
		"version 1":         mod(func(b []byte) []byte { b[0] = 1; return b }),
		"version 3":         mod(func(b []byte) []byte { b[0] = 3; return b }),
		"compressed point":  mod(func(b []byte) []byte { b[1] = 2; return b }),
		"P-256 off curve":   mod(func(b []byte) []byte { b[65] ^= 1; return b }),
		"P-256 zero point":  mod(func(b []byte) []byte { clear(b[2:66]); return b }),
		"ML-KEM modulus":    mod(func(b []byte) []byte { b[66], b[67] = 0xff, 0xff; return b }), // coefficient 4095 >= q
		"ML-KEM last coeff": mod(func(b []byte) []byte { b[66+1150], b[66+1151] = 0xff, 0xff; return b }),
		"all zero":          make([]byte, 1250),
	}
}

func badReplyKeyMaterial(t *testing.T) map[string][]byte {
	t.Helper()
	good := rawReplyKeyMaterial()
	if len(good) != 1154 || good[0] != 2 || !validResponseKeyMaterial(good) {
		t.Fatalf("fixture material %d bytes", len(good))
	}
	mod := func(f func(b []byte) []byte) []byte { return f(bytes.Clone(good)) }
	return map[string][]byte{
		"empty":            {},
		"v1 65-byte P-256": good[1:66],
		"one byte short":   good[:1153],
		"one byte long":    append(bytes.Clone(good), 0),
		"request key":      rawRequestKey(),
		"version 1":        mod(func(b []byte) []byte { b[0] = 1; return b }),
		"version 3":        mod(func(b []byte) []byte { b[0] = 3; return b }),
		"compressed point": mod(func(b []byte) []byte { b[1] = 3; return b }),
		"P-256 off curve":  mod(func(b []byte) []byte { b[65] ^= 1; return b }),
	}
}

func TestValidateHybridKeys(t *testing.T) {
	t.Parallel()

	for name, k := range badRequestKeys(t) {
		if validRequestPublicKey(k) {
			t.Errorf("request key %s accepted", name)
		}
	}
	for name, m := range badReplyKeyMaterial(t) {
		if validResponseKeyMaterial(m) {
			t.Errorf("reply key material %s accepted", name)
		}
	}
	// The ML-KEM ciphertext is opaque: any bytes there are accepted.
	m := rawReplyKeyMaterial()
	for i := 66; i < len(m); i++ {
		m[i] = 0xff
	}
	if !validResponseKeyMaterial(m) {
		t.Fatal("ciphertext content must not be validated")
	}
}

func TestRequestKeyValidationOverAPI(t *testing.T) {
	t.Parallel()

	e := newEnv(t, nil)
	cr := createRequest(t, e)
	tok := []string{"X-Request-Token", cr.ManageToken}
	for name, k := range badRequestKeys(t) {
		body := map[string]any{"publicKey": b64u.EncodeToString(k), "replyVerifier": replyVerifier(), "expiresIn": 3600, "responseExpiresIn": 3600}
		r := e.do("POST", "/api/requests", body)
		if r.status != 400 || !strings.Contains(string(r.body), "ML-KEM-768") {
			t.Errorf("create with %s: %d %s", name, r.status, r.body)
		}
		if r := e.do("PUT", "/api/requests/"+cr.ID+"/key", map[string]any{"publicKey": b64u.EncodeToString(k)}, tok...); r.status != 400 {
			t.Errorf("PUT key %s: %d %s", name, r.status, r.body)
		}
	}
	for name, m := range badReplyKeyMaterial(t) {
		if r := respond(e, cr.ID, "ephemeralPublicKey", b64u.EncodeToString(m)); r.status != 400 {
			t.Errorf("respond with %s: %d %s", name, r.status, r.body)
		}
	}
	// None of the rejected attempts changed or consumed the request.
	var st map[string]any
	e.do("GET", "/api/requests/"+cr.ID+"/response", nil, tok...).json(&st)
	if st["status"] != "open" {
		t.Fatalf("request consumed by a rejected reply: %+v", st)
	}
	// Full-size valid keys fit the body limits of create, PUT key and respond.
	key := requestKey()
	if r := e.do("PUT", "/api/requests/"+cr.ID+"/key", map[string]any{"publicKey": key}, tok...); r.status != 204 {
		t.Fatalf("PUT valid key: %d %s", r.status, r.body)
	}
	var pub map[string]any
	e.do("GET", "/api/requests/"+cr.ID, nil, replyAuth()...).json(&pub)
	if pub["publicKey"] != key {
		t.Fatal("public key not returned verbatim")
	}
	mat := replyKeyMaterial()
	if r := respond(e, cr.ID, "ephemeralPublicKey", mat, "keyVersion", 2); r.status != 201 {
		t.Fatalf("respond with valid material: %d %s", r.status, r.body)
	}
	e.do("GET", "/api/requests/"+cr.ID+"/response", nil, tok...).json(&st)
	if st["status"] != "fulfilled" || st["ephemeralPublicKey"] != mat {
		t.Fatalf("material not returned verbatim: %+v", st)
	}
}
