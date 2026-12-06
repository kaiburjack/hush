package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// signer produces tamper-proof, expiring cookie values:
// b64u(json payload) "." b64u(HMAC-SHA256(key, purpose "|" payload)).
type signer struct{ key []byte }

var b64 = base64.RawURLEncoding

type envelope struct {
	Exp int64           `json:"exp"`
	V   json.RawMessage `json:"v"`
}

func (s signer) mac(purpose string, payload []byte) []byte {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(purpose))
	m.Write([]byte{'|'})
	m.Write(payload)
	return m.Sum(nil)
}

func (s signer) seal(purpose string, v any, ttl time.Duration) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(envelope{Exp: time.Now().Add(ttl).Unix(), V: raw})
	if err != nil {
		return "", err
	}
	return b64.EncodeToString(payload) + "." + b64.EncodeToString(s.mac(purpose, payload)), nil
}

var errBadToken = errors.New("invalid or expired token")

func (s signer) open(purpose, token string, v any) error {
	p, sig, ok := strings.Cut(token, ".")
	if !ok {
		return errBadToken
	}
	payload, err1 := b64.DecodeString(p)
	mac, err2 := b64.DecodeString(sig)
	if err1 != nil || err2 != nil || !hmac.Equal(mac, s.mac(purpose, payload)) {
		return errBadToken
	}
	var env envelope
	if err := json.Unmarshal(payload, &env); err != nil {
		return errBadToken
	}
	if time.Now().Unix() >= env.Exp {
		return errBadToken
	}
	return json.Unmarshal(env.V, v)
}
