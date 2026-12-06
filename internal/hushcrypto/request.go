package hushcrypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"io"
)

// Secret requests (DESIGN §1.4): a hybrid P-256 ECDH + ML-KEM-768 key
// exchange. The reply's link key stays secret as long as either algorithm
// holds.
const (
	RequestKeyVersion = 0x02
	P256PublicKeySize = 65
	// RequestPublicKeySize is 0x02 || P-256 raw (65) || ML-KEM-768 ek (1184).
	RequestPublicKeySize = 1 + P256PublicKeySize + mlkem.EncapsulationKeySize768
	// ResponseKeyMaterialSize is 0x02 || ephemeral P-256 raw (65) || ML-KEM-768 ciphertext (1088).
	ResponseKeyMaterialSize = 1 + P256PublicKeySize + mlkem.CiphertextSize768
	PQSeedSize              = mlkem.SeedSize
	// FingerprintChars is the length of b64u(SHA-256(requestPublicKey)).
	FingerprintChars  = 43
	requestInfoPrefix = "hush/v2 request "
)

var (
	ErrRequestKey     = errors.New("invalid request public key (expected a hybrid P-256 + ML-KEM-768 key)")
	ErrResponseKeyMat = errors.New("invalid reply key material")
)

// ParseP256PublicKey parses a raw uncompressed P-256 public key (65 bytes),
// including the on-curve check.
func ParseP256PublicKey(raw []byte) (*ecdh.PublicKey, error) {
	if len(raw) != P256PublicKeySize || raw[0] != 0x04 {
		return nil, errors.New("invalid P-256 public key")
	}
	return ecdh.P256().NewPublicKey(raw)
}

// ParsePrivateKeyPKCS8 parses the browser's PKCS#8 P-256 private key.
func ParsePrivateKeyPKCS8(der []byte) (*ecdh.PrivateKey, error) {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	switch k := k.(type) {
	case *ecdsa.PrivateKey:
		return k.ECDH()
	case *ecdh.PrivateKey:
		if k.Curve() == ecdh.P256() {
			return k, nil
		}
	}
	return nil, errors.New("not a P-256 private key")
}

// RequestPublicKey is a parsed requestPublicKey.
type RequestPublicKey struct {
	EC  *ecdh.PublicKey
	PQ  *mlkem.EncapsulationKey768
	raw []byte
}

// Bytes returns the 1250-byte wire form.
func (k *RequestPublicKey) Bytes() []byte { return bytes.Clone(k.raw) }

// ParseRequestPublicKey validates and splits a requestPublicKey: version,
// length, the P-256 point and the ML-KEM-768 modulus check.
func ParseRequestPublicKey(b []byte) (*RequestPublicKey, error) {
	if len(b) != RequestPublicKeySize || b[0] != RequestKeyVersion {
		return nil, ErrRequestKey
	}
	ec, err := ParseP256PublicKey(b[1 : 1+P256PublicKeySize])
	if err != nil {
		return nil, ErrRequestKey
	}
	pq, err := mlkem.NewEncapsulationKey768(b[1+P256PublicKeySize:])
	if err != nil {
		return nil, ErrRequestKey
	}
	return &RequestPublicKey{EC: ec, PQ: pq, raw: bytes.Clone(b)}, nil
}

// ParseResponseKeyMaterial validates and splits a responseKeyMaterial. The
// ML-KEM ciphertext can only be checked for length.
func ParseResponseKeyMaterial(b []byte) (eph *ecdh.PublicKey, pqCiphertext []byte, err error) {
	if len(b) != ResponseKeyMaterialSize || b[0] != RequestKeyVersion {
		return nil, nil, ErrResponseKeyMat
	}
	eph, err = ParseP256PublicKey(b[1 : 1+P256PublicKeySize])
	if err != nil {
		return nil, nil, ErrResponseKeyMat
	}
	return eph, b[1+P256PublicKeySize:], nil
}

// RequestPrivateKey holds both private halves of a request.
type RequestPrivateKey struct {
	EC   *ecdh.PrivateKey
	PQ   *mlkem.DecapsulationKey768
	seed []byte
}

// NewRequestPrivateKey rebuilds a request key from the browser's stored
// PKCS#8 P-256 key and 64-byte ML-KEM seed.
func NewRequestPrivateKey(ecPKCS8, pqSeed []byte) (*RequestPrivateKey, error) {
	ec, err := ParsePrivateKeyPKCS8(ecPKCS8)
	if err != nil {
		return nil, err
	}
	return newRequestPrivateKey(ec, pqSeed)
}

func newRequestPrivateKey(ec *ecdh.PrivateKey, pqSeed []byte) (*RequestPrivateKey, error) {
	pq, err := mlkem.NewDecapsulationKey768(pqSeed)
	if err != nil {
		return nil, err
	}
	return &RequestPrivateKey{EC: ec, PQ: pq, seed: bytes.Clone(pqSeed)}, nil
}

// GenerateRequestKey creates a fresh request key pair. r supplies the P-256
// key and the ML-KEM seed (nil = crypto/rand).
func GenerateRequestKey(r io.Reader) (*RequestPrivateKey, error) {
	if r == nil {
		r = rand.Reader
	}
	ec, err := ecdh.P256().GenerateKey(r)
	if err != nil {
		return nil, err
	}
	seed := make([]byte, PQSeedSize)
	if _, err := io.ReadFull(r, seed); err != nil {
		return nil, err
	}
	return newRequestPrivateKey(ec, seed)
}

// PublicKey returns the 1250-byte requestPublicKey.
func (k *RequestPrivateKey) PublicKey() []byte {
	out := make([]byte, 0, RequestPublicKeySize)
	out = append(out, RequestKeyVersion)
	out = append(out, k.EC.PublicKey().Bytes()...)
	return append(out, k.PQ.EncapsulationKey().Bytes()...)
}

// ECPKCS8 returns the P-256 private key as PKCS#8 (the browser's storage format).
func (k *RequestPrivateKey) ECPKCS8() ([]byte, error) { return x509.MarshalPKCS8PrivateKey(k.EC) }

// PQSeed returns the 64-byte ML-KEM seed.
func (k *RequestPrivateKey) PQSeed() []byte { return bytes.Clone(k.seed) }

// combine is the X-Wing-style transcript-bound combiner of §1.4.
func combine(requestID string, ssPQ, ssEC, requestPub, material []byte) ([]byte, error) {
	salt := sha256.Sum256(append(bytes.Clone(requestPub), material...))
	ikm := append(bytes.Clone(ssPQ), ssEC...)
	return hkdf.Key(sha256.New, ikm, salt[:], requestInfoPrefix+requestID, LinkKeySize)
}

// Encapsulator performs ML-KEM-768 encapsulation; production code uses
// (*mlkem.EncapsulationKey768).Encapsulate, tests inject fixed randomness.
type Encapsulator func(ek *mlkem.EncapsulationKey768) (sharedKey, ciphertext []byte, err error)

func defaultEncaps(ek *mlkem.EncapsulationKey768) ([]byte, []byte, error) {
	ss, ct := ek.Encapsulate()
	return ss, ct, nil
}

// CreateResponseKey is the responder side of §1.4: it derives the reply's
// link key and the key material sent as `ephemeralPublicKey`. r supplies the
// ephemeral P-256 key (nil = crypto/rand).
func CreateResponseKey(r io.Reader, requestID string, requestPub []byte) (linkKey, material []byte, err error) {
	if r == nil {
		r = rand.Reader
	}
	eph, err := ecdh.P256().GenerateKey(r)
	if err != nil {
		return nil, nil, err
	}
	return ResponseKeyWith(requestID, requestPub, eph, nil)
}

// ResponseKeyWith is the deterministic responder core: a given ephemeral key
// and encapsulator (nil = the real, randomised ML-KEM encapsulation).
func ResponseKeyWith(requestID string, requestPub []byte, eph *ecdh.PrivateKey, encaps Encapsulator) (linkKey, material []byte, err error) {
	pub, err := ParseRequestPublicKey(requestPub)
	if err != nil {
		return nil, nil, err
	}
	if eph.Curve() != ecdh.P256() {
		return nil, nil, errors.New("ephemeral key must be P-256")
	}
	if encaps == nil {
		encaps = defaultEncaps
	}
	ssPQ, ct, err := encaps(pub.PQ)
	if err != nil {
		return nil, nil, err
	}
	ssEC, err := eph.ECDH(pub.EC)
	if err != nil {
		return nil, nil, err
	}
	material = make([]byte, 0, ResponseKeyMaterialSize)
	material = append(material, RequestKeyVersion)
	material = append(material, eph.PublicKey().Bytes()...)
	material = append(material, ct...)
	k, err := combine(requestID, ssPQ, ssEC, pub.raw, material)
	return k, material, err
}

// RecoverResponseKey is the requester side: it recovers the reply's link key
// from both private halves and the responder's key material. A tampered
// ML-KEM ciphertext yields a different key (implicit rejection), so the reply
// then fails AES-GCM authentication.
func RecoverResponseKey(requestID string, priv *RequestPrivateKey, material []byte) ([]byte, error) {
	eph, ct, err := ParseResponseKeyMaterial(material)
	if err != nil {
		return nil, err
	}
	ssPQ, err := priv.PQ.Decapsulate(ct)
	if err != nil {
		return nil, err
	}
	ssEC, err := priv.EC.ECDH(eph)
	if err != nil {
		return nil, err
	}
	return combine(requestID, ssPQ, ssEC, priv.PublicKey(), material)
}

// Fingerprint is b64u(SHA-256(requestPublicKey)): the full 256 bits, 43 chars.
func Fingerprint(requestPub []byte) string {
	h := sha256.Sum256(requestPub)
	return B64.EncodeToString(h[:])
}

// FingerprintsMatch compares two fingerprints in constant time.
func FingerprintsMatch(a, b string) bool {
	return len(a) == FingerprintChars && len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
