// Package hushcrypto is the Go implementation of Hush's client-side
// cryptography (docs/DESIGN.md §1). It is byte-compatible with the browser
// implementation in web/src/crypto and is used by the hush-cli client and by
// cross-implementation tests.
//
// The server never uses this package: it never sees keys or plaintext.
package hushcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/text/unicode/norm"
)

const (
	Version          = 0x01
	FlagPassword     = 0x01
	LinkKeySize      = 32
	SaltSize         = 16
	IVSize           = 12
	TagSize          = 16
	PBKDF2Iterations = 600_000
	DefaultChunkSize = 1 << 20
	// MaxChunkSize bounds the sender-chosen chunk size: decryption allocates
	// one chunk, so a huge value would be a memory DoS against the recipient
	// (and would defeat constant-memory streaming).
	MaxChunkSize  = 64 << 20
	FileNonceSize = 8
)

var hkdfSalt = []byte("hush/v1")

// Decryption failures, matching the browser's DecryptFailure reasons.
var (
	ErrMalformed          = errors.New("malformed envelope")
	ErrUnsupportedVersion = errors.New("unsupported envelope version")
	ErrPasswordRequired   = errors.New("this secret needs a password")
	ErrWrongKey           = errors.New("decryption failed: wrong key or password, or the data was modified")
)

// B64 is base64url without padding, as used everywhere in Hush.
var B64 = base64.RawURLEncoding

// b64Strict rejects non-zero spare bits (non-canonical encodings).
var b64Strict = base64.RawURLEncoding.Strict()

// DecodeB64Strict is the one base64url rule for every API field and link
// component (server, CLI and browser alike): only [A-Za-z0-9_-], no
// padding, no whitespace anywhere, and canonical (the spare bits of the
// last character are zero, so every byte string has exactly one encoding).
// Go's decoder alone would skip embedded CR/LF.
//
// Go's decoder rejects every other byte outside the alphabet (padding
// included, as the encoding has none), so the only extra check is a
// vectorised search for CR and LF: a per-byte alphabet test would cost more
// than the decode itself on large envelopes (its branches mispredict on
// random data). The per-byte scan runs only on failure, for the message.
func DecodeB64Strict(s string) ([]byte, error) {
	if strings.IndexByte(s, '\n') < 0 && strings.IndexByte(s, '\r') < 0 {
		if b, err := b64Strict.DecodeString(s); err == nil {
			return b, nil
		}
	}
	if i := invalidB64Char(s); i >= 0 {
		return nil, fmt.Errorf("invalid base64url character at offset %d", i)
	}
	return nil, errors.New("invalid base64url (wrong length or non-canonical)")
}

// invalidB64Char returns the offset of the first byte of s outside the
// base64url alphabet, or -1.
func invalidB64Char(s string) int {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
			return i
		}
	}
	return -1
}

// DecodeB64 is DecodeB64Strict (kept for existing callers).
func DecodeB64(s string) ([]byte, error) { return DecodeB64Strict(s) }

// TrimASCIISpace trims ASCII whitespace only (for whole user-pasted links).
func TrimASCIISpace(s string) string { return strings.Trim(s, " \t\n\r\f\v") }

// Keys are the per-secret AES-256-GCM keys.
type Keys struct {
	Meta []byte // envelope key
	File []byte // file stream key
}

// DeriveKeys implements §1.1 (password NFC-normalised). password == "" means
// no password (salt ignored).
func DeriveKeys(linkKey []byte, password string, salt []byte) (Keys, error) {
	if len(linkKey) != LinkKeySize {
		return Keys{}, fmt.Errorf("link key must be %d bytes", LinkKeySize)
	}
	ikm := linkKey
	if password != "" {
		if len(salt) != SaltSize {
			return Keys{}, fmt.Errorf("password derivation needs a %d-byte salt", SaltSize)
		}
		// §1.1: the password is Unicode-NFC-normalised first, so "é" typed
		// as one code point or as e + combining accent derives the same key.
		pwk, err := pbkdf2.Key(sha256.New, norm.NFC.String(password), salt, PBKDF2Iterations, 32)
		if err != nil {
			return Keys{}, err
		}
		ikm = append(append([]byte{}, linkKey...), pwk...)
	}
	meta, err := hkdf.Key(sha256.New, ikm, hkdfSalt, "meta", 32)
	if err != nil {
		return Keys{}, err
	}
	file, err := hkdf.Key(sha256.New, ikm, hkdfSalt, "file", 32)
	if err != nil {
		return Keys{}, err
	}
	return Keys{Meta: meta, File: file}, nil
}

func gcm(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// NewLinkKey returns a fresh random 32-byte link key.
func NewLinkKey() []byte {
	k := make([]byte, LinkKeySize)
	rand.Read(k)
	return k
}

// SealEnvelope encrypts plaintext (the payload JSON) into an envelope (§1.2)
// using crypto/rand. See SealEnvelopeWith.
func SealEnvelope(plaintext, linkKey []byte, password string) ([]byte, Keys, error) {
	return SealEnvelopeWith(rand.Reader, plaintext, linkKey, password)
}

// SealEnvelopeWith is SealEnvelope with an explicit randomness source. It
// reads the PBKDF2 salt (if password != "") and then the IV, in the same
// order as the browser, so fixed test vectors reproduce byte for byte.
func SealEnvelopeWith(r io.Reader, plaintext, linkKey []byte, password string) ([]byte, Keys, error) {
	header := []byte{Version, 0}
	var salt []byte
	if password != "" {
		salt = make([]byte, SaltSize)
		if _, err := io.ReadFull(r, salt); err != nil {
			return nil, Keys{}, err
		}
		header[1] = FlagPassword
		header = append(header, salt...)
	}
	keys, err := DeriveKeys(linkKey, password, salt)
	if err != nil {
		return nil, Keys{}, err
	}
	iv := make([]byte, IVSize)
	if _, err = io.ReadFull(r, iv); err != nil {
		return nil, Keys{}, err
	}
	a, err := gcm(keys.Meta)
	if err != nil {
		return nil, Keys{}, err
	}
	out := make([]byte, 0, len(header)+IVSize+len(plaintext)+TagSize)
	out = append(out, header...)
	out = append(out, iv...)
	return a.Seal(out, iv, plaintext, header), keys, nil
}

// EnvelopeInfo is the unauthenticated header of an envelope.
type EnvelopeInfo struct {
	PasswordProtected bool
	header, salt, iv  []byte
	ciphertext        []byte
}

// ParseEnvelope reads an envelope's header without decrypting it.
func ParseEnvelope(env []byte) (EnvelopeInfo, error) {
	if len(env) < 2 {
		return EnvelopeInfo{}, ErrMalformed
	}
	if env[0] != Version {
		return EnvelopeInfo{}, ErrUnsupportedVersion
	}
	flags := env[1]
	if flags&^FlagPassword != 0 {
		return EnvelopeInfo{}, ErrMalformed
	}
	pw := flags&FlagPassword != 0
	hl := 2
	if pw {
		hl += SaltSize
	}
	if len(env) < hl+IVSize+TagSize {
		return EnvelopeInfo{}, ErrMalformed
	}
	info := EnvelopeInfo{PasswordProtected: pw, header: env[:hl], iv: env[hl : hl+IVSize], ciphertext: env[hl+IVSize:]}
	if pw {
		info.salt = env[2:hl]
	}
	return info, nil
}

// OpenEnvelope decrypts an envelope and returns the payload JSON and keys.
func OpenEnvelope(env, linkKey []byte, password string) ([]byte, Keys, error) {
	info, err := ParseEnvelope(env)
	if err != nil {
		return nil, Keys{}, err
	}
	if info.PasswordProtected && password == "" {
		return nil, Keys{}, ErrPasswordRequired
	}
	if len(linkKey) != LinkKeySize {
		return nil, Keys{}, ErrWrongKey
	}
	if !info.PasswordProtected {
		password = ""
	}
	keys, err := DeriveKeys(linkKey, password, info.salt)
	if err != nil {
		return nil, Keys{}, err
	}
	a, err := gcm(keys.Meta)
	if err != nil {
		return nil, Keys{}, err
	}
	plain, err := a.Open(nil, info.iv, info.ciphertext, info.header)
	if err != nil {
		return nil, Keys{}, ErrWrongKey
	}
	return plain, keys, nil
}
