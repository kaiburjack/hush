package hushcrypto

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
)

// Reply authorisation (docs/DESIGN.md §1.4, "Reply authorisation"). Both
// keys come from the request's label key, which travels only in the
// responder link's fragment: the server never sees it, and the label key
// survives a key rotation (PUT /api/requests/{id}/key replaces only the
// public key), so neither the token nor its verifier ever changes.
const (
	// ReplyTokenSize is the size of the reply token (X-Reply-Token, b64u).
	ReplyTokenSize = 32
	// ReplyMACSize is the size of a reply's MAC ("replyMac" in the payload, b64u).
	ReplyMACSize = 32

	replyTokenInfo = "hush/request/reply-token/v1"
	replyMACInfo   = "hush/request/reply-mac/v1"
)

// ErrReplyUnverified: a reply without a valid MAC under the link's label key.
// It was not made by someone holding the request link.
var ErrReplyUnverified = errors.New("this reply can't be verified: it was not made with the request link")

func replyKey(labelKey []byte, info string) ([]byte, error) {
	if len(labelKey) != LinkKeySize {
		return nil, fmt.Errorf("label key must be %d bytes", LinkKeySize)
	}
	return hkdf.Key(sha256.New, labelKey, hkdfSalt, info, 32)
}

// ReplyToken derives the responder's reply token from the label key:
// HKDF-SHA256(labelKey, salt "hush/v1", info "hush/request/reply-token/v1").
func ReplyToken(labelKey []byte) ([]byte, error) { return replyKey(labelKey, replyTokenInfo) }

// ReplyVerifier is what the server stores for a reply token: SHA-256(token).
func ReplyVerifier(token []byte) []byte {
	h := sha256.Sum256(token)
	return h[:]
}

// ReplyMAC is the MAC a responder puts into the reply's payload:
// HMAC-SHA256(HKDF-SHA256(labelKey, "hush/v1", "hush/request/reply-mac/v1"),
// utf8(requestID) || 0x00 || responseKeyMaterial). The key material decides
// the reply's link key, so the MAC binds everything encrypted under it.
func ReplyMAC(labelKey []byte, requestID string, material []byte) ([]byte, error) {
	k, err := replyKey(labelKey, replyMACInfo)
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, k)
	m.Write([]byte(requestID))
	m.Write([]byte{0})
	m.Write(material)
	return m.Sum(nil), nil
}

// VerifyReplyMAC checks a reply's "replyMac" (b64u) in constant time. It
// returns ErrReplyUnverified for a missing, malformed or wrong MAC.
func VerifyReplyMAC(labelKey []byte, requestID string, material []byte, mac string) error {
	got, err := DecodeB64Strict(mac)
	if err != nil || len(got) != ReplyMACSize {
		return ErrReplyUnverified
	}
	want, err := ReplyMAC(labelKey, requestID, material)
	if err != nil || subtle.ConstantTimeCompare(got, want) != 1 {
		return ErrReplyUnverified
	}
	return nil
}
