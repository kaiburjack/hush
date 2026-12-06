package server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
)

// Personal data the server must store to check access, show or send mail
// (restricted recipient, sender address, creator address, notification
// address and label, viewer address) is encrypted at rest with AES-256-GCM.
// The key is derived from auth.session_key and bound to one record
// (DESIGN §4.4), so a ciphertext can't be moved to another record, and
// anything that fails to decrypt fails closed. The recipient account pinned
// to a restricted secret is stored only as a keyed HMAC.
//
// What a database dump without the key still reveals: pseudonymous owner
// IDs (a hash of issuer and subject, the same for all of one user's
// records, so records can be grouped by owner), timestamps, expiry, sizes,
// view counts and flags. It reveals no email addresses and no plaintext.
//
// When auth.session_key is unset, a random key is used for the lifetime of
// the process: sealing works, but sealed data becomes unreadable after a
// restart (features that must survive restarts require a fixed key).

const piiVersion = 1

func (s *Server) piiKey(kind, id string) ([]byte, error) {
	return hkdf.Key(sha256.New, s.piiRoot, []byte("hush/v1"), "pii "+kind+" "+id, 32)
}

// pinFor is the stored form of the recipient account pinned to a restricted
// secret: hex(HMAC(piiKey("pin", id), subjectID)).
func (s *Server) pinFor(id, subject string) string {
	key, err := s.piiKey("pin", id)
	if err != nil {
		return ""
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(subject))
	return hex.EncodeToString(m.Sum(nil))
}

// pinMatches compares a stored pin with a subject in constant time.
func (s *Server) pinMatches(id, stored, subject string) bool {
	want := s.pinFor(id, subject)
	return want != "" && subtle.ConstantTimeCompare([]byte(stored), []byte(want)) == 1
}

// sealPII encrypts v (JSON) for the record kind/id.
func (s *Server) sealPII(kind, id string, v any) ([]byte, error) {
	key, err := s.piiKey(kind, id)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	out := append([]byte{piiVersion}, nonce...)
	return gcm.Seal(out, nonce, plain, []byte(kind+"/"+id)), nil
}

// openPII decrypts data sealed by sealPII for the same kind/id into v.
func (s *Server) openPII(kind, id string, data []byte, v any) error {
	key, err := s.piiKey(kind, id)
	if err != nil {
		return err
	}
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	if len(data) < 1+gcm.NonceSize()+gcm.Overhead() || data[0] != piiVersion {
		return errors.New("pii: malformed")
	}
	nonce := data[1 : 1+gcm.NonceSize()]
	plain, err := gcm.Open(nil, nonce, data[1+gcm.NonceSize():], []byte(kind+"/"+id))
	if err != nil {
		return errors.New("pii: cannot decrypt")
	}
	return json.Unmarshal(plain, v)
}

// codeMAC keys email-code hashes to the record, so a leaked database can't
// be used to brute-force the six digits offline.
func (s *Server) codeMAC(id, email, code string) []byte {
	key, err := s.piiKey("code", id)
	if err != nil {
		return nil
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(email + "\x00" + code))
	return m.Sum(nil)
}

// secretPII is what a restricted / notifying secret keeps encrypted.
type secretPII struct {
	Recipient string `json:"r,omitempty"`
	Sender    string `json:"s,omitempty"`
}

// notifyPII is what a receipt or request keeps encrypted for a notification.
type notifyPII struct {
	Email string `json:"e"`
	Label string `json:"l,omitempty"`
}

// creatorPII is who created a receipt's secret or a request (an address,
// or "service:<name>" for API tokens).
type creatorPII struct {
	By string `json:"b"`
}

// sealCreator seals a creator for kind/id (nil when there is none or sealing fails).
func (s *Server) sealCreator(kind, id, by string) []byte {
	if by == "" {
		return nil
	}
	b, err := s.sealPII(kind, id, creatorPII{By: by})
	if err != nil {
		return nil
	}
	return b
}

// openCreator returns the creator sealed for kind/id, or "".
func (s *Server) openCreator(kind, id string, sealed []byte) string {
	if sealed == nil {
		return ""
	}
	var c creatorPII
	if s.openPII(kind, id, sealed, &c) != nil {
		return ""
	}
	return c.By
}

// viewerPII records who first opened a restricted secret (receipt).
type viewerPII struct {
	Email string `json:"e"`
}
