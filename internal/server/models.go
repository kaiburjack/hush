package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/HBTGmbH/hush/internal/hushcrypto"
	"github.com/HBTGmbH/hush/internal/store"
)

var b64u = base64.RawURLEncoding

// Stored representations (JSON in store.Record.Data). Short field names keep
// records compact; ciphertexts are opaque to the server. A secret's record
// is its JSON metadata followed by the raw ciphertext (see
// secretRec.encodeRecord).

const (
	fileNone      = ""
	filePending   = "pending"
	fileUploading = "uploading"
	fileReady     = "ready"
	fileClaimed   = "claimed"
)

type secretRec struct {
	// Ciphertext is stored raw after the JSON metadata, not in it.
	Ciphertext []byte `json:"-"`
	OneTime    bool   `json:"o"`
	Password   bool   `json:"p"`
	HasFile    bool   `json:"f,omitempty"`
	FileSize   int64  `json:"fs,omitempty"`
	FileState  string `json:"st,omitempty"`
	UploadHash []byte `json:"uh,omitempty"`
	ClaimHash  []byte `json:"ch,omitempty"`
	// DownloadToken gates downloads of multi-view files. It is stored as-is:
	// it is handed out on every open and protects nothing the record itself
	// (which already holds the ciphertext) doesn't.
	DownloadToken string    `json:"dt,omitempty"`
	CreatedAt     time.Time `json:"ca"`
	OwnerID       string    `json:"oi,omitempty"` // pseudonymous (auth subject hash)
	ReceiptID     string    `json:"r,omitempty"`
	RequestID     string    `json:"rq,omitempty"`
	Views         int       `json:"v,omitempty"`

	// RequireAuth: opening needs a signed-in, allow-listed user.
	RequireAuth bool `json:"ra,omitempty"`
	// Restricted: only the named recipient (or the sender) may open it.
	Restricted bool   `json:"rr,omitempty"`
	PII        []byte `json:"pi,omitempty"` // sealed secretPII
	// RecipientSub pins the first recipient account to open a restricted
	// secret; later views must come from the same account. Stored as
	// pinFor(id, subject), never the subject itself.
	RecipientSub string `json:"rsub,omitempty"`
	// Email-code state (restricted recipients outside allowed_domains).
	CodeMAC   []byte      `json:"cm,omitempty"`
	CodeExp   time.Time   `json:"ce,omitzero"`
	CodeFails int         `json:"cf,omitempty"`
	CodeSends []time.Time `json:"cs,omitempty"` // send times within the rate window
	CodeTotal int         `json:"ct,omitempty"`
	// FullExpiry: the file is still to be uploaded, so the record expires
	// at the end of limits.upload_window instead; once the upload completes
	// it expires at FullExpiry.
	FullExpiry time.Time `json:"fx,omitzero"`
	// UploadAttempt identifies the upload attempt that moved the file to
	// "uploading"; only that attempt may finish or revert it.
	// UploadProgress is when it started, refreshed while its bytes keep
	// arriving (uploadProgressEvery). Once that is older than
	// staleUploadAfter, another attempt by the upload-token holder may take
	// over (the instance that ran it crashed, or its revert failed).
	UploadAttempt  string    `json:"ua,omitempty"`
	UploadProgress time.Time `json:"us,omitzero"`
}

const (
	statusPending = "pending"
	statusViewed  = "viewed"
	statusBurned  = "burned"
	statusExpired = "expired"
	statusRevoked = "revoked"
)

type receiptRec struct {
	SecretID        string     `json:"s"`
	CreatedBy       []byte     `json:"cbs,omitempty"` // sealed creatorPII
	OwnerID         string     `json:"oi,omitempty"`
	CreatedAt       time.Time  `json:"ca"`
	SecretExpiresAt time.Time  `json:"se"`
	OneTime         bool       `json:"o"`
	HasFile         bool       `json:"f,omitempty"`
	Status          string     `json:"st"`
	Views           int        `json:"v,omitempty"`
	FirstViewedAt   *time.Time `json:"fv,omitempty"`
	LastViewedAt    *time.Time `json:"lv,omitempty"`
	Restricted      bool       `json:"rr,omitempty"`
	Viewer          []byte     `json:"vw,omitempty"` // sealed viewerPII (first view of a restricted secret)
	AccessMethod    string     `json:"am,omitempty"` // oidc | email_code
	Notify          []byte     `json:"nt,omitempty"` // sealed notifyPII; cleared at the first view
	CodesExhausted  bool       `json:"cx,omitempty"` // the secret's email-code budget is used up
}

const (
	reqOpen = "open"
	// reqFulfilling: answered with a file that is still being uploaded;
	// fulfilled once it arrives, reopened after limits.upload_window.
	reqFulfilling = "fulfilling"
	reqFulfilled  = "fulfilled"
	reqCancelled  = "cancelled"
	reqExpired    = "expired"
)

type requestRec struct {
	Label            []byte     `json:"l,omitempty"` // encrypted envelope (opaque)
	PublicKey        []byte     `json:"pk"`
	CreatedBy        []byte     `json:"cbs,omitempty"` // sealed creatorPII (shown as requestedBy)
	OwnerID          string     `json:"oi,omitempty"`  // auth.User.ID, for ownership
	CreatedAt        time.Time  `json:"ca"`
	ExpiresAt        time.Time  `json:"ea"` // deadline for responding
	ResponseTTL      int64      `json:"rt"` // seconds
	TokenHash        []byte     `json:"th"`
	Status           string     `json:"st"`
	ResponseSecretID string     `json:"rs,omitempty"`
	EphemeralKey     []byte     `json:"ek,omitempty"`
	FulfilledAt      *time.Time `json:"fa,omitempty"`
	Note             []byte     `json:"n,omitempty"`  // encrypted envelope (opaque)
	Notify           []byte     `json:"nt,omitempty"` // sealed notifyPII; cleared at fulfilment
	// KeyVersion counts key replacements (stored 0 = version 1). A reply
	// must name the version it was encrypted to (Yopass key_version).
	KeyVersion int `json:"kv,omitempty"`
	// ReplyStored: the file of the fulfilling reply was stored, so the
	// reply became (or was about to become) ready. Set before the reply
	// turns ready; a fulfilling request whose reply is gone reopens only
	// without it (settleFulfilling).
	ReplyStored bool `json:"rf,omitempty"`
	// ReplyVerifier is SHA-256 of the reply token, which the responder
	// derives from the link's label key and sends as X-Reply-Token to read
	// the request and to reply (DESIGN §1.4 "Reply authorisation"). Kept for
	// the request's lifetime (a fulfilled request still answers 409).
	ReplyVerifier []byte `json:"rv"`
}

func (rq *requestRec) keyVersion() int { return max(rq.KeyVersion, 1) }

// ---- (de)serialisation helpers ----

// A record type with a storage encoding of its own (otherwise JSON).
type (
	recordEncoder interface{ encodeRecord() []byte }
	recordDecoder interface{ decodeRecord(data []byte) error }
)

var errBadRecord = errors.New("malformed record")

// maxSecretMeta bounds a secret record's metadata length (it is a few
// hundred bytes).
const maxSecretMeta = 1 << 20

// encodeRecord stores a secret as uvarint(len(meta)) || meta || ciphertext,
// meta being the JSON of every other field: the ciphertext, nearly all of a
// large record, is neither base64-encoded nor JSON-escaped and parsed on its
// way to and from the store.
func (r secretRec) encodeRecord() []byte {
	meta, err := json.Marshal(r)
	if err != nil {
		panic(err) // a plain struct
	}
	if len(meta) > maxSecretMeta {
		// decodeRecord would refuse it; the request limits keep every field small.
		panic("secret record metadata exceeds maxSecretMeta")
	}
	out := make([]byte, 0, binary.MaxVarintLen64+len(meta)+len(r.Ciphertext))
	out = binary.AppendUvarint(out, uint64(len(meta)))
	out = append(out, meta...)
	return append(out, r.Ciphertext...)
}

// decodeRecord reverses encodeRecord. Ciphertext aliases data.
func (r *secretRec) decodeRecord(data []byte) error {
	n, k := binary.Uvarint(data)
	if k <= 0 || n > maxSecretMeta {
		return errBadRecord
	}
	end := k + int(n)
	if end > len(data) {
		return errBadRecord
	}
	if err := json.Unmarshal(data[k:end], r); err != nil {
		return err
	}
	r.Ciphertext = data[end:]
	return nil
}

func decodeRec[T any](r store.Record) (*T, error) {
	var v T
	if d, ok := any(&v).(recordDecoder); ok {
		if err := d.decodeRecord(r.Data); err != nil {
			return nil, err
		}
		return &v, nil
	}
	if err := json.Unmarshal(r.Data, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

func encodeRec(v any) []byte {
	if e, ok := v.(recordEncoder); ok {
		return e.encodeRecord()
	}
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // only plain structs are encoded
	}
	return b
}

// updateTyped atomically mutates a typed record. fn returns (nil, nil) to delete.
func updateTyped[T any](ctx context.Context, s store.Store, kind store.Kind, id string,
	fn func(cur *T, rec store.Record) (*T, *time.Time, error)) (*T, error) {
	var out *T
	_, err := s.Update(ctx, kind, id, func(rec store.Record) (*store.Record, error) {
		cur, err := decodeRec[T](rec)
		if err != nil {
			return nil, &corruptError{kind: kind, id: id, err: err}
		}
		next, exp, err := fn(cur, rec)
		if err != nil {
			return nil, err
		}
		out = next
		if next == nil {
			return nil, nil
		}
		rec.Data = encodeRec(next)
		if exp != nil {
			rec.ExpiresAt = *exp
		}
		return &rec, nil
	})
	return out, err
}

// ---- tokens ----

// newID returns a 128-bit random URL-safe identifier (22 chars).
func newID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return b64u.EncodeToString(b)
}

// newToken returns a 160-bit random URL-safe bearer token.
func newToken() string {
	b := make([]byte, 20)
	rand.Read(b)
	return b64u.EncodeToString(b)
}

func hashToken(t string) []byte {
	h := sha256.Sum256([]byte(t))
	return h[:]
}

func tokenMatches(token string, hash []byte) bool {
	return token != "" && len(hash) == sha256.Size && subtle.ConstantTimeCompare(hashToken(token), hash) == 1
}

// replyTokenMatches checks an X-Reply-Token header (b64u of 32 bytes)
// against a request's stored verifier, SHA-256(token), in constant time. A
// missing or malformed token, or a record without a verifier, never matches.
func replyTokenMatches(header string, verifier []byte) bool {
	tok, err := hushcrypto.DecodeB64Strict(header)
	if err != nil || len(tok) != replyTokenSize || len(verifier) != sha256.Size {
		return false
	}
	h := sha256.Sum256(tok)
	return subtle.ConstantTimeCompare(h[:], verifier) == 1
}

// replyTokenSize is the reply token's size (hushcrypto.ReplyTokenSize; the
// server never derives one, it only compares).
const replyTokenSize = 32

// receiptID derives the receipt record ID from the bearer token.
func receiptID(token string) string { return hex.EncodeToString(hashToken(token)) }

// ---- validation ----

func (s *Server) validExpiry(sec int64) bool {
	if sec <= 0 || sec > int64(s.cfg.Limits.MaxExpiry.D()/time.Second) {
		return false
	}
	return s.cfg.AllowedExpiry(time.Duration(sec) * time.Second)
}

// maxEncryptedFile is the limit on the encrypted upload size. Clients
// compare encryptedSize(file) against limits.maxFileBytes, so the server does too.
func (s *Server) maxEncryptedFile() int64 { return s.cfg.Limits.MaxFileBytes }

// validEnvelope checks the outer structure of a client envelope (see DESIGN.md §1.2).
func validEnvelope(ct []byte, password bool) bool {
	if len(ct) < 2 {
		return false
	}
	pw := ct[1]&1 == 1
	min := 2 + 12 + 16
	if pw {
		min += 16
	}
	return ct[0] == 1 && ct[1]&^1 == 0 && pw == password && len(ct) >= min
}

// validRequestPublicKey checks a request's hybrid public key (DESIGN §1.4):
// exactly 1250 bytes, version 0x02, a valid uncompressed P-256 point and a
// valid ML-KEM-768 encapsulation key (modulus check). Old 65-byte P-256-only
// keys are rejected.
func validRequestPublicKey(raw []byte) bool {
	_, err := hushcrypto.ParseRequestPublicKey(raw)
	return err == nil
}

// validResponseKeyMaterial checks a reply's `ephemeralPublicKey` (§1.4):
// exactly 1154 bytes, version 0x02 and a valid P-256 point. The ML-KEM
// ciphertext can't be validated, by design.
func validResponseKeyMaterial(raw []byte) bool {
	_, _, err := hushcrypto.ParseResponseKeyMaterial(raw)
	return err == nil
}

const (
	errReplyVerifier       = "replyVerifier must be the SHA-256 of the request's reply token (DESIGN §1.4, 32 bytes)"
	errRequestPublicKey    = "publicKey must be a hybrid P-256 + ML-KEM-768 request key (DESIGN §1.4, 1250 bytes, version 2)"
	errResponseKeyMaterial = "ephemeralPublicKey must be hybrid reply key material (DESIGN §1.4, 1154 bytes, version 2)"
)

func (s *Server) readOnly(w http.ResponseWriter) bool {
	if s.cfg.ReadOnly {
		apiError(w, http.StatusForbidden, "read_only", "this instance is read-only")
		return true
	}
	return false
}
