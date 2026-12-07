// Package passgen generates passwords and passphrases for hush-cli's
// `send --generate`, with exactly the semantics of the web app's generator
// (web/src/lib/passgen.ts; docs/DESIGN.md §4.13): the same alphabets, the
// same unbiased draws from a CSPRNG, the same entropy figure.
// testdata/passgen-vectors.json pins both implementations to the same
// alphabets, entropy values and outputs for fixed random sequences.
//
// Characters: a uniformly random string over the enabled classes; a
// candidate that lacks one of them is thrown away and drawn again, so every
// valid string is equally likely. Passphrases: words drawn uniformly from the
// EFF large wordlist (7,776 words; Electronic Frontier Foundation,
// https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt, CC BY 3.0 US).
package passgen

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	_ "embed" // the EFF wordlist
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"sync"
)

// The character classes, in alphabet order.
const (
	Upper  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	Lower  = "abcdefghijklmnopqrstuvwxyz"
	Digits = "0123456789"
	// Symbols: ASCII punctuation without space, quotes (' " `) and backslash,
	// so a password needs no escaping in single quotes (shell, YAML) or double
	// quotes (JSON, YAML, .env). In a shell's double quotes $ and ! still expand.
	Symbols = "!#$%&()*+,-./:;<=>?@[]^_{|}~"
	// Lookalikes are left out with AvoidLookalikes: characters that are
	// easily mistaken for one another when read and typed.
	Lookalikes = "Il1|O0o"
)

// Limits and defaults (the web app's are the same).
const (
	MinLength     = 8
	MaxLength     = 128
	DefaultLength = 20
	MinWords      = 3
	MaxWords      = 20
	DefaultWords  = 6
	// maxAttempts bounds the redraws of a candidate that lacks a class. The
	// worst valid case (8 characters, all four classes, no look-alikes: 24
	// upper, 24 lower, 8 digits, 27 symbols) succeeds in 43.7% of draws
	// (inclusion-exclusion), so all 10,000 fail with probability < 1e-2495:
	// never reached in practice.
	maxAttempts = 10_000
)

// Separators are the passphrase separators offered: hyphen, space, period,
// underscore and none.
var Separators = []string{"-", " ", ".", "_", ""}

// Kind selects random characters or a passphrase.
type Kind string

// The kinds of generated secret.
const (
	KindChars      Kind = "chars"
	KindPassphrase Kind = "passphrase"
)

// Options mirrors the web app's generator settings (the fixture's JSON).
type Options struct {
	Kind            Kind   `json:"kind"`
	Length          int    `json:"length"`
	Upper           bool   `json:"upper"`
	Lower           bool   `json:"lower"`
	Digits          bool   `json:"digits"`
	Symbols         bool   `json:"symbols"`
	AvoidLookalikes bool   `json:"avoidLookalikes"`
	Words           int    `json:"words"`
	Separator       string `json:"separator"`
	Capitalize      bool   `json:"capitalize"`
	AddDigit        bool   `json:"addDigit"`
}

// Defaults: 20 characters from all four classes, look-alikes allowed;
// passphrases of 6 words joined by "-".
func Defaults() Options {
	return Options{Kind: KindChars, Length: DefaultLength, Upper: true, Lower: true, Digits: true, Symbols: true,
		Words: DefaultWords, Separator: "-"}
}

// Error is an impossible or out-of-range option set. Code is shared with
// the web app and the fixture.
type Error struct {
	Code string
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func optErr(code, format string, a ...any) error {
	return &Error{Code: code, Msg: fmt.Sprintf(format, a...)}
}

// class is one enabled character class (look-alikes already removed).
type class struct{ chars string }

// classes returns the enabled classes, in alphabet order.
func (o Options) classes() []class {
	var out []class
	for _, c := range []struct {
		on    bool
		chars string
	}{{o.Upper, Upper}, {o.Lower, Lower}, {o.Digits, Digits}, {o.Symbols, Symbols}} {
		if !c.on {
			continue
		}
		s := c.chars
		if o.AvoidLookalikes {
			s = strings.Map(func(r rune) rune {
				if strings.ContainsRune(Lookalikes, r) {
					return -1
				}
				return r
			}, s)
		}
		out = append(out, class{s})
	}
	return out
}

// Validate refuses impossible and out-of-range options.
func (o Options) Validate() error {
	switch o.Kind {
	case KindChars:
		n := len(o.classes())
		switch {
		case n == 0:
			return optErr("no_classes", "choose at least one kind of character")
		case o.Length < n:
			return optErr("too_short", "%d characters cannot contain all %d kinds of character", o.Length, n)
		case o.Length < MinLength || o.Length > MaxLength:
			return optErr("length", "the length must be from %d to %d characters", MinLength, MaxLength)
		}
	case KindPassphrase:
		if o.Words < MinWords || o.Words > MaxWords {
			return optErr("words", "the number of words must be from %d to %d", MinWords, MaxWords)
		}
		ok := false
		for _, s := range Separators {
			ok = ok || s == o.Separator
		}
		if !ok {
			return optErr("separator", "unknown separator %q", o.Separator)
		}
	default:
		return optErr("kind", "unknown kind %q", o.Kind)
	}
	return nil
}

// Alphabet is the characters a character password is drawn from, in class
// order (empty for passphrases).
func (o Options) Alphabet() (string, error) {
	if err := o.Validate(); err != nil {
		return "", err
	}
	if o.Kind != KindChars {
		return "", nil
	}
	var b strings.Builder
	for _, c := range o.classes() {
		b.WriteString(c.chars)
	}
	return b.String(), nil
}

// Entropy is the strength of a generated value in bits: log2 of the number
// of equally likely outcomes.
//
// Characters (alphabet size N, length L, enabled classes of sizes n_i): the
// valid strings are those containing every enabled class; by
// inclusion–exclusion there are Σ_S (−1)^|S| (N − Σ_{i∈S} n_i)^L of them
// (S over the subsets of the enabled classes), so
//
//	bits = L·log2(N) + log2(Σ_S (−1)^|S| ((N − n_S)/N)^L)
//
// with the subsets taken in bitmask order (the web app sums in the same
// order). Passphrases: words·log2(7776), plus log2(10) + log2(words) for the
// added digit (its value and the word it follows). Capitalising adds
// nothing: it is not random.
func (o Options) Entropy() (float64, error) {
	if err := o.Validate(); err != nil {
		return 0, err
	}
	if o.Kind == KindPassphrase {
		bits := float64(o.Words) * math.Log2(float64(WordCount))
		if o.AddDigit {
			bits += math.Log2(10) + math.Log2(float64(o.Words))
		}
		return bits, nil
	}
	cls := o.classes()
	n := 0
	for _, c := range cls {
		n += len(c.chars)
	}
	sum := 0.0
	for mask := range 1 << len(cls) {
		missing, sign := 0, 1.0
		for i, c := range cls {
			if mask&(1<<i) != 0 {
				missing += len(c.chars)
				sign = -sign
			}
		}
		sum += sign * math.Pow(float64(n-missing)/float64(n), float64(o.Length))
	}
	return float64(o.Length)*math.Log2(float64(n)) + math.Log2(sum), nil
}

// DisplayBits is the entropy as shown to people: rounded down, so it never
// overstates.
func DisplayBits(bits float64) int { return int(math.Floor(bits)) }

// source draws uniform 32-bit values (big-endian) from a reader.
type source struct {
	r   io.Reader
	buf [4]byte
}

func (s *source) next() (uint32, error) {
	if _, err := io.ReadFull(s.r, s.buf[:]); err != nil {
		return 0, fmt.Errorf("passgen: reading random bytes: %w", err)
	}
	return binary.BigEndian.Uint32(s.buf[:]), nil
}

// uniform draws from [0, n) without modulo bias: values at or above the
// largest multiple of n that fits in 32 bits are thrown away and drawn again.
func (s *source) uniform(n int) (int, error) {
	if n <= 0 {
		return 0, errors.New("passgen: empty range")
	}
	const span = 1 << 32
	limit := uint64(span - span%uint64(n))
	for {
		v, err := s.next()
		if err != nil {
			return 0, err
		}
		if uint64(v) < limit {
			return int(uint64(v) % uint64(n)), nil //nolint:gosec // G115: the remainder is below n, an int.
		}
	}
}

// Generate makes a password or passphrase from r, a CSPRNG (crypto/rand's
// Reader; tests pass fixed sequences). It consumes 4 bytes per draw.
func Generate(o Options, r io.Reader) (string, error) {
	if err := o.Validate(); err != nil {
		return "", err
	}
	src := &source{r: r}
	if o.Kind == KindPassphrase {
		return passphrase(o, src)
	}
	return chars(o, src)
}

// New generates with crypto/rand and returns the value and its entropy.
func New(o Options) (string, float64, error) {
	bits, err := o.Entropy()
	if err != nil {
		return "", 0, err
	}
	s, err := Generate(o, rand.Reader)
	return s, bits, err
}

func chars(o Options, src *source) (string, error) {
	cls := o.classes()
	var all strings.Builder
	for _, c := range cls {
		all.WriteString(c.chars)
	}
	alphabet := all.String()
	out := make([]byte, o.Length)
	for range maxAttempts {
		for i := range out {
			k, err := src.uniform(len(alphabet))
			if err != nil {
				return "", err
			}
			out[i] = alphabet[k]
		}
		if hasEvery(out, cls) {
			return string(out), nil
		}
	}
	return "", errors.New("passgen: no password with every kind of character after many attempts")
}

func hasEvery(s []byte, cls []class) bool {
	for _, c := range cls {
		if !bytes.ContainsAny(s, c.chars) {
			return false
		}
	}
	return true
}

func passphrase(o Options, src *source) (string, error) {
	list := Words()
	out := make([]string, o.Words)
	for i := range out {
		k, err := src.uniform(len(list))
		if err != nil {
			return "", err
		}
		w := list[k]
		if o.Capitalize {
			w = strings.ToUpper(w[:1]) + w[1:]
		}
		out[i] = w
	}
	if o.AddDigit {
		pos, err := src.uniform(o.Words)
		if err != nil {
			return "", err
		}
		d, err := src.uniform(10)
		if err != nil {
			return "", err
		}
		out[pos] += strconv.Itoa(d)
	}
	return strings.Join(out, o.Separator), nil
}

// The EFF large wordlist, unchanged from
// https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt (CC BY 3.0 US):
// one "<dice index>\t<word>" line per word, 11111 to 66666. The web build
// reads the same file (web/src/lib/wordlist.ts).
//
//go:embed eff_large_wordlist.txt
var wordlistFile []byte

// WordlistSHA256 pins the embedded file (the same value as EFF's original);
// the web app's build and tests pin the same hash.
const WordlistSHA256 = "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e"

// WordCount is the number of words in the list.
const WordCount = 7776

// Words returns the 7,776 words in list order (do not modify the slice).
var Words = sync.OnceValue(func() []string {
	w, err := parseWordlist(wordlistFile)
	if err != nil {
		panic(err) // embedded and tested: cannot happen
	}
	return w
})

// parseWordlist checks the file's SHA-256 and format and returns its words.
func parseWordlist(b []byte) ([]string, error) {
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != WordlistSHA256 {
		return nil, errors.New("passgen: the wordlist's SHA-256 does not match")
	}
	return parseLines(b)
}

// parseLines checks the EFF format: 7,776 lines "<dice index>\t<word>",
// indices 11111 to 66666 complete and in order, unique words of a–z and "-".
func parseLines(b []byte) ([]string, error) {
	if len(b) == 0 || b[len(b)-1] != '\n' {
		return nil, errors.New("passgen: the wordlist does not end with a newline")
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(lines) != WordCount {
		return nil, fmt.Errorf("passgen: the wordlist has %d lines, want %d", len(lines), WordCount)
	}
	seen := make(map[string]bool, WordCount)
	out := make([]string, 0, WordCount)
	for i, line := range lines {
		idx, word, ok := strings.Cut(line, "\t")
		if !ok || idx != diceIndex(i) || word == "" || seen[word] || strings.Trim(word, "abcdefghijklmnopqrstuvwxyz-") != "" {
			return nil, fmt.Errorf("passgen: wordlist line %d is malformed", i+1)
		}
		seen[word] = true
		out = append(out, word)
	}
	return out, nil
}

// diceIndex is the i-th five-dice roll in order: 0 → 11111, 7775 → 66666.
func diceIndex(i int) string {
	var d [5]byte
	for k := 4; k >= 0; k-- {
		d[k] = byte('1' + i%6)
		i /= 6
	}
	return string(d[:])
}
