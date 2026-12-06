package hushcrypto

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

var (
	aadMore = []byte{0x00}
	aadLast = []byte{0x01}
)

// ChunkCount is the number of encrypted chunks for size plaintext bytes (an
// empty file is one empty chunk).
func ChunkCount(size int64, chunkSize int) int64 {
	if size <= 0 {
		return 1
	}
	return (size + int64(chunkSize) - 1) / int64(chunkSize)
}

// EncryptedSize is the encrypted stream size (§1.3): the API's fileSize.
func EncryptedSize(size int64, chunkSize int) int64 {
	return size + TagSize*ChunkCount(size, chunkSize)
}

// NewFileNonce returns a random b64u-encoded 8-byte file nonce.
func NewFileNonce() string {
	n := make([]byte, FileNonceSize)
	rand.Read(n)
	return B64.EncodeToString(n)
}

func decodeNonce(nonce string) ([]byte, error) {
	n, err := DecodeB64Strict(nonce)
	if err != nil || len(n) != FileNonceSize {
		return nil, fmt.Errorf("%w: file nonce must be 8 bytes", ErrMalformed)
	}
	return n, nil
}

func chunkIV(nonce []byte, i int64) ([]byte, error) {
	if i < 0 || i > math.MaxUint32 {
		return nil, errors.New("file has too many chunks")
	}
	iv := make([]byte, IVSize)
	copy(iv, nonce)
	binary.BigEndian.PutUint32(iv[8:], uint32(i))
	return iv, nil
}

// EncryptStream reads exactly size bytes from src and writes the encrypted
// stream to dst, one chunk at a time (constant memory). It fails if src has
// fewer or more than size bytes.
func EncryptStream(dst io.Writer, src io.Reader, size int64, fileKey []byte, nonce string, chunkSize int) error {
	if chunkSize <= 0 || chunkSize > MaxChunkSize || size < 0 {
		return errors.New("invalid size or chunk size")
	}
	n, err := decodeNonce(nonce)
	if err != nil {
		return err
	}
	a, err := gcm(fileKey)
	if err != nil {
		return err
	}
	total := ChunkCount(size, chunkSize)
	buf := make([]byte, chunkSize)
	out := make([]byte, 0, chunkSize+TagSize)
	remaining := size
	for i := int64(0); i < total; i++ {
		want := int64(chunkSize)
		if remaining < want {
			want = remaining
		}
		if _, err := io.ReadFull(src, buf[:want]); err != nil {
			if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
				return fmt.Errorf("input is shorter than its declared size of %d bytes", size)
			}
			return err
		}
		remaining -= want
		iv, err := chunkIV(n, i)
		if err != nil {
			return err
		}
		aad := aadMore
		if i == total-1 {
			aad = aadLast
		}
		out = a.Seal(out[:0], iv, buf[:want], aad)
		if _, err := dst.Write(out); err != nil {
			return err
		}
	}
	var one [1]byte
	if k, _ := src.Read(one[:]); k > 0 {
		return fmt.Errorf("input is longer than its declared size of %d bytes", size)
	}
	return nil
}

// DecryptStream decrypts an encrypted stream from src into dst, one chunk at a
// time, and returns the number of plaintext bytes written. A chunk only counts
// as the last one when the stream ends right after it, so truncation,
// reordering and appended data all fail authentication. Each chunk is
// authenticated before it is written, but on error dst may already hold the
// authentic beginning of the file: callers writing to disk should discard it.
func DecryptStream(dst io.Writer, src io.Reader, fileKey []byte, nonce string, chunkSize int) (int64, error) {
	if chunkSize <= 0 || chunkSize > MaxChunkSize {
		return 0, fmt.Errorf("%w: invalid chunk size", ErrMalformed)
	}
	n, err := decodeNonce(nonce)
	if err != nil {
		return 0, err
	}
	a, err := gcm(fileKey)
	if err != nil {
		return 0, err
	}
	enc := chunkSize + TagSize
	br := bufio.NewReaderSize(src, 64<<10)
	buf := make([]byte, enc)
	plain := make([]byte, 0, chunkSize)
	var written int64
	for i := int64(0); ; i++ {
		k, err := io.ReadFull(br, buf)
		last := false
		switch {
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			last = true
		case err != nil:
			return written, err
		default:
			if _, perr := br.Peek(1); errors.Is(perr, io.EOF) {
				last = true
			} else if perr != nil {
				return written, perr
			}
		}
		if k < TagSize {
			return written, fmt.Errorf("%w: the file is incomplete", ErrWrongKey)
		}
		iv, err := chunkIV(n, i)
		if err != nil {
			return written, err
		}
		aad := aadMore
		if last {
			aad = aadLast
		}
		plain, err = a.Open(plain[:0], iv, buf[:k], aad)
		if err != nil {
			if last {
				return written, fmt.Errorf("%w: the file is incomplete or was modified", ErrWrongKey)
			}
			return written, ErrWrongKey
		}
		if _, err := dst.Write(plain); err != nil {
			return written, err
		}
		written += int64(len(plain))
		if last {
			return written, nil
		}
	}
}
