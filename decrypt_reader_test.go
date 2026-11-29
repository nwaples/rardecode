package rardecode

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"io"
	"testing"
)

type chunkedBytes struct {
	*bytes.Reader
	max int
}

func (r chunkedBytes) Read(p []byte) (int, error) {
	if len(p) > r.max {
		p = p[:r.max]
	}
	return r.Reader.Read(p)
}

func encryptedFixture(t testing.TB, data []byte, chunkSize int) *cipherBlockReader {
	t.Helper()
	key := make([]byte, 32)
	iv := make([]byte, aes.BlockSize)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	encrypted := make([]byte, len(data))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(encrypted, data)
	var src byteReader = bytes.NewReader(encrypted)
	if chunkSize > 0 {
		src = chunkedBytes{Reader: bytes.NewReader(encrypted), max: chunkSize}
	}
	r, err := newAesDecryptReader(src, key, iv)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestCipherBlockReadFragmentedInputWithSmallOutput(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 64)
	r := encryptedFixture(t, data, 19)
	first := make([]byte, 32)
	n, err := r.Read(first)
	if err != nil {
		t.Fatal(err)
	}
	first = first[:n]
	small := make([]byte, 1)
	if _, err := io.ReadFull(r, small); err != nil {
		t.Fatal(err)
	}
	rest, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(append(append(first, small...), rest...), data) {
		t.Fatalf("fragmented plaintext corrupted: %v", err)
	}
}
