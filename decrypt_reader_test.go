package rardecode

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"io/fs"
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

type countingWriter struct {
	bytes.Buffer
	writes int
}

func (w *countingWriter) Write(p []byte) (int, error) {
	w.writes++
	return w.Buffer.Write(p)
}

type partialWriter struct {
	bytes.Buffer
	err error
}

func (w *partialWriter) Write(p []byte) (int, error) {
	n, _ := w.Buffer.Write(p[:min(5, len(p))])
	return n, w.err
}

func TestCipherBlockWriteTo(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 8192)
	for _, chunkSize := range []int{0, 19, 4096} {
		r := encryptedFixture(t, data, chunkSize)
		var dst countingWriter
		n, err := r.WriteTo(&dst)
		if err != nil || n != int64(len(data)) || !bytes.Equal(dst.Bytes(), data) {
			t.Fatalf("chunkSize=%d: n=%d err=%v equal=%t", chunkSize, n, err, bytes.Equal(dst.Bytes(), data))
		}
		if dst.writes != 4 {
			t.Fatalf("chunkSize=%d: got %d writes, want 4", chunkSize, dst.writes)
		}
	}
}

func TestCipherBlockWriteToNPreservesRemainingData(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 4096)
	for _, chunkSize := range []int{0, 19} {
		for _, limit := range []int{0, 1, 15, 16, 17, 32767, 32768, 32769, len(data)} {
			r := encryptedFixture(t, data, chunkSize)
			var dst bytes.Buffer
			n, err := r.writeToN(&dst, int64(limit))
			if err != nil || n != int64(limit) || !bytes.Equal(dst.Bytes(), data[:limit]) {
				t.Fatalf("chunkSize=%d limit=%d n=%d err=%v", chunkSize, limit, n, err)
			}
			rest, err := io.ReadAll(r)
			if err != nil || !bytes.Equal(rest, data[limit:]) {
				t.Fatalf("chunkSize=%d limit=%d remaining=%d err=%v", chunkSize, limit, len(rest), err)
			}
		}
	}
}

func TestCipherBlockWriteToNAfterPartialRead(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 64)
	r := encryptedFixture(t, data, 19)
	initial := make([]byte, 7)
	if _, err := io.ReadFull(r, initial); err != nil {
		t.Fatal(err)
	}
	var dst bytes.Buffer
	if _, err := r.writeToN(&dst, 15); err != nil {
		t.Fatal(err)
	}
	rest, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	all := append(append(initial, dst.Bytes()...), rest...)
	if !bytes.Equal(all, data) {
		t.Fatal("data changed across partial read and write")
	}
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

func TestCipherBlockWriteToRetainsDataAfterWriterError(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 4096)
	for _, writeErr := range []error{errors.New("destination failed"), nil} {
		for _, retryWithRead := range []bool{false, true} {
			r := encryptedFixture(t, data, 19)
			dst := &partialWriter{err: writeErr}
			n, err := r.WriteTo(dst)
			expected := writeErr
			if expected == nil {
				expected = io.ErrShortWrite
			}
			if n != 5 || !errors.Is(err, expected) {
				t.Fatalf("n=%d err=%v want %v", n, err, expected)
			}
			var rest []byte
			if retryWithRead {
				rest, err = io.ReadAll(r)
			} else {
				var dst2 bytes.Buffer
				var n2 int64
				n2, err = r.WriteTo(&dst2)
				if n+n2 != int64(len(data)) {
					t.Fatalf("retry n2=%d total=%d want %d", n2, n+n2, len(data))
				}
				rest = dst2.Bytes()
			}
			if err != nil || !bytes.Equal(append(dst.Bytes(), rest...), data) {
				t.Fatalf("retryWithRead=%t err=%v equal=%t", retryWithRead, err, bytes.Equal(append(dst.Bytes(), rest...), data))
			}
		}
	}
}

func TestCipherBlockWriteToSmallLimitDoesNotOverallocate(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 64)
	r := encryptedFixture(t, data, 19)
	var dst bytes.Buffer
	n, err := r.writeToN(&dst, 15)
	if err != nil || n != 15 || !bytes.Equal(dst.Bytes(), data[:15]) {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if cap(r.wbuf) >= defaultDecryptWriteBufSize {
		t.Fatalf("small writeToN allocated full buffer: cap=%d", cap(r.wbuf))
	}
	// Subsequent full WriteTo grows buffer and finishes remaining data cleanly.
	var dst2 bytes.Buffer
	n2, err := r.WriteTo(&dst2)
	if err != nil || n+n2 != int64(len(data)) || !bytes.Equal(append(dst.Bytes(), dst2.Bytes()...), data) {
		t.Fatalf("n2=%d err=%v", n2, err)
	}
}

func TestCipherBlockWriteToTruncatedFinalBlockReturnsUnexpectedEOF(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 64)
	for _, drop := range []int{1, 15} {
		for _, limit := range []int64{-1, int64(len(data) - drop), int64(len(data))} {
			r := encryptedFixture(t, data, 0)
			truncated := make([]byte, len(data)-drop)
			if _, err := io.ReadFull(r.br, truncated); err != nil {
				t.Fatal(err)
			}
			r.br = bytes.NewReader(truncated)
			var dst bytes.Buffer
			var n int64
			var err error
			if limit < 0 {
				n, err = r.WriteTo(&dst)
			} else {
				n, err = r.writeToN(&dst, limit)
			}
			want := data[:len(data)-aes.BlockSize]
			if !errors.Is(err, io.ErrUnexpectedEOF) || n != int64(len(want)) || !bytes.Equal(dst.Bytes(), want) {
				t.Fatalf("drop=%d limit=%d n=%d err=%v equal=%t", drop, limit, n, err, bytes.Equal(dst.Bytes(), want))
			}
			if _, err := r.WriteTo(io.Discard); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("drop=%d limit=%d second WriteTo err=%v, want %v", drop, limit, err, io.ErrUnexpectedEOF)
			}
		}
	}
}

func TestCipherBlockWriteToNReachesEOF(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 64)
	r := encryptedFixture(t, data, 19)
	var dst bytes.Buffer
	n, err := r.writeToN(&dst, int64(len(data)+1))
	if n != int64(len(data)) || !errors.Is(err, io.EOF) || !bytes.Equal(dst.Bytes(), data) {
		t.Fatalf("n=%d err=%v equal=%t", n, err, bytes.Equal(dst.Bytes(), data))
	}
}

type badWriter struct {
	n   int
	err error
}

func (w badWriter) Write([]byte) (int, error) { return w.n, w.err }

type stuckReader struct{ err error }

func (r stuckReader) Read([]byte) (int, error) { return 0, r.err }
func (r stuckReader) ReadByte() (byte, error)  { return 0, r.err }

type negReader struct{}

func (negReader) Read([]byte) (int, error) { return -1, nil }
func (negReader) ReadByte() (byte, error)  { return 0, nil }

func TestCipherBlockWriteToInvalidWriterAndReader(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 8)
	for _, bogusN := range []int{-1, 1000, 0} {
		r := encryptedFixture(t, data, 0)
		n, err := r.WriteTo(badWriter{n: bogusN})
		if n != 0 || !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("bogusN=%d: n=%d err=%v, want 0, %v", bogusN, n, err, io.ErrShortWrite)
		}
		got, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("bogusN=%d: recovery err=%v equal=%t", bogusN, err, bytes.Equal(got, data))
		}
	}

	key := make([]byte, 32)
	iv := make([]byte, aes.BlockSize)
	rStuck, err := newAesDecryptReader(stuckReader{}, key, iv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rStuck.WriteTo(io.Discard); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("stuckReader err=%v, want %v", err, io.ErrNoProgress)
	}

	rNeg, err := newAesDecryptReader(negReader{}, key, iv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rNeg.WriteTo(io.Discard); !errors.Is(err, ErrNegativeRead) {
		t.Fatalf("negReader err=%v, want %v", err, ErrNegativeRead)
	}
}

func buildEncryptedRAR5Archive(t *testing.T, name, password string, plain []byte, splitAt int) []byte {
	t.Helper()
	appendBlock := func(dst []byte, htype, flags uint64, body, extra, data []byte) []byte {
		var h []byte
		h = binary.AppendUvarint(h, htype)
		h = binary.AppendUvarint(h, flags)
		if flags&block5HasExtra > 0 {
			h = binary.AppendUvarint(h, uint64(len(extra)))
		}
		if flags&block5HasData > 0 {
			h = binary.AppendUvarint(h, uint64(len(data)))
		}
		h = append(h, body...)
		h = append(h, extra...)

		var sz []byte
		sz = binary.AppendUvarint(sz, uint64(len(h)))
		crcPayload := append(sz, h...)
		var crcBuf [4]byte
		binary.LittleEndian.PutUint32(crcBuf[:], crc32.ChecksumIEEE(crcPayload))
		dst = append(dst, crcBuf[:]...)
		dst = append(dst, crcPayload...)
		dst = append(dst, data...)
		return dst
	}

	salt := bytes.Repeat([]byte{0x5a}, 16)
	iv := bytes.Repeat([]byte{0xa5}, aes.BlockSize)
	keys := calcKeys50([]byte(password), salt, 1)
	block, err := aes.NewCipher(keys[0])
	if err != nil {
		t.Fatal(err)
	}
	paddedLen := ((len(plain) + aes.BlockSize - 1) / aes.BlockSize) * aes.BlockSize
	padded := make([]byte, paddedLen)
	copy(padded, plain)
	encrypted := make([]byte, paddedLen)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(encrypted, padded)

	var arc []byte
	arc = append(arc, "Rar!\x1a\x07\x01\x00"...)
	arc = appendBlock(arc, block5Arc, 0, binary.AppendUvarint(nil, 0), nil, nil)

	var fileBody []byte
	fileBody = binary.AppendUvarint(fileBody, file5HasCRC32)
	fileBody = binary.AppendUvarint(fileBody, uint64(len(plain)))
	fileBody = binary.AppendUvarint(fileBody, 0644)
	var crcBuf [4]byte
	binary.LittleEndian.PutUint32(crcBuf[:], crc32.ChecksumIEEE(plain))
	fileBody = append(fileBody, crcBuf[:]...)
	fileBody = binary.AppendUvarint(fileBody, 0) // stored (method 0)
	fileBody = binary.AppendUvarint(fileBody, file5HostOSUnix)
	fileBody = binary.AppendUvarint(fileBody, uint64(len(name)))
	fileBody = append(fileBody, name...)

	var cryptRec []byte
	cryptRec = binary.AppendUvarint(cryptRec, file5ExtraCrypt)
	cryptRec = binary.AppendUvarint(cryptRec, 0) // AES-256 version 0
	cryptRec = binary.AppendUvarint(cryptRec, file5ExtraCryptCheckPresent)
	cryptRec = append(cryptRec, 0) // kdfCount=0 => 1 iteration
	cryptRec = append(cryptRec, salt...)
	cryptRec = append(cryptRec, iv...)
	cryptRec = append(cryptRec, keys[2]...)
	var fileExtra []byte
	fileExtra = binary.AppendUvarint(fileExtra, uint64(len(cryptRec)))
	fileExtra = append(fileExtra, cryptRec...)

	if splitAt > 0 && splitAt < len(encrypted) {
		arc = appendBlock(arc, block5File, block5HasExtra|block5HasData|block5DataNotLast, fileBody, fileExtra, encrypted[:splitAt])
		arc = appendBlock(arc, block5File, block5HasData|block5DataNotFirst, fileBody, nil, encrypted[splitAt:])
	} else {
		arc = appendBlock(arc, block5File, block5HasExtra|block5HasData, fileBody, fileExtra, encrypted)
	}
	arc = appendBlock(arc, block5End, 0, binary.AppendUvarint(nil, 0), nil, nil)
	return arc
}

func TestNewReaderEncryptedStoredWriteTo(t *testing.T) {
	plain := bytes.Repeat([]byte("rar5-end-to-end-stored-payload!"), 3000) // ~93 KiB, not multiple of 16
	for _, splitAt := range []int{0, 4099} {
		arc := buildEncryptedRAR5Archive(t, "payload.bin", "secret", plain, splitAt)

		r, err := NewReader(bytes.NewReader(arc), Password("secret"))
		if err != nil {
			t.Fatal(err)
		}
		hdr, err := r.Next()
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Name != "payload.bin" || !hdr.Encrypted || hdr.UnPackedSize != int64(len(plain)) {
			t.Fatalf("splitAt=%d unexpected header: %+v", splitAt, hdr)
		}
		var dst countingWriter
		n, err := io.Copy(&dst, r)
		if err != nil || n != int64(len(plain)) || !bytes.Equal(dst.Bytes(), plain) {
			t.Fatalf("splitAt=%d n=%d err=%v equal=%t", splitAt, n, err, bytes.Equal(dst.Bytes(), plain))
		}
		if dst.writes > 4 {
			t.Fatalf("splitAt=%d expected batched writes, got %d", splitAt, dst.writes)
		}
		if _, err := r.Next(); !errors.Is(err, io.EOF) {
			t.Fatalf("splitAt=%d expected io.EOF after file, got %v", splitAt, err)
		}
	}

	// Truncating inside the encrypted payload must fail even with SkipCheck.
	arc := buildEncryptedRAR5Archive(t, "payload.bin", "secret", plain, 0)
	rTrunc, err := NewReader(bytes.NewReader(arc[:len(arc)-20]), Password("secret"), SkipCheck)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rTrunc.Next(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, rTrunc); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated archive err=%v, want %v", err, io.ErrUnexpectedEOF)
	}
}

type testArchiveVolume struct {
	*bytes.Reader
	h *fileBlockHeader
}

func (v *testArchiveVolume) writeToN(io.Writer, int64) (int64, error) {
	panic("unexpected volume writeToN")
}
func (v *testArchiveVolume) nextFile() (*fileBlockList, error) { return nil, io.EOF }
func (v *testArchiveVolume) newArchiveFile(*fileBlockList) (archiveFile, error) {
	return nil, nil
}
func (v *testArchiveVolume) currFile() *fileBlockHeader { return v.h }
func (v *testArchiveVolume) Stat() (fs.FileInfo, error) { return fileInfo{h: v.h}, nil }

func TestChecksumLimitedCipherBlockWriteTo(t *testing.T) {
	plain := bytes.Repeat([]byte("rar5-encrypted-payload!"), 3000) // not multiple of 16
	paddedLen := ((len(plain) + aes.BlockSize - 1) / aes.BlockSize) * aes.BlockSize
	padded := make([]byte, paddedLen)
	copy(padded, plain)

	key := make([]byte, 32)
	iv := make([]byte, aes.BlockSize)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	encrypted := make([]byte, paddedLen)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(encrypted, padded)

	sum := make([]byte, 4)
	binary.LittleEndian.PutUint32(sum, crc32.ChecksumIEEE(plain))

	buildReader := func(wantSum []byte) Reader {
		h := &fileBlockHeader{
			FileHeader: FileHeader{
				UnPackedSize: int64(len(plain)),
				Encrypted:    true,
			},
			sum:  wantSum,
			hash: newLittleEndianCRC32,
		}
		vol := &testArchiveVolume{Reader: bytes.NewReader(encrypted), h: h}
		df, err := newAesDecryptFileReader(vol, key, iv)
		if err != nil {
			t.Fatal(err)
		}
		lr := newLimitedReader(df, int64(len(plain)))
		cr := newChecksumReader(lr, h.hash(), nil)
		return Reader{f: cr}
	}

	r := buildReader(sum)
	var dst countingWriter
	n, err := io.Copy(&dst, &r)
	if err != nil || n != int64(len(plain)) || !bytes.Equal(dst.Bytes(), plain) {
		t.Fatalf("n=%d err=%v equal=%t", n, err, bytes.Equal(dst.Bytes(), plain))
	}
	if dst.writes > 8 {
		t.Fatalf("too many destination writes: %d", dst.writes)
	}

	badSum := []byte{sum[0] ^ 0xff, sum[1], sum[2], sum[3]}
	rBad := buildReader(badSum)
	if _, err := io.Copy(io.Discard, &rBad); !errors.Is(err, ErrBadFileChecksum) {
		t.Fatalf("bad checksum err = %v, want %v", err, ErrBadFileChecksum)
	}
}

func BenchmarkCipherBlockWriteTo(b *testing.B) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 65536)
	key := make([]byte, 32)
	iv := make([]byte, aes.BlockSize)
	block, err := aes.NewCipher(key)
	if err != nil {
		b.Fatal(err)
	}
	encrypted := make([]byte, len(data))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(encrypted, data)
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r, err := newAesDecryptReader(bytes.NewReader(encrypted), key, iv)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := r.WriteTo(io.Discard); err != nil {
			b.Fatal(err)
		}
	}
}
