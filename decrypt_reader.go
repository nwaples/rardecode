package rardecode

import (
	"crypto/aes"
	"crypto/cipher"
	"io"
)

const defaultDecryptWriteBufSize = 32 * 1024

// cipherBlockReader implements Block Mode decryption of an io.Reader object.
type cipherBlockReader struct {
	br     byteReader
	mode   cipher.BlockMode
	inbuf  []byte // raw input blocks not yet decrypted
	outbuf []byte // decrypted bytes not yet returned
	block  []byte // input/output buffer for a single block
	wbuf   []byte // lazily allocated buffer for writeToN
}

func (cr *cipherBlockReader) fillOutbuf() error {
	l := len(cr.inbuf)
	_, err := io.ReadFull(cr.br, cr.block[l:])
	if err != nil {
		return err
	}
	cr.inbuf = nil
	cr.mode.CryptBlocks(cr.block, cr.block)
	cr.outbuf = cr.block
	return nil
}

func (cr *cipherBlockReader) ReadByte() (byte, error) {
	if len(cr.outbuf) == 0 {
		err := cr.fillOutbuf()
		if err != nil {
			return 0, err
		}
	}
	b := cr.outbuf[0]
	cr.outbuf = cr.outbuf[1:]
	return b, nil
}

// Read reads and decrypts data into p.
// If the input is not a multiple of the cipher block size,
// the trailing bytes will be ignored.
func (cr *cipherBlockReader) Read(p []byte) (int, error) {
	if len(cr.outbuf) > 0 {
		n := copy(p, cr.outbuf)
		cr.outbuf = cr.outbuf[n:]
		return n, nil
	}
	blockSize := cr.mode.BlockSize()
	if len(p) < blockSize {
		// use cr.block as buffer
		err := cr.fillOutbuf()
		if err != nil {
			return 0, err
		}
		n := copy(p, cr.outbuf)
		cr.outbuf = cr.outbuf[n:]
		return n, nil
	}
	// use p as buffer (but round down to multiple of block size)
	p = p[:len(p)-(len(p)%blockSize)]
	l := len(cr.inbuf)
	if l > 0 {
		copy(p, cr.inbuf)
		cr.inbuf = nil
	}
	n, err := io.ReadAtLeast(cr.br, p[l:], blockSize-l)
	if err != nil {
		return 0, err
	}
	n += l
	p = p[:n]
	n -= n % blockSize
	if n != len(p) {
		l = copy(cr.block, p[n:])
		cr.inbuf = cr.block[:l]
		p = p[:n]
	}
	cr.mode.CryptBlocks(p, p)
	return n, nil
}

func (cr *cipherBlockReader) fillWriteOutbuf(size int) error {
	// Keep complete ciphertext blocks as decrypted outbuf data and retain a
	// trailing partial block in inbuf for the next fill.
	if len(cr.wbuf) < size {
		cr.wbuf = make([]byte, size)
	}
	buf := cr.wbuf[:size]
	l := copy(buf, cr.inbuf)
	cr.inbuf = nil

	var readErr error
	emptyReads := 0
	for l < len(buf) {
		n, err := cr.br.Read(buf[l:])
		if n < 0 {
			readErr = ErrNegativeRead
			break
		}
		l += n
		if err != nil {
			readErr = err
			break
		}
		if n == 0 {
			emptyReads++
			if emptyReads >= maxEmptyReads {
				readErr = io.ErrNoProgress
				break
			}
		} else {
			emptyReads = 0
		}
	}
	if l == len(buf) {
		readErr = nil
	}

	blockSize := cr.mode.BlockSize()
	aligned := l - l%blockSize
	if aligned < l {
		cr.inbuf = cr.block[:copy(cr.block, buf[aligned:l])]
		if readErr == io.EOF {
			readErr = io.ErrUnexpectedEOF
		}
	}
	if aligned > 0 {
		cr.mode.CryptBlocks(buf[:aligned], buf[:aligned])
		cr.outbuf = buf[:aligned]
	}
	return readErr
}

func (cr *cipherBlockReader) writeBufferSize(n, tot int64) int {
	size := defaultDecryptWriteBufSize
	blockSize := cr.mode.BlockSize()
	size -= size % blockSize
	if size == 0 {
		size = blockSize
	}
	if n > 0 && n-tot < int64(size) {
		todo := int(n - tot)
		size = ((todo + blockSize - 1) / blockSize) * blockSize
	}
	return size
}

func (cr *cipherBlockReader) writePending(w io.Writer, limit int64) (int64, error) {
	buf := cr.outbuf
	if limit > 0 && int64(len(buf)) > limit {
		buf = buf[:limit]
	}
	n, err := w.Write(buf)
	if n < 0 || n > len(buf) {
		return 0, io.ErrShortWrite
	}
	cr.outbuf = cr.outbuf[n:]
	if err == nil && n != len(buf) {
		err = io.ErrShortWrite
	}
	return int64(n), err
}

func (cr *cipherBlockReader) writeToN(w io.Writer, n int64) (int64, error) {
	if n == 0 {
		return 0, nil
	}
	var tot int64
	for n < 0 || tot < n {
		var readErr error
		if len(cr.outbuf) == 0 {
			readErr = cr.fillWriteOutbuf(cr.writeBufferSize(n, tot))
		}
		if len(cr.outbuf) > 0 {
			nw, err := cr.writePending(w, n-tot)
			tot += nw
			if err != nil {
				return tot, err
			}
		}
		if readErr != nil {
			if n < 0 && readErr == io.EOF {
				return tot, nil
			}
			return tot, readErr
		}
	}
	return tot, nil
}

func (cr *cipherBlockReader) WriteTo(w io.Writer) (int64, error) {
	return cr.writeToN(w, -1)
}

func newCipherBlockReader(r byteReader, mode cipher.BlockMode) *cipherBlockReader {
	return &cipherBlockReader{
		br:    r,
		mode:  mode,
		block: make([]byte, mode.BlockSize()),
	}
}

// newAesDecryptReader returns a cipherBlockReader that decrypts input from a given io.Reader using AES.
func newAesDecryptReader(r byteReader, key, iv []byte) (*cipherBlockReader, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	mode := cipher.NewCBCDecrypter(block, iv)
	return newCipherBlockReader(r, mode), nil
}

type cipherBlockFileReader struct {
	archiveFile
	cbr *cipherBlockReader
}

func (cr *cipherBlockFileReader) ReadByte() (byte, error) {
	return cr.cbr.ReadByte()
}

func (cr *cipherBlockFileReader) Read(p []byte) (int, error) {
	return cr.cbr.Read(p)
}

func (cr *cipherBlockFileReader) WriteTo(w io.Writer) (int64, error) {
	return cr.cbr.WriteTo(w)
}

func (cr *cipherBlockFileReader) writeToN(w io.Writer, n int64) (int64, error) {
	return cr.cbr.writeToN(w, n)
}

func newAesDecryptFileReader(r archiveFile, key, iv []byte) (*cipherBlockFileReader, error) {
	cbr, err := newAesDecryptReader(r, key, iv)
	if err != nil {
		return nil, err
	}
	return &cipherBlockFileReader{archiveFile: r, cbr: cbr}, nil
}
