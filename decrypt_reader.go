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
	outbuf []byte // output buffer used when output slice < block size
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

func (cr *cipherBlockReader) writeToN(w io.Writer, n int64) (int64, error) {
	if n == 0 {
		return 0, nil
	}
	var tot int64
	if len(cr.outbuf) > 0 {
		buf := cr.outbuf
		if n > 0 && int64(len(buf)) > n {
			buf = buf[:n]
		}
		nw, err := w.Write(buf)
		if nw < 0 || nw > len(buf) {
			return 0, io.ErrShortWrite
		}
		tot += int64(nw)
		cr.outbuf = cr.outbuf[nw:]
		if err != nil {
			return tot, err
		}
		if nw != len(buf) {
			return tot, io.ErrShortWrite
		}
	}
	blockSize := cr.mode.BlockSize()
	maxBuf := defaultDecryptWriteBufSize - defaultDecryptWriteBufSize%blockSize
	if maxBuf == 0 {
		maxBuf = blockSize
	}

	for n < 0 || tot < n {
		readSize := maxBuf
		if n > 0 && n-tot < int64(maxBuf) {
			todo := int(n - tot)
			readSize = ((todo + blockSize - 1) / blockSize) * blockSize
		}
		if len(cr.wbuf) < readSize {
			cr.wbuf = make([]byte, readSize)
		}
		buf := cr.wbuf[:readSize]

		l := len(cr.inbuf)
		if l > 0 {
			copy(buf, cr.inbuf)
			cr.inbuf = nil
		}
		var readErr error
		emptyReads := 0
		for l < readSize {
			nr, err := cr.br.Read(buf[l:])
			if nr < 0 {
				readErr = ErrNegativeRead
				break
			}
			l += nr
			if err != nil {
				readErr = err
				break
			}
			if nr == 0 {
				emptyReads++
				if emptyReads >= maxEmptyReads {
					readErr = io.ErrNoProgress
					break
				}
			} else {
				emptyReads = 0
			}
		}
		if l == readSize {
			readErr = nil
		}

		rem := l % blockSize
		aligned := l - rem
		if rem > 0 {
			copy(cr.block, buf[aligned:l])
			cr.inbuf = cr.block[:rem]
			if readErr == io.EOF {
				readErr = io.ErrUnexpectedEOF
			}
		}

		if aligned > 0 {
			cr.mode.CryptBlocks(buf[:aligned], buf[:aligned])
			toWrite := aligned
			if n > 0 && int64(toWrite) > n-tot {
				toWrite = int(n - tot)
			}
			nw, writeErr := w.Write(buf[:toWrite])
			if nw < 0 || nw > toWrite {
				cr.outbuf = buf[:aligned]
				return tot, io.ErrShortWrite
			}
			tot += int64(nw)
			if nw < aligned {
				if nw == toWrite && aligned-toWrite < len(cr.block) {
					copy(cr.block, buf[toWrite:aligned])
					cr.outbuf = cr.block[:aligned-toWrite]
				} else {
					cr.outbuf = buf[nw:aligned]
				}
			}
			if writeErr != nil {
				return tot, writeErr
			}
			if nw != toWrite {
				return tot, io.ErrShortWrite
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
