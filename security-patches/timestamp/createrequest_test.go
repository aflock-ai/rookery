package timestamp

// Fork-owned (TestifySec, #24619): CreateRequest hashes all of its input and
// returns a read error instead of looping on it.

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func TestCreateRequestHashesFinalReadWithEOF(t *testing.T) {
	msg := []byte(strings.Repeat("timestamp me ", 10))
	want := sha256.Sum256(msg)
	// DataErrReader returns the last bytes together with io.EOF, as
	// gzip.Reader may; upstream dropped them from the imprint.
	der, err := CreateRequest(iotest.DataErrReader(bytes.NewReader(msg)), &RequestOptions{Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	req, err := ParseRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(req.HashedMessage, want[:]) {
		t.Fatalf("imprint %x, want sha256 of the whole input %x", req.HashedMessage, want)
	}
}

func TestCreateRequestReturnsReadError(t *testing.T) {
	boom := errors.New("read failed")
	done := make(chan error, 1)
	go func() {
		_, err := CreateRequest(iotest.ErrReader(boom), nil)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, boom) {
			t.Fatalf("err = %v, want the read error", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("CreateRequest spins on a persistent read error")
	}
}
