package timestamp

// Fork-owned (TestifySec, #24619): a token's SignerInfo is never SHA-1.

import (
	"crypto"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
)

func TestSHA1SignerInfoTokenIsRefused(t *testing.T) {
	sum := sha256.Sum256([]byte("timestamped artifact"))
	ts := Timestamp{
		HashAlgorithm:     crypto.SHA256,
		HashedMessage:     sum[:],
		Time:              time.Now().UTC(),
		Policy:            asn1.ObjectIdentifier{1, 2, 3, 4, 1},
		AddTSACertificate: true,
	}
	if _, err := ts.CreateResponseWithOpts(getTSACert(), getTSARSAKey(), crypto.SHA1); !errors.Is(err, pkcs7.ErrSHA1Refused) {
		t.Fatalf("RSA TSA with a SHA-1 SignerInfo digest: err = %v, want pkcs7.ErrSHA1Refused", err)
	}
}
