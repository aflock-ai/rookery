// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package ocibundle converts a cilock DSSE envelope to a Sigstore bundle
// (v0.3) and back, so the envelope's RFC 3161 timestamps travel in the field
// Sigstore readers check (verificationMaterial.timestampVerificationData)
// instead of in signatures[].timestamps, which other tools drop.
// Design: docs/design/cilock-oci-attach.md, §8a.
package ocibundle

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	"google.golang.org/protobuf/encoding/protojson"
)

// MediaType is the bundle media type, also the referrer artifactType.
const MediaType = "application/vnd.dev.sigstore.bundle.v0.3+json"

// FromEnvelope encodes env as a v0.3 bundle. It refuses what a v0.3 bundle
// cannot carry rather than dropping it: more than one signature, or an
// intermediate certificate a verifier might need. A self-signed CA
// certificate in intermediates is omitted: no verifier may take a root from
// the envelope as an anchor, so it carries nothing a verifier can use. That
// is the appliance VSA's shape (design §8b).
func FromEnvelope(env dsse.Envelope) ([]byte, error) {
	return FromEnvelopeWith(env, Options{})
}

// FromEnvelopeWith is FromEnvelope, except that an intermediate opts' trust
// bundle holds byte for byte is omitted too: the verifier will hold it, so it
// can still build the chain. That is the hosted platform VSA's shape, whose
// leaf is issued by a real intermediate (design §8b point 2).
func FromEnvelopeWith(env dsse.Envelope, opts Options) ([]byte, error) {
	if len(env.Signatures) != 1 {
		return nil, fmt.Errorf("a sigstore bundle carries one signature; this envelope has %d", len(env.Signatures))
	}
	sig := env.Signatures[0]
	for _, inter := range sig.Intermediates {
		if err := checkOmittable(inter, opts.TrustBundle); err != nil {
			return nil, err
		}
	}
	vm := &protobundle.VerificationMaterial{}
	dsseSig := &protodsse.Signature{Sig: sig.Signature}
	if len(sig.Certificate) > 0 {
		block, rest := pem.Decode(sig.Certificate)
		if block == nil || block.Type != dsse.PemTypeCertificate || len(rest) != 0 {
			return nil, errors.New("signature certificate is not exactly one PEM certificate")
		}
		vm.Content = &protobundle.VerificationMaterial_Certificate{Certificate: &protocommon.X509Certificate{RawBytes: block.Bytes}}
		// The DSSE keyid stays empty here too. sigstore-go (Kyverno,
		// cosign v3) compares a non-empty keyid with the SSH fingerprint of
		// the certificate's key and skips the signature when they differ,
		// which cilock's keyid always does. ToEnvelope derives it again.
	} else {
		// The keyid goes in the hint, and the DSSE keyid stays empty:
		// cosign skips a signature whose keyid differs from its verifier's.
		vm.Content = &protobundle.VerificationMaterial_PublicKey{PublicKey: &protocommon.PublicKeyIdentifier{Hint: sig.KeyID}}
	}
	if len(sig.Timestamps) > 0 {
		tvd := &protobundle.TimestampVerificationData{}
		for _, ts := range sig.Timestamps {
			if ts.Type != dsse.TimestampRFC3161 {
				return nil, fmt.Errorf("timestamp type %q has no place in a sigstore bundle", ts.Type)
			}
			resp, err := wrapToken(ts.Data)
			if err != nil {
				return nil, err
			}
			tvd.Rfc3161Timestamps = append(tvd.Rfc3161Timestamps, &protocommon.RFC3161SignedTimestamp{SignedTimestamp: resp})
		}
		vm.TimestampVerificationData = tvd
	}
	return protojson.Marshal(&protobundle.Bundle{
		MediaType:            MediaType,
		VerificationMaterial: vm,
		Content: &protobundle.Bundle_DsseEnvelope{DsseEnvelope: &protodsse.Envelope{
			Payload:     env.Payload,
			PayloadType: env.PayloadType,
			Signatures:  []*protodsse.Signature{dsseSig},
		}},
	})
}

// checkOmittable accepts exactly one PEM certificate that either is a CA,
// names itself as issuer and verifies under its own key, or that tb holds
// byte for byte.
func checkOmittable(p []byte, tb *TrustBundle) error {
	block, rest := pem.Decode(p)
	if block == nil || block.Type != dsse.PemTypeCertificate || len(rest) != 0 {
		return errors.New("a v0.3 sigstore bundle carries no intermediate certificates, and this one is not exactly one PEM certificate")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse intermediate certificate: %w", err)
	}
	if c.BasicConstraintsValid && c.IsCA && bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil {
		return nil
	}
	if tb.holds(block.Bytes) {
		return nil
	}
	if tb != nil {
		return fmt.Errorf("a v0.3 sigstore bundle carries no intermediate certificates, and %q is neither a self-signed CA nor in the trust bundle byte for byte", c.Subject.String())
	}
	return fmt.Errorf("a v0.3 sigstore bundle carries no intermediate certificates, and %q is not a self-signed CA it could omit (--trust-bundle names a PEM that holds it)", c.Subject.String())
}

// ToEnvelope decodes a v0.3 bundle written by FromEnvelope, or by any
// producer of the same shape, back into a cilock envelope.
func ToEnvelope(b []byte) (dsse.Envelope, error) {
	var pb protobundle.Bundle
	if err := protojson.Unmarshal(b, &pb); err != nil {
		return dsse.Envelope{}, fmt.Errorf("decode sigstore bundle: %w", err)
	}
	if pb.GetMediaType() != MediaType {
		return dsse.Envelope{}, fmt.Errorf("sigstore bundle media type %q, want %q", pb.GetMediaType(), MediaType)
	}
	de := pb.GetDsseEnvelope()
	if de == nil {
		return dsse.Envelope{}, errors.New("sigstore bundle carries no DSSE envelope")
	}
	if len(de.GetSignatures()) != 1 {
		return dsse.Envelope{}, fmt.Errorf("sigstore bundle DSSE envelope has %d signatures, want 1", len(de.GetSignatures()))
	}
	sig := dsse.Signature{KeyID: de.GetSignatures()[0].GetKeyid(), Signature: de.GetSignatures()[0].GetSig()}
	vm := pb.GetVerificationMaterial()
	switch c := vm.GetContent().(type) {
	case *protobundle.VerificationMaterial_PublicKey:
		if sig.KeyID == "" {
			sig.KeyID = c.PublicKey.GetHint()
		}
	case *protobundle.VerificationMaterial_Certificate:
		sig.Certificate = pem.EncodeToMemory(&pem.Block{Type: dsse.PemTypeCertificate, Bytes: c.Certificate.GetRawBytes()})
		if sig.KeyID == "" {
			// cilock's keyid for a signer: the SHA-256 of its public key PEM.
			// Only a hint; verification checks the certificate, not the keyid.
			cert, err := x509.ParseCertificate(c.Certificate.GetRawBytes())
			if err != nil {
				return dsse.Envelope{}, fmt.Errorf("sigstore bundle certificate: %w", err)
			}
			if sig.KeyID, err = cryptoutil.GeneratePublicKeyID(cert.PublicKey, crypto.SHA256); err != nil {
				return dsse.Envelope{}, fmt.Errorf("sigstore bundle certificate key: %w", err)
			}
		}
	default:
		return dsse.Envelope{}, fmt.Errorf("sigstore bundle verification material %T is not supported", c)
	}
	for _, ts := range vm.GetTimestampVerificationData().GetRfc3161Timestamps() {
		tok, err := unwrapToken(ts.GetSignedTimestamp())
		if err != nil {
			return dsse.Envelope{}, err
		}
		sig.Timestamps = append(sig.Timestamps, dsse.SignatureTimestamp{Type: dsse.TimestampRFC3161, Data: tok})
	}
	return dsse.Envelope{Payload: de.GetPayload(), PayloadType: de.GetPayloadType(), Signatures: []dsse.Signature{sig}}, nil
}

// cilock stores the bare TimeStampToken (attestation/timestamp/tsp.go,
// RawToken); the bundle field holds a TimeStampResp (RFC 3161 §2.4.2). The
// token is carried as raw bytes both ways, so it comes back byte for byte.
type timeStampResp struct {
	Status asn1.RawValue // PKIStatusInfo; only its leading status INTEGER is read
	Token  asn1.RawValue `asn1:"optional"`
}

func wrapToken(tok []byte) ([]byte, error) {
	var probe asn1.RawValue
	if rest, err := asn1.Unmarshal(tok, &probe); err != nil || len(rest) != 0 {
		return nil, errors.New("rfc3161 timestamp is not a single DER TimeStampToken")
	}
	return asn1.Marshal(struct {
		Status struct{ Status int }
		Token  asn1.RawValue
	}{Token: asn1.RawValue{FullBytes: tok}})
}

func unwrapToken(resp []byte) ([]byte, error) {
	var r timeStampResp
	rest, err := asn1.Unmarshal(resp, &r)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("rfc3161 timestamp in the bundle is not a DER TimeStampResp")
	}
	var status int
	if _, err := asn1.Unmarshal(r.Status.Bytes, &status); err != nil {
		return nil, errors.New("rfc3161 timestamp response has no readable status")
	}
	// granted (0) or grantedWithMods (1) carry a token; anything else does not.
	if (status != 0 && status != 1) || len(r.Token.FullBytes) == 0 {
		return nil, fmt.Errorf("rfc3161 timestamp response status %d carries no token", status)
	}
	return r.Token.FullBytes, nil
}
