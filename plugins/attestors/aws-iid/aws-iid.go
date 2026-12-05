// Copyright 2022 The Witness Contributors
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

package aws_iid

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/invopop/jsonschema"
)

//go:embed detector.yaml
var detectorYAML []byte

const (
	Name    = "aws"
	Type    = "https://aflock.ai/attestations/aws/v0.1"
	RunType = attestation.PreMaterialRunType
)

// These will be configurable in the future
const (
	docPath = "instance-identity/document"
	sigPath = "instance-identity/signature"
)

var (
	_ attestation.Attestor  = &Attestor{}
	_ attestation.Subjecter = &Attestor{}
)

func init() {
	attestation.RegisterAttestation(Name, Type, RunType, func() attestation.Attestor {
		return New()
	},
		registry.StringConfigOption(
			"region-cert",
			"A public x509 certificate or path to a PEM file used to verify the AWS instance identity document signature.",
			"",
			func(a attestation.Attestor, val string) (attestation.Attestor, error) {
				attestor, ok := a.(*Attestor)
				if !ok {
					return a, fmt.Errorf("invalid attestor type: %T", a)
				}
				if val == "" {
					// No override; let the attestor fall back to its embedded
					// regional cert lookup in awsRegionCerts at Attest time.
					return attestor, nil
				}
				WithAWSRegionCert(val)(attestor)
				return attestor, nil
			},
		))
	detection.Register(Name, detectorYAML)
}

type Option func(*Attestor)

func WithAWSRegionCert(awsCert string) Option {
	return func(a *Attestor) {
		// Detect if awsCert is a path to a file
		if fi, err := os.Stat(awsCert); err == nil && !fi.IsDir() {
			data, err := os.ReadFile(awsCert) //nolint:gosec // G304: path is user-provided AWS cert location
			if err != nil {
				// If we can't read the file, use the value as-is
				// This maintains backward compatibility
				a.awsCert = awsCert
				return
			}
			a.awsCert = strings.TrimSpace(string(data))
			return
		}
		a.awsCert = awsCert
	}
}

type Attestor struct {
	imds.InstanceIdentityDocument
	hashes    []cryptoutil.DigestValue
	cfg       aws.Config
	cfgSet    bool // true when cfg has been explicitly provided
	awsCert   string
	RawIID    string `json:"rawiid"`
	RawSig    string `json:"rawsig"`
	PublicKey string `json:"publickey"`
}

func New(opts ...Option) *Attestor {
	attestor := &Attestor{}
	for _, opt := range opts {
		opt(attestor)
	}

	return attestor
}

func (a *Attestor) Name() string {
	return Name
}

func (a *Attestor) Type() string {
	return Type
}

func (a *Attestor) RunType() attestation.RunType {
	return RunType
}

func (a *Attestor) Schema() *jsonschema.Schema {
	s := jsonschema.Reflect(&a)
	// The embedded imds.InstanceIdentityDocument declares devpayProductCodes,
	// marketplaceProductCodes and billingProducts as bare []string (no
	// omitempty). AWS returns them as JSON null for the common case of an
	// instance with none, and a nil Go slice marshals to null — so the predicate
	// legitimately carries null there. Reflect generates a non-nullable
	// "array" for them, which the predicate then fails to validate against.
	// Mark these three as array-or-null so Schema() honestly describes the
	// real, AWS-shaped predicate instead of drifting from it.
	allowNullArray(s, "devpayProductCodes", "marketplaceProductCodes", "billingProducts")
	return s
}

// allowNullArray rewrites the named array properties (wherever they appear in
// the reflected schema's $defs) to accept JSON null in addition to an array,
// matching the AWS instance-identity document's nullable product-code fields.
func allowNullArray(s *jsonschema.Schema, names ...string) {
	if s == nil || s.Definitions == nil {
		return
	}
	for _, def := range s.Definitions {
		if def == nil || def.Properties == nil {
			continue
		}
		for _, name := range names {
			prop, ok := def.Properties.Get(name)
			if !ok || prop == nil || prop.Type != "array" {
				continue
			}
			arr := *prop // copy the original array schema (items etc.)
			prop.Ref = ""
			prop.Type = ""
			prop.Items = nil
			prop.OneOf = []*jsonschema.Schema{&arr, {Type: "null"}}
		}
	}
}

func (a *Attestor) Attest(ctx *attestation.AttestationContext) error {
	a.hashes = ctx.Hashes()

	if !a.cfgSet {
		cfg, err := config.LoadDefaultConfig(context.TODO())
		if err != nil {
			return fmt.Errorf("failed to load AWS config: %w", err)
		}
		a.cfg = cfg
	}

	err := a.getIID()
	if err != nil {
		return err
	}

	err = a.Verify()
	if err != nil {
		return err
	}

	return nil
}

func (a *Attestor) getIID() error {
	client := imds.NewFromConfig(a.cfg)

	iid, err := client.GetDynamicData(context.TODO(), &imds.GetDynamicDataInput{Path: docPath})
	if err != nil {
		return fmt.Errorf("failed to get instance identity document: %w", err)
	}

	content, err := io.ReadAll(iid.Content)
	if err != nil {
		return fmt.Errorf("failed to read instance identity document: %w", err)
	}
	a.RawIID = string(content)

	sig, err := client.GetDynamicData(context.TODO(), &imds.GetDynamicDataInput{Path: sigPath})
	if err != nil {
		return fmt.Errorf("failed to get instance identity signature: %w", err)
	}

	content, err = io.ReadAll(sig.Content)
	if err != nil {
		return fmt.Errorf("failed to read instance identity document: %w", err)
	}
	a.RawSig = string(content)

	err = json.Unmarshal([]byte(a.RawIID), &a.InstanceIdentityDocument)
	if err != nil {
		return fmt.Errorf("failed to unmarshal instance identity document: %w", err)
	}

	return nil
}

func (a *Attestor) Verify() error {
	if len(a.RawIID) == 0 || len(a.RawSig) == 0 {
		return fmt.Errorf("instance identity document or signature is empty")
	}

	docHash := sha256.Sum256([]byte(a.RawIID))
	sigBytes, err := base64.StdEncoding.DecodeString(a.RawSig)
	if err != nil {
		return fmt.Errorf("failed to decode signature: %w", err)
	}

	// use the region from config if possible,
	// otherwise fall back to the region from the IID
	region := a.cfg.Region
	if region == "" {
		region = a.Region
	}

	pubKey, err := getAWSCAPublicKey(region, a.awsCert)
	if err != nil {
		return fmt.Errorf("failed to get AWS public key: %w", err)
	}

	pubKeyBytes, err := x509.MarshalPKIXPublicKey(pubKey)
	if err != nil {
		return fmt.Errorf("failed to marshal public key: %w", err)
	}

	pem := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubKeyBytes,
	})
	a.PublicKey = string(pem)

	err = rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, docHash[:], sigBytes)
	if err != nil {
		log.Debugf("(attestation/aws-iid) failed to verify signature: %v", err)
		return err
	}
	// AWS signs this document with its regional RSA-1024 keys, so the floor
	// would refuse every one: counted only, never refused, until the attestor
	// verifies the RSA-2048 PKCS#7 document instead (#24608).
	cryptoutil.ObserveRSAVerify(awsIIDRSASite, pubKey, cryptoutil.SchemeRSAPKCS1v15)

	return nil
}

func (a *Attestor) Subjects() map[string]cryptoutil.DigestSet {
	hashes := []cryptoutil.DigestValue{{Hash: crypto.SHA256}}
	subjects := make(map[string]cryptoutil.DigestSet)
	if ds, err := cryptoutil.CalculateDigestSetFromBytes([]byte(a.InstanceID), hashes); err == nil {
		subjects[fmt.Sprintf("instanceid:%s", a.InstanceID)] = ds
	} else {
		log.Debugf("(attestation/aws) failed to record aws instanceid subject: %v", err)
	}

	if ds, err := cryptoutil.CalculateDigestSetFromBytes([]byte(a.AccountID), hashes); err == nil {
		subjects[fmt.Sprintf("accountid:%s", a.AccountID)] = ds
	} else {
		log.Debugf("(attestation/aws) failed to record aws accountid subject: %v", err)
	}

	if ds, err := cryptoutil.CalculateDigestSetFromBytes([]byte(a.ImageID), hashes); err == nil {
		subjects[fmt.Sprintf("imageid:%s", a.ImageID)] = ds
	} else {
		log.Debugf("(attestation/aws) failed to record aws imageid subject: %v", err)
	}

	if ds, err := cryptoutil.CalculateDigestSetFromBytes([]byte(a.PrivateIP), hashes); err == nil {
		subjects[fmt.Sprintf("privateip:%s", a.PrivateIP)] = ds
	} else {
		log.Debugf("(attestation/aws) failed to record aws privateip subject: %v", err)
	}

	return subjects
}

func getAWSCAPublicKey(awsRegion, awsCert string) (*rsa.PublicKey, error) {
	if awsCert == "" {
		var err error
		awsCert, err = getRegionCert(awsRegion)
		if err != nil {
			return nil, err
		}
	}

	block, _ := pem.Decode([]byte(awsCert))
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block containing the public key")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %w", err)
	}

	if time.Now().Before(cert.NotBefore) || time.Now().After(cert.NotAfter) {
		return nil, fmt.Errorf("%s: certificate is not valid at the current time", awsRegion)
	}
	log.Infof("(attestation/aws-iid) using AWS public key issued by %s, valid from %s to %s", cert.Issuer.CommonName, cert.NotBefore, cert.NotAfter)

	if cert.PublicKeyAlgorithm != x509.RSA {
		return nil, fmt.Errorf("%s: unexpected public key algorithm: %v", awsRegion, cert.PublicKeyAlgorithm)
	}

	pubKey, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%s: public key is not RSA", awsRegion)
	}
	return pubKey, nil
}

// awsIIDRSASite counts the RSA instance identity document signature (#24608).
var awsIIDRSASite = cryptoutil.NewRSASite("aws-iid")
