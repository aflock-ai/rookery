// Copyright 2021 The Witness Contributors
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
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/stretchr/testify/require"
)

const iid = `{
  "accountId" : "123456789012",
  "architecture" : "x86_64",
  "availabilityZone" : "eu-west-2a",
  "billingProducts" : null,
  "devpayProductCodes" : null,
  "marketplaceProductCodes" : null,
  "imageId" : "ami-0336cdd409ab5eec4",
  "instanceId" : "i-09fb86d76201dce1c",
  "instanceType" : "t3.micro",
  "kernelId" : null,
  "pendingTime" : "2025-10-05T23:09:26Z",
  "privateIp" : "172.31.17.243",
  "ramdiskId" : null,
  "region" : "eu-west-2",
  "version" : "2017-09-30"
}`

const sig = `MuyIdlA+nFQ87y/qQQoCNZe8cVZFRGF53j4oAFl5EX8PKKgG1hFGn2S43z/TvwZOR+PH+GchG9PMUQNR+6UYvyJ0g1fh/PnQL2dLibAY91GuWa4G2nV8Yj9qrKqTbbibWAtdaeBOkyP1biQuC2SveJaWFjuRYSDAhtDpT4ge20Q=`

const badsig = `YmFkIHNpZ25hdHVyZQo=`

const testCert = `-----BEGIN CERTIFICATE-----
MIICeDCCAeGgAwIBAgIUEEbUY4pG0unhrw3egknEmgbbHnMwDQYJKoZIhvcNAQEL
BQAwZzELMAkGA1UEBhMCVVMxCzAJBgNVBAgMAkNBMRYwFAYDVQQHDA1TYW4gRnJh
bmNpc2NvMSEwHwYDVQQKDBhJbnRlcm5ldCBXaWRnaXRzIFB0eSBMdGQxEDAOBgNV
BAMMB1dpdG5lc3MwHhcNMjUxMDA3MTgxNjMxWhcNMzUxMDA1MTgxNjMxWjBnMQsw
CQYDVQQGEwJVUzELMAkGA1UECAwCQ0ExFjAUBgNVBAcMDVNhbiBGcmFuY2lzY28x
ITAfBgNVBAoMGEludGVybmV0IFdpZGdpdHMgUHR5IEx0ZDEQMA4GA1UEAwwHV2l0
bmVzczCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEA5dGx5i6LRVCBuW+dbyR6
10+U4PMoHT2C8shlrtgaOBM5VJXNImnecJl50fTI+6aTIqpq2x1r0iQJxuAEWrRp
ycVlXdexcqWdyhU4BS2wJBrT9EkTtWyDiDX35JGHVFhBDzu8afuyB7cX9huq6EB7
8zWsDBq64IU1z7Fr931j8G8CAwEAAaMhMB8wHQYDVR0OBBYEFPmqy7XhH47XNPuL
+VlCgDWYbA9fMA0GCSqGSIb3DQEBCwUAA4GBADbzOv2GtA2frJ0c9m6kd2hVGnB7
+/UuPy/XOZNiMoZpC1fuGnjmeVCg4r2wtdjG01ssS7s8R/3Id/Oc/kTTNnhmAna0
T2KEmoohLmK2mQz8NAu0xaOrKMDX6gyJGacw7ig6qjDNsUz3Sjl4NBkEe9cc2wXc
kHPb0HdH2xJYhM7T
-----END CERTIFICATE-----`

const expiredCert = `-----BEGIN CERTIFICATE-----
MIICZjCCAc+gAwIBAgIULTjRElgYD3XgFLpeTuhQTfQ4JOswDQYJKoZIhvcNAQEL
BQAwRTELMAkGA1UEBhMCQVUxEzARBgNVBAgMClNvbWUtU3RhdGUxITAfBgNVBAoM
GEludGVybmV0IFdpZGdpdHMgUHR5IEx0ZDAeFw0xNjAxMDYwNzEzMTFaFw0xNzAx
MDYwNzEzMTFaMEUxCzAJBgNVBAYTAkFVMRMwEQYDVQQIDApTb21lLVN0YXRlMSEw
HwYDVQQKDBhJbnRlcm5ldCBXaWRnaXRzIFB0eSBMdGQwgZ8wDQYJKoZIhvcNAQEB
BQADgY0AMIGJAoGBAK6jsX5XP35jTDYoWKgtEkWv5hUiFyq0fTw43pnJmvnGIj2X
LdT20v6OzJQJwWUpx8vT0/IhcMvYjJ2A5E/2LvN3FJu0OxBWljVt3609V2YtbesC
LNG3nYiXvEIScCJoPvCYGdzBAZAfpjfXxfg2sYC7V/jrKHyOr8j3kpPbFMXjAgMB
AAGjUzBRMB0GA1UdDgQWBBSn/vtoYG9spomwZb6Ed+WR2qRQtTAfBgNVHSMEGDAW
gBSn/vtoYG9spomwZb6Ed+WR2qRQtTAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3
DQEBCwUAA4GBAJNw9iyseAmri+so2SEYTx2Vf6uSEjyWREd4T+Qm81bi/dsoFXP1
1kR/Zls+0RxEey1W6rbwrvViYdHcvPIXJlR7AZcWW4UPYSvqL5VPNSzPD9oQK2Np
7bK/6lhsQS8dWIZsVsI02NCHE4j2YQhKsT9GsGqHUmWka/4i3/QqZX/2
-----END CERTIFICATE-----`

type testresp struct {
	path string
	resp string
}

func GetTestResponses() []testresp {
	return []testresp{
		{"/latest/dynamic/instance-identity/document", iid},
		{"/latest/dynamic/instance-identity/signature", sig},
		{"/latest/api/token", "testtoken"},
	}
}

func initTestServer(t *testing.T, testresponses []testresp) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, resp := range testresponses {
			if r.URL.Path == resp.path {
				_, err := w.Write([]byte(resp.resp))
				require.NoError(t, err)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	}))
}

func TestAttestor_Name(t *testing.T) {
	a := New()
	if a.Name() != Name {
		t.Errorf("Expected Name to be %s, got %s", Name, a.Name())
	}
}

func TestAttestor_Type(t *testing.T) {
	a := New()
	if a.Type() != Type {
		t.Errorf("Expected Type to be %s, got %s", Type, a.Type())
	}

}

func TestAttestor_RunType(t *testing.T) {
	a := New()
	if a.RunType() != RunType {
		t.Errorf("Expected RunType to be %s, got %s", RunType, a.RunType())
	}

}

// TestGetAttestor_NoOptions verifies that GetAttestor("aws") succeeds with no
// options set. Regression test for rookery#109: previously the empty default
// for --attestor-aws-region-cert was rejected by the setter during
// SetDefaultVals, so the attestor could never be instantiated without the flag.
func TestGetAttestor_NoOptions(t *testing.T) {
	a, err := attestation.GetAttestor("aws")
	require.NoError(t, err, "GetAttestor(\"aws\") should succeed without any options set")
	require.NotNil(t, a)
	require.Equal(t, Name, a.Name())
}

func TestAttestor_Attest(t *testing.T) {
	var tests = []struct {
		name    string
		cert    string
		resp    []testresp
		errNil  bool
		errText string
	}{
		{
			"Valid IID",
			testCert,
			[]testresp{
				{"/latest/dynamic/instance-identity/document", iid},
				{"/latest/dynamic/instance-identity/signature", sig},
				{"/latest/api/token", "testtoken"},
			},
			true,
			"",
		},
		{
			"No Signature",
			testCert,
			[]testresp{
				{"/latest/dynamic/instance-identity/document", iid},
				{"/latest/dynamic/instance-identity/signature", ""},
				{"/latest/api/token", "testtoken"},
			},
			false,
			"instance identity document or signature is empty",
		},
		{
			"Verification Fail",
			testCert,
			[]testresp{
				{"/latest/dynamic/instance-identity/document", iid},
				{"/latest/dynamic/instance-identity/signature", badsig},
				{"/latest/api/token", "testtoken"},
			},
			false,
			"crypto/rsa: verification error",
		},
		{
			"Bad Signature",
			testCert,
			[]testresp{
				{"/latest/dynamic/instance-identity/document", iid},
				{"/latest/dynamic/instance-identity/signature", "12345"},
				{"/latest/api/token", "testtoken"},
			},
			false,
			"failed to decode signature:",
		},
	}

	for _, test := range tests {
		a := New(WithAWSRegionCert(test.cert))

		t.Run(test.name, func(t *testing.T) {
			server := initTestServer(t, test.resp)
			defer server.Close()

			endpoint := server.URL + "/latest"
			cfg, err := config.LoadDefaultConfig(context.TODO(), config.WithEC2IMDSEndpoint(endpoint))
			if err != nil {
				t.Fatalf("failed to load AWS config: %v", err)
			}
			a.cfg = cfg
			a.cfgSet = true

			ctx, err := attestation.NewContext("test", []attestation.Attestor{a})
			require.NoError(t, err)
			err = a.Attest(ctx)
			if test.errNil {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				require.Contains(t, err.Error(), test.errText)
			}
		})
	}
}

// TestAttestor_Attest_ObservesRSA (#24608): the instance identity document is
// signed by AWS's regional RSA-1024 key and verified with crypto/rsa directly.
// It is the one site the floor counts and never refuses, since the floor would
// refuse every document AWS signs; a signature that fails verification counts
// nothing.
func TestAttestor_Attest_ObservesRSA(t *testing.T) {
	blk, _ := pem.Decode([]byte(testCert))
	require.NotNil(t, blk)
	cert, err := x509.ParseCertificate(blk.Bytes)
	require.NoError(t, err)
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	require.True(t, ok)
	require.Less(t, pub.N.BitLen(), cryptoutil.MinRSABits(), "the test key is below the floor, as AWS's are")
	kind := cryptoutil.RSAVerifyKind{Bits: pub.N.BitLen(), Scheme: cryptoutil.SchemeRSAPKCS1v15}

	for _, tc := range []struct {
		sig     string
		wantErr string
		counted int64
	}{
		{sig, "", 1},
		{badsig, "crypto/rsa: verification error", 0},
	} {
		server := initTestServer(t, []testresp{
			{"/latest/dynamic/instance-identity/document", iid},
			{"/latest/dynamic/instance-identity/signature", tc.sig},
			{"/latest/api/token", "testtoken"},
		})
		cfg, err := config.LoadDefaultConfig(context.TODO(), config.WithEC2IMDSEndpoint(server.URL+"/latest"))
		require.NoError(t, err)
		a := New(WithAWSRegionCert(testCert))
		a.cfg, a.cfgSet = cfg, true
		ctx, err := attestation.NewContext("test", []attestation.Attestor{a})
		require.NoError(t, err)
		before := cryptoutil.RSAVerifications()[kind]
		err = a.Attest(ctx)
		server.Close()
		if tc.wantErr == "" {
			require.NoError(t, err)
		} else {
			require.ErrorContains(t, err, tc.wantErr)
		}
		require.Equal(t, before+tc.counted, cryptoutil.RSAVerifications()[kind], "wantErr=%q", tc.wantErr)
	}
}

func TestAttestor_Attest_CertFromFile(t *testing.T) {
	// Write the test cert to a temp file
	certFile := filepath.Join(t.TempDir(), "region-cert.pem")
	require.NoError(t, os.WriteFile(certFile, []byte(testCert), 0644))

	// Use the file path instead of inline PEM
	a := New(WithAWSRegionCert(certFile))

	server := initTestServer(t, GetTestResponses())
	defer server.Close()

	endpoint := server.URL + "/latest"
	cfg, err := config.LoadDefaultConfig(context.TODO(), config.WithEC2IMDSEndpoint(endpoint))
	require.NoError(t, err)
	a.cfg = cfg
	a.cfgSet = true

	ctx, err := attestation.NewContext("test", []attestation.Attestor{a})
	require.NoError(t, err)
	require.NoError(t, a.Attest(ctx))
}

func TestWithAWSRegionCert_FilePath(t *testing.T) {
	// Test that WithAWSRegionCert reads from file path
	certFile := filepath.Join(t.TempDir(), "cert.pem")
	require.NoError(t, os.WriteFile(certFile, []byte(testCert+"\n"), 0644))

	a := &Attestor{}
	WithAWSRegionCert(certFile)(a)
	require.Equal(t, testCert, a.awsCert, "should read cert from file and trim whitespace")
}

func TestWithAWSRegionCert_InlinePEM(t *testing.T) {
	// Test that inline PEM strings still work
	a := &Attestor{}
	WithAWSRegionCert(testCert)(a)
	require.Equal(t, testCert, a.awsCert, "should use inline PEM as-is")
}

func TestWithAWSRegionCert_NonexistentPath(t *testing.T) {
	// Test that a path that doesn't exist is treated as a PEM string
	fakePath := "/nonexistent/path/cert.pem"
	a := &Attestor{}
	WithAWSRegionCert(fakePath)(a)
	require.Equal(t, fakePath, a.awsCert, "nonexistent path should be used as-is")
}

func TestWithAWSRegionCert_Directory(t *testing.T) {
	// Test that a directory path is not treated as a file
	dir := t.TempDir()
	a := &Attestor{}
	WithAWSRegionCert(dir)(a)
	require.Equal(t, dir, a.awsCert, "directory path should be used as-is")
}

func TestAttestor_getIID(t *testing.T) {
	server := initTestServer(t, GetTestResponses())
	defer server.Close()

	endpoint := server.URL + "/latest"
	cfg, err := config.LoadDefaultConfig(context.TODO(), config.WithEC2IMDSEndpoint(endpoint))
	if err != nil {
		t.Fatalf("failed to load AWS config: %v", err)
	}

	a := &Attestor{
		cfg: cfg,
	}

	err = a.getIID()
	require.NoError(t, err)

}

func TestAttestor_Subjects(t *testing.T) {
	server := initTestServer(t, GetTestResponses())
	defer server.Close()

	a := New(WithAWSRegionCert(testCert))
	endpoint := server.URL + "/latest"
	cfg, err := config.LoadDefaultConfig(context.TODO(), config.WithEC2IMDSEndpoint(endpoint))
	if err != nil {
		t.Fatalf("failed to load AWS config: %v", err)
	}
	a.cfg = cfg
	a.cfgSet = true

	ctx, err := attestation.NewContext("test", []attestation.Attestor{a})
	require.NoError(t, err)
	err = a.Attest(ctx)
	require.NoError(t, err)

	res := a.Subjects()

	if len(res) != 4 {
		t.Errorf("Expected 8 subjects, got %d", len(res))
	}

	imageid := sha256.Sum256([]byte("ami-0336cdd409ab5eec4"))
	digest := res["imageid:ami-0336cdd409ab5eec4"]
	h := digest[cryptoutil.DigestValue{Hash: crypto.SHA256}]
	h2 := hex.EncodeToString(imageid[:])
	if h != h2 {
		t.Errorf("Expected %s, got %s", h, h2)
	}

}

func Test_getAWSPublicKey(t *testing.T) {
	key, err := getAWSCAPublicKey("", testCert)
	require.NoError(t, err)
	if key == nil {
		t.Error("Expected key to not be nil")
	}

	key, err = getAWSCAPublicKey("", expiredCert)
	require.Error(t, err)
	if key != nil {
		t.Error("Expected key to be nil")
	}
}

func Test_getAWSCAPublicKey_UnknownRegion(t *testing.T) {
	_, err := getAWSCAPublicKey("xx-nonexistent-99", "")
	require.Error(t, err)
	require.Contains(t, err.Error(), "xx-nonexistent-99")
}

func Test_validateRegionalCerts(t *testing.T) {
	for region := range awsRegionCerts {
		key, err := getAWSCAPublicKey(region, "")
		require.NoError(t, err, "failed to get public key for region %s: %v", region, err)
		if key == nil {
			t.Errorf("Expected key to not be nil for region %s", region)
		}
	}
}
