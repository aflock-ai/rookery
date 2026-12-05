// Copyright 2025 The Witness Contributors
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

package file

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// An RSA-2048 key under the cryptoutil tests' passphrase: the RSA floor (#24608)
// refuses the 1024-bit vector those tests parse, and these tests also verify.
const pkcs8PEM = `-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIFLTBXBgkqhkiG9w0BBQ0wSjApBgkqhkiG9w0BBQwwHAQIdwGDZ4V5oU8CAggA
MAwGCCqGSIb3DQIJBQAwHQYJYIZIAWUDBAEqBBDKgIiAL6I1baQiyKhvrXYpBIIE
0NC8S3zASQ7Zxb8Ct3gTKmMjeO9otCsjs19vqO0iSphh/QIx3WX1QWodrb4sVuI9
+DCJa+P6kg+cdVjsSy5wlMQE1AMY1QVXjyqZ0M9TzhyTz3iwN3bJ0y8U/JndbdQi
K/UFuGnaIZhzlQc180ckau7k8t79g64Ews0LDr/GslWI1QUO3ry5SK3Jd+/RDUBD
h6+hQfVD2Cxmqr2ppk0QIRuIghHx0xYu3ElchlHlciWB1epD/UjbdNo3bX7QlxUW
5hpmzoku1oTOxQnS3G3I93DHNI8HWK+2LrgLSbhFYuW+idRyuKV+aVHHVJApsk5x
vIdeKP9yFzZ6tzls7NDf6rrQYAOJSdMmfKsvZh99i8WvZgiAgvzKqy9Sk5x9FfUQ
DrN2UY2vEPzOwfmo76REAd/Ubql5kiCcNoQUSmyEdbJmwychSdCOuL8zOWxap8Ru
u/rlha2csBxjvYe8Vf5tUU5/bdZypFgi+KVjNhBztn5rz9YrWtieo2gXQFocBS7j
+8Lne0SAvO5YHTH6H2vTXagKpmSHyTNf4Rd9miBzW0r+oWCbPQHqe/nWIDbVGOqu
NHcxJ7hvlTMxnNLuhWDSBOOLJhdZZv/7zVcJbR8Z5bZsuxe58wmL3RSyBVP2WOJi
hTR3htsL5dGzcFdRaCWRyIfg9mJ+JvH/hqGkUgkCINq9awemLGA+zkCJ1DbD3JdK
1geGtEmBcFWNZ5cosV8r6rmMf+iN4pzatUbcKv3ccbWu0gdl2W7B7j0G0BvnveHo
9Ko2cy6BLgjboXuzYceDwBPl/byxd0+PQLEkU5grdDV4IuBvCLk/T5P/CIeQRq2n
+vHmodiBL724YfC+azwWyD0auy9Uuqh9yukRd9hpiu/GQgY6pC1s+8csSFVg1hGw
HbBzWHPudlnnBO1R21SXEzSSBP2SPJopdofH3zPbJA3cCA6rrauNfaH1Zb9MeP71
FchkxcP4ZmK/oRWy2wfu5GDnZzyB9JMSzxaDYsng+zYwpH5koLJPJyc1tVaLIEUY
kA3B41FTlFdsBB+q0vzDPXb8fy9MbV+cNSTM9+mBs3iRPzbvWNRPInGaApeh0Zae
lPJeD1ytUJY5YRaghn7AnlGeKKKyqbqb/8FNWSm/55mZfJL16wkxXI+UDXCcr5KO
4oz/+DACvVi9HWBReTRqryULeaN97Mz8dVnWni9JQqkic1zSXno6/wlzbwZm1wJc
WQFjZtW/C+Mho/4qeh5MdiGnqAb5vtpKFMtZSsAeg2dapNPXg0m/pOf2yHrK7o6U
q2FzMitIeeXBXRm29A0/8rjKKb5CB9rkAtf/GGgYcDqPwalbmNz248PTY/60mk+3
RLsa4OeXqGpvUyUAh42XSrBBe+jsC7xKZYOpNhgsF9QEAKo4IRs3jEb/+ADNRVwx
E0jWl904qekQqjO/MC9Q30aoj/nIX4aaMZyu1ijX+2pk8Zxp/kpMz2c0G37Urdzn
i6+iixcC7uvsBMXIF3mDXtfCL4uqI9xcqA/hM49+ns5VvLNhLD2sp3/c0yiKTcM6
gPHqJ6z4o2rY9JN4VAByH8Ek8aHI54PzIJFRrJAtDKCvO4/eOPHpy2wwC6Ch+Ity
KNl3XuIAa1u4V3ayBkAaWei5ksvYSOJuHtfeY3SaawW2
-----END ENCRYPTED PRIVATE KEY-----`

const passphrase = "s3cret-pass"

func writeTemp(dir, name, data string, t *testing.T) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, []byte(data), 0600))
	return p
}

func TestFileSignerProvider_PassphrasePath_Success(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeTemp(dir, "key.pem", pkcs8PEM, t)
	passPath := writeTemp(dir, "pass.txt", passphrase, t)

	fsp := New(WithKeyPath(keyPath), WithKeyPassphrasePath(passPath))
	s, err := fsp.Signer(context.Background())
	require.NoError(t, err)

	v, err := s.Verifier()
	require.NoError(t, err)

	// Sign and verify a small message
	msg := []byte("hello-pkcs8")
	sig, err := s.Sign(bytes.NewReader(msg))
	require.NoError(t, err)
	require.NoError(t, v.Verify(bytes.NewReader(msg), sig))
}

func TestFileSignerProvider_PassphrasePath_MultipleLines_Error(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeTemp(dir, "key.pem", pkcs8PEM, t)
	// Two lines; should error
	passPath := writeTemp(dir, "pass.txt", passphrase+"\nextra", t)

	fsp := New(WithKeyPath(keyPath), WithKeyPassphrasePath(passPath))
	_, err := fsp.Signer(context.Background())
	require.Error(t, err)
}

func TestFileSignerProvider_PassphrasePath_CRLF_Success(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeTemp(dir, "key.pem", pkcs8PEM, t)
	passPath := writeTemp(dir, "pass.txt", passphrase+"\r\n", t)

	fsp := New(WithKeyPath(keyPath), WithKeyPassphrasePath(passPath))
	s, err := fsp.Signer(context.Background())
	require.NoError(t, err)
	v, err := s.Verifier()
	require.NoError(t, err)
	msg := []byte("hello-crlf")
	sig, err := s.Sign(bytes.NewReader(msg))
	require.NoError(t, err)
	require.NoError(t, v.Verify(bytes.NewReader(msg), sig))
}

func TestFileSignerProvider_PassphrasePath_LF_Success(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeTemp(dir, "key.pem", pkcs8PEM, t)
	passPath := writeTemp(dir, "pass.txt", passphrase+"\n", t)

	fsp := New(WithKeyPath(keyPath), WithKeyPassphrasePath(passPath))
	s, err := fsp.Signer(context.Background())
	require.NoError(t, err)
	v, err := s.Verifier()
	require.NoError(t, err)
	msg := []byte("hello-lf")
	sig, err := s.Sign(bytes.NewReader(msg))
	require.NoError(t, err)
	require.NoError(t, v.Verify(bytes.NewReader(msg), sig))
}

func TestFileSignerProvider_PassphraseEnv_Success(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeTemp(dir, "key.pem", pkcs8PEM, t)
	t.Setenv("WITNESS_KEY_PASSPHRASE", passphrase)

	fsp := New(WithKeyPath(keyPath))
	s, err := fsp.Signer(context.Background())
	require.NoError(t, err)
	v, err := s.Verifier()
	require.NoError(t, err)

	msg := []byte("hello-env")
	sig, err := s.Sign(bytes.NewReader(msg))
	require.NoError(t, err)
	require.NoError(t, v.Verify(bytes.NewReader(msg), sig))
}

func TestFileSignerProvider_PassphraseExplicit_Precedence(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeTemp(dir, "key.pem", pkcs8PEM, t)
	passPath := writeTemp(dir, "pass.txt", "WRONG", t)
	t.Setenv("WITNESS_KEY_PASSPHRASE", "ALSO_WRONG")

	// Explicit passphrase should take precedence over file and env
	fsp := New(WithKeyPath(keyPath), WithKeyPassphrasePath(passPath), WithKeyPassphrase(passphrase))
	s, err := fsp.Signer(context.Background())
	require.NoError(t, err)
	v, err := s.Verifier()
	require.NoError(t, err)

	msg := []byte("hello-explicit")
	sig, err := s.Sign(bytes.NewReader(msg))
	require.NoError(t, err)
	require.NoError(t, v.Verify(bytes.NewReader(msg), sig))
}

func TestFileSignerProvider_WrongPassphrase_Error(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeTemp(dir, "key.pem", pkcs8PEM, t)
	passPath := writeTemp(dir, "pass.txt", "WRONG", t)

	fsp := New(WithKeyPath(keyPath), WithKeyPassphrasePath(passPath))
	_, err := fsp.Signer(context.Background())
	require.Error(t, err)

	// Also check env wrong
	t.Setenv("WITNESS_KEY_PASSPHRASE", "WRONG2")
	fsp2 := New(WithKeyPath(keyPath))
	_, err = fsp2.Signer(context.Background())
	require.Error(t, err)

	// And explicit wrong
	fsp3 := New(WithKeyPath(keyPath), WithKeyPassphrase("WRONG3"))
	_, err = fsp3.Signer(context.Background())
	require.Error(t, err)
}

// Sanity: ensure verifier made from public key can also verify
func TestFileSignerProvider_VerifyWithPublicKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeTemp(dir, "key.pem", pkcs8PEM, t)
	passPath := writeTemp(dir, "pass.txt", passphrase, t)

	fsp := New(WithKeyPath(keyPath), WithKeyPassphrasePath(passPath))
	s, err := fsp.Signer(context.Background())
	require.NoError(t, err)

	// Build verifier from the signer's certificate/public key path
	v, err := s.Verifier()
	require.NoError(t, err)

	msg := []byte("hello-public")
	sig, err := s.Sign(bytes.NewReader(msg))
	require.NoError(t, err)
	require.NoError(t, v.Verify(bytes.NewReader(msg), sig))

	// Also try building a verifier directly from the public key
	pubID, err := s.KeyID()
	require.NoError(t, err)
	_ = pubID // not asserted here, but ensures KeyID path is exercised
}
