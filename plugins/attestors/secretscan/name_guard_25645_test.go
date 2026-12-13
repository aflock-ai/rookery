// jade:ring local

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

package secretscan

// #25645: a credential in a name the run would sign (a product or material
// path, or any attestor's subject name) refuses the run before anything is
// signed. The workflow half (a guard error signs nothing, and a guard still
// runs after a DetectionError) is attestation/workflow/signing_guard_test.go.

import (
	"crypto"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/plugins/attestors/product"
	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/require"
)

// Credentials are built at run time so no credential-shaped literal is
// committed.
func randomFrom(r *rand.Rand, alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.Intn(len(alphabet))]
	}
	return string(b)
}

const alnum25645 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// envToken25645 is the sensitive variable the env-value case sets.
const envToken25645 = "DP25645_DEPLOY_TOKEN"

type credential25645 struct {
	name  string
	value string
	env   bool // set as envToken25645's value; no gitleaks rule matches it
}

func credentials25645() []credential25645 {
	r := rand.New(rand.NewSource(25645)) //nolint:gosec // deterministic fixture
	return []credential25645{
		{name: "github-pat", value: "gh" + "p_" + randomFrom(r, alnum25645, 36)},
		{name: "aws-access-key", value: "AK" + "IA" + randomFrom(r, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)},
		{name: "sensitive-env-value", value: "v" + randomFrom(r, alnum25645, 31), env: true},
	}
}

// nearMisses look like credentials to a person, or name one, and must sign.
func nearMisses25645() []string {
	return []string{
		"gh" + "p_shortABC12",
		"github-token-rotation",
		"api_key_reference",
		"password-reset-flow",
		"AK" + "IA-not-a-key",
		"build-3f2b1c9e8d7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c",
		"3f2b1c9e-8d7a-4b5c-9d3e-2f1a0b9c8d7e",
		"secret_santa_2026",
	}
}

// nameAttestor publishes one subject in a chosen phase, and optionally a
// material or its own sidecar envelope.
type nameAttestor struct {
	name     string
	runType  attestation.RunType
	subject  string
	material string
}

func (a *nameAttestor) Name() string                                 { return a.name }
func (a *nameAttestor) Type() string                                 { return "https://example.com/" + a.name + "/v1" }
func (a *nameAttestor) RunType() attestation.RunType                 { return a.runType }
func (a *nameAttestor) Schema() *jsonschema.Schema                   { return nil }
func (a *nameAttestor) Attest(*attestation.AttestationContext) error { return nil }
func (a *nameAttestor) Subjects() map[string]cryptoutil.DigestSet {
	if a.subject == "" {
		return nil
	}
	return map[string]cryptoutil.DigestSet{a.subject: {cryptoutil.DigestValue{Hash: crypto.SHA256}: "00"}}
}
func (a *nameAttestor) Materials() map[string]cryptoutil.DigestSet {
	if a.material == "" {
		return nil
	}
	return map[string]cryptoutil.DigestSet{a.material: {cryptoutil.DigestValue{Hash: crypto.SHA256}: "00"}}
}

type exportedNameAttestor struct{ nameAttestor }

func (a *exportedNameAttestor) Export() bool { return true }

// position is one place a run signs a name.
type position25645 struct {
	name string
	kind string // the refusal's "<kind> 1 of"
	// build sets up dir for a name and returns the attestors to run beside
	// cred-leak.
	build func(t *testing.T, dir, name string) []attestation.Attestor
}

func writeFile25645(t *testing.T, dir, rel, body string) {
	t.Helper()
	path := filepath.Join(dir, rel)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
}

func positions25645() []position25645 {
	clean := func(t *testing.T, dir string) { writeFile25645(t, dir, "clean.txt", "hello\n") }
	return []position25645{
		{name: "product path", kind: "product", build: func(t *testing.T, dir, name string) []attestation.Attestor {
			writeFile25645(t, dir, "out/"+name+".txt", "hello\n")
			return []attestation.Attestor{product.New()}
		}},
		{name: "product path in a detached inventory", kind: "product", build: func(t *testing.T, dir, name string) []attestation.Attestor {
			for i := range 40 {
				writeFile25645(t, dir, fmt.Sprintf("bulk/f%02d.txt", i), "hello\n")
			}
			writeFile25645(t, dir, "bulk/"+name+".txt", "hello\n")
			return []attestation.Attestor{product.New(product.WithCompactInventory(0))}
		}},
		{name: "material path", kind: "material", build: func(t *testing.T, dir, name string) []attestation.Attestor {
			clean(t, dir)
			return []attestation.Attestor{
				&nameAttestor{name: "fake-material", runType: attestation.MaterialRunType, material: "vendor/" + name + ".tgz"},
				product.New(),
			}
		}},
		{name: "post-product subject", kind: "fake-link subject", build: func(t *testing.T, dir, name string) []attestation.Attestor {
			clean(t, dir)
			return []attestation.Attestor{product.New(),
				&nameAttestor{name: "fake-link", runType: attestation.PostProductRunType, subject: "file:dist/" + name + ".bin"}}
		}},
		{name: "pre-material subject", kind: "fake-instructions subject", build: func(t *testing.T, dir, name string) []attestation.Attestor {
			clean(t, dir)
			return []attestation.Attestor{product.New(),
				&nameAttestor{name: "fake-instructions", runType: attestation.PreMaterialRunType, subject: "instructionfile:" + name + ".md"}}
		}},
		{name: "exported attestor subject", kind: "fake-sbom subject", build: func(t *testing.T, dir, name string) []attestation.Attestor {
			clean(t, dir)
			return []attestation.Attestor{product.New(),
				&exportedNameAttestor{nameAttestor{name: "fake-sbom", runType: attestation.PostProductRunType, subject: "file:" + name + ".spdx.json"}}}
		}},
	}
}

// runGuard25645 runs the attestors and cred-leak, then asks cred-leak's guard
// what the workflow asks it before signing.
func runGuard25645(t *testing.T, dir string, attestors []attestation.Attestor, opts ...Option) (*Attestor, *attestation.AttestationContext, error) {
	t.Helper()
	scan := New(opts...)
	ctx, err := attestation.NewContext("name-guard-25645", append(attestors, scan), attestation.WithWorkingDir(dir))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	return scan, ctx, scan.CheckBeforeSigning()
}

// requireNoRun fails when text carries any 5-byte run of secret.
func requireNoRun(t *testing.T, text, secret, what string) {
	t.Helper()
	for i := 0; i+5 <= len(secret); i++ {
		if w := secret[i : i+5]; strings.Contains(text, w) {
			t.Fatalf("%s carries %q, part of the credential: %s", what, w, text)
		}
	}
}

func TestCredentialInASignedNameRefusesTheRun_25645(t *testing.T) {
	for _, cred := range credentials25645() {
		for _, pos := range positions25645() {
			for _, strict := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/failOnDetection=%t", cred.name, pos.name, strict), func(t *testing.T) {
					if cred.env {
						t.Setenv(envToken25645, cred.value)
					}
					dir := t.TempDir()
					name := "x-" + cred.value
					scan, ctx, err := runGuard25645(t, dir, pos.build(t, dir, name), WithFailOnDetection(strict))

					require.Error(t, err, "a credential in a %s must refuse the run", pos.name)
					require.Contains(t, err.Error(), "hold a credential")
					require.Contains(t, err.Error(), pos.kind+" ")
					requireNoRun(t, err.Error(), cred.value, "the refusal")

					// The guard does not depend on a content finding: cred-leak's
					// own error is nil or a DetectionError, so the workflow asks it.
					detached := false
					for _, c := range ctx.CompletedAttestors() {
						if c.Attestor == scan {
							require.True(t, attestation.EvidenceIsRecordable(c.Error), "cred-leak's guard would not be asked: %v", c.Error)
						}
						if inv, ok := c.Attestor.(attestation.InventoryReporter); ok && inv.InventoryReference() != nil {
							detached = true
						}
					}
					if strings.Contains(pos.name, "detached") {
						require.True(t, detached, "precondition: the product inventory was detached")
					}
				})
			}
		}
	}
}

func TestNearMissNamesStillSign_25645(t *testing.T) {
	for _, name := range nearMisses25645() {
		for _, pos := range positions25645() {
			for _, strict := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/failOnDetection=%t", name, pos.name, strict), func(t *testing.T) {
					dir := t.TempDir()
					_, _, err := runGuard25645(t, dir, pos.build(t, dir, name), WithFailOnDetection(strict))
					require.NoError(t, err, "a name that is not a credential must sign")
				})
			}
		}
	}
}

// The allowlist is the escape for a name a rule matches by chance.
func TestAllowlistedNameSigns_25645(t *testing.T) {
	cred := credentials25645()[0]
	dir := t.TempDir()
	writeFile25645(t, dir, "out/x-"+cred.value+".txt", "hello\n")
	_, _, err := runGuard25645(t, dir, []attestation.Attestor{product.New()},
		WithAllowList(&AllowList{Regexes: []string{regexp.QuoteMeta(cred.value)}}))
	require.NoError(t, err)
}

// A credential in a file's bytes under a clean name is still recorded and
// signed: policy decides at verify time, as before.
func TestCredentialInContentsOnlyStillSigns_25645(t *testing.T) {
	cred := credentials25645()[0]
	for _, strict := range []bool{false, true} {
		dir := t.TempDir()
		writeFile25645(t, dir, "config.txt", "token: "+cred.value+"\n")
		scan, _, err := runGuard25645(t, dir, []attestation.Attestor{product.New()}, WithFailOnDetection(strict))
		require.NoError(t, err, "failOnDetection=%t", strict)
		require.NotEmpty(t, scan.Findings, "precondition: the content credential was found")
	}
}

// levelLogger keeps every line with its level.
type levelLogger struct {
	mu    sync.Mutex
	lines []string
}

func (l *levelLogger) add(level, s string) {
	l.mu.Lock()
	l.lines = append(l.lines, level+" "+s)
	l.mu.Unlock()
}

func (l *levelLogger) Errorf(f string, a ...interface{}) { l.add("ERROR", fmt.Sprintf(f, a...)) }
func (l *levelLogger) Error(a ...interface{})            { l.add("ERROR", fmt.Sprint(a...)) }
func (l *levelLogger) Warnf(f string, a ...interface{})  { l.add("WARN", fmt.Sprintf(f, a...)) }
func (l *levelLogger) Warn(a ...interface{})             { l.add("WARN", fmt.Sprint(a...)) }
func (l *levelLogger) Debugf(f string, a ...interface{}) { l.add("DEBUG", fmt.Sprintf(f, a...)) }
func (l *levelLogger) Debug(a ...interface{})            { l.add("DEBUG", fmt.Sprint(a...)) }
func (l *levelLogger) Infof(f string, a ...interface{})  { l.add("INFO", fmt.Sprintf(f, a...)) }
func (l *levelLogger) Info(a ...interface{})             { l.add("INFO", fmt.Sprint(a...)) }

// The file's name holds one credential and its bytes another. The step log
// names the finding's read by its location, and nothing the run prints at
// info or above carries the name's credential. Debug lines that name a read
// (the finding count) print the location too.
func TestStepLogWithholdsACredentialName_25645(t *testing.T) {
	creds := credentials25645()
	inName, inBody := creds[1], creds[0]

	rec := &levelLogger{}
	prev := log.GetLogger()
	log.SetLogger(rec)
	t.Cleanup(func() { log.SetLogger(prev) })

	dir := t.TempDir()
	writeFile25645(t, dir, "out/x-"+inName.value+".txt", "token: "+inBody.value+"\n")
	writeFile25645(t, dir, "clean.txt", "hello\n")
	scan, _, err := runGuard25645(t, dir, []attestation.Attestor{product.New()})
	require.Error(t, err)
	requireNoRun(t, err.Error(), inName.value, "the refusal")

	contentFound := false
	for _, f := range scan.Findings {
		if strings.HasPrefix(f.Location, "product:") {
			contentFound = true
		}
	}
	require.True(t, contentFound, "precondition: the credential in the bytes was found")

	rec.mu.Lock()
	defer rec.mu.Unlock()
	// "product:clean.txt" sorts first, so the named file is product:2.
	var stepLine, debugLine bool
	for _, line := range rec.lines {
		step := strings.Contains(line, "finding(s) at product:")
		debug := strings.Contains(line, "findings in product:")
		if step || debug {
			require.Contains(t, line, "product:2"+withheld)
		}
		stepLine = stepLine || step
		debugLine = debugLine || debug
		if step || debug || !strings.HasPrefix(line, "DEBUG ") {
			requireNoRun(t, line, inName.value, "a log line")
		}
	}
	require.True(t, stepLine, "the step log names where the finding is")
	require.True(t, debugLine, "the debug log names the product with a finding")
}

// An operator rule anchored at the start of the text matches a file name but
// not "product:<name>" or "out/<name>". The guard and the step log both judge
// each part of the name, so the log prints the location and the run is
// refused, at the top level and in a directory.
func TestAnchoredOperatorRuleWithholdsTheName_25645(t *testing.T) {
	r := rand.New(rand.NewSource(256452)) //nolint:gosec // deterministic fixture
	for _, rel := range []string{"", "out/"} {
		t.Run("dir="+rel, func(t *testing.T) {
			value := "build" + "key_" + randomFrom(r, alnum25645, 20)
			dir := t.TempDir()
			config := filepath.Join(t.TempDir(), "gitleaks.toml")
			require.NoError(t, os.WriteFile(config, []byte(`
[[rules]]
id = "anchored-buildkey"
description = "anchored operator rule"
regex = '''^buildkey_[A-Za-z0-9]{20}'''
keywords = ["buildkey_"]
`), 0o600))
			writeFile25645(t, dir, rel+value+".txt", value+"\n")

			rec := &levelLogger{}
			prev := log.GetLogger()
			log.SetLogger(rec)
			t.Cleanup(func() { log.SetLogger(prev) })

			scan, _, err := runGuard25645(t, dir, []attestation.Attestor{product.New()}, WithConfigPath(config))
			require.NotEmpty(t, scan.Findings, "precondition: the anchored rule matched the file's first line")
			require.Error(t, err, "the anchored rule matches the file name")
			requireNoRun(t, err.Error(), value, "the refusal")

			rec.mu.Lock()
			defer rec.mu.Unlock()
			stepLine := false
			for _, line := range rec.lines {
				if strings.Contains(line, "finding(s) at product:") {
					stepLine = true
					require.Contains(t, line, withheld)
				}
				if !strings.HasPrefix(line, "DEBUG ") {
					requireNoRun(t, line, value, "a log line")
				}
			}
			require.True(t, stepLine, "the step log names where the finding is")
		})
	}
}

// The control: a clean name keeps the step log naming the file, so the
// operator can act on it (#25595 TestStepLogStillNamesTheFile_25595).
func TestCleanNameStillLogsThePath_25645(t *testing.T) {
	rec := &levelLogger{}
	prev := log.GetLogger()
	log.SetLogger(rec)
	t.Cleanup(func() { log.SetLogger(prev) })

	dir := t.TempDir()
	writeFile25645(t, dir, "out/config.txt", "token: "+credentials25645()[0].value+"\n")
	_, _, err := runGuard25645(t, dir, []attestation.Attestor{product.New()})
	require.NoError(t, err)

	rec.mu.Lock()
	defer rec.mu.Unlock()
	named := false
	for _, line := range rec.lines {
		if strings.Contains(line, "finding(s) at product:out/config.txt") {
			named = true
		}
	}
	require.True(t, named, "a clean name is still printed")
}

// manyMaterials records n material paths, as a material attestor does over a
// large working tree.
type manyMaterials struct {
	nameAttestor
	n int
}

func (a *manyMaterials) Materials() map[string]cryptoutil.DigestSet {
	out := make(map[string]cryptoutil.DigestSet, a.n)
	for i := range a.n {
		out[fmt.Sprintf("pkg/mod%03d/internal/file_%05d.go", i%500, i)] = cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: crypto.SHA256}: "00"}
	}
	return out
}

// The guard reads every name a run signs. This repository has about 41,500
// tracked files, so a material set of 50,000 names is the workload; the time
// is logged for the record and bounded loosely.
func TestNameGuardOnALargeMaterialSet_25645(t *testing.T) {
	dir := t.TempDir()
	writeFile25645(t, dir, "clean.txt", "hello\n")
	scan := New()
	ctx, err := attestation.NewContext("name-guard-25645", []attestation.Attestor{
		&manyMaterials{nameAttestor: nameAttestor{name: "many", runType: attestation.MaterialRunType}, n: 50_000},
		product.New(), scan,
	}, attestation.WithWorkingDir(dir))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	start := time.Now()
	require.NoError(t, scan.CheckBeforeSigning())
	elapsed := time.Since(start)
	t.Logf("name guard over %d materials: %s", 50_000, elapsed)
	require.Less(t, elapsed, 60*time.Second)
}
