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

package testkit

import (
	"crypto"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/invopop/jsonschema"
)

// Result is the post-run observable surface of an attestor — exactly what the
// validate tests assert against by hand today, collapsed into one struct.
type Result struct {
	Attestor  attestation.Attestor
	PredType  string                          // attestor.Type()
	Subjects  map[string]cryptoutil.DigestSet // attestor's own Subjecter contribution
	Materials map[string]cryptoutil.DigestSet // attestor's own Materialer contribution
	Products  map[string]attestation.Product  // attestor's own Producer contribution
	Predicate json.RawMessage                 // json.Marshal(attestor) — what policyverify sees
	Schema    *jsonschema.Schema
	RunErr    error // the Attest() error (nil on success) — for exit-behavior checks
}

// RunOption configures a fixture run.
type RunOption func(*runConfig)

type runConfig struct {
	attestor   attestation.Attestor // pre-configured instance (overrides GetAttestor by name)
	mime       string               // override product mime
	commandRun CommandRunBuilder    // builds the fixture's command-run (setup.command_run)
	cwdApart   bool                 // process cwd is an empty dir, never the working dir
	duplicate  bool                 // product mode: inject a second candidate (WithDuplicateProduct)
}

// CommandRunBuilder returns the command-run attestor a product-mode replay
// places before the target, carrying cr's argv and exit status. It must not
// execute anything: the recorded run already did, and the replay is hermetic.
// testkit cannot build one itself, because the command-run attestor is a
// plugin and this package sits below every plugin.
type CommandRunBuilder func(cr CommandRun) attestation.Attestor

// commandRunName is the command-run attestor's registered name, which is what
// attestors reading the collection's exit status look it up by.
const commandRunName = "command-run"

// WithAttestor supplies a pre-configured attestor instead of resolving by
// name. Needed for attestors requiring constructor options the fixture can't
// express generically (e.g. steampipe WithFrontmatter/WithSQL).
func WithAttestor(a attestation.Attestor) RunOption {
	return func(c *runConfig) { c.attestor = a }
}

// WithProductMime overrides the injected product mime type (product mode).
func WithProductMime(m string) RunOption {
	return func(c *runConfig) { c.mime = m }
}

// WithCommandRun supplies the builder for a fixture that declares
// setup.command_run. A fixture that declares it and a caller that does not
// pass this option fail the test loudly: replaying without the command-run
// would make an attestor that reads the wrapped command's exit status refuse
// for a reason the fixture did not intend. The option has no effect on a
// fixture that does not declare setup.command_run.
func WithCommandRun(b CommandRunBuilder) RunOption {
	return func(c *runConfig) { c.commandRun = b }
}

// WithProcessCwdApart runs the replay with the process cwd set to an empty
// directory instead of the materialized working directory. `cilock run -d
// <dir>` never chdirs into <dir>, so an attestor that opens a relative input
// against the process cwd reads the wrong tree or nothing; the default replay
// chdirs into the working dir and hides that (#13101).
func WithProcessCwdApart() RunOption {
	return func(c *runConfig) { c.cwdApart = true }
}

// enterWorkdir makes wd the process cwd, or, under WithProcessCwdApart, an
// empty temp dir that is not wd.
func enterWorkdir(t *testing.T, cfg *runConfig, wd string) {
	t.Helper()
	if cfg.cwdApart {
		t.Chdir(t.TempDir())
		return
	}
	t.Chdir(wd)
}

// isolateCloudIdentity keeps a replay off the cloud metadata services and off
// any real cloud account on the machine. An env-mode replay of a cloud
// attestor (aws-codebuild's best-effort BatchGetBuilds) otherwise walks the
// SDK credential chain to the EC2 instance-metadata service at
// 169.254.169.254, which the egress guard caught (#12318); with real
// credentials ambient it would call the account's API. The metadata endpoints
// point at a loopback port nothing listens on, so the lookup fails at once on
// this host. An http-mock fixture repoints them at its stub afterwards, and a
// fixture's own setup.env is applied later still, so either can override.
func isolateCloudIdentity(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve a closed loopback port: %v", err)
	}
	closed := "http://" + ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close the loopback port: %v", err)
	}
	missing := filepath.Join(t.TempDir(), "missing")
	for k, v := range map[string]string{
		metadataEndpointEnv:           closed,
		"GCE_METADATA_HOST":           strings.TrimPrefix(closed, "http://"),
		"AWS_CONFIG_FILE":             missing,
		"AWS_SHARED_CREDENTIALS_FILE": missing,
		"AWS_PROFILE":                 "",
		"AWS_ACCESS_KEY_ID":           "",
		"AWS_SECRET_ACCESS_KEY":       "",
		"AWS_SESSION_TOKEN":           "",
	} {
		t.Setenv(k, v)
	}
}

// RunAttestorWithFixture drives the attestor named by the fixture against the
// fixture's recorded input, hermetically (no real tool, no network), and
// returns the observable Result. The driver is polymorphic over the fixture's
// setup mode so it covers all run-types.
//
// product mode is the generalized fakeProducer pattern: the input is
// materialized into a temp file (so the post-product attestor's digest re-check
// passes), digested, and injected as a Product before the attestor runs.
func RunAttestorWithFixture(t *testing.T, fx *Fixture, opts ...RunOption) *Result {
	t.Helper()
	// Hermetic replay must not inherit the CI event's identity. On a
	// pull_request runner GitHub sets GITHUB_BASE_REF, ambient state that
	// env-sensitive attestors (base-ancestry) fold into their predicate — so a
	// fixture that matches its golden on a push runner diverges on every PR
	// runner. Cleared here, BEFORE the fixture's own setup.env is applied, so
	// a fixture that deliberately wants the variable can still set it.
	t.Setenv("GITHUB_BASE_REF", "")
	isolateCloudIdentity(t)
	cfg := &runConfig{mime: fx.MimeType}
	for _, o := range opts {
		o(cfg)
	}

	// http-mock: stand up the stub server and set its plain + endpoint env BEFORE
	// constructing the attestor. Endpoint-reading attestors (github reads
	// ACTIONS_ID_TOKEN_REQUEST_URL / WITNESS_GITHUB_JWKS_URL in New()) capture the
	// URL at construction time, so the env must already point at the stub. (Safe
	// for IMDS attestors too — the AWS SDK reads the endpoint lazily at request
	// time regardless.) `option:` endpoints (github-review's api-url) can't bind
	// at construction time since the stub URL isn't known until the server is up;
	// startHTTPMock returns them as option name -> stub base URL to apply below.
	//
	// A product-mode fixture that declares setup.options.endpoints gets the same
	// stub: an attestor that reads a product and then fetches what it names
	// (image-resolution fetches the manifests a captured PodList pins) replays
	// the recorded responses instead of reaching the network.
	var optionEndpointBindings map[string]any
	if fx.Mode == ModeHTTPMock || (fx.Mode == ModeProduct && hasEndpoints(fx)) {
		optionEndpointBindings = startHTTPMock(t, fx)
	}

	target := cfg.attestor
	if target == nil {
		a, err := attestation.GetAttestor(fx.Attestor)
		if err != nil {
			t.Fatalf("testkit: get attestor %q: %v", fx.Attestor, err)
		}
		// Apply fixture-declared attestor-specific options (e.g. steampipe
		// plugin/sql/id, or github-review repo/pr) through the SAME registered
		// setters the CLI flags use. The hermetic replay rebuilds the attestor by
		// name, so without this it would lose the config and emit zero/divergent
		// subjects — diverging from the recorded real run. ADDITIVE: fixtures with
		// no options are untouched.
		opts := attestorOptionValues(fx, optionEndpointBindings)
		if len(opts) > 0 {
			a, err = attestation.ApplyAttestorOptions(fx.Attestor, a, opts)
			if err != nil {
				t.Fatalf("testkit: apply options for %q: %v", fx.Attestor, err)
			}
		}
		target = a
	}

	hashes := []cryptoutil.DigestValue{{Hash: crypto.SHA256}}
	var runErr error

	switch fx.Mode {
	case ModeProduct:
		producer, dir := materializeProduct(t, fx, cfg, hashes)
		if cfg.duplicate {
			producer.dupPath, producer.dupDigest = duplicateProduct(t, dir, producer.path, hashes)
		}
		ctxAttestors := []attestation.Attestor{producer, target}
		if fx.MaterialsDir != "" {
			materialer, err := materializeMaterials(fx.MaterialsDir, dir, hashes)
			if err != nil {
				t.Fatalf("testkit: materialize materials from %s: %v", fx.MaterialsDir, err)
			}
			ctxAttestors = append([]attestation.Attestor{materialer}, ctxAttestors...)
		}
		if cr := commandRunFor(t, fx, cfg); cr != nil {
			// Execute run type, so RunAttestors completes it before the
			// product and post-product stages, the order `cilock run` gives
			// a real command-run.
			ctxAttestors = append(ctxAttestors, cr)
		}
		// WorkingDir=dir + a RELATIVE product path + t.Chdir(dir) (in
		// materializeProduct) mirror a plain cilock run, where WorkingDir ==
		// process CWD. WithProcessCwdApart mirrors `cilock run -d <dir>`,
		// where they differ and only a ctx.WorkingDir()-joined read finds
		// the product.
		ctx, err := attestation.NewContext(fx.Attestor, ctxAttestors,
			attestation.WithHashes(hashes), attestation.WithWorkingDir(dir))
		if err != nil {
			t.Fatalf("testkit: new context: %v", err)
		}
		runErr = runAndCollect(ctx, target)

	case ModeEnv:
		for k, v := range fx.Env {
			t.Setenv(k, v)
		}
		wd := materializeWorkdir(t, fx)
		opts := []attestation.AttestationContextOption{attestation.WithHashes(hashes)}
		if wd != "" {
			// Many prematerial attestors search "." (the process CWD), not
			// ctx.WorkingDir(); chdir so the materialized tree is what they see,
			// mirroring a real cilock run where CWD == working dir.
			enterWorkdir(t, cfg, wd)
			opts = append(opts, attestation.WithWorkingDir(wd))
		}
		ctx, err := attestation.NewContext(fx.Attestor, []attestation.Attestor{target}, opts...)
		if err != nil {
			t.Fatalf("testkit: new context: %v", err)
		}
		runErr = runAndCollect(ctx, target)

	case ModeWorkdir:
		wd := materializeWorkdir(t, fx)
		if wd != "" {
			// Same as ModeEnv: chdir so "."-searching attestors (lockfiles, git)
			// see the materialized tree, mirroring a real cilock run.
			enterWorkdir(t, cfg, wd)
		}
		ctx, err := attestation.NewContext(fx.Attestor, []attestation.Attestor{target},
			attestation.WithHashes(hashes), attestation.WithWorkingDir(wd))
		if err != nil {
			t.Fatalf("testkit: new context: %v", err)
		}
		runErr = runAndCollect(ctx, target)

	case ModeHTTPMock:
		// Attestors that read a service endpoint over HTTP: cloud-identity
		// (aws-iid IMDS / gcp-iit metadata) and ci-context (github's OIDC token +
		// JWKS, gitlab's JWKS, github-review's GitHub API). startHTTPMock stands up
		// an httptest server replaying the COMMITTED RECORDED responses captured
		// from a real run, sets the plain setup.env, and points the attestor at
		// the stub via the right endpoint env var(s) — the AWS-IMDS special case
		// or the generalized setup.options.endpoints model. It then runs through
		// the same NewContext/RunAttestors path. The recorded bytes are the real
		// signed evidence (instance-identity doc+sig / OIDC JWT verified against
		// the recorded JWKS), so the attestor's real verification runs against
		// real evidence — hermetically, no live cloud/CI. The stub + env were set
		// up before the attestor was constructed (see top of this function).
		ctx, err := attestation.NewContext(fx.Attestor, []attestation.Attestor{target}, attestation.WithHashes(hashes))
		if err != nil {
			t.Fatalf("testkit: new context: %v", err)
		}
		runErr = runAndCollect(ctx, target)

	case ModeCommand, ModeAttestations:
		// Stretch run-types (Execute / Verify). These need a recorded trace or an
		// input-attestation+policy driver, neither of which testkit v0.1
		// implements. A fixture that declares one of these modes MUST fail
		// loudly: a t.Skip is indistinguishable from a pass in a green run and
		// would let an unverifiable contract ride. Attestors that can only use
		// these modes carry NO fixture and sit on the catalog proven-exempt
		// allowlist instead — implement the driver before adding a fixture.
		t.Fatalf("testkit: setup mode %q is not implemented yet (attestor %q) — implement the driver before adding a fixture; a skip must never stand in for verification", fx.Mode, fx.Attestor)

	default:
		t.Fatalf("testkit: unknown setup mode %q", fx.Mode)
	}

	return buildResult(t, target, runErr)
}

// commandRunFor builds the fixture's command-run, or returns nil when the
// fixture declares none. It fails the test when the fixture declares one and
// the caller cannot build it, or when the builder returns something that
// attestors will not find as the collection's command-run.
func commandRunFor(t *testing.T, fx *Fixture, cfg *runConfig) attestation.Attestor {
	t.Helper()
	if fx.CommandRun == nil {
		return nil
	}
	if cfg.commandRun == nil {
		t.Fatalf("testkit: fixture %q declares setup.command_run but the caller passed no testkit.WithCommandRun; "+
			"replaying it without the command-run would test a different collection than the recorded one", fx.Name)
	}
	cr := cfg.commandRun(*fx.CommandRun)
	if cr == nil || cr.Name() != commandRunName || cr.RunType() != attestation.ExecuteRunType {
		t.Fatalf("testkit: the WithCommandRun builder must return the %q attestor (execute run type) for fixture %q", commandRunName, fx.Name)
	}
	return cr
}

// hasEndpoints is whether the fixture declares setup.options.endpoints.
func hasEndpoints(fx *Fixture) bool {
	_, ok := fx.Options[optEndpoints]
	return ok
}

// driverOnlyOptionKeys are setup.options keys consumed by the testkit DRIVER
// (the http-mock metadata/endpoint plumbing), never forwarded to the attestor's
// registered config setters. Everything else in setup.options is an attestor
// option (steampipe sql/plugin, github-review repo/pr) applied via
// ApplyAttestorOptions.
var driverOnlyOptionKeys = map[string]struct{}{
	optEndpoints:     {},
	optIMDSDocument:  {},
	optIMDSSignature: {},
	optIMDSToken:     {},
}

// attestorOptionValues computes the option map to apply to the constructed
// attestor: the fixture's plain setup.options (minus driver-only keys) merged
// with the option-endpoint bindings produced by the http-mock server (e.g.
// github-review's api-url -> stub base URL). Endpoint bindings win on a key
// clash — a fixture can't both hardcode and bind the same option.
func attestorOptionValues(fx *Fixture, endpointBindings map[string]any) map[string]any {
	out := make(map[string]any, len(fx.Options)+len(endpointBindings))
	for k, v := range fx.Options {
		if _, drv := driverOnlyOptionKeys[k]; drv {
			continue
		}
		out[k] = v
	}
	for k, v := range endpointBindings {
		out[k] = v
	}
	return out
}

// runAndCollect runs the context's attestors and returns the TARGET attestor's
// own Attest error, if any.
//
// This closes a real gap: attestation.RunAttestors() records each attestor's
// Attest error in the completed-attestor list but DOES NOT return it (a single
// attestor's failure is non-fatal to the collection by design). The testkit's
// contract assertions key off Result.RunErr, so without lifting the per-attestor
// error out, an Attest failure — e.g. aws-iid's RSA signature verification
// rejecting a tampered instance-identity document — would be silently swallowed
// and the contract test would only catch it indirectly (changed subjects),
// losing the strongest anchor. Surfacing it makes a failed Attest fail the test
// for what it is.
func runAndCollect(ctx *attestation.AttestationContext, target attestation.Attestor) error {
	if err := ctx.RunAttestors(); err != nil {
		return err
	}
	for _, c := range ctx.CompletedAttestors() {
		if c.Attestor == target && c.Error != nil {
			return c.Error
		}
	}
	return nil
}

// materializeProduct writes the fixture input into a fresh temp dir, chdirs
// into it, digests it, and returns a fakeProducer injecting it as a Product by
// its RELATIVE (basename) path — plus the temp dir for the caller to set as
// WorkingDir. t.Chdir auto-restores the CWD at test end and fails if the test
// is parallel (so product-mode fixtures must not call t.Parallel). The product
// must exist on disk because post-product attestors re-digest its path.
func materializeProduct(t *testing.T, fx *Fixture, cfg *runConfig, hashes []cryptoutil.DigestValue) (*fakeProducer, string) {
	t.Helper()
	if fx.InputPath == "" {
		t.Fatalf("testkit: product mode requires setup.input (fixture %q)", fx.Name)
	}
	raw, err := os.ReadFile(fx.InputPath) //nolint:gosec // path from the fixture manifest
	if err != nil {
		t.Fatalf("testkit: read input %s: %v", fx.InputPath, err)
	}
	dir := t.TempDir()
	base := filepath.Base(fx.InputPath)
	if err := stageFile(filepath.Join(dir, base), raw); err != nil {
		t.Fatalf("testkit: materialize input: %v", err)
	}
	ds, err := cryptoutil.CalculateDigestSetFromFile(filepath.Join(dir, base), hashes)
	if err != nil {
		t.Fatalf("testkit: digest input: %v", err)
	}
	enterWorkdir(t, cfg, dir)
	return &fakeProducer{path: base, mime: cfg.mime, digest: ds}, dir
}

// materializeWorkdir copies the fixture's workdir files (or its single input)
// into a fresh temp working directory and returns its path ("" if none).
//
// Each workdir file is recreated at its SUBPATH relative to the fixture dir, not
// flattened to its basename — so a committed tree like `.git/HEAD`,
// `.git/refs/heads/main` materializes with its structure intact (the structure
// PlainOpen/DetectDotGit and other tree-walking attestors require). Flattening
// to basenames would collapse distinct nested files onto each other.
//
// dot-git rename trick: git refuses to track a nested `.git/` directory, so a
// recorded repo's metadata is committed under `dot-git/...` and materialized
// here as `.git/...`. The rename is applied to the leading path segment.
func materializeWorkdir(t *testing.T, fx *Fixture) string {
	t.Helper()
	files := fx.Workdir
	if len(files) == 0 && fx.InputPath != "" {
		files = []string{fx.InputPath}
	}
	if len(files) == 0 {
		return ""
	}
	wd := t.TempDir()
	for _, src := range files {
		raw, err := os.ReadFile(src) //nolint:gosec // path from the fixture manifest
		if err != nil {
			t.Fatalf("testkit: read workdir file %s: %v", src, err)
		}
		dest := filepath.Join(wd, workdirRel(fx, src))
		if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
			t.Fatalf("testkit: materialize workdir tree %s: %v", filepath.Dir(dest), err)
		}
		if err := stageFile(dest, raw); err != nil {
			t.Fatalf("testkit: materialize workdir file: %v", err)
		}
	}
	return wd
}

// workdirRel computes a workdir file's destination path relative to the
// materialized root. It preserves the file's subpath under the fixture dir and
// rewrites a leading `dot-git` segment to `.git` (the nested-repo storage
// trick). If the source isn't under the fixture dir (or fx.Dir is unset), it
// falls back to the basename so the existing single-file fixtures are unchanged.
func workdirRel(fx *Fixture, src string) string {
	if fx.Dir == "" {
		return filepath.Base(src)
	}
	rel, err := filepath.Rel(fx.Dir, src)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return filepath.Base(src)
	}
	parts := strings.Split(rel, string(filepath.Separator))
	if parts[0] == "dot-git" {
		parts[0] = ".git"
	}
	return filepath.Join(parts...)
}

// buildResult reads the attestor's own interface contributions (NOT the context
// aggregate, which would include the injected fakeProducer's product) and
// marshals its predicate.
func buildResult(t *testing.T, target attestation.Attestor, runErr error) *Result {
	t.Helper()
	r := &Result{Attestor: target, PredType: target.Type(), RunErr: runErr, Schema: target.Schema()}
	if s, ok := target.(attestation.Subjecter); ok {
		r.Subjects = s.Subjects()
	}
	if m, ok := target.(attestation.Materialer); ok {
		r.Materials = m.Materials()
	}
	if p, ok := target.(attestation.Producer); ok {
		r.Products = p.Products()
	}
	if runErr == nil {
		b, err := json.Marshal(target)
		if err != nil {
			t.Fatalf("testkit: marshal predicate (must be DSSE-serializable): %v", err)
		}
		r.Predicate = b
	}
	return r
}

// stageFile creates path with raw and refuses one that already exists: a
// materialized file that lands on the staged product (or on another fixture
// file) would replace the bytes the replay is meant to read, silently.
func stageFile(path string, raw []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // path under a test temp dir
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// materializeMaterials copies every regular file under src into dst at the
// same relative path and returns a materialer recording each one's digest
// under that path: the replay of a run whose working directory held src's
// tree (record.sh copies recording-input/. into it) before the command ran.
func materializeMaterials(src, dst string, hashes []cryptoutil.DigestValue) (*fakeMaterialer, error) {
	m := &fakeMaterialer{materials: map[string]cryptoutil.DigestSet{}}
	err := filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		// A symlink or any other non-regular entry is refused, not skipped: a
		// skipped entry is a material the recording had and the replay lacks.
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", path)
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(path) //nolint:gosec // path under the fixture's materials_from dir
		if err != nil {
			return err
		}
		dest := filepath.Join(dst, rel)
		if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
			return err
		}
		if err := stageFile(dest, raw); err != nil {
			return err
		}
		ds, err := cryptoutil.CalculateDigestSetFromBytes(raw, hashes)
		if err != nil {
			return err
		}
		m.materials[filepath.ToSlash(rel)] = ds
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(m.materials) == 0 {
		return nil, fmt.Errorf("no files under %s", src)
	}
	return m, nil
}

// fakeMaterialer is a minimal MaterialRunType attestor that records the
// fixture's materials_from files as the run's materials.
type fakeMaterialer struct {
	materials map[string]cryptoutil.DigestSet
}

func (f *fakeMaterialer) Name() string                                   { return "testkit-fake-materialer" }
func (f *fakeMaterialer) Type() string                                   { return "https://aflock.ai/testkit/fake-materialer/v0.1" }
func (f *fakeMaterialer) RunType() attestation.RunType                   { return attestation.MaterialRunType }
func (f *fakeMaterialer) Schema() *jsonschema.Schema                     { return jsonschema.Reflect(f) }
func (f *fakeMaterialer) Attest(_ *attestation.AttestationContext) error { return nil }
func (f *fakeMaterialer) Materials() map[string]cryptoutil.DigestSet     { return f.materials }

// fakeProducer is a minimal ProductRunType attestor that injects a single
// pre-recorded file as a Product. Lifted from steampipe_validate_test.go and
// generalized with a configurable mime type.
type fakeProducer struct {
	path   string
	mime   string
	digest cryptoutil.DigestSet
	// A second candidate (WithDuplicateProduct): the input plus a newline.
	dupPath   string
	dupDigest cryptoutil.DigestSet
}

func (f *fakeProducer) Name() string                                   { return "testkit-fake-producer" }
func (f *fakeProducer) Type() string                                   { return "https://aflock.ai/testkit/fake-producer/v0.1" }
func (f *fakeProducer) RunType() attestation.RunType                   { return attestation.ProductRunType }
func (f *fakeProducer) Schema() *jsonschema.Schema                     { return jsonschema.Reflect(f) }
func (f *fakeProducer) Attest(_ *attestation.AttestationContext) error { return nil }
func (f *fakeProducer) Products() map[string]attestation.Product {
	products := map[string]attestation.Product{
		f.path: {MimeType: f.mime, Digest: f.digest},
	}
	if f.dupPath != "" {
		products[f.dupPath] = attestation.Product{MimeType: f.mime, Digest: f.dupDigest}
	}
	return products
}
