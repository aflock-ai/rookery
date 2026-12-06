// Package steampipe is an attestor that runs Steampipe queries against cloud /
// SaaS APIs (AWS, Okta, Azure AD, GitHub, GCP), captures the result rows, and
// emits a signed envelope summarizing the query, plugin, and per-row digests.
// Steampipe is the open-source SQL-over-API engine — the attestor wraps it
// so a recipe can ship a `.sql` query pack with KSI / NIST frontmatter and
// produce signed evidence for FedRAMP 20x indicators (KSI-IAM-MFA,
// KSI-CNA-NTW, etc.) without bespoke per-cloud code.
//
// Shape mirrors prowler (subtrees/rookery/plugins/attestors/prowler): own Go
// module, registers in init(), shells out to the `steampipe` binary.
//
// What this attestor is NOT: an alternative to the policyverify VSA layer.
// steampipe produces the **evidence** (signed query result); policyverify
// produces the **verdict** by evaluating a rego policy over that evidence.
package steampipe

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/invopop/jsonschema"
)

//go:embed detector.yaml
var detectorYAML []byte

const (
	Name = "steampipe"
	// The type stays v0.1. results[].queryDigest is an optional member added to
	// it, present only on a result whose query the attestor ran itself
	// (--attestor-steampipe-query-file): every member a v0.1 reader knows keeps
	// its name, type and meaning, and a predicate without the new one is a valid
	// v0.1 predicate. A new type would make every policy step that pins
	// steampipe/v0.1 refuse this attestor's output until each evaluator learned
	// an upgrade pair (as material/v0.4 needed), for no reader that gains from
	// it (docs/design/planned/store-scan-retirement.md, Decided).
	Type    = "https://aflock.ai/attestations/steampipe/v0.1"
	RunType = attestation.PostProductRunType

	// defaultExport mirrors sbom/slsa/link: the predicate EMBEDS in the signed
	// collection by default (Export() == false). Set --attestor-steampipe-export
	// to self-export it into a sidecar instead. The old code hardcoded
	// Export()==true, which stripped the predicate out of attestation.json and
	// left the steampipe evidence unrecordable/unverifiable by the catalog
	// harness (unlike trivy, whose predicate always embeds).
	defaultExport = false
)

// steampipe is a state-reporting attestor (same class as prowler,
// aws-config, asff, sarif, docker-bench, kube-bench, oscap, inspec).
//
// BackRefs typology: backrefs declare what an attestation is ANCHORED TO
// (provenance edges back to previously-attested artifacts or run
// identities); subjects declare the claims/findings it contributes.
// CI/build-context attestors (git, github, gitlab, jenkins,
// githubwebhook, aws-codebuild) backref their workflow-run identity;
// scan-type attestors that examine a concrete artifact (trivy, sbom,
// oci) backref their scan TARGET — never their findings, which would
// hub-link unrelated products sharing a CVE or package. steampipe
// reports on a cloud account rather than a discrete artifact; its
// account-scoped anchor lands via Subjects today. If a stable
// account-identity backref is added later, it must anchor the scanned
// account, not the control findings.
var (
	_ attestation.Attestor   = &Attestor{}
	_ attestation.Subjecter  = &Attestor{}
	_ attestation.Materialer = &Attestor{}
	_ attestation.Exporter   = &Attestor{}
)

func init() {
	attestation.RegisterAttestation(Name, Type, RunType,
		func() attestation.Attestor { return New() },
		// --attestor-steampipe-export: opt in to self-exporting the predicate
		// into its own sidecar attestation. Defaults false so the predicate
		// EMBEDS in the signed collection (recordable/verifiable like trivy).
		// Same registration shape as the sbom attestor's export flag.
		registry.BoolConfigOption(
			"export",
			"Export the steampipe predicate in its own attestation (default: embed in the collection)",
			defaultExport,
			func(a attestation.Attestor, export bool) (attestation.Attestor, error) {
				sp, ok := a.(*Attestor)
				if !ok {
					return a, fmt.Errorf("unexpected attestor type: %T is not a steampipe attestor", a)
				}
				WithExport(export)(sp)
				return sp, nil
			},
		),
		// --attestor-steampipe-plugin: the Steampipe plugin name (aws, github,
		// okta, googledirectory, …). This is the routing key the subject
		// convention reads — without it a plain `cilock run --attestations
		// steampipe` emits ZERO subjects because extract() has no convention to
		// apply. The recipe driver sets the same field via WithFrontmatter.
		registry.StringConfigOption(
			"plugin",
			"Steampipe plugin name driving the subject convention (e.g. aws, github, okta, googledirectory)",
			"",
			func(a attestation.Attestor, plugin string) (attestation.Attestor, error) {
				sp, ok := a.(*Attestor)
				if !ok {
					return a, fmt.Errorf("unexpected attestor type: %T is not a steampipe attestor", a)
				}
				WithPlugin(plugin)(sp)
				return sp, nil
			},
		),
		// --attestor-steampipe-sql: the literal SQL the run executed; surfaced
		// verbatim in the predicate's `sql` field for auditor review.
		registry.StringConfigOption(
			"sql",
			"Literal SQL the steampipe query ran (recorded verbatim in the predicate for auditor review)",
			"",
			func(a attestation.Attestor, sql string) (attestation.Attestor, error) {
				sp, ok := a.(*Attestor)
				if !ok {
					return a, fmt.Errorf("unexpected attestor type: %T is not a steampipe attestor", a)
				}
				WithSQL(sql)(sp)
				return sp, nil
			},
		),
		// --attestor-steampipe-query-file: a query the attestor runs itself, so
		// the result it signs is bound to the text that produced it.
		registry.StringConfigOption(
			"query-file",
			"A .sql file the attestor runs with `steampipe query` itself, recording the SHA-256 of the text it ran as the result's queryDigest (results read from product files carry none)",
			"",
			func(a attestation.Attestor, path string) (attestation.Attestor, error) {
				sp, ok := a.(*Attestor)
				if !ok {
					return a, fmt.Errorf("unexpected attestor type: %T is not a steampipe attestor", a)
				}
				WithQueryFile(path)(sp)
				return sp, nil
			},
		),
		// --attestor-steampipe-id: the recipe/query id used to route the
		// envelope (Frontmatter.ID). Falls back to the steampipe output's
		// intrinsic id when unset.
		registry.StringConfigOption(
			"id",
			"Query/recipe id stamped onto the predicate frontmatter for routing",
			"",
			func(a attestation.Attestor, id string) (attestation.Attestor, error) {
				sp, ok := a.(*Attestor)
				if !ok {
					return a, fmt.Errorf("unexpected attestor type: %T is not a steampipe attestor", a)
				}
				WithID(id)(sp)
				return sp, nil
			},
		),
	)
	detection.Register(Name, detectorYAML)
}

// QueryFrontmatter captures the YAML metadata recipes embed at the top of
// each `.sql` file. Fields here map back to FedRAMP / NIST so the workflow
// can route the resulting envelope at the right KSI.
type QueryFrontmatter struct {
	ID       string   `json:"id" yaml:"id"`
	Task     string   `json:"task,omitempty" yaml:"task,omitempty"`
	KSIs     []string `json:"ksis,omitempty" yaml:"ksis,omitempty"`
	NIST     []string `json:"nist,omitempty" yaml:"nist,omitempty"`
	Plugin   string   `json:"plugin,omitempty" yaml:"plugin,omitempty"`
	Severity string   `json:"severity,omitempty" yaml:"severity,omitempty"`
}

// QueryResult is one steampipe JSON output captured by the attestor. It is
// either output a recipe already produced, read from a product file (the
// attestor did not run that query), or the output of the query file the
// attestor ran itself; only the second kind has a QueryDigest.
type QueryResult struct {
	Frontmatter QueryFrontmatter `json:"frontmatter"`
	// SQL is the text the attestor ran when QueryDigest is set. Otherwise it
	// is the sql option's value, a claim by whoever passed it.
	SQL string `json:"sql"`
	// QueryDigest is the hex SHA-256 of the query file's bytes, which are the
	// query the attestor ran for this result (the two fixed comment lines it
	// puts around them in steampipe's argument are not hashed). Empty for a
	// result read from a product file: nothing the attestor observed says which
	// text made it.
	QueryDigest string `json:"queryDigest,omitempty"`
	// RanAt is when the attestor started the query (QueryDigest set), or when
	// it read the product file, which is not when that query ran.
	RanAt time.Time `json:"ranAt"`
	// Duration is how long the query the attestor ran took; empty for a
	// product file's result, whose query the attestor did not time.
	Duration   string          `json:"duration"`
	RowCount   int             `json:"rowCount"`
	ResultHash string          `json:"resultHash"`
	Rows       json.RawMessage `json:"rows,omitempty"`
	// Error is never set by this attestor: an output it cannot read or parse
	// is skipped, not recorded.
	Error string `json:"error,omitempty"`
}

// Predicate is the signed envelope's payload — version-pinned steampipe info
// plus the captured query results.
type Predicate struct {
	SteampipeVersion string            `json:"steampipeVersion,omitempty"`
	Plugins          []string          `json:"plugins,omitempty"`
	CollectedAt      time.Time         `json:"collectedAt"`
	Results          []QueryResult     `json:"results"`
	Identities       map[string]string `json:"identities,omitempty"`
}

type Attestor struct {
	Predicate Predicate `json:"predicate"`

	// frontmatter + sql are injected by the recipe driver (cilock) after it
	// parses the .sql comment block. The attestor cannot do that itself —
	// the .sql file lives outside the attestation context's product list —
	// and we don't want the attestor to read arbitrary files off disk. So
	// the recipe driver hands us the parsed frontmatter explicitly, and
	// the attestor stamps it onto every Result entry that comes out of
	// the matching JSON product. Phase 4's scanKSIProjection workflow
	// uses Frontmatter.KSIs to route the resulting envelope to the right
	// KSIValidation row.
	frontmatter QueryFrontmatter
	sql         string
	// queryFile is the .sql file the attestor runs itself (runQueryFile).
	queryFile string

	// export controls whether the predicate self-exports into its own sidecar
	// attestation (true) or embeds in the signed collection (false, default).
	// Driven by --attestor-steampipe-export. See defaultExport.
	export bool

	subjects  map[string]cryptoutil.DigestSet
	materials map[string]cryptoutil.DigestSet
}

func New() *Attestor {
	return &Attestor{
		subjects:  map[string]cryptoutil.DigestSet{},
		materials: map[string]cryptoutil.DigestSet{},
		export:    defaultExport,
	}
}

func (a *Attestor) Name() string                 { return Name }
func (a *Attestor) Type() string                 { return Type }
func (a *Attestor) RunType() attestation.RunType { return RunType }
func (a *Attestor) Schema() *jsonschema.Schema   { return jsonschema.Reflect(&a) }

// Export reports whether the predicate self-exports into its own sidecar
// attestation. Defaults false (embed in the signed collection) — opt in via
// --attestor-steampipe-export. Mirrors sbom/slsa/link; the old hardcoded
// `return true` stripped the predicate out of the collection and broke catalog
// recording/verification.
func (a *Attestor) Export() bool { return a.export }

func (a *Attestor) Subjects() map[string]cryptoutil.DigestSet  { return a.subjects }
func (a *Attestor) Materials() map[string]cryptoutil.DigestSet { return a.materials }

// Attest reads the previously-produced steampipe JSON product(s) from the
// attestation context and packs them into the predicate. Recipes typically
// run `steampipe query --output json my-pack/check.sql > out.json` as a
// commandrun step; this attestor then runs in the PostProduct phase to seal
// the result.
//
// With a query file (--attestor-steampipe-query-file) the attestor also runs
// that one query itself, first, and its result is the only one bound to the
// text that produced it. Products are then optional.
func (a *Attestor) Attest(ctx *attestation.AttestationContext) error {
	products := ctx.Products()
	if len(products) == 0 && a.queryFile == "" {
		return fmt.Errorf("steampipe: no products to attest — recipe must produce a JSON output file")
	}

	hashes := []cryptoutil.DigestValue{{Hash: crypto.SHA256}}
	var results []QueryResult
	if a.queryFile != "" {
		// A query the attestor was asked to bind either runs or fails the
		// attestation; it is never skipped the way an unreadable product is.
		result, err := a.runQueryFile(ctx, hashes)
		if err != nil {
			return err
		}
		results = append(results, result)
	}
	for _, path := range attestation.SortedProductPaths(products) {
		result, ok := a.processProduct(ctx, path, products[path], hashes)
		if !ok {
			continue
		}
		results = append(results, result)
	}

	if len(results) == 0 {
		return fmt.Errorf("steampipe: no JSON products parsed as valid steampipe output")
	}

	a.Predicate = Predicate{
		CollectedAt: time.Now().UTC(),
		Results:     results,
	}
	return nil
}

// maxQueryBytes keeps the query under Linux's limit for one argument
// (MAX_ARG_STRLEN, 128 KiB), with room to spare.
const maxQueryBytes = 96 << 10

// runQueryFile runs the query file with steampipe and returns its result,
// bound to the text that ran. The file is read once: those bytes are hashed
// and the same bytes are passed to steampipe, after literalQueryLine, as one
// argument following "--", so the digest and the query are one snapshot and
// the path is never opened a second time. Any failure is an error; nothing is
// signed for a query that did not run to a row list.
func (a *Attestor) runQueryFile(ctx *attestation.AttestationContext, hashes []cryptoutil.DigestValue) (QueryResult, error) {
	text, err := readQueryFile(ctx.ResolvePath(a.queryFile))
	if err != nil {
		return QueryResult{}, fmt.Errorf("steampipe: query file %s: %w", a.queryFile, err)
	}
	digest := sha256.Sum256(text)
	material, err := cryptoutil.CalculateDigestSetFromBytes(text, ctx.Hashes())
	if err != nil {
		return QueryResult{}, fmt.Errorf("steampipe: hashing query file: %w", err)
	}
	bin, err := exec.LookPath("steampipe")
	if err != nil {
		return QueryResult{}, fmt.Errorf("steampipe: cannot run query file %s: %w", a.queryFile, err)
	}
	// steampipe reads its query argument as a file when it names one (relative
	// to its working directory, or absolute), and as a query of the workspace's
	// mod when it names one of those. A query file holding only
	// "my-pack/check.sql" would then run that second file's text under this
	// file's digest. Two things together make the argument literal SQL and
	// nothing else: it starts with literalQueryLine, so it is never an absolute
	// path or a resource name, and steampipe runs in a new empty directory only
	// this process can write, so no relative path exists there. The variables
	// that move steampipe's working directory or name a mod are dropped. It ends
	// with literalQueryEnd, because steampipe refuses an argument that ends in
	// ".sql" and names no file, which SQL ending in a comment can do.
	dir, err := os.MkdirTemp("", "cilock-steampipe-")
	if err != nil {
		return QueryResult{}, fmt.Errorf("steampipe: making an empty directory to run in: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	stdout, stderr := &cappedBuffer{max: maxQueryOutputBytes}, &cappedBuffer{max: maxQueryStderrBytes}
	cmd := exec.CommandContext(ctx.Context(), bin, "query", "--output", "json", "--", literalQueryLine+string(text)+literalQueryEnd) //nolint:gosec // G204: argv, no shell; the text is the operator's query
	cmd.Dir = dir
	cmd.Env = slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return strings.HasPrefix(kv, "STEAMPIPE_WORKSPACE_CHDIR=") || strings.HasPrefix(kv, "STEAMPIPE_MOD_LOCATION=")
	})
	cmd.Stdout, cmd.Stderr = stdout, stderr
	start := time.Now().UTC()
	runErr := cmd.Run()
	took := time.Since(start)
	if stdout.over {
		return QueryResult{}, fmt.Errorf("steampipe: query file %s printed more than %d bytes; nothing is signed for a cut result", a.queryFile, maxQueryOutputBytes)
	}
	if runErr != nil {
		msg := strings.Join(strings.Fields(stderr.buf.String()), " ")
		if len(msg) > 500 {
			msg = msg[:500]
		}
		return QueryResult{}, fmt.Errorf("steampipe: query file %s failed: %w: %s", a.queryFile, runErr, msg)
	}
	body := stdout.buf.Bytes()
	rows, ok := wrappedRows(body)
	if !ok {
		return QueryResult{}, fmt.Errorf("steampipe: query file %s: steampipe printed no row list", a.queryFile)
	}

	a.materials[a.queryFile] = material
	a.accumulateSubjects(rows, hashes)
	// resultHash keeps its v0.1 meaning in both modes: the SHA-256 of the bytes
	// steampipe printed. The signed predicate carries the rows compact (that is
	// how a raw JSON member is marshalled), so the hash is of the tool's output,
	// not of the rows member; for a product file the product's digest is the
	// same value, and here it names an output that was never a file.
	envDigest := sha256.Sum256(body)
	return QueryResult{
		Frontmatter: a.resolveFrontmatter("anonymous"),
		SQL:         string(text),
		QueryDigest: hex.EncodeToString(digest[:]),
		RanAt:       start,
		Duration:    took.String(),
		RowCount:    len(rows),
		ResultHash:  hex.EncodeToString(envDigest[:]),
		Rows:        body,
	}, nil
}

// literalQueryLine is the SQL comment line put before the query text in
// steampipe's argument. It is not part of the text that is hashed: it is the
// same for every query and changes no statement.
const literalQueryLine = "-- cilock query-file: the text below is SQL, never a file name\n"

// literalQueryEnd is the SQL comment line put after the query text, on a line
// of its own, so the argument never ends in ".sql". Like literalQueryLine it
// is not hashed and changes no statement.
const literalQueryEnd = "\n-- cilock query-file: end of the text"

// The most a query the attestor runs may print. The rows are embedded in the
// signed predicate, so a result past this would not be a usable envelope; a
// cut result is refused, never signed.
const (
	maxQueryOutputBytes = 64 << 20
	maxQueryStderrBytes = 64 << 10
)

// readQueryFile reads the query text once, refusing a file that is empty,
// longer than one argument can carry, or holds a NUL byte. It reads at most
// one byte past the limit, whatever the file's size.
func readQueryFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the operator's own query file, named by a flag
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	text, err := io.ReadAll(io.LimitReader(f, maxQueryBytes+1))
	if err != nil {
		return nil, err
	}
	switch {
	case len(bytes.TrimSpace(text)) == 0:
		return nil, fmt.Errorf("the file is empty")
	case len(text) > maxQueryBytes:
		return nil, fmt.Errorf("the file is over %d bytes, the most one argument carries here", maxQueryBytes)
	case bytes.IndexByte(text, 0) >= 0:
		return nil, fmt.Errorf("the file holds a NUL byte, which no argument can carry")
	}
	return text, nil
}

// cappedBuffer keeps at most max bytes of what is written to it and records
// that more came. It never fails a write, so the child is not killed by a
// closed pipe mid-query; the caller reads over.
type cappedBuffer struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); len(p) > room {
		c.over = true
		c.buf.Write(p[:max(room, 0)])
		return len(p), nil
	}
	return c.buf.Write(p)
}

// wrappedRows reads steampipe's own output form, an object with a rows array
// (beside its columns). A rows array is the marker, empty or not.
func wrappedRows(body []byte) ([]map[string]any, bool) {
	var wrap struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(body, &wrap); err != nil || wrap.Rows == nil {
		return nil, false
	}
	return wrap.Rows, true
}

// processProduct handles a single product entry from the attestation context.
// It returns the parsed QueryResult and ok=true if the product was a valid
// steampipe JSON output; ok=false indicates the product was skipped (wrong
// mime type, digest mismatch, read error, or unparseable body) and the caller
// should move on.
func (a *Attestor) processProduct(
	ctx *attestation.AttestationContext,
	path string,
	p attestation.Product,
	hashes []cryptoutil.DigestValue,
) (QueryResult, bool) {
	if !strings.Contains(p.MimeType, "json") && !strings.HasSuffix(path, ".json") {
		return QueryResult{}, false
	}

	newDigest, body, ok := readVerifiedProduct(ctx, path, p)
	if !ok {
		return QueryResult{}, false
	}

	qr, ok := parseSteampipeOutput(body)
	if !ok {
		return QueryResult{}, false
	}

	// Capture the source file as a material so verifiers can re-derive
	// the captured bytes from the original JSON output.
	a.materials[path] = newDigest

	// Subjects: fan-out per row per identity axis, keyed by convention
	// from the plugin name in the recipe frontmatter. Each subject
	// digest is sha256(identity_string) — matching prowler / aws-config
	// / asff so cross-attestation graph traversal joins on the same
	// digests. Per-attestation framework wraps these with
	// `steampipe/<key>` at the collection level (see
	// rookery/attestation/collection.go), so no within-graph collision
	// with other attestors using the same prefix shapes.
	//
	// Map semantics dedupe automatically: 4 IAM users sharing an
	// account_id collapse to one `aws:account:<id>` subject.
	a.accumulateSubjects(qr.parsedRows, hashes)

	// Keep the envelope-level result digest for the predicate
	// (auditors compare against the source-file Material's digest to
	// confirm the bytes that fed the attestor). It's NOT emitted as a
	// subject — no existing attestor does an envelope-level subject;
	// the DSSE envelope's own gitoid in Archivista is the envelope
	// identity, and recipe-id-level pivots happen via
	// Frontmatter.ID inside the predicate (indexable by Archivista).
	envDigest := sha256.Sum256(body)

	return QueryResult{
		Frontmatter: a.resolveFrontmatter(qr.id),
		SQL:         a.sql,
		RanAt:       time.Now().UTC(),
		RowCount:    len(qr.parsedRows),
		ResultHash:  hex.EncodeToString(envDigest[:]),
		Rows:        body,
	}, true
}

// readVerifiedProduct re-hashes the product file and reads its body if the
// recomputed digest still matches what the attestation context recorded.
// Returns ok=false on any verification or I/O failure (logged at debug).
func readVerifiedProduct(
	ctx *attestation.AttestationContext,
	path string,
	p attestation.Product,
) (cryptoutil.DigestSet, []byte, bool) {
	body, newDigest, err := attestation.ReadVerifiedProduct(ctx.ResolvePath(path), p.Digest, ctx.Hashes())
	if err != nil {
		log.Debugf("(attestation/steampipe) refusing %s: %v", path, err)
		return nil, nil, false
	}
	return newDigest, body, true
}

// accumulateSubjects extracts identity axes from each row via the
// plugin-specific convention and writes their sha256 digests into a.subjects.
// Map semantics dedupe duplicates automatically.
func (a *Attestor) accumulateSubjects(rows []map[string]any, hashes []cryptoutil.DigestValue) {
	for _, row := range rows {
		for _, ext := range extract(a.frontmatter.Plugin, row) {
			ds, err := cryptoutil.CalculateDigestSetFromBytes([]byte(ext.Value), hashes)
			if err != nil {
				log.Debugf("(attestation/steampipe) hash subject %s: %v", ext.Key, err)
				continue
			}
			a.subjects[ext.Key] = ds
		}
	}
}

// resolveFrontmatter returns the per-result frontmatter, preferring the
// recipe-driver-injected one and falling back to the steampipe output's
// intrinsic id (already defaulted to "anonymous" by parseSteampipeOutput).
func (a *Attestor) resolveFrontmatter(fallbackID string) QueryFrontmatter {
	fm := a.frontmatter
	if fm.ID == "" {
		fm.ID = fallbackID
	}
	return fm
}

// parsedQuery is the intermediate result of decoding one JSON file. We accept
// two shapes: (1) `[{...}, ...]` raw rows; (2) `{"rows": [...]}` wrapper.
type parsedQuery struct {
	id         string
	parsedRows []map[string]any
}

func parseSteampipeOutput(body []byte) (parsedQuery, bool) {
	// Try the raw-array form first.
	var rows []map[string]any
	if err := json.Unmarshal(body, &rows); err == nil {
		return parsedQuery{id: "anonymous", parsedRows: rows}, true
	}
	// Try the {rows: [...]} wrapper. A rows array is the marker, empty or
	// not: steampipe writes "rows": [] for a query that matched nothing, and
	// that empty inventory is signed. JSON without a rows array (a
	// package.json, "rows": null) is not steampipe output.
	var wrap struct {
		ID   string           `json:"id"`
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal(body, &wrap); err == nil && wrap.Rows != nil {
		id := wrap.ID
		if id == "" {
			id = "anonymous"
		}
		return parsedQuery{id: id, parsedRows: wrap.Rows}, true
	}
	return parsedQuery{}, false
}

// WithExport sets whether the predicate self-exports to a sidecar (true) or
// embeds in the signed collection (false). Wired to --attestor-steampipe-export.
func WithExport(export bool) func(*Attestor) { return func(a *Attestor) { a.export = export } }

// WithPlugin sets the Steampipe plugin name (the subject-convention routing
// key) on the frontmatter. Wired to --attestor-steampipe-plugin so a plain CLI
// run can produce convention-keyed subjects without the recipe driver. Empty
// is a no-op so applying the option default does not clobber a frontmatter the
// recipe driver already set via WithFrontmatter.
func WithPlugin(plugin string) func(*Attestor) {
	return func(a *Attestor) {
		if plugin != "" {
			a.frontmatter.Plugin = plugin
		}
	}
}

// WithID sets the query/recipe id on the frontmatter. Wired to
// --attestor-steampipe-id. Empty is a no-op (see WithPlugin).
func WithID(id string) func(*Attestor) {
	return func(a *Attestor) {
		if id != "" {
			a.frontmatter.ID = id
		}
	}
}

// WithFrontmatter is called by the recipe driver (cilock) after it parses
// the .sql comment block. The frontmatter rides the resulting predicate
// so the Phase 4 scanKSIProjection workflow can route the envelope to the
// matching KSIValidation row(s).
func WithFrontmatter(fm QueryFrontmatter) func(*Attestor) {
	return func(a *Attestor) { a.frontmatter = fm }
}

// WithQueryFile names a .sql file the attestor runs itself, relative to the
// working directory. Wired to --attestor-steampipe-query-file. Empty is a
// no-op (see WithPlugin).
func WithQueryFile(path string) func(*Attestor) {
	return func(a *Attestor) {
		if path != "" {
			a.queryFile = path
		}
	}
}

// WithSQL records the literal SQL the recipe ran. Optional but useful for
// auditor review — the predicate's `sql` field surfaces it verbatim. Empty is
// a no-op so applying the option default does not clobber a recipe-set SQL.
func WithSQL(sql string) func(*Attestor) {
	return func(a *Attestor) {
		if sql != "" {
			a.sql = sql
		}
	}
}
