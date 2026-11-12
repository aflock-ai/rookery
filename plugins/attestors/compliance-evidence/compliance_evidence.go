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

// Package complianceevidence stores audit evidence (screenshots, API exports,
// documents) inside a signed attestation, so the evidence itself lives in
// Archivista instead of only its digest.
//
// The command that cilock wraps captures the evidence and writes a manifest
// naming each file. This attestor accepts a manifest entry only if the file is
// a product of the same run, re-hashes it, and embeds its exact bytes. The
// signed record therefore shows what was captured, by which command, from
// which source, and when, and the bytes cannot be swapped afterwards.
package complianceevidence

import (
	"crypto"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/invopop/jsonschema"
)

const (
	Name    = "compliance-evidence"
	Type    = "https://testifysec.com/attestations/compliance-evidence/v0.1"
	RunType = attestation.PostProductRunType

	// DefaultManifest is the product the capture command writes to list its evidence.
	DefaultManifest = "compliance-evidence.json"
	// StatementLimit is cilock's default ceiling on a signed statement's JSON
	// (workflow.RunWithMaxStatementBytes). It applies to this attestor's own
	// exported envelope, which carries every embedded byte.
	StatementLimit = 4 << 20
	// statementReserve is the room left for everything in that statement
	// besides the base64 of the evidence: item metadata, subjects and the
	// in-toto header.
	statementReserve = 256 << 10
	// DefaultMaxBytes caps the raw evidence bytes per attestation. Over the cap
	// the run fails; evidence is never truncated or silently dropped. Base64
	// encodes 3 bytes as 4, so this is the most raw evidence whose encoding
	// fits under StatementLimit with statementReserve to spare (2,949,120).
	DefaultMaxBytes = (StatementLimit - statementReserve) / 4 * 3
)

// Evidence kinds. A fixed set keeps reports and policies able to rely on them.
const (
	KindScreenshot  = "screenshot"
	KindAPIResponse = "api-response"
	KindDocument    = "document"
	KindFile        = "file"
)

var kinds = map[string]bool{KindScreenshot: true, KindAPIResponse: true, KindDocument: true, KindFile: true}

//go:embed detector.yaml
var detectorYAML []byte

var (
	_ attestation.Attestor  = &Attestor{}
	_ attestation.Subjecter = &Attestor{}
	_ attestation.Exporter  = &Attestor{}
)

// Manifest is the file the capture command writes.
type Manifest struct {
	Items []ManifestItem `json:"items"`
}

// ManifestItem describes one evidence file the capture command produced.
type ManifestItem struct {
	Path        string    `json:"path"`
	Kind        string    `json:"kind"`
	Source      string    `json:"source"`
	Title       string    `json:"title,omitempty"`
	Description string    `json:"description,omitempty"`
	CapturedAt  time.Time `json:"capturedAt,omitzero"`
}

// Item is one embedded evidence file in the signed predicate.
type Item struct {
	ManifestItem
	MediaType string `json:"mediaType"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	// Content is the file's exact bytes (base64 in JSON).
	Content []byte `json:"content"`
}

// Predicate is the signed payload. It records what was captured and what it is
// about; it never records a pass or fail verdict, which is the policy's job.
type Predicate struct {
	// Controls the evidence supports, as "<framework>:<id>" (soc2:CC8.1,
	// secureframe:<test name>).
	Controls []string `json:"controls"`
	// Audit names the engagement, so every record for one audit is findable.
	Audit string `json:"audit,omitempty"`
	// Request is the auditor's request this evidence answers, verbatim.
	Request string `json:"request,omitempty"`
	// Assets are the systems and changes the evidence is about.
	Assets []Asset `json:"assets,omitempty"`
	// References are gitoids of other attestations the evidence cites.
	References  []string  `json:"references,omitempty"`
	CollectedAt time.Time `json:"collectedAt"`
	Items       []Item    `json:"items"`
}

// Asset is one system or change the evidence is about.
type Asset struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// assetTypes is the closed set of asset types. The commitsha, repo, pr and
// accountid keys are spelled exactly as the github-review and aws-iid
// attestors spell them, so evidence joins those records by digest. A typo
// would produce a subject that joins nothing, so unknown types are refused.
var assetTypes = map[string]bool{
	"commitsha":          true, // git commit id
	"repo":               true, // <owner>/<repo>
	"pr":                 true, // <owner>/<repo>#<number>
	"accountid":          true, // AWS account id
	"github-org":         true,
	"google-domain":      true,
	"cloudflare-account": true,
	"saas-org":           true, // <vendor>:<org id>, e.g. anthropic:<org>
}

var prRef = regexp.MustCompile(`^[^/\s]+/[^/\s#]+#([0-9]+)$`)

// subject returns the asset's subject key and the value its digest is taken
// over. github-review digests a PR's number alone, so a pr asset does too.
func (as Asset) subject() (key, value string) {
	value = as.ID
	if m := prRef.FindStringSubmatch(as.ID); as.Type == "pr" && m != nil {
		value = m[1]
	}
	return as.Type + ":" + as.ID, value
}

// SetAssets parses "type=id" values.
func (a *Attestor) SetAssets(values []string) error {
	assets := make([]Asset, 0, len(values))
	for _, v := range values {
		typ, id, ok := strings.Cut(v, "=")
		if !ok || id == "" {
			return fmt.Errorf("compliance-evidence: asset %q is not type=id", v)
		}
		if !assetTypes[typ] {
			return fmt.Errorf("compliance-evidence: unknown asset type %q", typ)
		}
		if typ == "pr" && !prRef.MatchString(id) {
			return fmt.Errorf("compliance-evidence: pr asset %q is not <owner>/<repo>#<number>", id)
		}
		assets = append(assets, Asset{Type: typ, ID: id})
	}
	a.Assets = assets
	return nil
}

// Attestor embeds the evidence its run produced.
type Attestor struct {
	Predicate

	manifest string
	maxBytes int64
}

func New() *Attestor {
	return &Attestor{manifest: DefaultManifest, maxBytes: DefaultMaxBytes}
}

func init() {
	attestation.RegisterAttestation(Name, Type, RunType,
		func() attestation.Attestor { return New() },
		registry.StringArrayConfigOption("control", "Control this evidence supports, as <framework>:<id> (soc2:CC8.1, secureframe:<test name>). Repeatable; at least one is required.", nil,
			func(a attestation.Attestor, v []string) (attestation.Attestor, error) {
				return with(a, func(c *Attestor) { c.Controls = v })
			}),
		registry.StringConfigOption("audit", "Audit engagement the evidence belongs to, e.g. soc2-2026.", "",
			func(a attestation.Attestor, v string) (attestation.Attestor, error) {
				return with(a, func(c *Attestor) { c.Audit = v })
			}),
		registry.StringConfigOption("request", "The auditor's request this evidence answers, verbatim.", "",
			func(a attestation.Attestor, v string) (attestation.Attestor, error) {
				return with(a, func(c *Attestor) { c.Request = v })
			}),
		registry.StringArrayConfigOption("asset", "System or change the evidence is about, as type=id. Types: commitsha, repo, pr (<owner>/<repo>#<n>), accountid (AWS), github-org, google-domain, cloudflare-account, saas-org. Repeatable.", nil,
			func(a attestation.Attestor, v []string) (attestation.Attestor, error) {
				c, ok := a.(*Attestor)
				if !ok {
					return a, fmt.Errorf("unexpected attestor type: %T is not a compliance-evidence attestor", a)
				}
				return c, c.SetAssets(v)
			}),
		registry.StringArrayConfigOption("reference", "Gitoid of another attestation this evidence cites. Repeatable.", nil,
			func(a attestation.Attestor, v []string) (attestation.Attestor, error) {
				return with(a, func(c *Attestor) { c.References = v })
			}),
		registry.StringConfigOption("manifest", "Product path of the manifest the capture command writes.", DefaultManifest,
			func(a attestation.Attestor, v string) (attestation.Attestor, error) {
				return with(a, func(c *Attestor) { c.manifest = v })
			}),
		registry.IntConfigOption("max-bytes", "Most evidence bytes to embed; the run fails above it rather than truncating.", DefaultMaxBytes,
			func(a attestation.Attestor, v int) (attestation.Attestor, error) {
				return with(a, func(c *Attestor) { c.maxBytes = int64(v) })
			}),
	)
	detection.Register(Name, detectorYAML)
}

func with(a attestation.Attestor, set func(*Attestor)) (attestation.Attestor, error) {
	c, ok := a.(*Attestor)
	if !ok {
		return a, fmt.Errorf("unexpected attestor type: %T is not a compliance-evidence attestor", a)
	}
	set(c)
	return c, nil
}

func (a *Attestor) Name() string                 { return Name }
func (a *Attestor) Type() string                 { return Type }
func (a *Attestor) RunType() attestation.RunType { return RunType }
func (a *Attestor) Schema() *jsonschema.Schema   { return jsonschema.Reflect(&a.Predicate) }

// Export gives each evidence record its own envelope, so it can be fetched by
// gitoid without pulling the whole collection.
func (a *Attestor) Export() bool { return true }

func (a *Attestor) Attest(ctx *attestation.AttestationContext) error {
	if len(a.Controls) == 0 {
		return errors.New("compliance-evidence: at least one control is required")
	}
	products := ctx.Products()
	raw, _, err := readProduct(ctx, products, a.manifest)
	if err != nil {
		return fmt.Errorf("compliance-evidence: manifest: %w", err)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("compliance-evidence: manifest %s is not valid JSON: %w", a.manifest, err)
	}
	if len(m.Items) == 0 {
		return fmt.Errorf("compliance-evidence: manifest %s lists no evidence", a.manifest)
	}

	var total int64
	items := make([]Item, 0, len(m.Items))
	for _, mi := range m.Items {
		if !kinds[mi.Kind] {
			return fmt.Errorf("compliance-evidence: %s: unknown kind %q", mi.Path, mi.Kind)
		}
		if mi.Source == "" {
			return fmt.Errorf("compliance-evidence: %s: source is required", mi.Path)
		}
		body, mediaType, err := readProduct(ctx, products, mi.Path)
		if err != nil {
			return fmt.Errorf("compliance-evidence: %w", err)
		}
		total += int64(len(body))
		if total > a.maxBytes {
			return fmt.Errorf("compliance-evidence: evidence exceeds the %d-byte cap at %s; split it across runs or raise max-bytes", a.maxBytes, mi.Path)
		}
		sum := sha256.Sum256(body)
		items = append(items, Item{
			ManifestItem: mi,
			MediaType:    mediaType,
			Size:         int64(len(body)),
			SHA256:       hex.EncodeToString(sum[:]),
			Content:      body,
		})
	}

	a.Items = items
	a.CollectedAt = time.Now().UTC()
	return nil
}

// Subjects name each embedded file by its content digest (the one key that
// vouches: it is the evidence this record holds) and bind the record to its
// controls, audit, assets and cited attestations. Binding keys are
// "<type>:<value>" with digest sha256(value), the convention the graph joins
// on across attestors; they are lookup-only (anchor.go lookupOnlySubjects),
// so evidence ABOUT a commit or account never vouches FOR it.
func (a *Attestor) Subjects() map[string]cryptoutil.DigestSet {
	out := map[string]cryptoutil.DigestSet{}
	for _, it := range a.Items {
		out["compliance-evidence:"+it.Path] = sha256Set(it.SHA256)
	}
	bind := func(key, value string) { out[key] = sha256Set(sha256Hex(value)) }
	for _, c := range a.Controls {
		bind("compliance-control:"+c, c)
	}
	if a.Audit != "" {
		bind("audit:"+a.Audit, a.Audit)
	}
	for _, as := range a.Assets {
		bind(as.subject())
	}
	for _, r := range a.References {
		bind("attestation:"+r, r)
	}
	return out
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func sha256Set(hexDigest string) cryptoutil.DigestSet {
	return cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: crypto.SHA256}: hexDigest}
}

// readProduct returns a product's bytes after re-hashing it against the digest
// the product attestor recorded, so a file swapped after capture is refused.
func readProduct(ctx *attestation.AttestationContext, products map[string]attestation.Product, path string) ([]byte, string, error) {
	p, ok := products[path]
	if !ok {
		return nil, "", fmt.Errorf("%s is not a product of this run", path)
	}
	body, err := os.ReadFile(ctx.ResolvePath(path)) //nolint:gosec // G304: path is a product of this run
	if err != nil {
		return nil, "", fmt.Errorf("read %s: %w", path, err)
	}
	ds, err := cryptoutil.CalculateDigestSetFromBytes(body, ctx.Hashes())
	if err != nil {
		return nil, "", fmt.Errorf("digest %s: %w", path, err)
	}
	if !ds.Equal(p.Digest) {
		return nil, "", fmt.Errorf("%s changed after the run recorded its digest", path)
	}
	return body, p.MimeType, nil
}
