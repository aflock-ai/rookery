// Copyright 2026 The Aflock Authors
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

// Package contentfacts records, at attest time, what the bytes of each file
// the traced build read are (SniffClass) and whether those bytes occur verbatim
// in a signed product (ScanContent). It runs after command-run and product,
// while both the read files and the products are still on disk; a verifier
// that sees only digests cannot compute either fact afterwards.
//
// It never fails the build: any error or panic becomes complete=false.
package contentfacts

import (
	"crypto"
	_ "embed"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"sort"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/pathenc"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	"github.com/aflock-ai/rookery/plugins/attestors/product"
	"github.com/invopop/jsonschema"
)

const (
	Name    = "content-facts"
	Type    = "https://aflock.ai/attestations/content-facts/v0.1"
	RunType = attestation.PostProductRunType
)

//go:embed detector.yaml
var detectorYAML []byte

var _ attestation.Attestor = &Attestor{}

func init() {
	attestation.RegisterAttestation(Name, Type, RunType, func() attestation.Attestor { return New() })
	detection.Register(Name, detectorYAML)
}

// Attestor is the content-facts attestor; its predicate is the ContentFacts.
type Attestor struct {
	ContentFacts
	limits ScanLimits
}

// New returns an attestor with the default scan limits.
func New() *Attestor { return &Attestor{} }

func (a *Attestor) Name() string                 { return Name }
func (a *Attestor) Type() string                 { return Type }
func (a *Attestor) RunType() attestation.RunType { return RunType }
func (a *Attestor) Schema() *jsonschema.Schema   { return jsonschema.Reflect(&a.ContentFacts) }

// Attest computes the facts. It always returns nil: a failure is recorded as
// an incomplete scan, which a reader treats as "nothing known".
func (a *Attestor) Attest(ctx *attestation.AttestationContext) error {
	defer func() {
		if r := recover(); r != nil {
			a.ContentFacts = *incomplete(fmt.Sprintf("content-facts panicked: %v", r))
		}
	}()
	var cr *commandrun.CommandRun
	var pa productSource
	for _, c := range ctx.CompletedAttestors() {
		switch at := c.Attestor.(type) {
		case commandrun.CommandRunAttestor:
			if c.Error == nil {
				cr = at.Data()
			}
		case *product.Attestor:
			if c.Error == nil {
				pa = at
			}
		}
	}
	reads, products, why := inputs(cr, pa, ctx.WorkingDir())
	if why != "" {
		a.ContentFacts = *incomplete(why)
		return nil
	}
	a.ContentFacts = *ScanContent(reads, products, a.limits)
	return nil
}

func incomplete(reason string) *ContentFacts {
	f := newFacts()
	f.Complete, f.Reason = false, reason
	return f
}

// productSource is the product attestor as inputs reads it.
type productSource interface {
	Products() map[string]attestation.Product
	Leaves() []product.ProductLeaf
}

// inputs collects the traced reads (every process's OpenedFiles and
// VersionReads, each with its recorded sha256) and the signed products (the
// product tree's leaves, by digest, with every name the product map has for
// that digest). why is non-empty when either side cannot be read.
func inputs(cr *commandrun.CommandRun, pa productSource, wd string) (reads []ReadFile, products []Product, why string) {
	if cr == nil || len(cr.Processes) == 0 {
		return nil, nil, "no traced command-run in the collection"
	}
	if pa == nil {
		return nil, nil, "no product attestor in the collection"
	}
	for _, p := range cr.Processes {
		for path, ds := range p.OpenedFiles {
			reads = appendRead(reads, wd, path, ds)
		}
		for _, v := range p.VersionReads {
			reads = appendRead(reads, wd, v.Path, v.Digest)
		}
	}
	names := map[string][]string{}
	for key, prod := range pa.Products() {
		if h, ok := sha256Of(prod.Digest); ok {
			names[h] = append(names[h], diskNames(wd, key)...)
		}
	}
	for _, l := range pa.Leaves() {
		d, err := hex.DecodeString(l.FileDigest)
		if err != nil || len(d) != 32 {
			return nil, nil, fmt.Sprintf("product leaf %q has no sha256 digest", l.Path)
		}
		ns := names[l.FileDigest]
		sort.Strings(ns)
		products = append(products, Product{Digest: [32]byte(d), Paths: ns})
	}
	return reads, products, ""
}

func appendRead(reads []ReadFile, wd, path string, ds cryptoutil.DigestSet) []ReadFile {
	h, ok := sha256Of(ds)
	if !ok {
		return reads
	}
	d, _ := hex.DecodeString(h)
	for _, n := range diskNames(wd, path) {
		reads = append(reads, ReadFile{Hash: [32]byte(d), Path: n})
	}
	return reads
}

// diskNames: the names a recorded path may be on disk under. A trace path is
// escaped (pathenc) and a walk path is raw, and either may be relative to the
// working directory; every candidate is checked against the digest when read,
// so a wrong guess finds nothing rather than the wrong bytes.
func diskNames(wd, recorded string) []string {
	var out []string
	for _, n := range []string{recorded, pathenc.OS(recorded)} {
		if !filepath.IsAbs(n) && wd != "" {
			n = filepath.Join(wd, n)
		}
		if len(out) == 0 || out[0] != n {
			out = append(out, n)
		}
	}
	return out
}

func sha256Of(ds cryptoutil.DigestSet) (string, bool) {
	h, ok := ds[cryptoutil.DigestValue{Hash: crypto.SHA256}]
	if !ok || len(h) != 64 {
		return "", false
	}
	if _, err := hex.DecodeString(h); err != nil {
		return "", false
	}
	return h, true
}
