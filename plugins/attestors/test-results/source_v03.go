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

package testresults

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/aflock-ai/rookery/attestation"
)

// v0.3 records, for each suite, what the step's go list output says about
// its import path (judge docs/design/planned/test-results-suites-v02.md,
// Decided 6-8). This change observes no directory, so it signs no origin:
// a suite go list names carries its module path and version as reported and
// origin "unverified". Origin, Dir and Digest are decided together by the
// binding checks of Decided 8 (slice 1b), and the rule refuses a suite
// without a Dir.

// Source origins this change signs. Only the first is a statement about a
// suite's package; the others describe the listing.
const (
	OriginUnverified = "unverified" // go list names the package; its origin is not decided
	OriginUnlisted   = "unlisted"   // the listing has no entry for the suite
	OriginAmbiguous  = "ambiguous"  // two entries name the suite with different directories
	OriginError      = "error"      // the entry carries an Error
)

// reasonUnverified is the Reason of every suite go list names.
const reasonUnverified = "origin is decided with directory binding (Decided 8, slice 1b)"

// gitAttestorName is the git attestor's registered name. This module does
// not import the git attestor; its signed fields are read through JSON.
const gitAttestorName = "git"

// SuiteSource is where go list resolved a suite's package. Dir and Digest
// are set only when every binding check held; Reason names the one that
// did not.
type SuiteSource struct {
	Origin        string `json:"origin"`
	Dir           string `json:"dir,omitempty"`
	ModulePath    string `json:"modulePath,omitempty"`
	ModuleVersion string `json:"moduleVersion,omitempty"`
	Digest        string `json:"digest,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

// Checkout is the commit the step's git attestor found at the working
// directory, which it read as the repository root.
type Checkout struct {
	Commit string `json:"commit"`
	Tree   string `json:"tree,omitempty"`
}

type goListModule struct {
	Path    string
	Version string
}

type goListPackage struct {
	Dir        string
	ImportPath string
	ForTest    string
	Module     *goListModule
	Error      *struct{ Err string }
}

// decodeGoList reads a go list -json stream: concatenated package objects.
// A test variant (go list -test's recompiled copy, "p [p.test]") is
// skipped: a suite name never denotes one. A generated test main ("p.test")
// is kept; no suite is named that unless a real package is, and two
// entries under one name with different directories are ambiguous.
func decodeGoList(b []byte) (map[string][]goListPackage, error) {
	out := map[string][]goListPackage{}
	dec := json.NewDecoder(bytes.NewReader(b))
	for {
		var p goListPackage
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			return out, nil
		} else if err != nil {
			return nil, fmt.Errorf("decode go list output: %w", err)
		}
		if p.ImportPath == "" {
			return nil, fmt.Errorf("decode go list output: a package without an ImportPath")
		}
		if p.ForTest == "" && !strings.Contains(p.ImportPath, " [") {
			out[p.ImportPath] = append(out[p.ImportPath], p)
		}
	}
}

// checkoutFrom reads the git attestor that completed in this collection.
// No checkout when there is none, more than one, or it ran from a
// subdirectory: a directory would then not be relative to the repository
// root.
func checkoutFrom(ctx *attestation.AttestationContext) *Checkout {
	var found []attestation.Attestor
	for _, c := range ctx.CompletedAttestors() {
		if c.Error == nil && c.Attestor != nil && c.Attestor.Name() == gitAttestorName {
			found = append(found, c.Attestor)
		}
	}
	if len(found) != 1 {
		return nil
	}
	b, err := json.Marshal(found[0])
	if err != nil {
		return nil
	}
	var g struct {
		CommitHash    string  `json:"commithash"`
		TreeHash      string  `json:"treehash"`
		WorkdirPrefix *string `json:"workdirprefix"`
	}
	if json.Unmarshal(b, &g) != nil || g.CommitHash == "" || g.WorkdirPrefix == nil || *g.WorkdirPrefix != "" {
		return nil
	}
	return &Checkout{Commit: g.CommitHash, Tree: g.TreeHash}
}

// bindSources fills every suite's Source and the predicate's checkout and
// listing fields. A named listing that is not a product of this step, or
// that does not decode, fails the attestor.
func bindSources(ctx *attestation.AttestationContext, goList string, pred *Predicate) error {
	pred.Checkout = checkoutFrom(ctx)
	listing := map[string][]goListPackage{}
	if goList != "" {
		key := filepath.Clean(goList)
		product, ok := ctx.Products()[key]
		if !ok || !filepath.IsLocal(key) {
			return fmt.Errorf("go list output %s is not a product of this step", goList)
		}
		b, _, err := attestation.ReadVerifiedProduct(ctx.ResolvePath(key), product.Digest, ctx.Hashes())
		if err != nil {
			return fmt.Errorf("go list output %s: %w", goList, err)
		}
		if listing, err = decodeGoList(b); err != nil {
			return err
		}
		pred.GoListFile = filepath.ToSlash(key)
		pred.GoListDigest = product.Digest
	}
	for i := range pred.Suites {
		src := classify(listing[pred.Suites[i].Name])
		pred.Suites[i].Source = &src
	}
	return nil
}

// classify records what entries say about one suite. It never sets Dir and
// never names an origin: the module fields are reported, not judged.
func classify(entries []goListPackage) SuiteSource {
	if len(entries) == 0 {
		return SuiteSource{Origin: OriginUnlisted}
	}
	p := entries[0]
	for _, e := range entries[1:] {
		if e.Dir != p.Dir {
			return SuiteSource{Origin: OriginAmbiguous, Reason: "go list names this import path in two directories"}
		}
	}
	if p.Error != nil {
		return SuiteSource{Origin: OriginError, Reason: "go list: " + p.Error.Err}
	}
	src := SuiteSource{Origin: OriginUnverified, Reason: reasonUnverified}
	if p.Module != nil {
		src.ModulePath, src.ModuleVersion = p.Module.Path, p.Module.Version
	}
	return src
}
