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

package cirun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/cievidence"
)

const (
	maxEnvelope = 64 << 20
	// storedDeadline bounds the platform reads that confirm a collection.
	storedDeadline = 30 * time.Second
)

// fileKind is what the collection file lets the daemon know about the command.
type fileKind int

const (
	fileNoCode fileKind = iota // no usable exit code: no file, unreadable, not verified, or none recorded
	fileSays                   // a file not confirmed as the outer run's records a code
	fileSigned                 // a verified collection, alone under the nonce, from an outer run that completed
)

// evidenceResult is what readEvidence found.
type evidenceResult struct {
	ev      *cilockd.CIEvidence
	refusal string
	kind    fileKind
	code    int
	tests   *cievidence.TestResults // read only from a confirmed collection
}

// gitoid is the Archivista gitoid (git blob sha256) of b.
func gitoid(b []byte) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "blob %d\x00", len(b))
	_, _ = h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// readEvidence reads the collection cilock run wrote. It counts only if Verify
// admits it for this run (signer, step, nonce, commit, argv), the platform
// lists exactly it under the run's nonce subject (a nested run that named the
// subject makes two; a file the build replaced is not the one listed), and
// the outer run completed. It is offered as evidence only when the platform
// holds exactly these bytes and the outer run exited 0 or with the command's
// own nonzero code the collection records: a failed build's stored evidence
// is recorded too, and a signing or upload failure never is.
func (rn *run) readEvidence(r *Runner, wrapper int, stopped bool) evidenceResult {
	raw, why := rn.readVerified(r)
	if why != "" {
		return evidenceResult{refusal: why} // unverified bytes are the build's to write: they say nothing about the command
	}
	ctx, cancel := context.WithTimeout(context.Background(), storedDeadline)
	defer cancel()
	id := gitoid(raw)
	if why := rn.ownCollection(ctx, r, id); why != "" {
		return refused(why, raw)
	}
	if stopped || wrapper < 0 {
		return refused("outer-run-failed", raw) // alone under the nonce is not the outer run's when it did not complete
	}
	code, hasCode := cievidence.CollectionExitCode(raw)
	tests := cievidence.CollectionTestResults(raw)
	if wrapper > 0 && (!hasCode || code != wrapper) {
		// cilock run writes the collection recording the command's nonzero exit
		// and then exits with that code: only a matching code confirms it.
		return refused("outer-run-failed", raw)
	}
	res := evidenceResult{kind: fileNoCode, tests: &tests}
	if hasCode {
		res.kind, res.code = fileSigned, code
	}
	if r.Stored == nil || r.Stored(ctx, id, raw) != nil {
		res.refusal = "collection-not-stored"
		return res
	}
	res.ev = &cilockd.CIEvidence{Gitoid: id, SignerID: rn.want.Signer}
	return res
}

// readVerified reads the run's collection file and returns its bytes when
// Verify admits them for this run, or why not.
func (rn *run) readVerified(r *Runner) ([]byte, string) {
	if r.Verify == nil {
		return nil, "no-verifier"
	}
	f, err := openRegular(filepath.Join(rn.outDir, "collection.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "collection-missing"
	}
	if err != nil {
		return nil, "collection-unreadable"
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxEnvelope+1))
	if err != nil || len(raw) == 0 || len(raw) > maxEnvelope {
		return nil, "collection-unreadable"
	}
	if r.Verify(raw, rn.want) != nil {
		return nil, "collection-not-verified"
	}
	return raw, ""
}

// ownCollection says why the collection with gitoid id is not the outer run's
// own, or "" when the platform lists exactly it under the run's nonce subject.
func (rn *run) ownCollection(ctx context.Context, r *Runner, id string) string {
	if r.Collections == nil {
		return "collection-count-unavailable"
	}
	listed, err := r.Collections(ctx, rn.want.Nonce)
	switch {
	case err != nil:
		return "collection-count-unavailable"
	case len(listed) == 0:
		return "collection-not-found-for-nonce"
	case len(listed) != 1:
		return "duplicate-collection-for-nonce"
	case listed[0] != id:
		return "collection-is-not-the-outer-runs"
	}
	return ""
}

// refused is a collection that is not evidence, with what its code says.
func refused(why string, raw []byte) evidenceResult {
	if c, ok := cievidence.CollectionExitCode(raw); ok {
		return evidenceResult{refusal: why, kind: fileSays, code: c}
	}
	return evidenceResult{refusal: why}
}

// commandStatus is the command's status and exit code from cilock run's own
// exit and what the collection is worth. More evidence never gives a worse
// answer: a success needs a confirmed 0, or a wrapper 0 no file disputes; a
// failure under a nonzero wrapper needs a confirmed collection recording it.
func commandStatus(wrapper int, stopped bool, kind fileKind, code int) (string, *int) {
	switch {
	case stopped && wrapper < 0:
		return "timed-out", nil
	case wrapper < 0:
		return "killed", nil
	case kind == fileSigned && code == 0:
		return "exited-0", &code
	case kind == fileSigned:
		return "exited-nonzero", &code
	case wrapper == 0 && kind == fileSays && code != 0:
		return "unknown", nil
	case wrapper == 0:
		zero := 0
		return "exited-0", &zero
	}
	return "unknown", nil
}
