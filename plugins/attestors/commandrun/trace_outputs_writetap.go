// Copyright 2026 The Rookery Contributors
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

package commandrun

import (
	"maps"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/log"
)

// writeTapClaims collects the write-tap digests claimed for each product path
// across every traced process and resolves them for TraceOutputs. One claim,
// or several that agree, yields that digest. Two claims that disagree leave
// the path unresolved for good: the trace has no record of which write
// finished last, and a digest picked by process order would bind the product
// to bytes that may not be the ones left on disk (#12497). An unresolved path
// keeps its place in the write set, so TraceOutputs falls through to hashing
// the surviving file.
type writeTapClaims struct {
	digest   map[string]cryptoutil.DigestSet
	disputed map[string]bool
}

func newWriteTapClaims(hint int) *writeTapClaims {
	if hint < 16 {
		hint = 16
	}
	return &writeTapClaims{
		digest:   make(map[string]cryptoutil.DigestSet, hint),
		disputed: make(map[string]bool),
	}
}

// add records one process's digest for path. Agreement with an earlier claim
// changes nothing; disagreement removes the path from the resolved set and
// marks it disputed so no later claim can reinstate either side.
func (c *writeTapClaims) add(path string, ds cryptoutil.DigestSet) {
	if c.disputed[path] {
		return
	}
	have, ok := c.digest[path]
	if !ok {
		c.digest[path] = ds
		return
	}
	if maps.Equal(have, ds) {
		return
	}
	c.dispute(path)
	log.Warnf("(trace) %s: write-tap digests from two processes disagree and nothing orders the writes; the product binds to the surviving bytes", path)
}

// dispute marks path unresolvable: a rename moved bytes of unknown provenance
// onto it, so whatever it claimed from its own write may describe bytes the
// rename replaced.
func (c *writeTapClaims) dispute(path string) {
	delete(c.digest, path)
	c.disputed[path] = true
}

// resolved returns the digest a path resolved to, if it has exactly one.
func (c *writeTapClaims) resolved(path string) (cryptoutil.DigestSet, bool) {
	ds, ok := c.digest[path]
	return ds, ok
}

// digests returns every resolved path's digest; disputed paths are absent.
func (c *writeTapClaims) digests() map[string]cryptoutil.DigestSet {
	return c.digest
}
