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

package sbom

import (
	"bytes"
	"crypto"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// syft-json is what `syft -o syft-json` writes and what zarf writes with
// --sbom-out. Both were recorded 2026-10-18 (syft 1.18.1, zarf v0.88.0, see
// boms/syft-json and boms/zarf-syft-json). Two facts decide the marker:
//
//   - "descriptor" and "schema" are the LAST keys, so the first 500 bytes the
//     product attestor sniffs never contain them.
//   - zarf sets descriptor.name to "zarf", not "syft", but still emits syft's
//     schema, whose url names the anchore/syft repo. So the schema url is the
//     marker, not the descriptor name.
const syftSchemaMarker = "anchore/syft"

type syftMarker struct {
	Artifacts json.RawMessage `json:"artifacts"`
	Schema    struct {
		URL string `json:"url"`
	} `json:"schema"`
}

// isSyftJSON reports whether b is one syft-json document: a JSON object with
// an artifacts ARRAY (an empty one is a valid SBOM of nothing) and a schema
// whose url names syft's schema. Both are required, so neither an unrelated
// document that has an "artifacts" key nor a truncated file passes.
func isSyftJSON(b []byte) bool {
	var m syftMarker
	if err := json.Unmarshal(b, &m); err != nil {
		return false
	}
	return bytes.HasPrefix(bytes.TrimSpace(m.Artifacts), []byte("[")) &&
		strings.Contains(m.Schema.URL, syftSchemaMarker)
}

// looksLikeSyftJSON is the cheap prefix test used only to say WHY an invalid
// file was skipped: syft always writes "artifacts" first.
func looksLikeSyftJSON(b []byte) bool {
	return bytes.HasPrefix(bytes.TrimSpace(b), []byte(`{"artifacts"`))
}

// syftIdentity is the part of syft-json's "source" that names what was
// inventoried. For an image source, metadata.manifestDigest is the image
// manifest digest (verified against `syft scan registry:alpine:3.20`).
type syftIdentity struct {
	Source struct {
		Name     string `json:"name"`
		Version  string `json:"version"`
		Type     string `json:"type"`
		Metadata struct {
			ManifestDigest string `json:"manifestDigest"`
			Path           string `json:"path"` // directory and file sources
		} `json:"metadata"`
	} `json:"source"`
}

func extractSyft(b []byte) syftIdentity {
	var id syftIdentity
	_ = json.Unmarshal(b, &id) // best-effort, like the other formats
	return id
}

// namesAScan is true for a directory or file source whose name is just the
// path that was scanned (zarf's is a random /tmp directory, syft's default is
// the path argument), which identifies nothing. A name the user chose with
// --source-name is an identity and is kept.
func (s syftIdentity) namesAScan() bool {
	if s.Source.Type != "directory" && s.Source.Type != "file" {
		return false
	}
	n := s.Source.Name
	// syft's default name IS the path argument, relative or absolute, so a
	// name equal to metadata.path is the scanned path, not a chosen name.
	return n == "" || n == "." || n == s.Source.Metadata.Path ||
		strings.HasPrefix(n, "/") || strings.HasPrefix(n, "./") || strings.HasPrefix(n, "../")
}

func (s syftIdentity) addSubjects(into map[string]string) {
	if s.namesAScan() {
		return
	}
	if s.Source.Name != "" {
		into["name"] = s.Source.Name
	}
	if s.Source.Version != "" {
		into["version"] = s.Source.Version
	}
}

func (s syftIdentity) backRefs() map[string]cryptoutil.DigestSet {
	refs := make(map[string]cryptoutil.DigestSet)
	hashes := []cryptoutil.DigestValue{{Hash: crypto.SHA256}}
	if s.Source.Type == "image" {
		if hexDigest, ok := strings.CutPrefix(s.Source.Metadata.ManifestDigest, "sha256:"); ok && validSHA256Hex(hexDigest) {
			refs["imagedigest:"+hexDigest] = cryptoutil.DigestSet{{Hash: crypto.SHA256}: hexDigest}
			return refs
		}
	}
	if !s.namesAScan() && s.Source.Name != "" {
		if ds, err := cryptoutil.CalculateDigestSetFromBytes([]byte(s.Source.Name), hashes); err == nil {
			refs[fmt.Sprintf("name:%s", s.Source.Name)] = ds
		}
	}
	return refs
}

func validSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
