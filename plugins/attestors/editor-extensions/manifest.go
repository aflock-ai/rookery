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

package editorextensions

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"strings"
)

// maxManifestBytes bounds the package.json / extensions.json bytes kept for
// parsing. They are hashed through hashFile like every other file.
const maxManifestBytes = 16 << 20

type packageJSON struct {
	Publisher string `json:"publisher"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Metadata  struct {
		TargetPlatform string `json:"targetPlatform"`
	} `json:"__metadata"`
}

type listedMeta struct{ Source, TargetPlatform string }

// normPlatform maps the spellings of "no specific platform" to "": VS Code
// records a universal install as "undefined" in extensions.json.
func normPlatform(p string) string {
	p = strings.ToLower(p)
	if p == "universal" || p == "undefined" {
		return ""
	}
	return p
}

func parsePackageJSON(raw []byte) (packageJSON, error) {
	var pkg packageJSON
	if err := json.Unmarshal(raw, &pkg); err != nil {
		return pkg, err
	}
	if pkg.Publisher == "" || pkg.Name == "" || pkg.Version == "" {
		return pkg, fmt.Errorf("publisher, name or version missing")
	}
	return pkg, nil
}

// parseExtensionsJSON maps each extension dir name listed in a root's
// extensions.json to its install metadata. An unparseable file is a gap;
// a missing one is normal (older editors, fresh installs).
func (a *Attestor) parseExtensionsJSON(raw []byte, shown string) map[string]listedMeta {
	var entries []struct {
		Location         json.RawMessage `json:"location"`
		RelativeLocation string          `json:"relativeLocation"`
		Metadata         struct {
			Source         string `json:"source"`
			TargetPlatform string `json:"targetPlatform"`
		} `json:"metadata"`
	}
	out := map[string]listedMeta{}
	if err := json.Unmarshal(raw, &entries); err != nil {
		a.gap(shown+"/extensions.json", "unparseable: %v", err)
		return out
	}
	for _, e := range entries {
		name := e.RelativeLocation
		if name == "" {
			var loc struct {
				Path string `json:"path"`
			}
			if json.Unmarshal(e.Location, &loc) == nil && loc.Path != "" {
				name = path.Base(strings.ReplaceAll(loc.Path, "\\", "/"))
			}
		}
		if name != "" {
			out[name] = listedMeta{Source: e.Metadata.Source, TargetPlatform: e.Metadata.TargetPlatform}
		}
	}
	return out
}

// capWriter keeps at most max bytes and silently drops the rest; the caller
// detects truncation by comparing lengths.
type capWriter struct {
	buf *bytes.Buffer
	max int
}

func (w *capWriter) Write(p []byte) (int, error) {
	if room := w.max - w.buf.Len(); room > 0 {
		if len(p) > room {
			w.buf.Write(p[:room])
		} else {
			w.buf.Write(p)
		}
	}
	return len(p), nil
}

// digestReader hashes r, refusing to read past limit, so neither a large file
// nor one that grows mid-read can push the inventory over its byte cap.
func digestReader(r io.Reader, limit int64) (string, int64, error) {
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(r, limit+1))
	if err != nil {
		return "", n, err
	}
	if n > limit {
		return "", n, fmt.Errorf("file exceeds the %d bytes left under the byte cap", limit)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
