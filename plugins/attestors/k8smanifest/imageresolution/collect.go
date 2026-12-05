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

package imageresolution

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/aflock-ai/rookery/plugins/attestors/k8smanifest/internal/k8sparse"
	"github.com/aflock-ai/rookery/plugins/attestors/k8smanifest/internal/ociref"
	"gopkg.in/yaml.v3"
)

// pinned is one image the products name by digest: the repository it was
// named under ("" when the runtime reported a bare digest) and the digest.
type pinned struct {
	repository string
	ref        ociref.Reference
	digest     string
}

func (p pinned) key() string { return p.repository + "@" + p.digest }

// docsOf decodes a product file into its top-level objects: a JSON document
// (an array is one object per element) or every YAML document in the file.
// ok is false when the file does not decode to its end; docs then holds only
// the documents before the error, so the caller must call the product unread.
func docsOf(path string, content []byte) (docs []map[string]any, ok bool) {
	add := func(v any) {
		switch t := v.(type) {
		case map[string]any:
			docs = append(docs, t)
		case []any:
			for _, el := range t {
				if m, ok := el.(map[string]any); ok {
					docs = append(docs, m)
				}
			}
		}
	}
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		var v any
		if json.Unmarshal(content, &v) != nil {
			return nil, false
		}
		add(v)
		return docs, true
	}
	dec := yaml.NewDecoder(bytes.NewReader(content))
	for {
		var v any
		err := dec.Decode(&v)
		if errors.Is(err, io.EOF) {
			return docs, true
		}
		if err != nil {
			return docs, false
		}
		add(v)
	}
}

// object is one Kubernetes object and its kind.
type object struct {
	kind string
	obj  map[string]any
}

// objectsOf flattens a List of any kind (List, PodList, ...) into its items. An
// item of a typed list that states no kind of its own is of the list's kind: a
// client may serialize a PodList with kind on the list only. A list inside a
// list (a List bundling a PodList and a DeploymentList) is expanded too.
func objectsOf(doc map[string]any) []object {
	return appendObjects(nil, k8sparse.ExtractKind(doc), doc)
}

// appendObjects appends obj, of kind, or each item of it when it is a list.
func appendObjects(out []object, kind string, obj map[string]any) []object {
	items, isList := obj["items"].([]any)
	if !isList || !strings.HasSuffix(kind, "List") {
		return append(out, object{kind, obj})
	}
	itemKind := strings.TrimSuffix(kind, "List")
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		k := k8sparse.ExtractKind(m)
		if k == "" {
			k = itemKind
		}
		out = appendObjects(out, k, m)
	}
	return out
}

// statusFields are the Pod status arrays whose imageID is what the runtime pulled.
var statusFields = []string{"initContainerStatuses", "containerStatuses", "ephemeralContainerStatuses"}

// imagesOf is every image an object names by digest: each container status's
// imageID on a Pod, and each digest-pinned image of a workload's pod spec.
// A reference with no digest (a tag) names no fixed bytes and is left out.
func imagesOf(kind string, obj map[string]any) []string {
	var out []string
	if kind == "Pod" {
		status, _ := obj["status"].(map[string]any)
		for _, f := range statusFields {
			arr, _ := status[f].([]any)
			for _, c := range arr {
				cm, _ := c.(map[string]any)
				if id, _ := cm["imageID"].(string); id != "" {
					out = append(out, id)
				}
			}
		}
	}
	for _, img := range k8sparse.ExtractImages(kind, obj) {
		if strings.Contains(img, "@") {
			out = append(out, img)
		}
	}
	return out
}

// runtimePrefixes are the scheme prefixes runtimes put on an imageID.
var runtimePrefixes = []string{"docker-pullable://", "docker://", "containerd://", "cri-o://"}

// parsePinned reads an image string as a digest pin. ok is false for a string
// that names no digest. A bare "sha256:<hex>" (some runtimes report the config
// digest so) is a pin with no repository.
func parsePinned(s string) (pinned, bool) {
	for _, p := range runtimePrefixes {
		s = strings.TrimPrefix(s, p)
	}
	if !strings.Contains(s, "@") {
		if d := strings.ToLower(s); isSHA256(d) {
			return pinned{digest: d}, true
		}
		return pinned{}, false
	}
	ref, err := ociref.Parse(s)
	if err != nil || ref.Digest == "" {
		return pinned{}, false
	}
	ref.Digest = strings.ToLower(ref.Digest)
	ref.Tag = ""
	return pinned{repository: ref.Host + "/" + ref.Repo, ref: ref, digest: ref.Digest}, true
}

func isSHA256(d string) bool {
	hex, ok := strings.CutPrefix(d, "sha256:")
	return ok && len(hex) == 64 && strings.Trim(hex, "0123456789abcdef") == ""
}
