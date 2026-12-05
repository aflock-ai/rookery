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
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/plugins/attestors/k8smanifest/internal/ociref"
)

// dockerConfig is the part of a Docker client config that names registry
// logins: the file `docker login` and `aws ecr get-login-password | docker login`
// write. No credential helper is run (credential), and no host is allowed by
// being named here (registryAllowed).
type dockerConfig struct {
	Auths map[string]dockerAuth `json:"auths"`
}

// dockerAuth is one auths entry: a base64 user:secret, the two apart, or an
// identity token (an OAuth2 refresh token, as `docker login` stores for ACR).
type dockerAuth struct {
	Auth          string `json:"auth"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	IdentityToken string `json:"identitytoken"`
}

// dockerConfigPath is $DOCKER_CONFIG/config.json, else ~/.docker/config.json.
func dockerConfigPath(getenv func(string) string) string {
	if d := getenv("DOCKER_CONFIG"); d != "" {
		return filepath.Join(d, "config.json")
	}
	if h, err := os.UserHomeDir(); err == nil {
		return filepath.Join(h, ".docker", "config.json")
	}
	return ""
}

// maxDockerConfigSize bounds the Docker config read. A real one is a few KiB.
const maxDockerConfigSize = 1 << 20

// loadDockerConfig reads the config; a missing, unreadable, non-regular or
// oversize one is no logins. It runs at process start (startConfig), on a path
// the workspace may set, so a FIFO or a huge file there must neither stall nor
// exhaust cilock: the path must name a regular file before it is opened, and
// the opened file again, and at most maxDockerConfigSize bytes are read.
func loadDockerConfig(path string) dockerConfig {
	var c dockerConfig
	if path == "" {
		return c
	}
	if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() {
		return c
	}
	f, err := os.OpenFile(path, productOpenFlags, 0) //nolint:gosec // G304: the Docker config path the environment names
	if err != nil {
		return c
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return c
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxDockerConfigSize+1))
	if err != nil || len(raw) > maxDockerConfigSize {
		return c
	}
	if json.Unmarshal(raw, &c) != nil {
		// A partly decoded config could hold a login the file never meant
		// for that host: a config that does not decode is no logins.
		return dockerConfig{}
	}
	return c
}

// configKeys are the config keys that name host, in a stable order: every key
// whose host part (normalizeHost) is host, so "cfg.example",
// "https://cfg.example/v1/" and, for Docker Hub, "https://index.docker.io/v1/"
// all match.
func configKeys[V any](host string, m map[string]V) []string {
	h := normalizeHost(host)
	var out []string
	for k := range m {
		if normalizeHost(k) == h {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// credential is the host's login from the Docker config file itself: its auths
// entry (a base64 user:secret, the two apart, or an identity token). No
// credential helper is ever run, whether credHelpers or credsStore names it: a
// helper is a program found on PATH, and nothing inside a step can tell a
// runner's helper from one the change under test put on PATH (a checkout's
// node_modules/.bin under `npm run`), which would then hold the runner's
// logins. A host whose login lives only in a helper is fetched anonymously, so
// a public image still resolves and a private one is recorded unauthorized. A
// runner that wants private images resolved writes the login into the config
// file, as `docker login` does without a store. No login is nil.
func (c dockerConfig) credential(host string) *ociref.Credential {
	for _, k := range configKeys(host, c.Auths) {
		a := c.Auths[k]
		if a.IdentityToken != "" {
			return &ociref.Credential{IdentityToken: a.IdentityToken}
		}
		if a.Auth != "" {
			raw, err := base64.StdEncoding.DecodeString(a.Auth)
			if user, secret, ok := strings.Cut(string(raw), ":"); err == nil && ok {
				return &ociref.Credential{Username: user, Secret: secret}
			}
			continue
		}
		if a.Username != "" || a.Password != "" {
			return &ociref.Credential{Username: a.Username, Secret: a.Password}
		}
	}
	return nil
}

// registryAllowed says whether host is one the step names
// (--attestor-image-resolution-registry). Image names come from the cluster,
// so without this a workload could point the runner at any host it can reach
// (a metadata service, an internal endpoint) and read the answer back from the
// signed record. The Docker config never allows a host: the step under
// attestation may write it (DOCKER_CONFIG is often a workspace directory), and
// a host it lists would otherwise be contacted. It only supplies the login for
// a host the step already named. A public registry is no exception.
func registryAllowed(host string, named []string) bool {
	h := normalizeHost(host)
	for _, e := range named {
		if normalizeHost(e) == h {
			return true
		}
	}
	return false
}

// normalizeHost reads a Docker config key or a registry host as a host:
// "https://index.docker.io/v1/" and "docker.io" are Docker Hub.
func normalizeHost(k string) string {
	k = strings.ToLower(strings.TrimSpace(k))
	k = strings.TrimPrefix(strings.TrimPrefix(k, "https://"), "http://")
	k, _, _ = strings.Cut(k, "/")
	if k == "index.docker.io" || k == "docker.io" {
		return ociref.DefaultRegistry
	}
	return k
}
