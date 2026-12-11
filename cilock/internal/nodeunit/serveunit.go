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

package nodeunit

import (
	"fmt"
	"net/url"
	"path"
	"regexp"
)

const (
	// ServeUnitName runs `cilock node serve` as NodeUser. It is interim:
	// it goes when cilockd serves the node role (alps2-contract.md A1).
	ServeUnitName = "cilockd-node.service"
	ServeUnitPath = "/etc/systemd/system/" + ServeUnitName
)

// What may be spelled into ExecStart. Neither admits whitespace, a quote, a
// backslash, systemd's '%' specifiers or '$' expansion, so each value is read
// as exactly one literal argument.
var (
	servePlatformURL = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$`)
	servePath        = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)
)

// ServeUnit is cilockd-node.service for the platform the node registered
// with and its state directory. It refuses a URL that is not plain https and
// a path that is not clean and absolute. The unit names no group: the node
// account reaches the TPM through the device's group, which install gives
// it (#15156).
func ServeUnit(platformURL, stateDir string) (string, error) {
	return serveUnit(platformURL, stateDir, "")
}

// ComputeDir holds a compute workspace's checkout, ComputeRepoDir: owned by
// NodeUser, readable by the agent's group, outside the node's state, which
// the agent's box cannot see (pushgate-compute/c6h.md C6H-D2).
const (
	ComputeDir     = "/var/lib/pushgate/compute"
	ComputeRepoDir = ComputeDir + "/repo"
	// ComputeModCacheDir is the node-filled Go module cache the box reads
	// (pushgate-compute/c6h.md C6H-D15).
	ComputeModCacheDir = ComputeDir + "/modcache"
)

// ComputeServeUnit is ServeUnit for a Pushgate compute workspace: the node
// also serves the workspace link and runs each step as a launched box of
// agent (`node serve --compute --compute-agent`, c6f.md, c6h.md).
func ComputeServeUnit(platformURL, stateDir, agent string) (string, error) {
	if err := validUser(agent); err != nil {
		return "", err
	}
	return serveUnit(platformURL, stateDir, " --compute --compute-agent "+agent)
}

func serveUnit(platformURL, stateDir, extra string) (string, error) {
	u, err := url.Parse(platformURL)
	if err != nil || !servePlatformURL.MatchString(platformURL) || u.Host == "" {
		return "", fmt.Errorf("platform URL %q cannot go in %s: it must be a plain https URL", platformURL, ServeUnitName)
	}
	if !path.IsAbs(stateDir) || path.Clean(stateDir) != stateDir || !servePath.MatchString(stateDir) {
		return "", fmt.Errorf("state directory %q cannot go in %s: it must be a clean absolute path", stateDir, ServeUnitName)
	}
	return `# ` + ServeUnitName + `: the ALPS 2 node, installed by "cilock node setup". Do not edit.
# Interim: it goes when cilockd serves the node role (alps2-contract.md A1).
[Unit]
Description=cilock ALPS 2 node (interim, until cilockd serves the node role)
Wants=network-online.target
After=network-online.target

[Service]
Type=exec
User=` + NodeUser + `
Environment=CILOCK_EXPERIMENTAL_NODE=1
ExecStart=` + ShimPath + ` node serve --platform-url ` + platformURL + ` --state-dir ` + stateDir + extra + `
RuntimeDirectory=cilockd
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes
NoNewPrivileges=yes
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
`, nil
}
