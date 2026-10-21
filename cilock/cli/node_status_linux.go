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

//go:build linux

package cli

import (
	"io"
	"os"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodeinstall"
	"github.com/aflock-ai/rookery/cilock/internal/nodestatus"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
)

// hostFacts reads the node's installed files and its socket from this host
// (docs/design/planned/alps2-node-visibility.md §2.2).
func hostFacts(r nodestatus.Reader) []nodestatus.Fact {
	return []nodestatus.Fact{
		r.File(nodestatus.FileSpec{ID: "template", Path: nodeunit.TemplatePath, Want: []byte(nodeunit.Template),
			Published: func(sha string) string {
				if nodeunit.IsPublishedTemplate(sha) {
					return "yes"
				}
				return ""
			},
			Check: "systemctl cat " + nodeunit.TemplateName}),
		r.File(nodestatus.FileSpec{ID: "polkit", Path: nodeinstall.PolkitRulePath, Want: []byte(nodeinstall.PolkitRule),
			Check: "cat " + nodeinstall.PolkitRulePath}),
		r.Socket("node_sock", nodeevidence.NodeSocketPath),
	}
}

// writeHostFacts prints the host facts ahead of the TPM block.
func writeHostFacts(w io.Writer) error {
	return nodestatus.WriteHuman(w, hostFacts(nodestatus.Reader{Root: "/"}), time.Now(), os.Getuid())
}
