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
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodeenroll"
	"github.com/aflock-ai/rookery/cilock/internal/nodeinstall"
	"github.com/aflock-ai/rookery/cilock/internal/nodestatus"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
)

// hostFacts reads the node's installed files and its socket from this host
// (docs/design/planned/alps2-node-visibility.md §2.2).
func hostFacts(r nodestatus.Reader) []nodestatus.Fact {
	return []nodestatus.Fact{
		r.File(nodestatus.FileSpec{ID: nodestatus.IDTemplate, Path: nodeunit.TemplatePath, Want: []byte(nodeunit.Template),
			Published: func(sha string) string {
				if nodeunit.IsPublishedTemplate(sha) {
					return "yes"
				}
				return ""
			},
			Check: "systemctl cat " + nodeunit.TemplateName}),
		r.File(nodestatus.FileSpec{ID: nodestatus.IDPolkit, Path: nodeinstall.PolkitRulePath, Want: []byte(nodeinstall.PolkitRule),
			Check: "cat " + nodeinstall.PolkitRulePath}),
		r.Agents(),
		r.Socket(nodestatus.IDNodeSock, nodeevidence.NodeSocketPath),
	}
}

// nodeStatusOptions are the status command's flags.
type nodeStatusOptions struct {
	device, stateDir, platformURL, ekType string
	offline, asJSON                       bool // asJSON has no flag yet; --json joins with its own surface regeneration
}

// statusFacts is every fact status reads: the TPM ones, each of which is
// unknown on its own when its read fails, then the platform's answer about
// the registration (asked with the node key, unless ask is nil), then the
// host files and socket.
func statusFacts(r nodestatus.Reader, device, stateDir string, open func(string) (nodestatus.TPM, func(), error), ask func(nodestatus.TPM) func(*nodeenroll.State, nodestatus.Fact) nodestatus.Fact) []nodestatus.Fact {
	tpm, closeTPM, err := open(device)
	if err == nil {
		defer closeTPM()
	}
	var asker func(*nodeenroll.State, nodestatus.Fact) nodestatus.Fact
	if ask != nil {
		asker = ask(tpm)
	}
	facts := append(nodestatus.TPMFactsAsking(device, tpm, err, stateDir, asker), nodestatus.PrincipalFact(stateDir, time.Now()))
	return append(facts, hostFacts(r)...)
}

// platformAsker asks the platform with the node key the TPM holds; a nil
// TPM (one that could not be opened) asks nothing.
func platformAsker(ctx context.Context, o nodeStatusOptions) func(nodestatus.TPM) func(*nodeenroll.State, nodestatus.Fact) nodestatus.Fact {
	return func(tpm nodestatus.TPM) func(*nodeenroll.State, nodestatus.Fact) nodestatus.Fact {
		a := nodestatus.PlatformAsk{PlatformURL: o.platformURL, Offline: o.offline, Read: nodestatus.NewSelfRead(o.platformURL)}
		if tpm != nil {
			a.TPM = tpm
		}
		return func(st *nodeenroll.State, key nodestatus.Fact) nodestatus.Fact {
			return nodestatus.PlatformFact(ctx, a, st, key)
		}
	}
}

func openDeviceTPM(device string) (nodestatus.TPM, func(), error) {
	return openDeviceTPMWith("")(device)
}

// openDeviceTPMWith opens the device for status with --ek-type ekType.
func openDeviceTPMWith(ekType string) func(string) (nodestatus.TPM, func(), error) {
	return func(device string) (nodestatus.TPM, func(), error) {
		t, err := nodetpm.OpenDevice(device)
		if err != nil {
			return nil, nil, err
		}
		return nodestatus.DeviceTPM{T: t, EKType: ekType}, func() { _ = t.Close() }, nil
	}
}

// awsCompare is printed after a readable EK: the approver's independent
// source for the fingerprint on AWS NitroTPM, for an EK type EC2 reports.
const awsCompare = `
compare the EK from a machine with IAM access to this instance:
  aws ec2 get-instance-tpm-ek-pub --instance-id <instance-id> --key-type %s --key-format der \
    --query KeyValue --output text | base64 -d | sha256sum
`

// awsKeyType is EC2's GetInstanceTpmEkPub --key-type for an EK type, "" for
// one EC2 does not report (P-256). A fact without a type is a node from
// before the type was recorded: rsa-2048.
var awsKeyType = map[string]string{"": "rsa-2048", nodeevidence.EKKeyRSA2048: "rsa-2048", nodeevidence.EKKeyECCNistP384: "ecc-sec-p384"}

// pageCompare is printed after a readable EK off EC2, where no outside
// source reports the EK: the approver compares it with the approval page.
const pageCompare = `
compare this EK with the one the approval page shows before you approve it
`

// onEC2 reports whether DMI names the host an EC2 instance. Only then does
// the AWS command name an instance that exists. An unreadable vendor is not
// EC2: the AWS line is a hint, and a wrong hint sends the approver to a
// command that cannot answer.
func onEC2(root string) bool {
	b, err := os.ReadFile(filepath.Join(root, "sys/class/dmi/id/sys_vendor")) // #nosec G304 -- fixed path under the caller's root
	return err == nil && strings.TrimSuffix(string(b), "\n") == "Amazon EC2"
}

func writeNodeStatus(w io.Writer, facts []nodestatus.Fact, asJSON, ec2 bool) error {
	now, uid := time.Now(), os.Getuid()
	if asJSON {
		return nodestatus.WriteJSON(w, facts, now, uid)
	}
	if err := nodestatus.WriteHuman(w, facts, now, uid); err != nil {
		return err
	}
	for _, f := range facts {
		if f.ID == nodestatus.IDEK && f.State == nodestatus.StateRead {
			compare := pageCompare
			if kt := awsKeyType[factItem(f, nodestatus.KeyEKType)]; ec2 && kt != "" {
				compare = fmt.Sprintf(awsCompare, kt)
			}
			_, err := fmt.Fprint(w, compare)
			return err
		}
	}
	return nil
}

func runNodeStatus(ctx context.Context, w io.Writer, o nodeStatusOptions) error {
	facts := statusFacts(nodestatus.Reader{Root: "/"}, o.device, o.stateDir, openDeviceTPMWith(o.ekType), platformAsker(ctx, o))
	return writeNodeStatus(w, facts, o.asJSON, onEC2("/"))
}

// factItem is f's evidence item key, "" when it has none.
func factItem(f nodestatus.Fact, key string) string {
	for _, it := range f.Evidence {
		if it.Key == key {
			return it.Value
		}
	}
	return ""
}
