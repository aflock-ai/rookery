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

package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/catalog"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// The ALPS 2 run-side client (docs/design/planned/alps2-node-signer.md,
// S5b). Inside a launched unit the shim sets CILOCK_NODE_SIGN_SOCKET; with
// the experimental node gate on, `cilock run` and `cilock attest` hand the
// collection statement to the node over that socket instead of signing it
// here. The node signs as the agent principal, timestamps and uploads; this
// side writes the envelope it returns to CILOCK_COLLECTION_DIR.

const (
	experimentalNodeEnv = "CILOCK_EXPERIMENTAL_NODE"
	collectionDirEnv    = "CILOCK_COLLECTION_DIR" // nodeshim.CollectionDirEnv; nodeshim is linux-only
	launchIDEnv         = "CILOCK_LAUNCH_ID"      // nodeshim.LaunchIDEnv
	// nodeInfoLineCap bounds the sign.info answer: a handful of short members.
	nodeInfoLineCap = 16 << 10
	// nodeSignTimeout covers the node's quota wait (two minutes) plus a
	// Fulcio leaf, a timestamp and an upload.
	nodeSignTimeout = 5 * time.Minute
)

var lowerHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// nodeSigner is one launch's sign socket, as sign.info described it.
type nodeSigner struct {
	socket        string
	collectionDir string
	info          nodeevidence.SignInfo
	dial          func(socket string) (net.Conn, error)
}

// openNodeSigner returns nil when CILOCK_NODE_SIGN_SOCKET is unset, so a run
// outside a launch is untouched. Set, it refuses with the gate off, refuses
// every flag that names another signer, timestamp authority, store or
// exported envelope, and asks sign.info before anything runs. The returned
// signer routes the run offline: the node, not this process, reaches the
// platform.
func openNodeSigner(cmd *cobra.Command, o *options.RunOptions) (*nodeSigner, error) {
	socket, set := os.LookupEnv(nodeevidence.SignerSocketEnv)
	if !set {
		return nil, nil
	}
	if os.Getenv(experimentalNodeEnv) != "1" {
		return nil, nodeRefusal(nodeevidence.RefuseSignerDisabled)
	}
	if err := refuseStaleSessionKeyFile(); err != nil {
		return nil, err
	}
	if err := refuseNodeIncompatibleFlags(cmd.Flags()); err != nil {
		return nil, err
	}
	dir := os.Getenv(collectionDirEnv)
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("%s is set but %s is not an absolute directory; run inside a launch", nodeevidence.SignerSocketEnv, collectionDirEnv)
	}
	// The launch this process belongs to comes from the shim, never from the
	// socket: an absent one is refused, not read as "whatever the socket serves".
	launchID := os.Getenv(launchIDEnv)
	if launchID == "" {
		return nil, fmt.Errorf("%s is set but %s is empty; run inside a launch", nodeevidence.SignerSocketEnv, launchIDEnv)
	}
	ns := &nodeSigner{socket: socket, collectionDir: dir, dial: dialNodeSocket}
	if err := ns.loadInfo(launchID); err != nil {
		return nil, err
	}
	o.Offline = true
	if limit := int64(ns.info.MaxStatementBytes); o.MaxAttestationBytes <= 0 || int64(o.MaxAttestationBytes) > limit {
		o.MaxAttestationBytes = options.ByteSize(limit)
	}
	return ns, nil
}

// refuseNodeIncompatibleFlags refuses a flag the operator set that would sign,
// timestamp, store or export anywhere but through the node.
func refuseNodeIncompatibleFlags(flags *pflag.FlagSet) error {
	var refused []string
	flags.Visit(func(f *pflag.Flag) {
		n := f.Name
		switch {
		case strings.HasPrefix(n, "signer-"), strings.Contains(n, "archivist"),
			n == "countersign", n == "timestamp-servers", n == "upload-inventories",
			n == "material-manifest", n == "outfile", strings.HasPrefix(n, "platform-"),
			strings.HasSuffix(n, "-export") && f.Value.String() == "true":
			refused = append(refused, "--"+n)
		}
	})
	if len(refused) == 0 {
		return nil
	}
	slices.Sort(refused)
	return fmt.Errorf("refusing %s: inside a launch the node signs, timestamps and stores the collection, and it is written to %s",
		strings.Join(refused, ", "), collectionDirEnv)
}

func dialNodeSocket(socket string) (net.Conn, error) {
	return net.DialTimeout("unix", socket, 10*time.Second)
}

// nodeRefusal renders a catalogued node-signer code as the error to return.
func nodeRefusal(code string) error {
	msg, err := catalog.Render(code, nil)
	if err != nil {
		return err
	}
	return errors.New(msg)
}

// refusalDetailNode is the detail key that carries the node's own message.
const refusalDetailNode = "node"

// nodeAnswerRefusal renders a refusal the node answered. Its message goes in
// detail.node, so the cilockd-refusal: line stays one JSON object a parser
// reads. A wait the node named (retry_after_seconds, on node-signer-throttled)
// becomes the line's retry_after in place of the catalog's own wait; a wait on
// a code that takes none renders the code as catalogued, without it.
func nodeAnswerRefusal(r *nodeevidence.Refusal) error {
	var detail map[string]string
	if r.Message != "" {
		detail = map[string]string{refusalDetailNode: r.Message}
	}
	msg, err := catalog.RenderRetryAfter(r.Code, detail, time.Duration(r.RetryAfterSeconds)*time.Second)
	if err != nil {
		msg, err = catalog.Render(r.Code, detail)
	}
	if err != nil {
		return err
	}
	return errors.New(msg)
}

// roundTrip sends one request line and decodes one answer line of at most
// maxLine bytes. An unreachable socket is node-signer-unreachable.
func (ns *nodeSigner) roundTrip(req nodeevidence.SignRequest, maxLine int, answer any) error {
	conn, err := ns.dial(ns.socket)
	if err != nil {
		return fmt.Errorf("%w (%v)", nodeRefusal(nodeevidence.RefuseSignerUnreachable), err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(nodeSignTimeout))
	line, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if _, werr := conn.Write(append(line, '\n')); werr != nil {
		// A node that refused the request may have answered before it stopped
		// reading, and a broken write then hides a named refusal behind what
		// looks like an unreachable signer. Read what it said first.
		if err := nodeevidence.ReadSignLine(conn, maxLine, answer); err == nil {
			return nil
		}
		return fmt.Errorf("%w (%v)", nodeRefusal(nodeevidence.RefuseSignerUnreachable), werr)
	}
	return nodeevidence.ReadSignLine(conn, maxLine, answer)
}

// loadInfo asks sign.info and refuses an answer this run cannot sign
// through: another launch, a receipt that is not a gitoid, or a signer that
// does not sign in-toto collections.
func (ns *nodeSigner) loadInfo(launchID string) error {
	var info nodeevidence.SignInfo
	if err := ns.roundTrip(nodeevidence.SignRequest{Type: nodeevidence.MsgSignInfo}, nodeInfoLineCap, &info); err != nil {
		return fmt.Errorf("node sign.info: %w", err)
	}
	switch {
	case info.Type != nodeevidence.MsgSignInfoResult:
		return fmt.Errorf("node sign.info: answer type %q", info.Type)
	case info.LaunchID != launchID:
		return fmt.Errorf("node sign.info: the signer serves launch %q, not %s=%q", info.LaunchID, launchIDEnv, launchID)
	case !lowerHex64.MatchString(info.ReceiptGitoid):
		return errors.New("node sign.info: receipt_gitoid is not 64 lowercase hex digits")
	case info.PayloadType != intoto.PayloadType:
		return fmt.Errorf("node sign.info: the signer signs %q, not %q", info.PayloadType, intoto.PayloadType)
	case !slices.Contains(info.PredicateTypes, attestation.CollectionType) || !slices.Contains(info.PredicateTypes, attestation.CollectionTypeV02):
		return errors.New("node sign.info: the signer does not sign attestation collections v0.1 and v0.2")
	case info.MaxStatementBytes <= 0:
		return errors.New("node sign.info: max_statement_bytes is not positive")
	}
	ns.info = info
	return nil
}

// receiptSubject is the one launch-receipt subject the node requires.
func (ns *nodeSigner) receiptSubject() (cryptoutil.DigestSet, error) {
	return cryptoutil.NewDigestSet(map[string]string{nodeevidence.LaunchReceiptDigest: ns.info.ReceiptGitoid})
}

// sign is the run's workflow.EnvelopeSigner. It sends the statement, checks
// the envelope covers exactly those bytes, and writes the bytes the node
// returned, unchanged, to the collection directory under their gitoid. A
// refusal or a dead socket returns an error and writes nothing.
func (ns *nodeSigner) sign(payloadType string, statement []byte) (dsse.Envelope, error) {
	req := nodeevidence.SignRequest{
		Type: nodeevidence.MsgSignRequest, LaunchID: ns.info.LaunchID, ReceiptGitoid: ns.info.ReceiptGitoid,
		PayloadType: payloadType, PayloadB64: base64.StdEncoding.EncodeToString(statement),
	}
	// sign.info's max_statement_bytes is the collection cap; a companion is
	// held to its own kind's ceiling, so the answer is bounded by what was sent.
	var res nodeevidence.SignResult
	if err := ns.roundTrip(req, nodeevidence.SignResultLineCap(max(len(statement), ns.info.MaxStatementBytes)), &res); err != nil {
		return dsse.Envelope{}, fmt.Errorf("node sign: %w", err)
	}
	if err := res.Check(); err != nil {
		return dsse.Envelope{}, fmt.Errorf("node sign: %w", err)
	}
	if res.Refusal != nil {
		// The node's message is constant text and values it measured (the
		// size and the limit of an oversize statement), never agent bytes.
		return dsse.Envelope{}, nodeAnswerRefusal(res.Refusal)
	}
	if !lowerHex64.MatchString(res.Gitoid) {
		return dsse.Envelope{}, errors.New("node sign: gitoid is not 64 lowercase hex digits")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(res.EnvelopeB64)
	if err != nil {
		return dsse.Envelope{}, fmt.Errorf("node sign: envelope_b64: %w", err)
	}
	var env dsse.Envelope
	if err = json.Unmarshal(raw, &env); err != nil {
		return dsse.Envelope{}, fmt.Errorf("node sign: envelope: %w", err)
	}
	if env.PayloadType != payloadType || !bytes.Equal(env.Payload, statement) || len(env.Signatures) == 0 {
		return dsse.Envelope{}, errors.New("node sign: the envelope does not sign the statement sent")
	}
	path := filepath.Join(ns.collectionDir, res.Gitoid+".json")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- the shim's directory and a hex name
	if err != nil {
		return dsse.Envelope{}, fmt.Errorf("write the collection: %w", err)
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return dsse.Envelope{}, fmt.Errorf("write the collection: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return dsse.Envelope{}, fmt.Errorf("write the collection: %w", err)
	}
	fmt.Fprintf(os.Stderr, "node-signed collection %s written to %s\n", res.Gitoid, path)
	return env, nil
}
