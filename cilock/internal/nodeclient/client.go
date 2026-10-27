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

// Package nodeclient is `cilock launch --profile systemd`: it asks the ALPS 2
// node to start an agent in its sandbox unit and hands the caller the signed
// launch-boundary receipt (plan docs/design/planned/alps2-linux-v5.md, section
// 7.2 rows C6 and C6b). The caller's own process writes --outfile; the node
// never opens a path the caller names.
package nodeclient

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// ProfileSystemd is the one launch profile v5.0 ships (plan section 5).
const ProfileSystemd = "systemd"

const maxLineBytes = 1 << 20

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Options is one launch.
type Options struct {
	SocketPath    string
	NodeUID       int // the socket peer must run as this uid (SO_PEERCRED)
	Profile       string
	User          string
	Workspace     string // empty: the node uses the agent's drop-in
	Outfile       string // empty: the receipt is not written
	Wait          bool   // print launch.ended and exit with the agent's status
	Argv          []string
	ResultTimeout time.Duration
}

// Started is the launch line printed on stdout, the frozen shape other lanes
// parse: member names and order are the contract.
type Started struct {
	LaunchID      string `json:"launch_id"`
	ReceiptSHA256 string `json:"receipt_sha256"`
	ReceiptGitoid string `json:"receipt_gitoid"`
}

// Launch asks the node for a launch, validates the receipt against the
// request, writes it, and prints the launch line. With an outfile, the file is
// claimed (O_CREAT|O_EXCL|O_NOFOLLOW, 0600) before the node is contacted and
// removed on any refusal.
func Launch(ctx context.Context, o Options, stdout io.Writer) (Started, error) {
	if o.Profile != ProfileSystemd {
		return Started{}, fmt.Errorf("profile %q: only %q is supported", o.Profile, ProfileSystemd)
	}
	if o.User == "" || len(o.Argv) == 0 {
		return Started{}, errors.New("want --user and an agent command after --")
	}
	var out *outfile
	if o.Outfile != "" {
		var err error
		if out, err = claimOutfile(o.Outfile); err != nil {
			return Started{}, err
		}
	}
	nc, err := dialNode(ctx, o)
	if err != nil {
		if out != nil {
			out.discard()
		}
		return Started{}, err
	}
	defer func() { _ = nc.Close() }()
	defer context.AfterFunc(ctx, func() { _ = nc.Close() })()
	r := bufio.NewReaderSize(nc, maxLineBytes+1)
	started, err := launch(nc, r, o, out)
	if err != nil {
		if out != nil {
			out.discard()
		}
		return Started{}, err
	}
	line, _ := json.Marshal(started)
	if _, err := fmt.Fprintf(stdout, "%s\n", line); err != nil || !o.Wait {
		return started, err
	}
	return started, waitEnded(nc, r, started.LaunchID, stdout)
}

// dialNode connects to the node socket and refuses a peer whose kernel
// credentials are not the node account's: anyone who could bind the path
// could otherwise answer with a receipt of their own.
func dialNode(ctx context.Context, o Options) (net.Conn, error) {
	var d net.Dialer
	nc, err := d.DialContext(ctx, "unix", o.SocketPath)
	if err != nil {
		return nil, fmt.Errorf("node socket: %w", err)
	}
	if uid, err := peerUID(nc); err != nil || uid != o.NodeUID {
		_ = nc.Close()
		return nil, fmt.Errorf("node socket peer is uid %d (%v), not the node's %d", uid, err, o.NodeUID)
	}
	return nc, nil
}

// Ended is the second line --wait prints, a frozen shape like Started.
type Ended struct {
	LaunchID   string `json:"launch_id"`
	EndedAt    string `json:"ended_at"`
	ExitStatus int    `json:"exit_status"`
}

// ExitError carries the agent's non-zero exit status to the process exit.
type ExitError struct{ Code int }

func (e *ExitError) Error() string { return fmt.Sprintf("agent exited with status %d", e.Code) }

// ExitCode is read by cilock's Execute.
func (e *ExitError) ExitCode() int { return e.Code }

// RefusalError is the node's refusal of a launch. Retryable is true only for
// node-busy: the node judged nothing, so the same request can succeed later.
// Every other code is a judged answer an unchanged retry repeats.
type RefusalError struct {
	LaunchID string
	Code     string
	Message  string
}

func (e *RefusalError) Error() string {
	if e.Retryable() {
		return fmt.Sprintf("node refused launch %s: %s (retryable): %s", e.LaunchID, e.Code, e.Message)
	}
	return fmt.Sprintf("node refused launch %s: %s: %s", e.LaunchID, e.Code, e.Message)
}

// Retryable reports whether the same request may be sent again unchanged.
func (e *RefusalError) Retryable() bool { return e.Code == nodeevidence.RefuseNodeBusy }

// waitEnded reads the node's launch.ended for this launch, prints it, and
// returns the agent's status as an ExitError when it is not zero. A closed
// connection or any other message is an error: the agent's end is unknown.
func waitEnded(nc net.Conn, r *bufio.Reader, launchID string, stdout io.Writer) error {
	_ = nc.SetDeadline(time.Time{})
	// Pointers, not nodeevidence.LaunchEnded: an absent or null exit_status
	// would otherwise decode as 0 and report success for an end nobody saw.
	// collections must be present ([] when the node signed none): an absent
	// list is a node that does not report them, not one that signed nothing.
	var e struct {
		Type        string     `json:"type"`
		LaunchID    string     `json:"launch_id"`
		EndedAt     *time.Time `json:"ended_at"`
		ExitStatus  *int       `json:"exit_status"`
		Collections *[]string  `json:"collections"`
	}
	if err := readLine(r, &e); err != nil {
		return fmt.Errorf("waiting for launch %s to end: %w", launchID, err)
	}
	if e.Type != nodeevidence.MsgLaunchEnded || e.LaunchID != launchID || e.EndedAt == nil || e.EndedAt.IsZero() ||
		e.ExitStatus == nil || *e.ExitStatus < 0 || *e.ExitStatus > 255 || e.Collections == nil {
		return fmt.Errorf("node's end of launch %s is malformed or for another launch", launchID)
	}
	status := *e.ExitStatus
	line, _ := json.Marshal(Ended{LaunchID: launchID, EndedAt: e.EndedAt.UTC().Format(time.RFC3339Nano), ExitStatus: status})
	if _, err := fmt.Fprintf(stdout, "%s\n", line); err != nil {
		return err
	}
	if status != 0 {
		return &ExitError{Code: status}
	}
	return nil
}

func launch(nc net.Conn, r *bufio.Reader, o Options, out *outfile) (Started, error) {
	timeout := o.ResultTimeout
	if timeout <= 0 {
		timeout = 3 * time.Minute
	}
	_ = nc.SetDeadline(time.Now().Add(timeout))
	req := nodeevidence.LaunchRequest{Type: nodeevidence.MsgLaunchRequest, User: o.User, Argv: o.Argv, Workspace: o.Workspace, Wait: o.Wait}
	// A node over its cap answers node-busy and may close before the request
	// is written, so a failed write is reported only when no answer follows:
	// the refusal it already sent is still in the socket to read.
	werr := json.NewEncoder(nc).Encode(req)
	var res nodeevidence.LaunchResult
	if err := readLine(r, &res); err != nil {
		if werr != nil {
			return Started{}, fmt.Errorf("node socket: %w", werr)
		}
		return Started{}, err
	}
	env, err := checkResult(res, o)
	if err != nil {
		return Started{}, err
	}
	if out != nil {
		if err := out.commit(env); err != nil {
			return Started{}, fmt.Errorf("outfile: %w", err)
		}
	}
	sum := sha256.Sum256(env)
	return Started{LaunchID: res.LaunchID, ReceiptSHA256: hex.EncodeToString(sum[:]), ReceiptGitoid: gitoid(env)}, nil
}

// checkResult returns the receipt bytes if res is a receipt for this request:
// the node's gitoid names these bytes, the signature carries a timestamp, and
// the statement is a launch-boundary for this launch id, this user's unit and
// this argv, still running, whose session-key subject is the session it
// records. Anything else is a refusal.
func checkResult(res nodeevidence.LaunchResult, o Options) ([]byte, error) {
	if res.Type != nodeevidence.MsgLaunchResult {
		return nil, fmt.Errorf("node answered %q, want %s", res.Type, nodeevidence.MsgLaunchResult)
	}
	if res.Refusal != nil {
		if res.ReceiptGitoid != "" || res.ReceiptDSSEB64 != "" {
			return nil, errors.New("node answered both a receipt and a refusal")
		}
		return nil, &RefusalError{LaunchID: res.LaunchID, Code: res.Refusal.Code, Message: res.Refusal.Message}
	}
	if !uuidRE.MatchString(res.LaunchID) {
		return nil, fmt.Errorf("node answered launch id %q, want a lowercase UUID", res.LaunchID)
	}
	env, err := base64.StdEncoding.Strict().DecodeString(res.ReceiptDSSEB64)
	if err != nil || len(env) == 0 {
		return nil, errors.New("node answered no receipt bytes")
	}
	if g := gitoid(env); res.ReceiptGitoid != g && "gitoid:blob:sha256:"+res.ReceiptGitoid != g {
		return nil, fmt.Errorf("node's receipt gitoid %q does not name the receipt bytes (%s)", res.ReceiptGitoid, g)
	}
	return env, checkReceipt(env, res.NodeKeySPKIDERB64, res.LaunchID, o)
}

// checkReceipt checks the envelope is one timestamped signature over a
// launch-boundary statement for this launch, user and argv.
func checkReceipt(env []byte, nodeKeyB64, launchID string, o Options) error {
	st, p, err := decodeReceipt(env)
	if err != nil {
		return err
	}
	if err := checkSignature(env, nodeKeyB64, st); err != nil {
		return err
	}
	argv, err := nodeevidence.ArgvDigest(o.Argv)
	if err != nil {
		return err
	}
	switch {
	case p.Launch.ID != launchID:
		return fmt.Errorf("receipt is for launch %q, the node answered %q", p.Launch.ID, launchID)
	case p.Launch.EndedAt != nil:
		return errors.New("receipt says the launch already ended")
	case p.Profile.Unit != "cilock-agent@"+o.User+".service":
		return fmt.Errorf("receipt is for unit %q, not %s's", p.Profile.Unit, o.User)
	case p.Agent.ArgvSHA256 != argv:
		return errors.New("receipt is for another command line")
	case !hasSubject(st, nodeevidence.SubjectSessionKey, p.Session.KeySHA256) || len(st.Subject) != 2:
		return errors.New("receipt's session-key subject is not the session it records")
	}
	return nil
}

func decodeReceipt(env []byte) (intoto.Statement, nodeevidence.LaunchBoundary, error) {
	var st intoto.Statement
	var p nodeevidence.LaunchBoundary
	var e dsse.Envelope
	if err := json.Unmarshal(env, &e); err != nil || e.PayloadType != intoto.PayloadType || len(e.Signatures) != 1 || len(e.Signatures[0].Timestamps) == 0 {
		return st, p, errors.New("receipt is not one timestamped DSSE signature over an in-toto statement")
	}
	// v6 is v4 plus the F1d mount members; the checks here read only the
	// members the two share, so both decode into the v4 view.
	if err := json.Unmarshal(e.Payload, &st); err != nil ||
		(st.PredicateType != nodeevidence.BoundaryPredicateType && st.PredicateType != nodeevidence.BoundaryV6PredicateType) {
		return st, p, fmt.Errorf("receipt is not a %s or %s statement", nodeevidence.BoundaryPredicateType, nodeevidence.BoundaryV6PredicateType)
	}
	if err := json.Unmarshal(st.Predicate, &p); err != nil {
		return st, p, fmt.Errorf("receipt predicate: %w", err)
	}
	return st, p, nil
}

// checkSignature verifies the one signature under the key the node sent, and
// requires that key to be the one the node-key subject names. It is what the
// caller can check: it binds the bytes to the key the receipt names, so a
// payload edited in transit, or signed by any other key, is refused. Who may
// answer on the socket is the node account (dialNode checks SO_PEERCRED);
// whether the key is registered and its TSA time trusted (B2, B8) is
// `cilock verify`'s, not the launcher's.
func checkSignature(env []byte, nodeKeyB64 string, st intoto.Statement) error {
	der, err := base64.StdEncoding.Strict().DecodeString(nodeKeyB64)
	if err != nil {
		return errors.New("node sent no node key")
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	k, ok := pub.(*ecdsa.PublicKey)
	if err != nil || !ok || k.Curve != elliptic.P256() {
		return errors.New("node key is not an ECDSA P-256 SubjectPublicKeyInfo")
	}
	sum := sha256.Sum256(der)
	if !hasSubject(st, nodeevidence.SubjectNodeKey, hex.EncodeToString(sum[:])) {
		return errors.New("receipt's node-key subject is not the key the node sent")
	}
	var e dsse.Envelope
	if err := json.Unmarshal(env, &e); err != nil {
		return err
	}
	if _, err := e.Verify(dsse.VerifyWithVerifiers(cryptoutil.NewECDSAVerifier(k, crypto.SHA256))); err != nil {
		return fmt.Errorf("receipt signature does not verify under the node key: %w", err)
	}
	return nil
}

func hasSubject(st intoto.Statement, name, sha string) bool {
	for _, s := range st.Subject {
		if s.Name == name && len(s.Digest) == 1 && s.Digest["sha256"] == sha && sha != "" {
			return true
		}
	}
	return false
}

func gitoid(b []byte) string {
	h := sha256.New()
	h.Write(fmt.Appendf(nil, "blob %d\x00", len(b)))
	h.Write(b)
	return "gitoid:blob:sha256:" + hex.EncodeToString(h.Sum(nil))
}

// readLine decodes exactly one JSON line, refusing unknown fields, trailing
// data and lines over maxLineBytes.
func readLine(r *bufio.Reader, v any) error {
	line, err := r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return fmt.Errorf("node message exceeds %d bytes", maxLineBytes)
	}
	if err != nil {
		return fmt.Errorf("node socket: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil || dec.Decode(new(json.RawMessage)) != io.EOF {
		return fmt.Errorf("node message is not one %T", v)
	}
	return nil
}
