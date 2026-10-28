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

package nodeevidence

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
)

// The node signer (docs/design/planned/alps2-node-signer.md). One listener
// per launch at SignerSocketPathFormat, beside ctl.sock in the directory the
// unit already bind-mounts. One request per connection, one JSON line each
// way. The kernel names the caller (SO_PEERCRED, cgroup, invocation); no
// member of a request carries authority.
const (
	SignerSocketPathFormat = "/run/cilock-launch/%s/sign.sock"
	// SignerSocketEnv is set by the shim for the agent. `cilock run` honours
	// it only with CILOCK_EXPERIMENTAL_NODE on, and refuses rather than
	// ignores it otherwise.
	SignerSocketEnv = "CILOCK_NODE_SIGN_SOCKET"

	MsgSignInfo       = "sign.info"
	MsgSignInfoResult = "sign.info.result"
	MsgSignRequest    = "sign.request"
	MsgSignResult     = "sign.result"
)

// SubjectLaunchReceipt is the one subject a node-signed collection must
// carry, its digest exactly {LaunchReceiptDigest: <receipt gitoid hex>}.
const (
	SubjectLaunchReceipt = "launch-receipt"
	LaunchReceiptDigest  = "gitoid:sha256"
)

// Refusal codes a node signer answers with, catalogued in cilock's
// internal/cilockd/catalog (alps2-node-signer.md section 8).
const (
	RefuseSignerUnreachable     = "node-signer-unreachable"
	RefuseSignerPeer            = "node-signer-peer"
	RefuseSignerOversize        = "node-signer-oversize"
	RefuseSignerRequest         = "node-signer-request"
	RefuseSignerType            = "node-signer-type"
	RefuseSignerBinding         = "node-signer-binding"
	RefuseSignerLaunchEnded     = "node-signer-launch-ended"
	RefuseSignerQuota           = "node-signer-quota"
	RefuseSignerBusy            = "node-signer-busy"
	RefuseSignerIdentity        = "node-signer-identity"
	RefuseSignerTimestamp       = "node-signer-timestamp"
	RefuseSignerUpload          = "node-signer-upload"
	RefuseSignerDisabled        = "node-signer-disabled"
	RefuseSignerStaleSessionKey = "node-signer-stale-session-key"
	// RefuseSignerThrottled is the platform rate-limiting the node's
	// credential exchanges; Refusal.RetryAfterSeconds says when to ask again.
	RefuseSignerThrottled = "node-signer-throttled"
)

// SignerRefusalCodes is every Refuse* code, the list the catalogue joins.
var SignerRefusalCodes = []string{
	RefuseSignerUnreachable, RefuseSignerPeer, RefuseSignerOversize, RefuseSignerRequest, RefuseSignerType,
	RefuseSignerBinding, RefuseSignerLaunchEnded, RefuseSignerQuota, RefuseSignerBusy, RefuseSignerIdentity,
	RefuseSignerTimestamp, RefuseSignerUpload, RefuseSignerDisabled, RefuseSignerStaleSessionKey,
	RefuseSignerThrottled,
}

// SignRequest is the one request on a connection: MsgSignInfo with no other
// member, or MsgSignRequest with all of them. LaunchID and ReceiptGitoid
// must equal the listener's own launch; a mismatch is a stale or misrouted
// client, refused as node-signer-binding.
type SignRequest struct {
	Type          string `json:"type"`
	LaunchID      string `json:"launch_id,omitempty"`
	ReceiptGitoid string `json:"receipt_gitoid,omitempty"`
	PayloadType   string `json:"payload_type,omitempty"`
	PayloadB64    string `json:"payload_b64,omitempty"`
}

// Check refuses a request whose members do not fit its type.
func (r SignRequest) Check() error {
	switch r.Type {
	case MsgSignInfo:
		if r != (SignRequest{Type: MsgSignInfo}) {
			return errors.New("sign.info carries no member but type")
		}
	case MsgSignRequest:
		if r.LaunchID == "" || r.ReceiptGitoid == "" || r.PayloadType == "" || r.PayloadB64 == "" {
			return errors.New("sign.request needs launch_id, receipt_gitoid, payload_type and payload_b64")
		}
	default:
		return fmt.Errorf("request type %q", r.Type)
	}
	return nil
}

// SignInfo answers MsgSignInfo: what this listener signs, so `cilock run`
// can refuse before its wrapped command runs rather than after.
type SignInfo struct {
	Type              string   `json:"type"`
	LaunchID          string   `json:"launch_id"`
	ReceiptGitoid     string   `json:"receipt_gitoid"`
	Principal         string   `json:"principal"`
	MaxStatementBytes int      `json:"max_statement_bytes"`
	PayloadType       string   `json:"payload_type"`
	PredicateTypes    []string `json:"predicate_types"`
}

// SignResult answers MsgSignRequest with the uploaded envelope's exact bytes
// and gitoid, or a Refusal. Never both, never neither.
type SignResult struct {
	Type        string   `json:"type"`
	EnvelopeB64 string   `json:"envelope_b64,omitempty"`
	Gitoid      string   `json:"gitoid,omitempty"`
	Refusal     *Refusal `json:"refusal,omitempty"`
}

// Check refuses a result that is not exactly one of an envelope with its
// gitoid and a refusal with a node-signer code.
func (r SignResult) Check() error {
	if r.Type != MsgSignResult {
		return fmt.Errorf("result type %q", r.Type)
	}
	signed := r.EnvelopeB64 != "" || r.Gitoid != ""
	switch {
	case signed && r.Refusal != nil:
		return errors.New("sign.result carries both an envelope and a refusal")
	case r.Refusal != nil:
		if !slices.Contains(SignerRefusalCodes, r.Refusal.Code) {
			return fmt.Errorf("refusal code %q is not a node-signer code", r.Refusal.Code)
		}
		if (r.Refusal.Code == RefuseSignerThrottled) != (r.Refusal.RetryAfterSeconds > 0) {
			return errors.New("retry_after_seconds is a positive count on node-signer-throttled and absent on every other refusal")
		}
	case r.EnvelopeB64 == "" || r.Gitoid == "":
		return errors.New("sign.result needs envelope_b64 and gitoid, or a refusal")
	}
	return nil
}

// MaxEnvelopeOverheadBytes is the budget, in raw bytes, for everything a
// signed envelope carries besides its payload: the signature, the Fulcio
// leaf and intermediates, and the RFC 3161 token. A Fulcio chain and a TSA
// token together run well under 16 KiB; the budget is four times that.
const MaxEnvelopeOverheadBytes = 64 << 10

// signLineSlack covers a line's other members and JSON punctuation.
const signLineSlack = 4096

func b64Len(n int) int { return (n + 2) / 3 * 4 }

// SignRequestLineCap is the longest request line: a payload of
// maxStatementBytes, base64-encoded once, plus the other members.
func SignRequestLineCap(maxStatementBytes int) int {
	return b64Len(maxStatementBytes) + signLineSlack
}

// SignResultLineCap is the longest result line. The envelope holds the
// payload base64-encoded, and the envelope travels base64-encoded again, so
// the statement grows twice; the signature, chain and timestamp are byte
// fields inside the envelope and grow twice too. The statement cap is node
// configuration (sign.info reports it); the agent cannot raise it.
func SignResultLineCap(maxStatementBytes int) int {
	envelope := b64Len(maxStatementBytes) + b64Len(MaxEnvelopeOverheadBytes) + signLineSlack
	return b64Len(envelope) + signLineSlack
}

// ErrSignLineTooLong is ReadSignLine refusing a line over its cap, the one
// failure a signer answers as oversize rather than malformed.
var ErrSignLineTooLong = errors.New("sign message is too long")

// ReadSignLine decodes exactly one line of at most maxLine bytes into msg.
// A longer line is refused before any byte of it is decoded; a key named
// twice in one object, unknown members and trailing data are refused after.
func ReadSignLine(r io.Reader, maxLine int, msg any) error {
	raw, err := bufio.NewReader(io.LimitReader(r, int64(maxLine)+1)).ReadBytes('\n')
	if len(raw) > maxLine {
		return fmt.Errorf("%w: over %d bytes", ErrSignLineTooLong, maxLine)
	}
	if err != nil {
		return fmt.Errorf("sign message: want one line: %w", err)
	}
	return DecodeSignLine(raw, msg)
}

// DecodeSignLine decodes one line ReadSignLine (or a reader holding its own
// cap) has already read: a key named twice in one object, unknown members and
// trailing data are refused.
func DecodeSignLine(raw []byte, msg any) error {
	if err := rejectDuplicateKeys(raw); err != nil {
		return fmt.Errorf("sign message: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(msg); err != nil {
		return fmt.Errorf("sign message: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) { // More() is false before a stray } or ]
		return errors.New("sign message: trailing data")
	}
	return nil
}

// maxSignJSONDepth bounds how deeply a sign line may nest. The node's
// messages are two levels deep; the bound keeps an agent-written line of
// nested brackets from exhausting the node's stack.
const maxSignJSONDepth = 32

// rejectDuplicateKeys refuses a document that names one key twice in one
// object, at any depth, compared after unescaping, or that nests deeper than
// maxSignJSONDepth. Go's decoder keeps the last of two keys and other readers
// keep the first, so such a line means different things to different
// readers. (cilock's canonicaljson has the same rule; this module cannot
// import it.) It reads one value; ReadSignLine refuses what follows.
func rejectDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return walkJSON(dec, 0)
}

func walkJSON(dec *json.Decoder, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	if depth >= maxSignJSONDepth {
		return fmt.Errorf("nested deeper than %d", maxSignJSONDepth)
	}
	seen := map[string]bool{}
	for dec.More() {
		if d == '{' {
			k, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := k.(string)
			if seen[key] {
				return fmt.Errorf("key %q is named twice in one object", key)
			}
			seen[key] = true
		}
		if err := walkJSON(dec, depth+1); err != nil {
			return err
		}
	}
	_, err = dec.Token() // the closing delimiter
	return err
}
