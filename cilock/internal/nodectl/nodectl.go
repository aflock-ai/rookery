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

// Package nodectl is the one-shot control protocol between the node and the
// shim inside cilock-agent@<user>.service, on /run/cilock-launch/<user>/ctl.sock
// (plan docs/design/planned/alps2-linux-v5.md, Appendix B). The shim connects;
// the node sends spec; the shim answers hello; the node answers go or refuse
// and closes. Each message is one JSON line.
package nodectl

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
)

// Message types.
const (
	TypeSpec   = "spec"
	TypeHello  = "hello"
	TypeGo     = "go"
	TypeRefuse = "refuse"
)

const maxMessageBytes = 512 << 10

// SocketPath is the control socket for one agent user.
func SocketPath(user string) string { return "/run/cilock-launch/" + user + "/ctl.sock" }

// Spec is what the node tells the shim to run. Appendix B has the shim know
// argv already; it cannot, because the unit's ExecStart is fixed, so the
// node sends it here.
type Spec struct {
	Type     string   `json:"type"`
	LaunchID string   `json:"launch_id"`
	Argv     []string `json:"argv"`
}

// Hello is what the shim measured before exec. It names no session key: the
// node generates that key, so a hello that carries one is from a retired
// shim and fails Read as an unknown member.
type Hello struct {
	Type            string `json:"type"`
	AgentExeSHA256  string `json:"agent_exe_sha256"`
	CilockExeSHA256 string `json:"cilock_exe_sha256"`
	EnvNamesSHA256  string `json:"env_names_sha256"`
	// AgentCDHash is the agent image's cdhash, from its code signature, sent
	// by the darwin shim only (macos-es-observer.md section 13.3): what the
	// node expects csops(CS_OPS_CDHASH) to report for the pid after go.
	AgentCDHash string `json:"agent_cdhash,omitempty"`
}

// Verdict is go or refuse. Code is set exactly when Type is refuse.
type Verdict struct {
	Type string `json:"type"`
	Code string `json:"code,omitempty"`
}

var (
	hexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
	cdHash    = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// Validate checks a hello's shape.
func (h Hello) Validate() error {
	if h.Type != TypeHello {
		return fmt.Errorf("want %s, got %q", TypeHello, h.Type)
	}
	for name, d := range map[string]string{"agent_exe": h.AgentExeSHA256, "cilock_exe": h.CilockExeSHA256, "env_names": h.EnvNamesSHA256} {
		if !hexDigest.MatchString(d) {
			return fmt.Errorf("hello %s_sha256 is not a lowercase sha256", name)
		}
	}
	if h.AgentCDHash != "" && !cdHash.MatchString(h.AgentCDHash) {
		return errors.New("hello agent_cdhash is not a lowercase 20-byte cdhash")
	}
	return nil
}

// Validate checks the verdict is go, or refuse with a code.
func (v Verdict) Validate() error {
	switch {
	case v.Type == TypeGo && v.Code == "":
		return nil
	case v.Type == TypeRefuse && v.Code != "":
		return nil
	}
	return fmt.Errorf("verdict %q/%q is neither go nor refuse with a code", v.Type, v.Code)
}

// Write sends one message as a JSON line.
func Write(w io.Writer, msg any) error {
	return json.NewEncoder(w).Encode(msg)
}

// Read decodes exactly one JSON line into msg, refusing unknown fields,
// trailing data and lines over the limit. r must be the same *bufio.Reader
// for every message on a connection.
func Read(r *bufio.Reader, msg any) error {
	line, err := r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) || len(line) > maxMessageBytes {
		return fmt.Errorf("control message exceeds %d bytes", maxMessageBytes)
	}
	if err != nil {
		return fmt.Errorf("control message: want one line: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(msg); err != nil {
		return fmt.Errorf("control message: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) { // More() is false before a stray } or ]
		return errors.New("control message: trailing data")
	}
	return nil
}

// NewReader returns a reader sized so Read can hold one whole message.
func NewReader(r io.Reader) *bufio.Reader { return bufio.NewReaderSize(r, maxMessageBytes+1) }
