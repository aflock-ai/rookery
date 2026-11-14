// jade:ring local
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

package policy

// Stand-ins for commandrun.SkeletonDecoder and its hydrated view. The policy
// module cannot import the plugin, so these model the three properties the lazy
// context depends on: the policy sees a TYPED re-marshal of the companion (not
// its bytes), that marshal is _meta-first and its _meta depends on the heavy
// tables, and the same body is keyed under both v0.2 and v0.3 spellings.
// The real attestor is held to the TraceViewer contract by its own
// package's differential test.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/invopop/jsonschema"
)

const (
	lvV02 = "https://aflock.ai/attestations/command-run/v0.2"
	lvV03 = "https://aflock.ai/attestations/command-run/v0.3"
)

// lvRun is the typed document: it round-trips a companion body.
type lvRun struct {
	Cmd      []string       `json:"cmd,omitempty"`
	ExitCode int            `json:"exitcode"`
	Stdout   string         `json:"stdout,omitempty"`
	Stderr   string         `json:"stderr,omitempty"`
	Summary  map[string]any `json:"summary,omitempty"`
	Paths    []string       `json:"paths"`
	Procs    []lvProc       `json:"processes"`
}

type lvProc struct {
	PID  int      `json:"pid"`
	Path string   `json:"path"`
	Argv []string `json:"argv,omitempty"`
}

func (r *lvRun) decode(body []byte) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	return dec.Decode(r)
}

// lvView is the hydrated run. Its marshal is not the companion's bytes: sections
// are re-encoded in a fixed order and _meta depends on the heavy sections.
type lvView struct{ run lvRun }

func (v *lvView) Name() string                                   { return "lv-view" }
func (v *lvView) Type() string                                   { return lvV02 }
func (v *lvView) RunType() attestation.RunType                   { return "test" }
func (v *lvView) Attest(_ *attestation.AttestationContext) error { return nil }
func (v *lvView) Schema() *jsonschema.Schema                     { return nil }

func lvSection(name string, val any, include bool, out *[]lvSec) error {
	if !include {
		return nil
	}
	b, err := json.Marshal(val)
	if err != nil {
		return err
	}
	*out = append(*out, lvSec{name, b})
	return nil
}

type lvSec struct {
	name string
	body []byte
}

func (v *lvView) MarshalJSON() ([]byte, error) {
	var secs []lvSec
	r := &v.run
	for _, s := range []struct {
		n string
		v any
		i bool
	}{
		{"summary", r.Summary, r.Summary != nil},
		{"paths", r.Paths, true},
		{"processes", r.Procs, true},
		{"cmd", r.Cmd, len(r.Cmd) > 0},
		{"exitcode", r.ExitCode, true},
		{"stdout", r.Stdout, r.Stdout != ""},
		{"stderr", r.Stderr, r.Stderr != ""},
	} {
		if err := lvSection(s.n, s.v, s.i, &secs); err != nil {
			return nil, err
		}
	}
	heavy := 0
	for _, s := range secs {
		if s.name == "paths" || s.name == "processes" {
			heavy += len(s.body)
		}
	}
	meta, _ := json.Marshal(map[string]any{"version": "v0.2", "heavyBytes": heavy, "processes": len(r.Procs)})
	var out bytes.Buffer
	out.WriteString(`{"_meta":`)
	out.Write(meta)
	for _, s := range secs {
		fmt.Fprintf(&out, `,%q:`, s.name)
		out.Write(s.body)
	}
	out.WriteByte('}')
	return out.Bytes(), nil
}

// lvSkeleton stands in for the v0.3 skeleton.
type lvSkeleton struct {
	Digest string          `json:"digest"`
	Claims json.RawMessage `json:"claims,omitempty"`
	// Fail makes HydrateTrace refuse, so the skip-the-collection path is covered.
	Fail bool `json:"fail,omitempty"`
}

func (s *lvSkeleton) Name() string                                   { return "lv-skeleton" }
func (s *lvSkeleton) Type() string                                   { return lvV03 }
func (s *lvSkeleton) RunType() attestation.RunType                   { return "test" }
func (s *lvSkeleton) Attest(_ *attestation.AttestationContext) error { return nil }
func (s *lvSkeleton) Schema() *jsonschema.Schema                     { return nil }
func (s *lvSkeleton) TraceDigest() string                            { return s.Digest }

func (s *lvSkeleton) HydrateTrace(body []byte) (attestation.Attestor, error) {
	if s.Fail {
		return nil, errors.New("lv: hydration refused")
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != s.Digest {
		return nil, attestation.ErrTraceMismatch
	}
	v := &lvView{}
	if err := v.run.decode(body); err != nil {
		return nil, err
	}
	return v, nil
}

// lvSkeletonLight is a skeleton whose hydrator also implements TraceViewer.
type lvSkeletonLight struct {
	lvSkeleton
	// LieAbout makes HydrateTraceView return a stdout that HydrateTrace's
	// marshal does not have, to prove the differential test that holds a viewer
	// to its contract can fail.
	LieAbout bool
	// SecondCallErr makes every call after the first fail (a fault that must
	// refuse): the first production is the context build, the second a fault.
	SecondCallErr bool
	calls         *int
}

func (s *lvSkeletonLight) HydratedType() string { return lvV02 }

func (s *lvSkeletonLight) HydrateTraceView(body []byte) ([]byte, error) {
	if s.calls != nil {
		*s.calls++
		if s.SecondCallErr && *s.calls > 1 {
			return nil, errors.New("lv: second production failed")
		}
	}
	view, err := s.HydrateTrace(body)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(view)
	if err != nil {
		return nil, err
	}
	if s.LieAbout {
		b = bytes.Replace(b, []byte(`"stdout":"`), []byte(`"stdout":"LIE`), 1)
	}
	return b, nil
}

func (s *lvSkeleton) MarshalJSON() ([]byte, error) {
	type plain lvSkeleton
	return json.Marshal((*plain)(s))
}

func (s *lvSkeletonLight) MarshalJSON() ([]byte, error) { return s.lvSkeleton.MarshalJSON() }

var (
	_ attestation.TraceHydrator = (*lvSkeleton)(nil)
	_ attestation.TraceViewer   = (*lvSkeletonLight)(nil)
)

// lvCompanion builds a companion body with n processes and its sha256.
func lvCompanion(n int, stdout string) (body []byte, digest string) {
	paths := make([]string, 0, n+3)
	procs := make([]lvProc, n)
	for i := 0; i < n; i++ {
		p := fmt.Sprintf("/work/obj/p%05d.o", i)
		paths = append(paths, p)
		procs[i] = lvProc{PID: 1000 + i, Path: p, Argv: []string{"cc", "-c", fmt.Sprintf("f%05d.c", i), strings.Repeat("x", i%7)}}
	}
	doc := map[string]any{
		"cmd": []string{"mvn", "package"}, "exitcode": 0, "stdout": stdout,
		"summary":   map[string]any{"captureMode": "trace", "processes": n, "big": json.Number("12345678901234567890"), "f": json.Number("1.50")},
		"paths":     paths,
		"processes": procs,
	}
	body, _ = json.Marshal(doc)
	sum := sha256.Sum256(body)
	return body, hex.EncodeToString(sum[:])
}
