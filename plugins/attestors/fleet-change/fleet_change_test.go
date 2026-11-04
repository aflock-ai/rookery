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

package fleetchange

import (
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/testkit"
	"github.com/stretchr/testify/require"
)

var (
	t0      = time.Date(2026, 11, 3, 15, 14, 19, 0, time.UTC)
	t1      = t0.Add(time.Second)
	hostKey = sha256.Sum256([]byte("ssh-ed25519 AAAA fake host key"))
	fp      = "SHA256:" + base64.RawStdEncoding.EncodeToString(hostKey[:])
)

func hexOf(s string) string {
	d := sha256.Sum256([]byte(s))
	return hex.EncodeToString(d[:])
}

func start() Predicate {
	argv := []string{"sh", "-c", "nft list ruleset"}
	return Predicate{
		Version: Version, RunID: "c51e0a61a40394b7", Phase: PhaseStart,
		Host:      Host{Name: "mint-hz-01", Addr: "100.74.171.81", SSHHostKey: fp},
		Action:    ActionRef{Name: "exec", TableDigest: hexOf("table"), DefinitionSHA256: hexOf("def")},
		Operator:  Operator{User: "nkennedy", Machine: "laptop", AgentSession: true},
		Plan:      []PlanStep{{Phase: "do", Argv: argv, ArgvSHA256: ArgvSHA256(argv), ArgvBytes: ArgvBytes(argv)}},
		Steps:     []Step{},
		StartedAt: t0, Result: "starting",
	}
}

func final() Predicate {
	p := start()
	p.Phase, p.StartGitoid, p.Result = PhaseFinal, "gitoid:sha256:abc", "ran"
	end := t1
	p.EndedAt = &end
	p.Steps = []Step{{Phase: "do", ArgvSHA256: p.Plan[0].ArgvSHA256, StartedAt: t0, EndedAt: t1, Exit: 0,
		Output: Output{SHA256: hexOf("table inet filter {}\n"), Bytes: 21, Text: "table inet filter {}\n"}}}
	p.Detail = json.RawMessage(`{"plan":["a","b"],"free_before":1,"free_after":2}`)
	return p
}

func write(t *testing.T, p Predicate) string {
	t.Helper()
	b, err := json.Marshal(p)
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, RecordFile), b, 0o600))
	return dir
}

func attest(t *testing.T, dir string) (*Attestor, error) {
	t.Helper()
	a := New()
	ctx, err := attestation.NewContext("fleet-exec", []attestation.Attestor{a}, attestation.WithWorkingDir(dir))
	require.NoError(t, err)
	return a, a.Attest(ctx)
}

func TestRegisteredNameTypeRunTypeSchema(t *testing.T) {
	a, err := attestation.GetAttestor(Name)
	require.NoError(t, err)
	require.Equal(t, Type, a.Type())
	require.Equal(t, RunType, a.RunType())
	require.Equal(t, []string{Type}, attestation.RegisteredTypes(Name))
	require.NotNil(t, a.Schema())
	require.Equal(t, "https://aflock.ai/attestations/fleet-change/v"+Version, Type, "the URI and the version field move together")
}

// Every field the attestor signs is in Schema(): a start, and a final with
// steps and a detail, both validate against the published contract.
func TestSignedPredicateMatchesSchema(t *testing.T) {
	for name, p := range map[string]Predicate{"start": start(), "final": final()} {
		t.Run(name, func(t *testing.T) {
			a, err := attest(t, write(t, p))
			require.NoError(t, err)
			signed, err := json.Marshal(a)
			require.NoError(t, err)
			testkit.AssertPredicateMatchesSchema(t, Name, a.Schema(), signed)
			var back Predicate
			require.NoError(t, json.Unmarshal(signed, &back))
			require.Equal(t, p.RunID, back.RunID)
			require.Equal(t, p.Phase, back.Phase)
		})
	}
}

func TestSubjectsBindHostKeyActionDefinitionAndRun(t *testing.T) {
	p := final()
	a, err := attest(t, write(t, p))
	require.NoError(t, err)
	s := a.Subjects()
	require.Len(t, s, 3)
	require.Equal(t, hex.EncodeToString(hostKey[:]), s["fleet-host:mint-hz-01"][cryptoutil.DigestValue{Hash: crypto.SHA256}], "the host subject is the key that answered, not the name")
	require.Equal(t, p.Action.DefinitionSHA256, s["fleet-action:exec"][cryptoutil.DigestValue{Hash: crypto.SHA256}])
	require.Equal(t, hexOf(p.RunID), s["fleet-run:"+p.RunID][cryptoutil.DigestValue{Hash: crypto.SHA256}])
}

func TestLocalRunHasNoHostSubject(t *testing.T) {
	p := final()
	p.Host = Host{Name: "laptop"}
	a, err := attest(t, write(t, p))
	require.NoError(t, err)
	require.Len(t, a.Subjects(), 2)
	require.NotContains(t, a.Subjects(), "fleet-host:laptop")
}

func TestMissingRecordIsAnError(t *testing.T) {
	_, err := attest(t, t.TempDir())
	require.Error(t, err)
}

// A defect in the record is a refusal, never a partial predicate.
func TestDecodeIsStrict(t *testing.T) {
	cases := map[string]func(p *Predicate){
		"wrong version":                func(p *Predicate) { p.Version = "0.2" },
		"run id not hex":               func(p *Predicate) { p.RunID = "not-hex-at-all!" },
		"unknown phase":                func(p *Predicate) { p.Phase = "middle" },
		"final without start gitoid":   func(p *Predicate) { p.StartGitoid = "" },
		"final without ended_at":       func(p *Predicate) { p.EndedAt = nil },
		"ended before started":         func(p *Predicate) { e := t0.Add(-time.Second); p.EndedAt = &e },
		"remote host without key":      func(p *Predicate) { p.Host.SSHHostKey = "" },
		"host key not a fingerprint":   func(p *Predicate) { p.Host.SSHHostKey = "MD5:ab:cd" },
		"host key wrong length":        func(p *Predicate) { p.Host.SSHHostKey = "SHA256:AAAA" },
		"no host name":                 func(p *Predicate) { p.Host.Name = "" },
		"no action name":               func(p *Predicate) { p.Action.Name = "" },
		"table digest not sha256":      func(p *Predicate) { p.Action.TableDigest = "abc" },
		"definition digest not sha256": func(p *Predicate) { p.Action.DefinitionSHA256 = "abc" },
		"no operator":                  func(p *Predicate) { p.Operator.User = "" },
		"zero started_at":              func(p *Predicate) { p.StartedAt = time.Time{} },
		"no result":                    func(p *Predicate) { p.Result = "" },
		"empty plan":                   func(p *Predicate) { p.Plan = nil },
		"plan argv digest not sha256":  func(p *Predicate) { p.Plan[0].ArgvSHA256 = "x" },
		"step names no plan entry":     func(p *Predicate) { p.Steps[0].ArgvSHA256 = hexOf("other") },
		"step exit out of range":       func(p *Predicate) { p.Steps[0].Exit = 256 },
		"step output digest not sha256": func(p *Predicate) {
			p.Steps[0].Output.SHA256 = ""
		},
		"step times unordered": func(p *Predicate) { p.Steps[0].EndedAt = t0.Add(-time.Second) },
		"negative redactions":  func(p *Predicate) { p.Steps[0].Output.Redactions = -1 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := final()
			mutate(&p)
			require.Error(t, Validate(p))
			b, err := json.Marshal(p)
			require.NoError(t, err)
			_, err = Decode(b)
			require.Error(t, err)
		})
	}
	t.Run("detail not json", func(t *testing.T) {
		p := final()
		p.Detail = json.RawMessage(`{"a":`)
		require.Error(t, Validate(p))
	})
	t.Run("start with steps", func(t *testing.T) {
		p := start()
		p.Steps = final().Steps
		b, _ := json.Marshal(p)
		_, err := Decode(b)
		require.Error(t, err)
	})
	t.Run("start with a start gitoid", func(t *testing.T) {
		p := start()
		p.StartGitoid = "x"
		b, _ := json.Marshal(p)
		_, err := Decode(b)
		require.Error(t, err)
	})
	t.Run("unknown field", func(t *testing.T) {
		b, _ := json.Marshal(final())
		b = append(b[:len(b)-1], []byte(`,"extra":1}`)...)
		_, err := Decode(b)
		require.ErrorContains(t, err, "unknown field")
	})
	t.Run("trailing data", func(t *testing.T) {
		b, _ := json.Marshal(final())
		_, err := Decode(append(b, []byte("{}")...))
		require.ErrorContains(t, err, "trailing")
	})
	t.Run("good records decode", func(t *testing.T) {
		for _, p := range []Predicate{start(), final()} {
			b, _ := json.Marshal(p)
			_, err := Decode(b)
			require.NoError(t, err)
		}
	})
}

func TestCapsAreRefused(t *testing.T) {
	big := strings.Repeat("x", MaxArgvBytes+1)
	cases := map[string]func(p *Predicate){
		"argv over cap":        func(p *Predicate) { p.Plan[0].Argv = []string{big} },
		"output text over cap": func(p *Predicate) { p.Steps[0].Output.Text = strings.Repeat("y", MaxOutputText+1) },
		"too many steps": func(p *Predicate) {
			for len(p.Steps) <= MaxSteps {
				p.Steps = append(p.Steps, p.Steps[0])
			}
		},
		"too many plan entries": func(p *Predicate) {
			for len(p.Plan) <= MaxSteps {
				p.Plan = append(p.Plan, p.Plan[0])
			}
		},
		"detail over cap": func(p *Predicate) {
			p.Detail = json.RawMessage(`"` + strings.Repeat("d", MaxDetailBytes) + `"`)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := final()
			mutate(&p)
			b, err := json.Marshal(p)
			require.NoError(t, err)
			_, err = Decode(b)
			require.ErrorContains(t, err, "cap")
		})
	}
	t.Run("record over cap", func(t *testing.T) {
		_, err := Decode([]byte(strings.Repeat(" ", MaxRecordBytes+1)))
		require.ErrorContains(t, err, "cap")
	})
}

// The producer's helpers always yield a record the attestor accepts.
func TestProducerCapsSatisfyTheAttestor(t *testing.T) {
	argv := []string{"sh", "-c", strings.Repeat("echo hello; ", 4000), "tail"}
	capped, truncated := CapArgv(argv)
	require.True(t, truncated)
	require.LessOrEqual(t, ArgvBytes(capped), MaxArgvBytes)
	require.Equal(t, "sh", capped[0])
	require.Len(t, capped, 3, "the element that crosses the cap is cut and the rest dropped")
	same, truncated := CapArgv([]string{"a", "b"})
	require.False(t, truncated)
	require.Equal(t, []string{"a", "b"}, same)

	out := strings.Repeat("line\n", 10000)
	text, truncated := Excerpt(out)
	require.True(t, truncated)
	require.LessOrEqual(t, len(text), MaxOutputText)
	require.True(t, strings.HasPrefix(text, out[:OutputHeadBytes]))
	require.True(t, strings.HasSuffix(text, out[len(out)-OutputTailBytes:]))
	require.Contains(t, text, "bytes elided")
	short, truncated := Excerpt("ok\n")
	require.False(t, truncated)
	require.Equal(t, "ok\n", short)

	detail, truncated := CapDetail(json.RawMessage(`{"plan":"` + strings.Repeat("p", MaxDetailBytes) + `"}`))
	require.True(t, truncated)
	require.LessOrEqual(t, len(detail), MaxDetailBytes)
	require.True(t, json.Valid(detail))

	p := final()
	p.Plan[0].Argv, p.Plan[0].ArgvTruncated = capped, true
	p.Plan[0].ArgvSHA256, p.Plan[0].ArgvBytes = ArgvSHA256(argv), ArgvBytes(argv)
	p.Steps[0].ArgvSHA256 = p.Plan[0].ArgvSHA256
	p.Steps[0].Output.Text, p.Steps[0].Output.Truncated = text, true
	p.Detail, p.DetailTruncated = detail, true
	b, err := json.Marshal(p)
	require.NoError(t, err)
	_, err = Decode(b)
	require.NoError(t, err)
}

func TestArgvDigestBindsElementBoundaries(t *testing.T) {
	require.NotEqual(t, ArgvSHA256([]string{"a b", "c"}), ArgvSHA256([]string{"a", "b c"}))
	require.Equal(t, 5, ArgvBytes([]string{"a b", "c"}))
}

// TestDetectorYAMLParses is the per-plugin half of the catalog gate
// (scripts/check-detector-yamls.sh): the yaml parses, names this plugin,
// detects on the record file, and carries the deploy category the platform's
// control-family map reads.
func TestDetectorYAMLParses(t *testing.T) {
	d, err := detection.ParseDetectorYAML(detectorYAML)
	require.NoError(t, err)
	require.Equal(t, Name, d.Name)
	require.NotNil(t, d.Pre, "detection is the record file in the working directory")
	require.Equal(t, []detection.Category{detection.CategoryDeploy}, d.Category)
	require.NotNil(t, d.Contract, "the catalog gate checks the contract against the recorded fixture")
	require.Equal(t, Type, d.Contract.PredicateType)
	require.Equal(t, string(RunType), d.Contract.RunType)
	require.True(t, d.Contract.SchemaRequired)
	prefixes := make([]string, 0, len(d.Contract.Subjects))
	for _, s := range d.Contract.Subjects {
		prefixes = append(prefixes, s.Prefix)
	}
	require.Equal(t, []string{"fleet-host:", "fleet-action:", "fleet-run:"}, prefixes)
}

// Codex round 1 on the attestor PR: an omitted or null "exit" decoded to 0
// and signed a step that reported no status as a success. Every field the
// producer writes must be present and non-null; the whole class, not the
// one field, is refused (FAIL_OPEN).
func TestAnAbsentOrNullFieldIsRefusedNeverReadAsZero(t *testing.T) {
	good, err := json.Marshal(final())
	require.NoError(t, err)
	_, err = Decode(good)
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(good, &doc))
	step := doc["steps"].([]any)[0].(map[string]any)
	plan := doc["plan"].([]any)[0].(map[string]any)
	output := step["output"].(map[string]any)
	cases := map[string]func(){
		"steps[0].exit omitted":           func() { delete(step, "exit") },
		"steps[0].exit null":              func() { step["exit"] = nil },
		"steps[0].output.sha256 omitted":  func() { delete(output, "sha256") },
		"steps[0].output.truncated null":  func() { output["truncated"] = nil },
		"plan[0].argv_truncated omitted":  func() { delete(plan, "argv_truncated") },
		"plan[0].redactions null":         func() { plan["redactions"] = nil },
		"action.rollback omitted":         func() { delete(doc["action"].(map[string]any), "rollback") },
		"operator.agent_session omitted":  func() { delete(doc["operator"].(map[string]any), "agent_session") },
		"host.node_spiffe_id omitted":     func() { delete(doc["host"].(map[string]any), "node_spiffe_id") },
		"start_gitoid omitted on a final": func() { delete(doc, "start_gitoid") },
		"steps null":                      func() { doc["steps"] = nil },
		"plan null":                       func() { doc["plan"] = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			var fresh map[string]any
			require.NoError(t, json.Unmarshal(good, &fresh))
			doc, step, plan, output = fresh, fresh["steps"].([]any)[0].(map[string]any), fresh["plan"].([]any)[0].(map[string]any), nil
			output = step["output"].(map[string]any)
			mutate()
			b, err := json.Marshal(doc)
			require.NoError(t, err)
			_, err = Decode(b)
			require.Error(t, err)
			require.Contains(t, err.Error(), "absent", err.Error())
		})
	}
	// Optional fields may be left out: ended_at on a start, detail anywhere.
	var fresh map[string]any
	require.NoError(t, json.Unmarshal(good, &fresh))
	delete(fresh, "detail")
	delete(fresh, "detail_truncated")
	b, err := json.Marshal(fresh)
	require.NoError(t, err)
	_, err = Decode(b)
	require.NoError(t, err)
}

// The attestor reads one byte past the cap and refuses; it never holds an
// oversized record in memory.
func TestAttestRefusesAnOversizedRecord(t *testing.T) {
	dir := t.TempDir()
	b, err := json.Marshal(final())
	require.NoError(t, err)
	padded := append(b, []byte(strings.Repeat(" ", MaxRecordBytes))...)
	require.NoError(t, os.WriteFile(filepath.Join(dir, RecordFile), padded, 0o600))
	_, err = attest(t, dir)
	require.ErrorContains(t, err, "cap")
	require.ErrorContains(t, err, fmt.Sprint(MaxRecordBytes+1), "exactly one byte past the cap was read")
}

// Encoding expands: a detail of '<' encodes six bytes per byte. The cap is on
// the encoded result, not the input.
func TestCapDetailBoundsTheEncodedResult(t *testing.T) {
	detail := json.RawMessage(`"` + strings.Repeat("<", MaxDetailBytes) + `"`)
	capped, truncated := CapDetail(detail)
	require.True(t, truncated)
	require.LessOrEqual(t, len(capped), MaxDetailBytes)
	require.True(t, json.Valid(capped))
	// A cut inside a multi-byte rune still encodes to valid JSON under the cap.
	runes := json.RawMessage(`"` + strings.Repeat("é", MaxDetailBytes) + `"`)
	capped, truncated = CapDetail(runes)
	require.True(t, truncated)
	require.LessOrEqual(t, len(capped), MaxDetailBytes)
	require.True(t, json.Valid(capped))
}

// Codex round 2 on the attestor PR: the caps measured the wrong
// representation. What the producer caps must decode under the cap after
// the predicate is marshalled, which HTML-escapes a RawMessage and replaces
// a split or invalid UTF-8 sequence with U+FFFD.
func TestCapsHoldThroughThePredicateMarshal(t *testing.T) {
	roundTrip := func(t *testing.T, p Predicate) Predicate {
		t.Helper()
		b, err := json.Marshal(p) // the producer's encoding: HTML escaping on, as json.Marshal does
		require.NoError(t, err)
		back, err := Decode(b)
		require.NoError(t, err)
		return back
	}
	t.Run("a detail of '<' is measured escaped", func(t *testing.T) {
		detail := json.RawMessage(`"` + strings.Repeat("<", 6000) + `"`) // 6,002 raw bytes, 36,002 escaped
		capped, truncated := CapDetail(detail)
		require.True(t, truncated, "the escaped form is over the cap")
		p := final()
		p.Detail, p.DetailTruncated = capped, truncated
		roundTrip(t, p)
		small := json.RawMessage(`"` + strings.Repeat("<", 5000) + `"`) // 30,002 escaped: under
		capped, truncated = CapDetail(small)
		require.False(t, truncated)
		p.Detail = capped
		roundTrip(t, p)
	})
	t.Run("an argv cut lands on a rune boundary", func(t *testing.T) {
		argv := []string{strings.Repeat("a", MaxArgvBytes-1) + "é"}
		capped, truncated := CapArgv(argv)
		require.True(t, truncated)
		require.True(t, utf8.ValidString(capped[0]))
		p := final()
		p.Plan[0].Argv, p.Plan[0].ArgvTruncated = capped, truncated
		back := roundTrip(t, p)
		require.LessOrEqual(t, ArgvBytes(back.Plan[0].Argv), MaxArgvBytes)
	})
	t.Run("invalid UTF-8 in an argv is replaced before it is measured", func(t *testing.T) {
		argv := []string{"x", strings.Repeat("\xff", MaxArgvBytes-2)} // each byte would become three on the wire
		capped, truncated := CapArgv(argv)
		require.True(t, truncated)
		p := final()
		p.Plan[0].Argv, p.Plan[0].ArgvTruncated = capped, truncated
		back := roundTrip(t, p)
		require.LessOrEqual(t, ArgvBytes(back.Plan[0].Argv), MaxArgvBytes)
	})
	t.Run("binary output is excerpted as the predicate carries it", func(t *testing.T) {
		raw := strings.Repeat("\xff", 20000) + strings.Repeat("é", 4000)
		text, truncated := Excerpt(raw)
		require.True(t, truncated)
		require.True(t, utf8.ValidString(text))
		p := final()
		p.Steps[0].Output.Text, p.Steps[0].Output.Truncated = text, truncated
		back := roundTrip(t, p)
		require.LessOrEqual(t, len(back.Steps[0].Output.Text), MaxOutputText)
		// A split at a rune boundary on both ends of the elision.
		head := strings.Repeat("é", OutputHeadBytes) // 2 bytes each: every byte offset is mid-rune half the time
		text, _ = Excerpt(head + strings.Repeat("x", 100) + head)
		require.True(t, utf8.ValidString(text))
	})
}

// Codex round 3 on the attestor PR: encoding/json matches keys without
// regard to case and lets a later duplicate win, so "steps": [] beside
// "Steps": [{... no exit ...}] passed the presence check on the empty array
// while the decoder filled Steps from the other. Keys are now read one by
// one: a spelling that is not the field's own, or a key given twice, is
// refused at every level.
func TestACaseAliasOrDuplicateKeyIsRefused(t *testing.T) {
	good, err := json.Marshal(final())
	require.NoError(t, err)
	stepNoExit := `{"phase":"do","argv_sha256":"` + final().Plan[0].ArgvSHA256 + `","started_at":"2026-11-03T15:14:19Z","ended_at":"2026-11-03T15:14:20Z","output":{"sha256":"` + hexOf("x") + `","bytes":0,"text":"","truncated":false,"redactions":0}}`
	cases := map[string]string{
		"a cased alias beside the field":  strings.Replace(string(good), `"steps":[`, `"steps":[],"Steps":[`+stepNoExit+`,`, 1),
		"a cased alias alone":             strings.Replace(string(good), `"steps":`, `"Steps":`, 1),
		"a duplicate key":                 strings.Replace(string(good), `"result":"ran"`, `"result":"ran","result":"ran"`, 1),
		"a cased alias inside a step":     strings.Replace(string(good), `"exit":0`, `"Exit":0`, 1),
		"a duplicate inside the host":     strings.Replace(string(good), `"name":"mint-hz-01"`, `"name":"mint-hz-01","name":"mint-hz-01"`, 1),
		"a cased alias inside the output": strings.Replace(string(good), `"sha256":`, `"SHA256":`, 1),
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			require.NotEqual(t, string(good), doc, "the mutation must apply")
			_, err := Decode([]byte(doc))
			require.Error(t, err)
			require.Regexp(t, `own spelling|appears twice|absent`, err.Error())
		})
	}
	_, err = Decode(good)
	require.NoError(t, err)
}

// Codex round 4 on the attestor PR: Decoder.More is false at a closing
// delimiter too, so a record followed by "]" or "}" passed as complete.
// Only EOF ends a record.
func TestOnlyEOFEndsARecord(t *testing.T) {
	good, err := json.Marshal(final())
	require.NoError(t, err)
	for _, tail := range []string{"]", "}", " ]", "\n}\n", "{}", "[]", "1", "\"x\""} {
		_, err := Decode(append(append([]byte{}, good...), []byte(tail)...))
		require.ErrorContains(t, err, "trailing", "tail %q", tail)
	}
	_, err = Decode(append(append([]byte{}, good...), []byte(" \n")...))
	require.NoError(t, err, "whitespace is not data")
}
