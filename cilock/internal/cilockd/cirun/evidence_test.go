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

//go:build unix

package cirun

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/cievidence"
	"github.com/stretchr/testify/require"
)

const (
	testSigner = "spiffe://platform.example/tenant/t/agent/a1"
	testCommit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

// collection is an unsigned collection recording exit code and, when failed
// is non-empty, a failing test; the fake Verify stands in for the signature.
func collection(t *testing.T, exit int, failed ...string) []byte {
	t.Helper()
	ft := make([]map[string]string, 0, len(failed))
	for _, n := range failed {
		ft = append(ft, map[string]string{"name": n})
	}
	passed := 1
	if len(failed) > 0 {
		passed = 0
	}
	tr, err := json.Marshal(map[string]any{"predicate": map[string]any{
		"summary": map[string]int{"total": 1, "passed": passed, "failed": len(failed)}, "failedTests": ft}})
	require.NoError(t, err)
	payload := `{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://aflock.ai/attestation-collection/v0.1","predicate":{"name":"ci-run","attestations":[` +
		`{"type":"https://aflock.ai/attestations/command-run/v0.2","attestation":{"cmd":["make","test"],"exitcode":` + strconv.Itoa(exit) + `}},` +
		`{"type":"https://aflock.ai/attestations/test-results/v0.1","attestation":` + string(tr) + `}]}}`
	raw, err := json.Marshal(dsse.Envelope{PayloadType: "application/vnd.in-toto+json", Payload: []byte(payload)})
	require.NoError(t, err)
	return raw
}

// platform is a fake of the three evidence readers, recording what Verify was
// asked to hold the collection to.
type platform struct {
	mu        sync.Mutex
	good      []byte   // the only bytes Verify admits
	listed    []string // what Collections answers; nil means [gitoid(good)]
	listErr   error
	storedErr error
	asked     []cievidence.Want
}

func (p *platform) wire(r *Runner) {
	r.Verify = func(raw []byte, w cievidence.Want) error {
		p.mu.Lock()
		p.asked = append(p.asked, w)
		p.mu.Unlock()
		if !bytes.Equal(raw, p.good) {
			return errors.New("not verified")
		}
		return nil
	}
	r.Collections = func(context.Context, string) ([]string, error) {
		if p.listed == nil {
			return []string{gitoid(p.good)}, p.listErr
		}
		return p.listed, p.listErr
	}
	r.Stored = func(context.Context, string, []byte) error { return p.storedErr }
}

func writeColl(t *testing.T, raw []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "coll.json")
	require.NoError(t, os.WriteFile(p, raw, 0o600))
	return p
}

func TestTheRunsEvidenceAndStatusComeFromItsConfirmedCollection(t *testing.T) {
	good0, good2 := collection(t, 0), collection(t, 2, "TestBroken")
	for name, tc := range map[string]struct {
		file     []byte
		exit     string
		link     bool
		mut      func(*platform)
		status   string
		code     *int
		evidence bool
		tests    string
	}{
		"confirmed pass":                      {file: good0, status: "exited-0", code: ptr(0), evidence: true, tests: "passed"},
		"confirmed failure":                   {file: good2, exit: "2", status: "exited-nonzero", code: ptr(2), tests: "failed"},
		"a failure the file does not confirm": {file: good0, exit: "2", status: "unknown", tests: "not-reported"},
		"not verified":                        {file: good0, mut: func(p *platform) { p.good, p.listed = []byte("other"), []string{gitoid(good0)} }, status: "exited-0", code: ptr(0), tests: "not-reported"},
		"a second collection under the nonce": {file: collection(t, 1), mut: func(p *platform) { p.good = collection(t, 1); p.listed = []string{gitoid(p.good), "f00"} },
			status: "unknown", tests: "not-reported"},
		"another collection under the nonce": {file: good0, mut: func(p *platform) { p.listed = []string{"f00"} }, status: "exited-0", code: ptr(0), tests: "not-reported"},
		"the list could not be read":         {file: good0, mut: func(p *platform) { p.listErr = errors.New("down") }, status: "exited-0", code: ptr(0), tests: "not-reported"},
		"not stored":                         {file: good0, mut: func(p *platform) { p.storedErr = errors.New("other bytes") }, status: "exited-0", code: ptr(0), tests: "passed"},
		"no collection":                      {status: "exited-0", code: ptr(0), tests: "not-reported"},
		"a symlink in place of the file":     {file: good0, link: true, status: "exited-0", code: ptr(0), tests: "not-reported"},
	} {
		t.Run(name, func(t *testing.T) {
			r := runner(t)
			p := &platform{good: good0}
			if tc.file != nil && !bytes.Equal(tc.file, good0) && tc.mut == nil {
				p.good = tc.file
			}
			if tc.mut != nil {
				tc.mut(p)
			}
			p.wire(r)
			env := map[string]string{}
			if tc.file != nil {
				env["FAKE_COLL"] = writeColl(t, tc.file)
			}
			if tc.exit != "" {
				env["FAKE_EXIT"] = tc.exit
			}
			if tc.link {
				env["FAKE_LINK"] = "1"
			}
			start(t, r, "e", env)
			o := wait(t, r, "e")
			require.Equal(t, tc.status, o.CommandStatus)
			require.Equal(t, tc.code, o.ExitCode)
			require.Equal(t, tc.tests, o.TestsStatus)
			if tc.evidence {
				require.Equal(t, []cilockd.CIEvidence{{Gitoid: gitoid(tc.file), SignerID: testSigner}}, o.Evidence)
			} else {
				require.Empty(t, o.Evidence)
			}
			if tc.status == "exited-nonzero" {
				require.Len(t, o.FailingTests, 1)
				require.Equal(t, "TestBroken", o.FailingTests[0].Name)
			}
			for _, w := range p.asked {
				require.Equal(t, testSigner, w.Signer)
				require.Equal(t, "ci-run", w.Step, "a request with no step is verified under the default name")
				require.Equal(t, testCommit, w.Commit)
				require.Equal(t, []string{"make", "test"}, w.Argv)
				require.Len(t, w.Nonce, 36)
			}
		})
	}
}

func ptr(i int) *int { return &i }

func TestAStartNeedsTheEnrolledSigner(t *testing.T) {
	for name, s := range map[string]func() (string, error){
		"none":    nil,
		"failing": func() (string, error) { return "", errors.New("no agent") },
		"empty":   func() (string, error) { return "", nil },
	} {
		r := runner(t)
		r.Signer = s
		err := r.Start(context.Background(), cilockd.CIJob{RunID: "s", Workdir: t.TempDir(), Request: cilockd.CIRequest{Argv: []string{"make"}}})
		require.ErrorIs(t, err, errNoSigner, name)
	}
}

// The status table: more evidence never gives a worse answer.
func TestCommandStatus(t *testing.T) {
	for _, tc := range []struct {
		wrapper int
		stopped bool
		kind    fileKind
		code    int
		status  string
		exit    *int
	}{
		{-1, true, fileSigned, 0, "timed-out", nil},
		{-1, false, fileSigned, 0, "killed", nil},
		{0, true, fileNoCode, 0, "exited-0", ptr(0)}, // exited as the deadline fired
		{0, false, fileSigned, 0, "exited-0", ptr(0)},
		{3, false, fileSigned, 3, "exited-nonzero", ptr(3)},
		{0, false, fileSays, 4, "unknown", nil},
		{0, false, fileSays, 0, "exited-0", ptr(0)},
		{0, false, fileNoCode, 0, "exited-0", ptr(0)},
		{3, false, fileSays, 3, "unknown", nil},
		{3, false, fileNoCode, 0, "unknown", nil},
	} {
		status, exit := commandStatus(tc.wrapper, tc.stopped, tc.kind, tc.code)
		require.Equal(t, tc.status, status, "%+v", tc)
		require.Equal(t, tc.exit, exit, "%+v", tc)
	}
}
