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

package workspaceremote

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/workspacejob"
	"github.com/aflock-ai/rookery/cilock/internal/workspacelink"
	"github.com/aflock-ai/rookery/cilock/internal/workspacelink/quiclink"
)

const (
	wsID     = "6f1c2c1e-1d7b-4a43-9a52-0f6f0d1e2a10"
	tenantID = "0e4b1c55-8b51-4b1e-9a9f-2d7c3b1a6e01"
	// agentEP is what the test dial "reflects": a public address, as the
	// platform signs only one (computegrant.PublicEndpoint).
	agentEP = "203.0.113.7:40000"
)

var b64 = base64.RawURLEncoding

func gitT(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := git(context.Background(), dir, args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// repoWithCommit makes a repository with one commit per name in files.
func repoWithCommit(t *testing.T, files ...string) string {
	t.Helper()
	dir := t.TempDir()
	gitT(t, dir, "init", "-q", "-b", "main")
	gitT(t, dir, "config", "user.email", "t@example.com")
	gitT(t, dir, "config", "user.name", "t")
	for _, f := range files {
		commitFile(t, dir, f)
	}
	return dir
}

func commitFile(t *testing.T, dir, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(name+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitT(t, dir, "add", name)
	gitT(t, dir, "commit", "-q", "-m", name)
}

// platform is a fake judge-api: the JWKS and the grant carrier, which signs
// what the agent asked for with the node's link key digest, then lets edit
// change any claim (a forged grant is a claim the platform would not sign).
type platform struct {
	key       *mldsa.PrivateKey
	signer    *mldsa.PrivateKey // nil is key; another key forges the signature
	nodeKey   string
	nodeEP    string
	edit      func(map[string]any)
	notPolled int           // answer node_not_polling this many times first
	delay     time.Duration // hold each grant answer this long
	issued    int

	// The compute-token door (bearer_test.go): mintStatus and mintBody, when
	// set, answer instead of a bearer; bearerTTL is each bearer's life.
	minted     int
	mintStatus int
	mintBody   string
	bearerTTL  time.Duration
	lapsed     map[string]bool // bearers the carrier answers 401 for
	refuse     string          // a carrier refusal answered for every bearer, "status body"
}

func (p *platform) serve(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case jwksPath:
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{
				{"kty": "AKP", "alg": workspacelink.GrantAlg, "kid": "k1", "pub": b64.EncodeToString(p.key.PublicKey().Bytes())}}})
		case computeTokenPath:
			var in map[string]string
			if json.NewDecoder(r.Body).Decode(&in) != nil || in["refresh_credential"] != "agent-refresh" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"invalid_credential"}`))
				return
			}
			if p.mintStatus != 0 {
				w.WriteHeader(p.mintStatus)
				_, _ = w.Write([]byte(p.mintBody))
				return
			}
			p.minted++
			ttl := p.bearerTTL
			if ttl == 0 {
				ttl = 15 * time.Minute
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"token": fmt.Sprintf("compute-%d", p.minted), "token_type": "bearer",
				"expires_at": time.Now().Add(ttl).UTC().Format(time.RFC3339)})
		case grantPath:
			bearer, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if p.lapsed[bearer] {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if bearer != "person-token" && !strings.HasPrefix(bearer, "compute-") {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if p.refuse != "" {
				code, body, _ := strings.Cut(p.refuse, " ")
				status, _ := strconv.Atoi(code)
				w.WriteHeader(status)
				_, _ = w.Write([]byte(body))
				return
			}
			time.Sleep(p.delay)
			if p.notPolled > 0 {
				p.notPolled--
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":"node_not_polling","remediation":"ask again"}`))
				return
			}
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			p.issued++
			cl := map[string]any{"jti": fmt.Sprintf("grant-%d", p.issued), "workspace_id": in["workspace_id"], "node_key_digest": p.nodeKey,
				"agent_key_digest": in["agent_key_digest"], "agent_endpoint": in["agent_endpoint"], "sha": in["sha"],
				"step": in["step"], "exp": float64(time.Now().Add(5 * time.Minute).Unix())}
			if p.edit != nil {
				p.edit(cl)
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"token": p.sign(t, cl), "grant_id": cl["jti"].(string), "node_endpoint": p.nodeEP})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (p *platform) sign(t *testing.T, cl map[string]any) string {
	t.Helper()
	k := p.signer
	if k == nil {
		k = p.key
	}
	h, _ := json.Marshal(map[string]any{"alg": workspacelink.GrantAlg, "kid": "k1"})
	c, _ := json.Marshal(cl)
	in := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	sig, err := k.Sign(nil, []byte(in), &mldsa.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + b64.EncodeToString(sig)
}

func mldsaKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// node is a real workspacelink node served over quiclink on loopback. Its
// step prints a line and exits 3; its record names the sha and step it ran.
type node struct {
	id   *quiclink.Identity
	addr net.Addr
	dir  string
	runs *atomic.Int32 // steps the node was asked to map, i.e. Run frames it acted on
	// ended is set when a slow step's context ended (a Cancel, or the link
	// lost) before the step finished by itself.
	ended *atomic.Bool
	// hold, when set, keeps a cancelled slow step from returning until
	// release is closed, so a test can see Kill wait for the node.
	hold    *atomic.Bool
	release chan struct{}
}

func startNode(t *testing.T, keys workspacelink.KeySet) *node {
	t.Helper()
	id, err := quiclink.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	gitT(t, dir, "init", "-q")
	var ran workspacejob.Record
	runs := &atomic.Int32{}
	ended, hold, release := &atomic.Bool{}, &atomic.Bool{}, make(chan struct{})
	n := &workspacelink.Node{
		WorkspaceID: wsID, NodeKeyDigest: id.Digest, RepoDir: dir, GrantLog: filepath.Join(t.TempDir(), "used"),
		Verifier: workspacelink.JWSVerifier{Keys: keys},
		Step: func(_ context.Context, _, sha, step string) ([]string, error) {
			runs.Add(1)
			ran = workspacejob.Record{Sha: sha, Step: step, System: "x86_64-linux", ClosureSHA256: strings.Repeat("c", 64)}
			return []string{"go", "test"}, nil
		},
		Run: func(ctx context.Context, _ string, _ []string, logs io.Writer) (int, error) {
			_, _ = io.WriteString(logs, "ok  example.com/pkg\n")
			if ran.Step == "slow" {
				select {
				case <-ctx.Done():
					ended.Store(true)
					if hold.Load() {
						<-release
					}
				case <-time.After(3 * time.Second):
				}
			}
			return 3, nil
		},
		Results: func(context.Context, string, string) ([]byte, error) { return json.Marshal(ran) },
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = quiclink.Serve(ctx, pc, id, n); close(done) }()
	t.Cleanup(func() { cancel(); <-done; _ = pc.Close() })
	return &node{id: id, addr: pc.LocalAddr(), dir: dir, runs: runs, ended: ended, hold: hold, release: release}
}

// loopDial stands in for DialWorkspace on loopback, where PublicEndpoint
// would refuse every address: it "reflects" agentEP, asks, and dials the node
// pinning the digest the ask took from the verified grant.
func loopDial(to net.Addr, dials *atomic.Int32) dialFunc {
	return func(ctx context.Context, pc net.PacketConn, _ net.Addr, id *quiclink.Identity, ask quiclink.GrantRequest) (io.ReadWriter, func() error, quiclink.Answer, error) {
		ans, err := ask(ctx, netip.MustParseAddrPort(agentEP))
		if err != nil {
			return nil, nil, ans, err
		}
		dials.Add(1)
		l, err := quiclink.Dial(ctx, pc, to, id, ans.NodeKeyDigest)
		if err != nil {
			return nil, nil, ans, err
		}
		return l.Stream, l.Close, ans, nil
	}
}

type rig struct {
	p      *platform
	n      *node
	cfg    Config
	target NodeTarget
	logs   bytes.Buffer
	dials  atomic.Int32
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{p: &platform{key: mldsaKey(t), nodeEP: "198.51.100.4:4433"}}
	keys := workspacelink.KeySet{"k1": r.p.key.PublicKey()}
	r.n = startNode(t, keys)
	r.p.nodeKey = r.n.id.Digest
	srv := r.p.serve(t)
	r.cfg = Config{PlatformURL: srv.URL, Bearer: LoginBearer("person-token"), TenantID: tenantID}
	r.cfg.dial = loopDial(r.n.addr, &r.dials)
	r.target = NodeTarget{Step: "test", Workspace: wsID, RepoDir: repoWithCommit(t, "a.go")}
	return r
}

func (r *rig) start(t *testing.T, spec LaunchSpec) (*Run, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return (&Compute{Config: r.cfg}).Start(ctx, &r.target, spec)
}

// run launches, reads the log to EOF, waits and collects, as the Runner does.
func (r *rig) run(t *testing.T) (*Result, error) {
	t.Helper()
	job, err := r.start(t, LaunchSpec{})
	if err != nil {
		return nil, err
	}
	defer func() { _ = job.Kill(context.Background()) }()
	if _, err := io.Copy(&r.logs, job.Log()); err != nil {
		return nil, err
	}
	if _, err := job.Collect(context.Background()); !errors.Is(err, ErrUnsigned) {
		return job.Result(), err
	}
	return job.Result(), nil
}

// The whole path: a full bundle the first time, nothing when the node is
// already at HEAD, an increment after a new commit; the output streams, the
// exit code is the step's, and the record is the node's for this sha.
func TestRemoteRunsTheStepAndBindsTheNodesRecord(t *testing.T) {
	r := newRig(t)
	for i, want := range []string{"full", "none", "incremental"} {
		if i == 2 {
			commitFile(t, r.target.RepoDir, "b.go")
		}
		res, err := r.run(t)
		if err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
		head := gitT(t, r.target.RepoDir, "rev-parse", "HEAD")
		tree, _ := workspacelink.TreeDigest(context.Background(), r.target.RepoDir, head)
		switch {
		case res.Objects != want:
			t.Fatalf("run %d sent objects %q, want %q", i, res.Objects, want)
		case res.ExitCode != 3 || res.Sha != head || res.TreeSHA256 != tree:
			t.Fatalf("run %d: %+v", i, res)
		case res.NodeReportedToolchain.Sha != head || res.NodeReportedToolchain.Step != "test" || res.NodeKeyDigest != r.n.id.Digest:
			t.Fatalf("run %d record: %+v", i, res)
		}
		if got := gitT(t, r.n.dir, "rev-parse", "HEAD"); got != head {
			t.Fatalf("node checked out %s, HEAD is %s", got, head)
		}
	}
	if !strings.Contains(r.logs.String(), "ok  example.com/pkg") {
		t.Fatal("the step's output did not stream back")
	}
}

// A grant naming another node key: the handshake fails, since the node at the
// endpoint cannot prove that key.
func TestRemoteRefusesANodeThatIsNotTheGrantsKey(t *testing.T) {
	r := newRig(t)
	other, err := quiclink.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	r.p.nodeKey = other.Digest
	if _, err := r.run(t); !errors.Is(err, quiclink.ErrNodeKey) {
		t.Fatalf("got %v, want ErrNodeKey", err)
	}
}

// Every grant the agent must not act on is refused before any dial.
func TestRemoteRefusesAGrantItDidNotAskFor(t *testing.T) {
	cases := map[string]func(*platform, map[string]any){
		"expired":         func(_ *platform, c map[string]any) { c["exp"] = float64(time.Now().Add(-time.Second).Unix()) },
		"other workspace": func(_ *platform, c map[string]any) { c["workspace_id"] = "8a7f6b1e-0000-4000-8000-000000000001" },
		"forged endpoint": func(_ *platform, c map[string]any) { c["agent_endpoint"] = "198.51.100.66:40000" },
		"other sha":       func(_ *platform, c map[string]any) { c["sha"] = strings.Repeat("e", 40) },
		"other step":      func(_ *platform, c map[string]any) { c["step"] = "deploy" },
		"other agent key": func(_ *platform, c map[string]any) { c["agent_key_digest"] = strings.Repeat("a", 64) },
		"no node key":     func(_ *platform, c map[string]any) { c["node_key_digest"] = "" },
		"forged signature": func(p *platform, _ map[string]any) {
			p.signer, _ = mldsa.GenerateKey(mldsa.MLDSA65())
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.p.edit = func(c map[string]any) { edit(r.p, c) }
			if _, err := r.run(t); !errors.Is(err, workspacelink.ErrGrant) {
				t.Fatalf("got %v, want a grant refusal", err)
			}
			if r.dials.Load() != 0 {
				t.Fatal("dialed the node with a refused grant")
			}
		})
	}
}

// A workspace that is still starting is asked again, then given up on.
func TestRemoteAsksAgainWhileTheNodeIsNotPolling(t *testing.T) {
	r := newRig(t)
	r.p.notPolled = 2
	if _, err := r.run(t); err != nil {
		t.Fatal(err)
	}
	r.p.notPolled = attempts
	if _, err := r.run(t); !errors.Is(err, ErrNotPolling) {
		t.Fatalf("got %v", err)
	}
}

// An uncommitted edit is refused: the workspace runs the commit.
func TestRemoteRefusesADirtyTree(t *testing.T) {
	r := newRig(t)
	if err := os.WriteFile(filepath.Join(r.target.RepoDir, "a.go"), []byte("edited\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.run(t); err == nil || !strings.Contains(err.Error(), "commit them first") {
		t.Fatalf("got %v", err)
	}
}

// A node that answers for another commit or tree, or returns another
// commit's record, is not believed.
func TestRemoteRefusesANodeAnsweringForAnotherSha(t *testing.T) {
	dir := repoWithCommit(t, "a.go")
	head := gitT(t, dir, "rev-parse", "HEAD")
	tree, err := workspacelink.TreeDigest(context.Background(), dir, head)
	if err != nil {
		t.Fatal(err)
	}
	other := strings.Repeat("e", 40)
	exit := 0
	good := workspacelink.Ack{Sha: head, TreeSHA256: tree, ExitCode: &exit}
	cases := map[string]struct {
		run     workspacelink.Ack
		record  workspacejob.Record
		believe bool
	}{
		"an honest node":           {good, workspacejob.Record{Sha: head, Step: "test"}, true},
		"run ack for another sha":  {workspacelink.Ack{Sha: other, TreeSHA256: tree, ExitCode: &exit}, workspacejob.Record{Sha: head, Step: "test"}, false},
		"run ack for another tree": {workspacelink.Ack{Sha: head, TreeSHA256: strings.Repeat("f", 64), ExitCode: &exit}, workspacejob.Record{Sha: head, Step: "test"}, false},
		"run ack without exit":     {workspacelink.Ack{Sha: head, TreeSHA256: tree}, workspacejob.Record{Sha: head, Step: "test"}, false},
		"killed nobody cancelled":  {workspacelink.Ack{Sha: head, TreeSHA256: tree, ExitStatus: workspacelink.ExitKilled}, workspacejob.Record{Sha: head, Step: "test"}, false},
		"unknown exit status":      {workspacelink.Ack{Sha: head, TreeSHA256: tree, ExitCode: &exit, ExitStatus: "vanished"}, workspacejob.Record{Sha: head, Step: "test"}, false},
		"record for another sha":   {good, workspacejob.Record{Sha: other, Step: "test"}, false},
		"record for another step":  {good, workspacejob.Record{Sha: head, Step: "lint"}, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			agent, nodeEnd := net.Pipe()
			t.Cleanup(func() { _ = agent.Close(); _ = nodeEnd.Close() })
			go fakeNode(nodeEnd, head, c.run, c.record)
			res := &Result{Sha: head, Step: "test", TreeSHA256: tree}
			g := workspacelink.Grant{Sha: head, Step: "test"}
			if err := start(context.Background(), agent, dir, "tok", g, res); err != nil {
				t.Fatal(err)
			}
			r := newRun(agent, res, agent.Close)
			go r.read()
			go func() { _, _ = io.Copy(io.Discard, r.Log()) }()
			_, err := r.Collect(context.Background())
			if believed := errors.Is(err, ErrUnsigned); believed != c.believe {
				t.Fatalf("believed=%v (%v), want %v", believed, err, c.believe)
			}
		})
	}
}

// Kill ends a running step as killed, the deadline as timed-out, and a
// second launch to a workspace with a live job is busy.
func TestRemoteKillAndDeadline(t *testing.T) {
	r := newRig(t)
	r.target.Step = "slow"
	job, err := r.start(t, LaunchSpec{})
	if err != nil {
		t.Fatal(err)
	}
	var not *Unavailable
	if err := (&Compute{}).Available(context.Background(), &r.target); !errors.As(err, &not) || not.Reason != ReasonNotReady {
		t.Fatalf("Available told the Runner %v; want %s until Cancel and node signing land", err, ReasonNotReady)
	}
	if _, err := (&Compute{}).Launch(context.Background(), &r.target, LaunchSpec{}); !errors.As(err, &not) || not.Reason != ReasonNotReady {
		t.Fatalf("Launch for the Runner: %v", err)
	}
	waitLine(t, job.Log())
	// Kill waits for the node: while the cancelled step has not returned,
	// Kill does not either; once it returns, Kill does, and the exit is killed.
	r.n.hold.Store(true)
	killed := make(chan struct{})
	go func() { _ = job.Kill(context.Background()); close(killed) }()
	for deadline := time.Now().Add(5 * time.Second); !r.n.ended.Load(); {
		if time.Now().After(deadline) {
			t.Fatal("the node's step never saw the Cancel")
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case <-killed:
		t.Fatal("Kill returned before the node's step ended")
	case <-time.After(300 * time.Millisecond):
	}
	close(r.n.release)
	select {
	case <-killed:
	case <-time.After(5 * time.Second):
		t.Fatal("Kill did not return once the node confirmed")
	}
	if ex, err := job.Wait(context.Background()); err != nil || ex.Status != Killed {
		t.Fatalf("got %+v, %v; want killed", ex, err)
	}
	r2 := newRig(t)
	r2.target.Step = "slow"
	c := &Compute{Config: r2.cfg}
	job, err = c.Start(context.Background(), &r2.target, LaunchSpec{Deadline: time.Now().Add(time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	var busy *Unavailable
	if err := c.Available(context.Background(), &r2.target); !errors.As(err, &busy) || busy.Reason != "busy" {
		t.Fatalf("a second job to a busy workspace: %v", err)
	}
	go func() { _, _ = io.Copy(io.Discard, job.Log()) }()
	if ex, err := job.Wait(context.Background()); err != nil || ex.Status != TimedOut {
		t.Fatalf("got %+v, %v; want timed-out", ex, err)
	}
}

func waitLine(t *testing.T, r io.Reader) {
	t.Helper()
	b := make([]byte, 1)
	if _, err := r.Read(b); err != nil {
		t.Fatal(err)
	}
}

// fakeNode answers an Offer as already at sha, then a Run and a Fetch with
// what it is given.
func fakeNode(rw io.ReadWriter, sha string, runAck workspacelink.Ack, rec workspacejob.Record) {
	lim := workspacelink.StandardLimits
	ack := func(a workspacelink.Ack) {
		b, _ := json.Marshal(a)
		_ = workspacelink.WriteFrame(rw, lim, workspacelink.TypeAck, b)
	}
	for {
		h, err := workspacelink.ReadHeader(rw, lim)
		if err != nil {
			return
		}
		if _, err := workspacelink.ReadPayload(rw, h); err != nil {
			return
		}
		switch h.Type {
		case workspacelink.TypeOffer:
			ack(workspacelink.Ack{WorkspaceSha: sha})
		case workspacelink.TypeRun:
			_ = workspacelink.WriteFrame(rw, lim, workspacelink.TypeStream, []byte("out\n"))
			ack(runAck)
		case workspacelink.TypeFetch:
			b, _ := json.Marshal(rec)
			_ = workspacelink.WriteFrame(rw, lim, workspacelink.TypeFetch, b)
		}
	}
}

// A grant that arrives after the Runner's deadline starts nothing: the node
// is never sent Run.
func TestRemoteLateGrantStartsNoStep(t *testing.T) {
	r := newRig(t)
	r.p.delay = 300 * time.Millisecond
	if _, err := r.start(t, LaunchSpec{Deadline: time.Now().Add(100 * time.Millisecond)}); err == nil {
		t.Fatal("started a step after the deadline")
	}
	time.Sleep(200 * time.Millisecond)
	if n := r.n.runs.Load(); n != 0 {
		t.Fatalf("the node was asked to run %d steps after the deadline", n)
	}
}
