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

// Package workspaceremote is the agent's end of `cilock run --remote`
// (docs/design/planned/pushgate-compute/c6e.md): reflect a UDP socket off the
// platform's reflector, ask the platform for a grant with that endpoint
// (judge-api compute_grant_request.go), dial the workspace node directly over
// quiclink, send the commits the node lacks, run the step, stream its output,
// and fetch the node's toolchain record. The bearer token goes to the platform
// only; the node sees a fresh per-grant link key and nothing else of the agent.
package workspaceremote

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/workspacejob"
	"github.com/aflock-ai/rookery/cilock/internal/workspacelink"
	"github.com/aflock-ai/rookery/cilock/internal/workspacelink/quiclink"
)

const (
	grantPath = "/api/compute/grant"
	jwksPath  = "/api/compute/grant/jwks"
	// maxAnswer bounds every platform answer cilock reads.
	maxAnswer = 64 << 10
	// attempts is how many times a "node_not_polling" answer is retried: a
	// stopped workspace takes seconds to start polling (C6E-D4).
	attempts = 6
)

// Config is one remote run.
type Config struct {
	PlatformURL string // origin, e.g. https://platform.testifysec.com
	Bearer      Bearer // who asks for the grant; sent to the platform, never to the node
	TenantID    string
	WorkspaceID string
	Step        string
	RepoDir     string
	Reflector   net.Addr  // the platform's STUN reflector
	Notices     io.Writer // cilock's own progress lines (a retry); the step's output is Handle.Log
	HTTP        *http.Client
	Now         func() time.Time

	dial dialFunc // test seam; nil is quiclink.DialWorkspace
}

// Result is what the agent saw of the run, and the predicate of the
// collection's workspace-remote attestation. Its trust label is Declared
// (pushgate-agent-policy-contract.md, trust labels): the agent signs it and
// did not observe the execution, so no release may credit it as node or
// ALPS 2 evidence (C6E-D8). The exit code, workspace sha and toolchain record
// are the node's unsigned word.
type Result struct {
	Trust          string `json:"trust"` // always TrustDeclared
	WorkspaceID    string `json:"workspace_id"`
	GrantID        string `json:"grant_id"`
	Step           string `json:"step"`
	Sha            string `json:"sha"`
	TreeSHA256     string `json:"tree_sha256"`
	AgentKeyDigest string `json:"agent_key_digest"`
	NodeKeyDigest  string `json:"node_key_digest"`
	NodeEndpoint   string `json:"node_endpoint"`
	WorkspaceSha   string `json:"workspace_sha,omitempty"` // the node's checkout before the run
	// Objects is how the commits travelled: "none" (the node was at the
	// sha), "incremental" or "full".
	Objects      string `json:"objects"`
	BundleBytes  int64  `json:"bundle_bytes"`
	ExitCode     int    `json:"exit_code"`
	OutputSHA256 string `json:"output_sha256"`
	// NodeReportedToolchain is the record the node returned on Fetch,
	// unsigned by the node.
	NodeReportedToolchain workspacejob.Record `json:"node_reported_toolchain"`
}

// TrustDeclared is Result.Trust.
const TrustDeclared = "declared"

type dialFunc func(ctx context.Context, pc net.PacketConn, reflector net.Addr, id *quiclink.Identity, ask quiclink.GrantRequest) (io.ReadWriter, func() error, quiclink.Answer, error)

func quicDial(ctx context.Context, pc net.PacketConn, reflector net.Addr, id *quiclink.Identity, ask quiclink.GrantRequest) (io.ReadWriter, func() error, quiclink.Answer, error) {
	l, ans, err := quiclink.DialWorkspace(ctx, pc, reflector, id, ask)
	if err != nil {
		return nil, nil, ans, err
	}
	return l.Stream, l.Close, ans, nil
}

// ErrNotPolling means the workspace took no request in the platform's wait.
var ErrNotPolling = errors.New("workspaceremote: the workspace did not ask for work in time")

// launch asks for a grant and dials until a node answers, then offers the
// grant, sends the commits the node lacks and starts the step. The returned
// run is reading the node's frames.
func (c Config) launch(ctx context.Context, want string) (*Run, error) {
	sha, err := cleanHead(ctx, c.RepoDir)
	if err != nil {
		return nil, err
	}
	if want != "" && want != sha {
		return nil, fmt.Errorf("workspaceremote: HEAD is %s, the job is for %s", sha, want)
	}
	tree, err := workspacelink.TreeDigest(ctx, c.RepoDir, sha)
	if err != nil {
		return nil, err
	}
	keys, err := c.jwks(ctx)
	if err != nil {
		return nil, err
	}
	dial := c.dial
	if dial == nil {
		dial = quicDial
	}
	for try := 1; ; try++ {
		r, err := c.attempt(ctx, dial, keys, sha, tree)
		if !errors.Is(err, ErrNotPolling) || try == attempts {
			return r, err
		}
		_, _ = fmt.Fprintf(orDiscard(c.Notices), "cilock: workspace %s is not polling yet (try %d of %d); asking again\n", c.WorkspaceID, try, attempts)
	}
}

func (c Config) attempt(ctx context.Context, dial dialFunc, keys workspacelink.KeySet, sha, tree string) (*Run, error) {
	id, err := quiclink.NewIdentity()
	if err != nil {
		return nil, err
	}
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{}) // the C0 stack is IPv4 only (pushgate-compute.md 4.6)
	if err != nil {
		return nil, err
	}
	res := &Result{Trust: TrustDeclared, WorkspaceID: c.WorkspaceID, Step: c.Step, Sha: sha, TreeSHA256: tree, AgentKeyDigest: id.Digest}
	var g workspacelink.Grant
	ask := func(ctx context.Context, mine netip.AddrPort) (quiclink.Answer, error) {
		tok, nodeEP, err := c.requestGrant(ctx, id.Digest, mine.String(), sha)
		if err != nil {
			return quiclink.Answer{}, err
		}
		if g, err = (workspacelink.JWSVerifier{Keys: keys}).Verify(ctx, tok); err != nil {
			return quiclink.Answer{}, fmt.Errorf("%w: token not verified: %v", workspacelink.ErrGrant, err)
		}
		if err := c.checkGrant(g, id.Digest, mine.String(), sha); err != nil {
			return quiclink.Answer{}, err
		}
		return quiclink.Answer{Token: tok, NodeKeyDigest: g.NodeKeyDigest, NodeEndpoint: nodeEP}, nil
	}
	rw, closeLink, ans, err := dial(ctx, pc, c.Reflector, id, ask)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	res.GrantID, res.NodeKeyDigest, res.NodeEndpoint = g.ID, ans.NodeKeyDigest, ans.NodeEndpoint
	r := newRun(rw, res, func() error { err := closeLink(); _ = pc.Close(); return err })
	if err := start(ctx, rw, c.RepoDir, ans.Token, g, res); err != nil {
		_ = r.close()
		return nil, err
	}
	go r.read()
	return r, nil
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// checkGrant is the agent's check of a verified grant before it dials: the
// grant is for this workspace, this link key, the endpoint this socket
// reflected (the only one the node will punch toward), this sha and step, and
// it has not expired. Every field the dial depends on is compared.
func (c Config) checkGrant(g workspacelink.Grant, agentKey, agentEP, sha string) error {
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	switch {
	case g.ID == "":
		return grantErr("it has no id")
	case g.WorkspaceID != c.WorkspaceID:
		return grantErr("it is for workspace %q, not %q", g.WorkspaceID, c.WorkspaceID)
	case g.AgentKeyDigest != agentKey:
		return grantErr("it names agent key %q, not this link's %s", g.AgentKeyDigest, agentKey)
	case g.AgentEndpoint != agentEP:
		return grantErr("it names agent endpoint %q, this socket reflected %s", g.AgentEndpoint, agentEP)
	case g.Sha != sha:
		return grantErr("it is for commit %q, not HEAD %s", g.Sha, sha)
	case g.Step != c.Step:
		return grantErr("it is for step %q, not %q", g.Step, c.Step)
	case !hex64.MatchString(g.NodeKeyDigest):
		return grantErr("its node key digest %q is malformed", g.NodeKeyDigest)
	case !now.Before(g.ExpiresAt):
		return grantErr("it expired at %s", g.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return nil
}

func grantErr(format string, args ...any) error {
	return fmt.Errorf("%w: refusing the platform's grant: %s", workspacelink.ErrGrant, fmt.Sprintf(format, args...))
}

func (c Config) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

func (c Config) jwks(ctx context.Context) (workspacelink.KeySet, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.PlatformURL+jwksPath, nil)
	if err != nil {
		return nil, err
	}
	body, status, err := c.do(req)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("workspaceremote: %s answered %d: %s", jwksPath, status, platformError(body))
	}
	return workspacelink.ParseJWKS(body)
}

func (c Config) requestGrant(ctx context.Context, agentKey, agentEP, sha string) (token, nodeEP string, err error) {
	if c.Bearer == nil {
		return "", "", errors.New("workspaceremote: no credential to ask for a grant with")
	}
	in, err := json.Marshal(map[string]string{
		"tenant_id": c.TenantID, "workspace_id": c.WorkspaceID, "agent_key_digest": agentKey,
		"agent_endpoint": agentEP, "sha": sha, "step": c.Step,
	})
	if err != nil {
		return "", "", err
	}
	// A bearer the carrier refuses with 401 lapsed or was revoked: one fresh
	// one is asked for, and a second 401 is final.
	var body []byte
	var status int
	for _, fresh := range []bool{false, true} {
		bearer, err := c.Bearer.Bearer(ctx, fresh)
		if err != nil {
			return "", "", err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.PlatformURL+grantPath, bytes.NewReader(in))
		if err != nil {
			return "", "", err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+bearer)
		if body, status, err = c.do(req); err != nil {
			return "", "", err
		}
		if status != http.StatusUnauthorized {
			break
		}
	}
	var out struct {
		Token        string `json:"token"`
		NodeEndpoint string `json:"node_endpoint"`
		Error        string `json:"error"`
	}
	_ = json.Unmarshal(body, &out)
	switch {
	case status == http.StatusServiceUnavailable && out.Error == "node_not_polling":
		return "", "", ErrNotPolling
	case status != http.StatusOK:
		return "", "", fmt.Errorf("workspaceremote: the platform refused the grant (%d): %s", status, platformError(body))
	case out.Token == "":
		return "", "", errors.New("workspaceremote: the platform's answer has no grant")
	}
	return out.Token, out.NodeEndpoint, nil
}

func (c Config) do(req *http.Request) ([]byte, int, error) { return readAnswer(c.client(), req) }

// readAnswer sends req and reads at most maxAnswer bytes of the answer.
func readAnswer(client *http.Client, req *http.Request) ([]byte, int, error) {
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return nil, 0, err
	}
	if len(body) > maxAnswer {
		return nil, 0, fmt.Errorf("workspaceremote: %s answered more than %d bytes", req.URL.Path, maxAnswer)
	}
	return body, resp.StatusCode, nil
}

// platformError is the platform's error code and remediation, for a message.
func platformError(body []byte) string {
	var e struct{ Error, Remediation string }
	if json.Unmarshal(body, &e) != nil || e.Error == "" {
		return strings.ToValidUTF8(string(body[:min(len(body), 200)]), "")
	}
	return e.Error + ": " + e.Remediation
}

// cleanHead is HEAD, refused when a tracked file differs from it: the node
// runs the commit, so an uncommitted edit would not be what ran.
func cleanHead(ctx context.Context, dir string) (string, error) {
	sha, err := git(ctx, dir, "rev-parse", "--verify", "HEAD^{commit}")
	if err != nil {
		return "", err
	}
	dirty, err := git(ctx, dir, "status", "--porcelain=v1", "--untracked-files=no")
	if err != nil {
		return "", err
	}
	if dirty != "" {
		return "", errors.New("workspaceremote: tracked files differ from HEAD; commit them first, since the workspace runs the commit and nothing uncommitted")
	}
	return sha, nil
}

func git(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...) //nolint:gosec // fixed program; arguments are built here
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(errb.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

// start is the session up to the step: Offer, PushObjects when the node
// lacks the sha, then Run. Every acknowledgement must name the grant's sha
// and the tree digest of the agent's own checkout.
func start(ctx context.Context, rw io.ReadWriter, dir, token string, g workspacelink.Grant, res *Result) error {
	lim := workspacelink.StandardLimits
	if err := workspacelink.WriteFrame(rw, lim, workspacelink.TypeOffer, []byte(token)); err != nil {
		return err
	}
	var ack workspacelink.Ack
	if err := readAck(rw, &ack); err != nil {
		return err
	}
	res.WorkspaceSha, res.Objects = ack.WorkspaceSha, "none"
	if ack.WorkspaceSha != g.Sha {
		if err := pushObjects(ctx, rw, dir, g.Sha, ack.WorkspaceSha, res); err != nil {
			return err
		}
		if err := readAck(rw, &ack); err != nil {
			return err
		}
		if err := sameRun(ack, res); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("workspaceremote: not starting the step: %w", err)
	}
	return workspacelink.WriteFrame(rw, lim, workspacelink.TypeRun, []byte(g.Step))
}

// read passes the step's stream to Log until the node acknowledges the run,
// and records the exit. A link that ends because Kill or the deadline closed
// it is that exit, not an error.
func (r *Run) read() {
	defer close(r.done)
	defer func() { _ = r.pw.Close() }()
	out := sha256.New()
	logs := io.Writer(r.pw)
	for {
		t, payload, err := readFrame(r.rw)
		switch {
		case err != nil && r.timedOut.Load():
			r.exit = Exit{Status: TimedOut}
			return
		case err != nil && r.killed.Load():
			r.exit = Exit{Status: Killed}
			return
		case err != nil:
			r.err = err
			return
		}
		if t == workspacelink.TypeStream {
			_, _ = out.Write(payload)
			if _, werr := logs.Write(payload); werr != nil {
				logs = io.Discard // the reader went away; keep draining the link
			}
			continue
		}
		r.res.OutputSHA256 = hex.EncodeToString(out.Sum(nil))
		r.exit, r.err = r.answer(t, payload)
		return
	}
}

// answer judges the frame that ended the run's stream: an ack for this run's
// commit and tree, exited with a code, or killed on a Cancel this end sent.
func (r *Run) answer(t workspacelink.Type, payload []byte) (Exit, error) {
	var ack workspacelink.Ack
	switch {
	case t != workspacelink.TypeAck:
		return Exit{}, fmt.Errorf("workspaceremote: node sent %s during the run", t)
	case json.Unmarshal(payload, &ack) != nil:
		return Exit{}, errors.New("workspaceremote: node's ack does not parse")
	}
	if err := sameRun(ack, r.res); err != nil {
		return Exit{}, err
	}
	switch {
	case ack.ExitStatus == workspacelink.ExitKilled && ack.ExitCode != nil:
		return Exit{}, errors.New("workspaceremote: node reported a killed run with an exit code")
	case ack.ExitStatus == workspacelink.ExitKilled && r.timedOut.Load():
		return Exit{Status: TimedOut}, nil
	case ack.ExitStatus == workspacelink.ExitKilled && r.killed.Load():
		return Exit{Status: Killed}, nil
	case ack.ExitStatus == workspacelink.ExitKilled:
		// The node ends a step only on a Cancel this end sent.
		return Exit{}, errors.New("workspaceremote: node reported a run killed that this end never cancelled")
	case ack.ExitStatus != "" && ack.ExitStatus != workspacelink.ExitExited:
		return Exit{}, errors.New("workspaceremote: node's ack names an unknown exit status")
	case ack.ExitCode == nil:
		return Exit{}, errors.New("workspaceremote: node acknowledged the run without an exit code")
	}
	code := *ack.ExitCode
	r.res.ExitCode = code
	return Exit{Status: Exited, Code: &code}, nil
}

// collect fetches the node's toolchain record, which must be for this sha
// and step.
func (r *Run) collect() error {
	if err := workspacelink.WriteFrame(r.rw, workspacelink.StandardLimits, workspacelink.TypeFetch, nil); err != nil {
		return err
	}
	t, payload, err := readFrame(r.rw)
	if err != nil {
		return err
	}
	if t != workspacelink.TypeFetch {
		return fmt.Errorf("workspaceremote: node answered fetch with %s", t)
	}
	var rec workspacejob.Record
	if err := json.Unmarshal(payload, &rec); err != nil {
		return fmt.Errorf("workspaceremote: node's toolchain record: %w", err)
	}
	if rec.Sha != r.res.Sha || rec.Step != r.res.Step {
		return fmt.Errorf("workspaceremote: node's toolchain record is for %q at %q, the run was %q at %s", rec.Step, rec.Sha, r.res.Step, r.res.Sha)
	}
	r.res.NodeReportedToolchain = rec
	return nil
}

// sameRun refuses an acknowledgement for another commit or another tree.
func sameRun(ack workspacelink.Ack, res *Result) error {
	if ack.Sha != res.Sha || ack.TreeSHA256 != res.TreeSHA256 {
		return fmt.Errorf("workspaceremote: node acknowledged commit %q tree %q, the grant's is %s tree %s", ack.Sha, ack.TreeSHA256, res.Sha, res.TreeSHA256)
	}
	return nil
}

func orDiscard(w io.Writer) io.Writer {
	if w == nil {
		return io.Discard
	}
	return w
}

// readFrame reads one node frame; a refusal is returned as an error.
func readFrame(r io.Reader) (workspacelink.Type, []byte, error) {
	h, err := workspacelink.ReadHeader(r, workspacelink.StandardLimits)
	if err != nil {
		return 0, nil, err
	}
	if h.Type == workspacelink.TypePushObjects {
		return 0, nil, errors.New("workspaceremote: node sent objects")
	}
	b, err := workspacelink.ReadPayload(r, h)
	if err != nil {
		return 0, nil, err
	}
	if h.Type == workspacelink.TypeRefusal {
		var ref workspacelink.Refusal
		_ = json.Unmarshal(b, &ref)
		return 0, nil, fmt.Errorf("workspaceremote: node refused (%s): %s", ref.Code, ref.Message)
	}
	return h.Type, b, nil
}

func readAck(r io.Reader, ack *workspacelink.Ack) error {
	t, b, err := readFrame(r)
	if err != nil {
		return err
	}
	if t != workspacelink.TypeAck {
		return fmt.Errorf("workspaceremote: node sent %s, want ack", t)
	}
	*ack = workspacelink.Ack{}
	return json.Unmarshal(b, ack)
}

// pushObjects sends a bundle of sha, excluding what the node already has
// when this repository knows the node's commit. git bundle needs a ref for
// the head side, so a temporary one is made and deleted (pushgate-compute.md
// 4.6). When sha is an ancestor of the node's commit the bundle holds sha
// alone, over its parents.
func pushObjects(ctx context.Context, w io.Writer, dir, sha, have string, res *Result) error {
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	ref := "refs/cilock-remote/" + hex.EncodeToString(nonce[:])
	if _, err := git(ctx, dir, "update-ref", ref, sha, ""); err != nil {
		return err
	}
	defer func() { _, _ = git(context.WithoutCancel(ctx), dir, "update-ref", "-d", ref, sha) }()
	tmp, err := os.MkdirTemp("", "cilock-remote-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	path := filepath.Join(tmp, "out.bundle")
	excl, how, err := exclusions(ctx, dir, sha, have)
	if err != nil {
		return err
	}
	args := append([]string{"bundle", "create", path, ref}, excl...)
	res.Objects = how
	if _, err := git(ctx, dir, args...); err != nil {
		return err
	}
	f, err := os.Open(path) //nolint:gosec // a file this function just wrote under its own temp directory
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	res.BundleBytes = fi.Size()
	if err := workspacelink.WriteHeader(w, workspacelink.StandardLimits, workspacelink.TypePushObjects, fi.Size()); err != nil {
		return err
	}
	_, err = io.Copy(w, f)
	return err
}

// exclusions is what the bundle may leave out because the node has it: its
// own commit when this repository knows it, or only the parents of sha when
// sha is an ancestor of the node's commit. It names how the objects travel.
func exclusions(ctx context.Context, dir, sha, have string) ([]string, string, error) {
	if have == "" || !hex40or64(have) {
		return nil, "full", nil
	}
	if _, err := git(ctx, dir, "cat-file", "-e", have+"^{commit}"); err != nil {
		return nil, "full", nil //nolint:nilerr // the node is at a commit this repository lacks: send everything
	}
	if _, err := git(ctx, dir, "merge-base", "--is-ancestor", sha, have); err != nil {
		return []string{"^" + have}, "incremental", nil //nolint:nilerr // not an ancestor: exclude what the node holds
	}
	parents, err := git(ctx, dir, "rev-parse", sha+"^@")
	if err != nil {
		return nil, "", err
	}
	var out []string
	for _, p := range strings.Fields(parents) {
		out = append(out, "^"+p)
	}
	return out, "incremental", nil
}

var objectID = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

func hex40or64(s string) bool { return objectID.MatchString(s) }
