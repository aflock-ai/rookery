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

package workspacelink

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	testWorkspace = "ws-1"
	testKey       = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

var testNow = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	c := exec.Command("git", append([]string{"-C", dir}, args...)...)
	c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com",
		"GIT_AUTHOR_DATE=2026-12-07T00:00:00Z", "GIT_COMMITTER_DATE=2026-12-07T00:00:00Z")
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func initRepo(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	git(t, d, "init", "-q", "-b", "main")
	return d
}

func commit(t *testing.T, dir, file, content string) string {
	t.Helper()
	p := filepath.Join(dir, file)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "c "+content)
	return git(t, dir, "rev-parse", "HEAD")
}

func bundleOf(t *testing.T, dir string, args ...string) []byte {
	t.Helper()
	out := filepath.Join(t.TempDir(), "x.bundle")
	git(t, dir, append([]string{"bundle", "create", out}, args...)...)
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fakeVerifier maps a token to a grant, or an error for an unknown token.
type fakeVerifier map[string]Grant

func (f fakeVerifier) Verify(_ context.Context, tok string) (Grant, error) {
	g, ok := f[tok]
	if !ok {
		return Grant{}, errors.New("bad signature")
	}
	return g, nil
}

func grantFor(id, sha, step string) Grant {
	return Grant{ID: id, WorkspaceID: testWorkspace, NodeKeyDigest: testKey, Sha: sha, Step: step, ExpiresAt: testNow.Add(5 * time.Minute)}
}

func newNode(t *testing.T, repoDir string, grants ...Grant) *Node {
	v := fakeVerifier{}
	for _, g := range grants {
		v["tok-"+g.ID] = g
	}
	return &Node{
		WorkspaceID: testWorkspace, NodeKeyDigest: testKey, RepoDir: repoDir, TmpDir: t.TempDir(),
		Verifier: v, Now: func() time.Time { return testNow },
		Step: func(_ context.Context, _, _, step string) ([]string, error) {
			if step == "test" {
				return []string{"sh", "-c", "echo ran"}, nil
			}
			return nil, errors.New("no such step in the workspace file")
		},
		Run: func(_ context.Context, _ string, argv []string, logs io.Writer) (int, error) {
			fmt.Fprintf(logs, "argv=%v\n", argv)
			return 3, nil
		},
		Results: func(_ context.Context, sha, step string) ([]byte, error) {
			return []byte("results for " + sha + "/" + step), nil
		},
	}
}

type frame struct {
	Typ Type
	P   []byte
}

type script struct{ buf bytes.Buffer }

func (s *script) send(t Type, p string) *script {
	if err := WriteFrame(&s.buf, Limits{MaxBundle: 1 << 30, MaxResults: 1 << 20}, t, []byte(p)); err != nil {
		panic(err)
	}
	return s
}

func (s *script) bundle(b []byte) *script {
	s.buf.Write(hdr(byte(TypePushObjects), uint32(len(b))))
	s.buf.Write(b)
	return s
}

// serve runs the node over the script and returns every frame it wrote.
func serve(t *testing.T, n *Node, s *script) ([]frame, error) {
	t.Helper()
	var out bytes.Buffer
	err := n.Serve(context.Background(), struct {
		io.Reader
		io.Writer
	}{&s.buf, &out})
	var frames []frame
	for {
		h, herr := ReadHeader(&out, StandardLimits)
		if herr != nil {
			break
		}
		p, perr := ReadPayload(&out, h)
		if perr != nil {
			t.Fatal(perr)
		}
		frames = append(frames, frame{h.Type, p})
	}
	return frames, err
}

func ack(t *testing.T, f frame) Ack {
	t.Helper()
	if f.Typ != TypeAck {
		t.Fatalf("frame is %s %q, want ack", f.Typ, f.P)
	}
	var a Ack
	if err := json.Unmarshal(f.P, &a); err != nil {
		t.Fatal(err)
	}
	return a
}

func refusal(t *testing.T, frames []frame, code, contains string) {
	t.Helper()
	if len(frames) == 0 {
		t.Fatalf("no frames; want refusal %s", code)
	}
	f := frames[len(frames)-1]
	if f.Typ != TypeRefusal {
		t.Fatalf("last frame is %s %q, want refusal %s", f.Typ, f.P, code)
	}
	var r Refusal
	if err := json.Unmarshal(f.P, &r); err != nil {
		t.Fatalf("refusal is not JSON: %q", f.P)
	}
	if r.Code != code || !strings.Contains(r.Message, contains) {
		t.Fatalf("refusal = %+v, want code %s containing %q", r, code, contains)
	}
}

// wantTreeDigest recomputes the digest from the files on disk, independently
// of git's object reads.
func wantTreeDigest(t *testing.T, dir string) string {
	t.Helper()
	files := strings.Split(strings.TrimRight(git(t, dir, "ls-files", "-z"), "\x00"), "\x00")
	h := sha256.New()
	for _, p := range files {
		b, err := os.ReadFile(filepath.Join(dir, p))
		if err != nil {
			t.Fatal(err)
		}
		c := sha256.Sum256(b)
		fmt.Fprintf(h, "100644 %d:%s %s\n", len(p), p, hex.EncodeToString(c[:]))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func TestFullBundleThenRunAndFetch(t *testing.T) {
	src := initRepo(t)
	commit(t, src, "a.txt", "one")
	sha := commit(t, src, "dir/b.txt", "two")
	nodeDir := initRepo(t)
	g := grantFor("g1", sha, "test")
	n := newNode(t, nodeDir, g)

	frames, err := serve(t, n, (&script{}).send(TypeOffer, "tok-g1").bundle(bundleOf(t, src, "HEAD")).
		send(TypeRun, "test").send(TypeFetch, ""))
	if err != nil {
		t.Fatalf("serve: %v", err)
	}
	if len(frames) != 5 {
		t.Fatalf("got %d frames: %v", len(frames), frames)
	}
	if a := ack(t, frames[0]); a.WorkspaceSha != "" {
		t.Errorf("empty node offered %q", a.WorkspaceSha)
	}
	push := ack(t, frames[1])
	if push.Sha != sha || push.TreeSHA256 != wantTreeDigest(t, nodeDir) {
		t.Errorf("push ack %+v, want sha %s digest %s", push, sha, wantTreeDigest(t, nodeDir))
	}
	if got := git(t, nodeDir, "rev-parse", "HEAD"); got != sha {
		t.Errorf("node HEAD = %s, want %s", got, sha)
	}
	if frames[2].Typ != TypeStream || !strings.Contains(string(frames[2].P), "argv=[sh -c echo ran]") {
		t.Errorf("stream frame = %v %q", frames[2].Typ, frames[2].P)
	}
	run := ack(t, frames[3])
	if run.ExitCode == nil || *run.ExitCode != 3 || run.TreeSHA256 != push.TreeSHA256 {
		t.Errorf("run ack %+v", run)
	}
	if frames[4].Typ != TypeFetch || string(frames[4].P) != "results for "+sha+"/test" {
		t.Errorf("fetch frame = %v %q", frames[4].Typ, frames[4].P)
	}
}

func TestIncrementalBundle(t *testing.T) {
	src := initRepo(t)
	c1 := commit(t, src, "a.txt", "one")
	nodeDir := initRepo(t)
	nodeSrv := newNode(t, nodeDir, grantFor("g1", c1, "test"))
	if _, err := serve(t, nodeSrv, (&script{}).send(TypeOffer, "tok-g1").bundle(bundleOf(t, src, "HEAD"))); err != nil {
		t.Fatal(err)
	}
	c2 := commit(t, src, "a.txt", "two")
	nodeSrv.Verifier.(fakeVerifier)["tok-g2"] = grantFor("g2", c2, "test")

	inc := bundleOf(t, src, c1+"..HEAD")
	full := bundleOf(t, src, "HEAD")
	if len(inc) >= len(full) {
		t.Fatalf("incremental bundle (%d) is not smaller than full (%d)", len(inc), len(full))
	}
	frames, err := serve(t, nodeSrv, (&script{}).send(TypeOffer, "tok-g2").bundle(inc))
	if err != nil {
		t.Fatal(err)
	}
	if a := ack(t, frames[0]); a.WorkspaceSha != c1 {
		t.Errorf("offer answered %q, want the checked-out %s", a.WorkspaceSha, c1)
	}
	if a := ack(t, frames[1]); a.Sha != c2 || a.TreeSHA256 != wantTreeDigest(t, nodeDir) {
		t.Errorf("push ack %+v", a)
	}
	if got := git(t, nodeDir, "rev-parse", "HEAD"); got != c2 {
		t.Errorf("node HEAD = %s, want %s", got, c2)
	}
}

func TestBundleRefusals(t *testing.T) {
	src := initRepo(t)
	c1 := commit(t, src, "a.txt", "one")
	c2 := commit(t, src, "a.txt", "two")
	c3 := commit(t, src, "a.txt", "three")

	t.Run("bundle does not reach the grant's sha", func(t *testing.T) {
		nodeDir := initRepo(t)
		n := newNode(t, nodeDir, grantFor("g1", c2, "test"))
		// HEAD is c3; no bundle head is c2.
		frames, err := serve(t, n, (&script{}).send(TypeOffer, "tok-g1").bundle(bundleOf(t, src, "HEAD")))
		if err == nil {
			t.Fatal("served a bundle that does not reach the grant")
		}
		refusal(t, frames, CodeObjects, "no head at the grant's sha")
		if head, _ := (repo{nodeDir}).head(context.Background()); head != "" {
			t.Errorf("refused bundle moved HEAD to %s", head)
		}
	})
	t.Run("corrupt bundle", func(t *testing.T) {
		nodeDir := initRepo(t)
		n := newNode(t, nodeDir, grantFor("g1", c3, "test"))
		b := bundleOf(t, src, "HEAD")
		for i := len(b) - 40; i < len(b); i++ { // damage the pack
			b[i] ^= 0xff
		}
		frames, err := serve(t, n, (&script{}).send(TypeOffer, "tok-g1").bundle(b))
		if err == nil {
			t.Fatal("served a corrupt bundle")
		}
		refusal(t, frames, CodeObjects, "")
		if head, _ := (repo{nodeDir}).head(context.Background()); head != "" {
			t.Errorf("corrupt bundle moved HEAD to %s", head)
		}
	})
	t.Run("garbage that is no bundle", func(t *testing.T) {
		n := newNode(t, initRepo(t), grantFor("g1", c3, "test"))
		frames, err := serve(t, n, (&script{}).send(TypeOffer, "tok-g1").bundle([]byte("not a bundle at all")))
		if err == nil {
			t.Fatal("served garbage")
		}
		refusal(t, frames, CodeObjects, "does not verify")
	})
	t.Run("incremental bundle whose prerequisite the node lacks", func(t *testing.T) {
		n := newNode(t, initRepo(t), grantFor("g1", c3, "test"))
		frames, err := serve(t, n, (&script{}).send(TypeOffer, "tok-g1").bundle(bundleOf(t, src, c2+"..HEAD")))
		if err == nil {
			t.Fatal("served an unreachable increment")
		}
		refusal(t, frames, CodeObjects, "does not verify")
	})
	t.Run("bundle larger than the cap is refused unread", func(t *testing.T) {
		n := newNode(t, initRepo(t), grantFor("g1", c3, "test"))
		n.Limits = Limits{MaxBundle: 16, MaxResults: 16}
		frames, err := serve(t, n, (&script{}).send(TypeOffer, "tok-g1").bundle(bytes.Repeat([]byte{1}, 17)))
		if err == nil {
			t.Fatal("served an oversize bundle")
		}
		refusal(t, frames, CodeFrame, "exceeds the 16 byte cap")
	})
	t.Run("truncated bundle", func(t *testing.T) {
		n := newNode(t, initRepo(t), grantFor("g1", c3, "test"))
		s := (&script{}).send(TypeOffer, "tok-g1")
		s.buf.Write(hdr(byte(TypePushObjects), 100))
		s.buf.WriteString("short")
		frames, err := serve(t, n, s)
		if err == nil {
			t.Fatal("served a truncated bundle")
		}
		refusal(t, frames, CodeFrame, "reading 100 byte bundle")
	})
	_ = c1
}

func TestGrantRefusals(t *testing.T) {
	sha := strings.Repeat("a", 40)
	for name, c := range map[string]struct {
		mut  func(*Grant)
		want string
	}{
		"other workspace":   {func(g *Grant) { g.WorkspaceID = "ws-2" }, `workspace "ws-2"`},
		"other node key":    {func(g *Grant) { g.NodeKeyDigest = strings.Repeat("b", 64) }, "node key"},
		"expired":           {func(g *Grant) { g.ExpiresAt = testNow }, "expired"},
		"long expired":      {func(g *Grant) { g.ExpiresAt = testNow.Add(-time.Hour) }, "expired"},
		"no expiry":         {func(g *Grant) { g.ExpiresAt = time.Time{} }, "expiry is missing"},
		"lives too long":    {func(g *Grant) { g.ExpiresAt = testNow.Add(6*time.Minute + time.Second) }, "longer than"},
		"lives a year":      {func(g *Grant) { g.ExpiresAt = testNow.AddDate(1, 0, 0) }, "longer than"},
		"no id":             {func(g *Grant) { g.ID = "" }, "id is missing"},
		"short sha":         {func(g *Grant) { g.Sha = "abc123" }, "full lowercase hex"},
		"uppercase sha":     {func(g *Grant) { g.Sha = strings.Repeat("A", 40) }, "full lowercase hex"},
		"step with a slash": {func(g *Grant) { g.Step = "../x" }, "legal step name"},
		"step with a space": {func(g *Grant) { g.Step = "go test" }, "legal step name"},
		"empty step":        {func(g *Grant) { g.Step = "" }, "legal step name"},
		"no workspace":      {func(g *Grant) { g.WorkspaceID = "" }, "workspace id is missing"},
	} {
		g := grantFor("g1", sha, "test")
		c.mut(&g)
		n := newNode(t, initRepo(t))
		n.Verifier = fakeVerifier{"tok": g}
		frames, err := serve(t, n, (&script{}).send(TypeOffer, "tok"))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if !errors.Is(err, ErrGrant) && !strings.Contains(err.Error(), "refused (grant)") {
			t.Errorf("%s: err = %v", name, err)
		}
		refusal(t, frames, CodeGrant, c.want)
	}

	t.Run("bad signature", func(t *testing.T) {
		n := newNode(t, initRepo(t))
		frames, err := serve(t, n, (&script{}).send(TypeOffer, "forged"))
		if err == nil {
			t.Fatal("accepted a forged token")
		}
		refusal(t, frames, CodeGrant, "bad signature")
	})
	t.Run("no verifier fails closed", func(t *testing.T) {
		n := newNode(t, initRepo(t))
		n.Verifier = nil
		frames, err := serve(t, n, (&script{}).send(TypeOffer, "x"))
		if err == nil {
			t.Fatal("accepted with no verifier")
		}
		refusal(t, frames, CodeGrant, "no grant verifier")
	})
	t.Run("a grant is single use", func(t *testing.T) {
		n := newNode(t, initRepo(t), grantFor("g1", sha, "test"))
		if _, err := serve(t, n, (&script{}).send(TypeOffer, "tok-g1")); err != nil {
			t.Fatal(err)
		}
		frames, err := serve(t, n, (&script{}).send(TypeOffer, "tok-g1"))
		if err == nil {
			t.Fatal("replayed grant accepted")
		}
		refusal(t, frames, CodeGrant, "already used")
	})
}

func TestSessionOrderAndDirection(t *testing.T) {
	src := initRepo(t)
	sha := commit(t, src, "a.txt", "one")
	setup := func() *Node { return newNode(t, initRepo(t), grantFor("g1", sha, "test")) }

	for name, c := range map[string]struct {
		s    *script
		code string
		want string
	}{
		"run before offer":       {(&script{}).send(TypeRun, "test"), CodeFrame, "no grant"},
		"push before offer":      {(&script{}).bundle([]byte("x")), CodeFrame, "no grant"},
		"fetch before offer":     {(&script{}).send(TypeFetch, ""), CodeFrame, "no grant"},
		"stream from agent":      {(&script{}).send(TypeStream, "x"), CodeFrame, "not a frame an agent may send"},
		"ack from agent":         {(&script{}).send(TypeAck, "{}"), CodeFrame, "not a frame an agent may send"},
		"unknown type":           {&script{}, CodeFrame, "unknown frame type"},
		"second offer":           {(&script{}).send(TypeOffer, "tok-g1").send(TypeOffer, "tok-g1"), CodeFrame, "already offered"},
		"run with nothing there": {(&script{}).send(TypeOffer, "tok-g1").send(TypeRun, "test"), CodeRun, "not the grant's sha"},
		"empty bundle":           {(&script{}).send(TypeOffer, "tok-g1").bundle(nil), CodeFrame, "empty"},
		"fetch with payload":     {(&script{}).send(TypeOffer, "tok-g1").send(TypeFetch, "x"), CodeFrame, "no payload"},
		"fetch before run":       {(&script{}).send(TypeOffer, "tok-g1").send(TypeFetch, ""), CodeFetch, "before a run"},
	} {
		s := c.s
		if name == "unknown type" {
			s.buf.Write(hdr(77, 0))
		}
		frames, err := serve(t, setup(), s)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		refusal(t, frames[:], c.code, c.want)
	}
}

func TestRunRefusals(t *testing.T) {
	src := initRepo(t)
	sha := commit(t, src, "a.txt", "one")
	bundle := bundleOf(t, src, "HEAD")

	t.Run("step other than the grant's", func(t *testing.T) {
		n := newNode(t, initRepo(t), grantFor("g1", sha, "test"))
		frames, err := serve(t, n, (&script{}).send(TypeOffer, "tok-g1").bundle(bundle).send(TypeRun, "lint"))
		if err == nil {
			t.Fatal("ran another step")
		}
		refusal(t, frames, CodeRun, `grant is for step "test"`)
	})
	t.Run("step with no argv in the workspace file", func(t *testing.T) {
		n := newNode(t, initRepo(t), grantFor("g1", sha, "lint"))
		frames, err := serve(t, n, (&script{}).send(TypeOffer, "tok-g1").bundle(bundle).send(TypeRun, "lint"))
		if err == nil {
			t.Fatal("ran an unmapped step")
		}
		refusal(t, frames, CodeRun, "no argv")
	})
	t.Run("a command line is not a step name", func(t *testing.T) {
		n := newNode(t, initRepo(t), grantFor("g1", sha, "test"))
		frames, err := serve(t, n, (&script{}).send(TypeOffer, "tok-g1").bundle(bundle).send(TypeRun, "rm -rf /"))
		if err == nil {
			t.Fatal("accepted a command line")
		}
		refusal(t, frames, CodeRun, "legal step name")
	})
	t.Run("node already at the sha runs with no push", func(t *testing.T) {
		nodeDir := initRepo(t)
		git(t, nodeDir, "fetch", "-q", src, "main:refs/heads/seed")
		git(t, nodeDir, "checkout", "-q", "seed")
		n := newNode(t, nodeDir, grantFor("g1", sha, "test"))
		frames, err := serve(t, n, (&script{}).send(TypeOffer, "tok-g1").send(TypeRun, "test"))
		if err != nil {
			t.Fatal(err)
		}
		if a := ack(t, frames[0]); a.WorkspaceSha != sha {
			t.Errorf("offer answered %q", a.WorkspaceSha)
		}
		if a := ack(t, frames[2]); a.TreeSHA256 != wantTreeDigest(t, nodeDir) {
			t.Errorf("run digest %q", a.TreeSHA256)
		}
	})
	t.Run("modified tracked file refuses the run", func(t *testing.T) {
		nodeDir := initRepo(t)
		git(t, nodeDir, "fetch", "-q", src, "main:refs/heads/seed")
		git(t, nodeDir, "checkout", "-q", "seed")
		if err := os.WriteFile(filepath.Join(nodeDir, "a.txt"), []byte("tampered"), 0o644); err != nil {
			t.Fatal(err)
		}
		n := newNode(t, nodeDir, grantFor("g1", sha, "test"))
		frames, err := serve(t, n, (&script{}).send(TypeOffer, "tok-g1").send(TypeRun, "test"))
		if err == nil {
			t.Fatal("ran a modified checkout")
		}
		refusal(t, frames, CodeRun, "tracked files differ")
	})
	t.Run("runner failure is a refusal, not an exit code", func(t *testing.T) {
		n := newNode(t, initRepo(t), grantFor("g1", sha, "test"))
		n.Run = func(context.Context, string, []string, io.Writer) (int, error) { return 0, errors.New("no sandbox") }
		frames, err := serve(t, n, (&script{}).send(TypeOffer, "tok-g1").bundle(bundle).send(TypeRun, "test"))
		if err == nil {
			t.Fatal("hid a runner failure")
		}
		refusal(t, frames, CodeRun, "no sandbox")
	})
	t.Run("second run on one grant", func(t *testing.T) {
		n := newNode(t, initRepo(t), grantFor("g1", sha, "test"))
		frames, err := serve(t, n, (&script{}).send(TypeOffer, "tok-g1").bundle(bundle).send(TypeRun, "test").send(TypeRun, "test"))
		if err == nil {
			t.Fatal("ran twice")
		}
		refusal(t, frames, CodeFrame, "one run per grant")
	})
	t.Run("a busy node refuses a second session", func(t *testing.T) {
		n := newNode(t, initRepo(t), grantFor("g1", sha, "test"))
		n.mu.Lock()
		defer n.mu.Unlock()
		frames, err := serve(t, n, (&script{}).send(TypeOffer, "tok-g1"))
		if err == nil {
			t.Fatal("served while busy")
		}
		refusal(t, frames, CodeBusy, "another job")
	})
	t.Run("long logs are split into capped frames", func(t *testing.T) {
		n := newNode(t, initRepo(t), grantFor("g1", sha, "test"))
		n.Run = func(_ context.Context, _ string, _ []string, logs io.Writer) (int, error) {
			_, err := logs.Write(bytes.Repeat([]byte("x"), 3*maxStreamBytes/2))
			return 0, err
		}
		frames, err := serve(t, n, (&script{}).send(TypeOffer, "tok-g1").bundle(bundle).send(TypeRun, "test"))
		if err != nil {
			t.Fatal(err)
		}
		total := 0
		for _, f := range frames {
			if f.Typ == TypeStream {
				total += len(f.P)
			}
		}
		if total != 3*maxStreamBytes/2 {
			t.Errorf("streamed %d bytes", total)
		}
	})
}

func TestGrantExpiryIsRecheckedAfterOffer(t *testing.T) {
	src := initRepo(t)
	sha := commit(t, src, "a.txt", "one")
	for name, tail := range map[string]func(*script) *script{
		"push": func(s *script) *script { return s.bundle(bundleOf(t, src, "HEAD")) },
		"run":  func(s *script) *script { return s.send(TypeRun, "test") },
	} {
		n := newNode(t, initRepo(t), grantFor("g1", sha, "test"))
		clock := testNow
		n.Now = func() time.Time { t := clock; clock = clock.Add(10 * time.Minute); return t } // offer at T, the next frame 10 minutes on
		frames, err := serve(t, n, tail((&script{}).send(TypeOffer, "tok-g1")))
		if err == nil {
			t.Errorf("%s: acted on an expired grant", name)
			continue
		}
		refusal(t, frames[len(frames)-1:], CodeGrant, "expired")
	}
}

func TestLongRefusalStaysValidJSON(t *testing.T) {
	var out bytes.Buffer
	n := &Node{}
	_ = n.refuse(&out, CodeGrant, errors.New(strings.Repeat("\x00", 5000)+strings.Repeat("\u00e9\"\n", 5000)))
	h, err := ReadHeader(&out, StandardLimits)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := ReadPayload(&out, h)
	var r Refusal
	if err := json.Unmarshal(p, &r); err != nil || r.Code != CodeGrant {
		t.Fatalf("refusal %q: %v", p, err)
	}
}

func TestFetchAfterTheGrantExpiredDuringTheRun(t *testing.T) {
	src := initRepo(t)
	sha := commit(t, src, "a.txt", "one")
	n := newNode(t, initRepo(t), grantFor("g1", sha, "test"))
	clock := testNow
	n.Now = func() time.Time { return clock }
	n.Run = func(context.Context, string, []string, io.Writer) (int, error) {
		clock = clock.Add(time.Hour) // a long step
		return 0, nil
	}
	frames, err := serve(t, n, (&script{}).send(TypeOffer, "tok-g1").bundle(bundleOf(t, src, "HEAD")).
		send(TypeRun, "test").send(TypeFetch, ""))
	if err != nil {
		t.Fatalf("a long step lost its results: %v", err)
	}
	if last := frames[len(frames)-1]; last.Typ != TypeFetch {
		t.Errorf("last frame is %s", last.Typ)
	}
}
