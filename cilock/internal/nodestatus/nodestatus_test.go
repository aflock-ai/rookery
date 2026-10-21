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

// jade:ring local

package nodestatus

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const want = "[Service]\nNoNewPrivileges=yes\n"

// reader acts on a temp root and treats the test's own uid as root, so the
// ownership rule is exercised without running the tests as root.
func reader(t *testing.T) (Reader, string) {
	t.Helper()
	root := t.TempDir()
	return Reader{Root: root, RootUID: os.Getuid()}, root
}

func spec() FileSpec {
	return FileSpec{ID: "template", Path: "/etc/systemd/system/x.service", Want: []byte(want),
		Published: func(sha string) string {
			if sha == sha256Hex([]byte(want)) {
				return "x v1"
			}
			return ""
		}}
}

func write(t *testing.T, root, p, body string, mode os.FileMode) string {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(full, mode); err != nil { // the umask must not decide the test
		t.Fatal(err)
	}
	return full
}

func evidence(f Fact, key string) (string, bool) {
	for _, it := range f.Evidence {
		if it.Key == key {
			return it.Value, true
		}
	}
	return "", false
}

func TestFileFactMatches(t *testing.T) {
	r, root := reader(t)
	write(t, root, spec().Path, want, 0o644)
	f := r.File(spec())
	if f.State != StateMatches || f.Why != "" {
		t.Fatalf("state %q why %q, want matches", f.State, f.Why)
	}
	if v, _ := evidence(f, "sha256"); v != sha256Hex([]byte(want)) {
		t.Errorf("sha256 %q is not the digest of the bytes read", v)
	}
	if v, _ := evidence(f, "published"); v != "x v1" {
		t.Errorf("published %q, want x v1", v)
	}
	if v, _ := evidence(f, "mode"); v != "0644" {
		t.Errorf("mode %q, want 0644", v)
	}
	if f.Means == "" {
		t.Error("a fact must say what it means")
	}
}

func TestFileFactDiffers(t *testing.T) {
	r, root := reader(t)
	write(t, root, spec().Path, want+"PrivateNetwork=no\n", 0o644)
	f := r.File(spec())
	if f.State != StateDiffers {
		t.Fatalf("state %q, want differs", f.State)
	}
	if v, ok := evidence(f, "published"); !ok || v != "no" {
		t.Errorf("published %q, want no for an unpublished digest", v)
	}
}

func TestFileFactWritableByOthersIsUnsafe(t *testing.T) {
	r, root := reader(t)
	write(t, root, spec().Path, want, 0o664)
	if f := r.File(spec()); f.State != StateUnsafe {
		t.Fatalf("a group-writable file is %q, want unsafe", f.State)
	}
}

func TestFileFactNotRootOwnedIsUnsafe(t *testing.T) {
	r, root := reader(t)
	r.RootUID = os.Getuid() + 1
	write(t, root, spec().Path, want, 0o644)
	if f := r.File(spec()); f.State != StateUnsafe {
		t.Fatalf("a file not owned by root is %q, want unsafe", f.State)
	}
}

func TestFileFactSymlinkIsUnsafeNotFollowed(t *testing.T) {
	r, root := reader(t)
	target := write(t, root, "/elsewhere", want, 0o644)
	link := filepath.Join(root, spec().Path)
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	f := r.File(spec())
	if f.State != StateUnsafe {
		t.Fatalf("a symlink is %q, want unsafe", f.State)
	}
	if _, ok := evidence(f, "sha256"); ok {
		t.Error("the symlink's target was read: status must not follow it")
	}
}

func TestFileFactAbsentOnlyOnENOENT(t *testing.T) {
	r, _ := reader(t)
	f := r.File(spec())
	if f.State != StateAbsent || f.Why != "" {
		t.Fatalf("missing file is %q (why %q), want absent", f.State, f.Why)
	}
}

func TestFileFactUnreadableIsUnknownNotAbsent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a 0000 file")
	}
	r, root := reader(t)
	write(t, root, spec().Path, want, 0o000)
	f := r.File(spec())
	if f.State != StateUnknown {
		t.Fatalf("unreadable file is %q, want unknown", f.State)
	}
	if !strings.Contains(f.Why, "permission denied") {
		t.Errorf("why %q does not carry the read error", f.Why)
	}
	if _, ok := evidence(f, "sha256"); ok {
		t.Error("an unread file has a digest: no read, no value")
	}
}

func TestFileFactUnreadableDirectoryIsUnknown(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root searches a 0000 directory")
	}
	r, root := reader(t)
	full := write(t, root, spec().Path, want, 0o644)
	dir := filepath.Dir(full)
	if err := os.Chmod(dir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	if f := r.File(spec()); f.State != StateUnknown {
		t.Fatalf("a file under an unsearchable directory is %q, want unknown (EACCES is not ENOENT)", f.State)
	}
}

func TestEveryStateOfEveryFactSaysWhatItMeans(t *testing.T) {
	for id, states := range means {
		for state, s := range states {
			if strings.TrimSpace(s) == "" {
				t.Errorf("%s %s has no sentence", id, state)
			}
		}
		if _, ok := states[StateUnknown]; ok {
			t.Errorf("%s defines its own unknown sentence; unknown has one shared sentence", id)
		}
	}
}

func TestHumanAndJSONCarryTheSameFacts(t *testing.T) {
	facts := []Fact{
		{ID: "template", State: StateMatches, Evidence: []Item{{"path", "/etc/x"}, {"sha256", "ab"}}, Means: "m1", Check: "systemctl cat x"},
		{ID: "polkit", State: StateUnknown, Evidence: []Item{{"path", "/etc/p.rules"}}, Means: unknownMeans, Why: "open: permission denied"},
	}
	at := time.Date(2026, 10, 21, 14, 2, 7, 0, time.UTC)
	var human, js bytes.Buffer
	if err := WriteHuman(&human, facts, at, 0); err != nil {
		t.Fatal(err)
	}
	if err := WriteJSON(&js, facts, at, 0); err != nil {
		t.Fatal(err)
	}
	var got struct {
		ReadAt  time.Time `json:"read_at"`
		Unknown int       `json:"unknown"`
		Facts   []struct {
			ID, State, Means, Why string
			Evidence              map[string]string
		} `json:"facts"`
	}
	if err := json.Unmarshal(js.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Unknown != 1 || len(got.Facts) != len(facts) || !got.ReadAt.Equal(at) {
		t.Fatalf("json report %+v", got)
	}
	for i, f := range got.Facts {
		if f.ID != facts[i].ID || f.State != facts[i].State || f.Why != facts[i].Why || f.Means != facts[i].Means {
			t.Errorf("json fact %d %+v differs from %+v", i, f, facts[i])
		}
		if len(f.Evidence) != len(facts[i].Evidence) {
			t.Errorf("json fact %d has %d evidence items, want %d", i, len(f.Evidence), len(facts[i].Evidence))
		}
		for _, it := range facts[i].Evidence {
			if !strings.Contains(human.String(), it.Value) {
				t.Errorf("human output lacks %s=%s", it.Key, it.Value)
			}
			if v := f.Evidence[it.Key]; v != it.Value {
				t.Errorf("json %s=%q, want %q", it.Key, v, it.Value)
			}
		}
		for _, s := range []string{facts[i].State, facts[i].Means, facts[i].Why, facts[i].Check} {
			if !strings.Contains(human.String(), s) {
				t.Errorf("human output lacks %q", s)
			}
		}
	}
	if !strings.Contains(human.String(), "1 fact unknown") {
		t.Errorf("human header does not count unknown facts:\n%s", human.String())
	}
}

func TestJSONEvidenceIsAnObjectInReadOrder(t *testing.T) {
	b, err := json.Marshal(Fact{ID: "x", State: StateAbsent, Evidence: []Item{{"z", "1"}, {"a", "2"}}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"evidence":{"z":"1","a":"2"}`) {
		t.Fatalf("evidence is not an ordered object: %s", b)
	}
}

func TestUnknownCarriesTheErrorAndTheSharedSentence(t *testing.T) {
	f := unknown("x", errors.New("boom"), Item{"path", "/p"})
	if f.State != StateUnknown || f.Why != "boom" || f.Means != unknownMeans {
		t.Fatalf("%+v", f)
	}
}
