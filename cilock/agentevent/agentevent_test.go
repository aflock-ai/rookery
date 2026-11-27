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

package agentevent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const harness = "3f2a1b0c-9d8e-4f7a-8b6c-5d4e3f2a1b0c"

var sess = Session{ID: "0193b2c4-1a2b-7c3d-8e4f-5a6b7c8d9e0f", Salt: strings.Repeat("ab", 32)}

func TestMapEveryEvent(t *testing.T) {
	cases := []struct {
		p    Payload
		want string
		ok   bool
	}{
		{Payload{HookEventName: "SessionStart"}, "start", true},
		{Payload{HookEventName: "SessionStart", Source: "startup"}, "start", true},
		{Payload{HookEventName: "SessionStart", Source: "clear"}, "start", true},
		{Payload{HookEventName: "SessionStart", Source: "compact"}, "", false},
		{Payload{HookEventName: "SessionStart", Source: "resume"}, "", false},
		{Payload{HookEventName: "SessionStart", Source: "anything-new"}, "", false},
		{Payload{HookEventName: "UserPromptSubmit", Prompt: "fix #42 please"}, "input-bound", true},
		{Payload{HookEventName: "UserPromptSubmit", Prompt: "fix the login bug"}, "", false},
		{Payload{HookEventName: "Notification", NotificationType: "permission_prompt"}, "waiting", true},
		{Payload{HookEventName: "Notification", NotificationType: "idle_prompt"}, "waiting", true},
		{Payload{HookEventName: "Notification", NotificationType: "agent_completed"}, "", false},
		{Payload{HookEventName: "Stop"}, "done-claimed", true},
		{Payload{HookEventName: "SessionEnd"}, "end", true},
		{Payload{HookEventName: "PreToolUse"}, "", false},
		{Payload{HookEventName: "approved"}, "", false},
	}
	for _, c := range cases {
		p, ok := Map("claude-code", c.p, "testifysec/judge", sess)
		if ok != c.ok || p.Checkpoint != c.want {
			t.Errorf("%s/%s: got (%q, %v), want (%q, %v)", c.p.HookEventName, c.p.NotificationType, p.Checkpoint, ok, c.want, c.ok)
		}
	}
	if _, ok := Map("cursor", Payload{HookEventName: "SessionStart"}, "", sess); ok {
		t.Error("an unknown adapter mapped an event")
	}
}

func TestPromptPlanCarriesRefsAndDigestNotText(t *testing.T) {
	prompt := "work on #42 and https://github.com/acme/api/issues/7"
	p, ok := Map("codex", Payload{HookEventName: "UserPromptSubmit", Prompt: prompt}, "testifysec/judge", sess)
	if !ok {
		t.Fatal("no plan")
	}
	want := []string{"prompt=github:testifysec/judge#42", "prompt=github:acme/api#7"}
	if !reflect.DeepEqual(p.Inputs, want) {
		t.Errorf("inputs = %v, want %v", p.Inputs, want)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(p.PromptDigest) {
		t.Errorf("digest %q is not 64 hex", p.PromptDigest)
	}
	for _, a := range Args(p, sess, harness, "codex") {
		if strings.Contains(a[1], "work on") {
			t.Errorf("prompt text reached option %s", a[0])
		}
	}
}

func TestExtractRefs(t *testing.T) {
	cases := []struct {
		text, origin string
		want         []string
	}{
		{"see #12", "o/r", []string{"github:o/r#12"}},
		{"see #12", "", nil},
		{"see acme/api#3 then #4", "o/r", []string{"github:acme/api#3", "github:o/r#4"}},
		{"https://github.com/a/b/pull/9 and #9", "a/b", []string{"github:a/b#9"}},
		{"color #fff and issue#5 and #0", "o/r", nil},
		{"ENG-42 and PROJ-7", "o/r", nil},
	}
	for _, c := range cases {
		if got := ExtractRefs(c.text, c.origin); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q: got %v, want %v", c.text, got, c.want)
		}
	}
	var many strings.Builder
	for i := 1; i <= 20; i++ {
		many.WriteString(" #" + strings.Repeat("1", i))
	}
	if n := len(ExtractRefs(many.String(), "o/r")); n != MaxRefs {
		t.Errorf("got %d refs, want the cap %d", n, MaxRefs)
	}
}

func TestOriginFromRemote(t *testing.T) {
	for url, want := range map[string]string{
		"https://github.com/testifysec/judge.git":    "testifysec/judge",
		"git@github.com:testifysec/judge.git":        "testifysec/judge",
		"https://github.com/testifysec/judge":        "testifysec/judge",
		"pushgate::https://pushgate.dev/gh/x/y":      "",
		"https://gitlab.com/a/b.git":                 "",
		"https://gitlab.com/github.com/acme/api.git": "",
		"https://evil.example/github.com/acme/api":   "",
		"ssh://git@github.com/acme/api.git":          "acme/api",
		"https://github.com/acme/api/extra":          "",
		"file:///github.com/acme/api":                "",
	} {
		if got := OriginFromRemote(url); got != want {
			t.Errorf("%s: got %q, want %q", url, got, want)
		}
	}
}

func TestDigestIsSaltedPerSession(t *testing.T) {
	other := strings.Repeat("cd", 32)
	if Digest(sess.Salt, "fix #1") == Digest(other, "fix #1") {
		t.Error("two salts gave the same digest")
	}
	first, second := Digest(sess.Salt, "fix #1"), Digest(sess.Salt, "fix #1")
	if first != second {
		t.Error("digest is not deterministic for one salt")
	}
}

func TestUUIDv7(t *testing.T) {
	at := time.UnixMilli(0x0193b2c41a2b)
	id, err := UUIDv7(at, bytes.NewReader(bytes.Repeat([]byte{0xff}, 16)))
	if err != nil {
		t.Fatal(err)
	}
	if id != "0193b2c4-1a2b-7fff-bfff-ffffffffffff" {
		t.Errorf("got %s", id)
	}
}

func TestStoreCreatesOnceAndRefusesPaths(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sessions")
	st := Store{Dir: dir}
	a, err := st.Session(harness)
	if err != nil {
		t.Fatal(err)
	}
	b, err := st.Session(harness)
	if err != nil || a != b {
		t.Fatalf("second read differs: %v %v %v", a, b, err)
	}
	fi, err := os.Stat(filepath.Join(dir, harness+".json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("session file mode = %v, %v; want 0600", fi.Mode().Perm(), err)
	}
	for _, bad := range []string{"../../etc/passwd", strings.ToUpper(harness), "", harness + "x"} {
		if _, err := st.Session(bad); err != ErrHarnessID {
			t.Errorf("%q: err = %v, want ErrHarnessID", bad, err)
		}
	}
}

func TestStoreRacersAgree(t *testing.T) {
	st := Store{Dir: t.TempDir()}
	var wg sync.WaitGroup
	got := make([]Session, 16)
	for i := range got {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s, err := st.Session(harness)
			if err != nil {
				t.Error(err)
			}
			got[i] = s
		}(i)
	}
	wg.Wait()
	for _, s := range got[1:] {
		if s != got[0] {
			t.Fatalf("racers disagree: %v vs %v", s, got[0])
		}
	}
}

func TestStoreRefusesASymlinkedFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "elsewhere.json")
	if err := os.WriteFile(target, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, harness+".json")); err != nil {
		t.Skip("symlinks unavailable")
	}
	if _, err := (Store{Dir: dir}).Session(harness); err == nil {
		t.Error("a symlinked session file was read")
	}
}

func TestParseBoundsInput(t *testing.T) {
	big := `{"hook_event_name":"UserPromptSubmit","prompt":"` + strings.Repeat("a", MaxPayload) + `"}`
	if _, err := Parse(strings.NewReader(big)); err == nil {
		t.Error("an over-limit payload parsed")
	}
	p, err := Parse(strings.NewReader(`{"session_id":"` + harness + `","hook_event_name":"Stop","extra":1}`))
	if err != nil || p.SessionID != harness || p.HookEventName != "Stop" {
		t.Errorf("parse: %+v %v", p, err)
	}
}

func TestExtractRefsRepeatsDoNotHideADistinctRef(t *testing.T) {
	text := strings.Repeat("see #42 ", 64) + "now fix #7"
	got := ExtractRefs(text, "acme/api")
	want := []string{"github:acme/api#42", "github:acme/api#7"}
	if !slices.Equal(got, want) {
		t.Errorf("ExtractRefs = %v, want %v", got, want)
	}
}

func TestStoreRefusesASaltThatIsNotHex(t *testing.T) {
	dir := t.TempDir()
	harness := "0b9c4a52-3a1e-4d8e-9f00-6a1d2c3b4e5f"
	id := "01890a5d-ac96-774b-bcce-b302099a8057"
	for name, salt := range map[string]string{
		"not hex":   strings.Repeat("zz", 32),
		"too short": strings.Repeat("ab", 16),
	} {
		rec := `{"id":"` + id + `","salt":"` + salt + `"}`
		if err := os.WriteFile(filepath.Join(dir, harness+".json"), []byte(rec), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := (Store{Dir: dir}).Session(harness); err == nil {
			t.Errorf("%s: accepted salt %q", name, salt)
		}
	}
}

func TestParseWithinStopsAtTheDeadlineOnAnOpenPipe(t *testing.T) {
	r, w := io.Pipe()
	defer func() { _ = w.Close() }()
	go func() { _, _ = w.Write([]byte(`{"hook_event_name":"Stop"}`)) }()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := ParseWithin(ctx, r); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the deadline", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("returned after %v", d)
	}
	p, err := ParseWithin(context.Background(), strings.NewReader(`{"hook_event_name":"Stop"}`))
	if err != nil || p.HookEventName != "Stop" {
		t.Errorf("closed input: %+v %v", p, err)
	}
}

func TestExtractRefsDeduplicatesAcrossCase(t *testing.T) {
	got := ExtractRefs("Acme/API#7 and acme/api#7 then acme/api#8", "")
	want := []string{"github:Acme/API#7", "github:acme/api#8"}
	if !slices.Equal(got, want) {
		t.Errorf("ExtractRefs = %v, want %v", got, want)
	}
}

func TestCompactionAfterStartupSignsOneStart(t *testing.T) {
	dir := t.TempDir()
	harness := "0b9c4a52-3a1e-4d8e-9f00-6a1d2c3b4e5f"
	starts := 0
	for _, src := range []string{"startup", "compact", "compact", "resume"} {
		p, err := Parse(strings.NewReader(`{"session_id":"` + harness + `","hook_event_name":"SessionStart","source":"` + src + `"}`))
		if err != nil {
			t.Fatal(err)
		}
		s, err := (Store{Dir: dir}).Session(p.SessionID)
		if err != nil {
			t.Fatal(err)
		}
		if plan, ok := Map("claude-code", p, "", s); ok && plan.Checkpoint == "start" {
			starts++
		}
	}
	if starts != 1 {
		t.Errorf("signed %d starts for one session, want 1", starts)
	}
}
