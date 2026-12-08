// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// jade:ring local
package auth

import (
	"go/ast"
	"go/parser"
	"go/token"
	"html"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// standInOpeners puts recording stand-ins for every platform's opener first on
// PATH. Each appends its argv to argvLog, as a reader of /proc/<pid>/cmdline
// sees it, and nothing else. It returns the log's path.
func standInOpeners(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("stand-in openers are shell scripts")
	}
	dir := t.TempDir()
	argvLog := filepath.Join(dir, "argv")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '" + argvLog + "'\n"
	for _, name := range []string{"xdg-open", "open", "rundll32"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil { //nolint:gosec // G306: test stand-in must be executable
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("BROWSER", "")
	return argvLog
}

// waitForArgv returns the stand-in's argv once it has written it: the opener
// is started, not waited for.
func waitForArgv(t *testing.T, argvLog string) []string {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		b, err := os.ReadFile(argvLog)
		if err == nil && strings.HasSuffix(string(b), "\n") {
			return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
		}
		if time.Now().After(deadline) {
			t.Fatal("the opener never ran")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestCeremonyURLNeverReachesTheOpenersArgv is #25432 from another OS user's
// capability: that user reads every process's argv (/proc/<pid>/cmdline on a
// host without hidepid) and any file whose mode lets "other" read it, and
// nothing else of ours. The ceremony URL carries everything the loopback
// callback compares, so neither its `state` nor its `seal_pub` may appear in
// the argv, and the file the argv names must be closed to group and other.
// Before #25432 the opener's only argument was the whole URL.
func TestCeremonyURLNeverReachesTheOpenersArgv(t *testing.T) {
	argvLog := standInOpeners(t)
	base := t.TempDir()
	if err := os.Chmod(base, 0o755); err != nil { //nolint:gosec // G302: the base is world-readable on purpose; the handoff directory must close itself
		t.Fatal(err)
	}
	ceremonyHandoffBase = func() (string, error) { return base, nil }
	t.Cleanup(func() { ceremonyHandoffBase = defaultHandoffBase })

	const state, sealPub = "5f0c9a1e2b3d4c5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6", "BPt3sealpubVALUEnotInArgv_-x"
	ceremony := "https://platform.example/auth/agent-enroll?callback=" + url.QueryEscape("http://localhost:4242/callback") +
		"&state=" + state + "&seal_pub=" + sealPub + "&name=a%22b"

	opened, cleanup := openCeremonyURL(ceremony)
	if !opened {
		t.Fatal("openCeremonyURL reported that nothing opened")
	}
	argv := waitForArgv(t, argvLog)
	joined := strings.Join(argv, " ")
	for _, secret := range []string{state, sealPub, "state=", "seal_pub="} {
		if strings.Contains(joined, secret) {
			t.Fatalf("the opener's argv carries %q, readable by every local user: %q", secret, argv)
		}
	}

	target := argv[len(argv)-1]
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "file" {
		t.Fatalf("the opener was handed %q, want the file: URL of the handoff page", target)
	}
	page := filepath.FromSlash(u.Path)
	dir := filepath.Dir(page)
	if filepath.Dir(dir) != base {
		t.Fatalf("handoff page %s is not in its own directory under %s", page, base)
	}
	for path, want := range map[string]os.FileMode{dir: 0o700, page: 0o600} {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != want {
			t.Fatalf("%s has mode %o, want %o: another OS user must not reach it", path, got, want)
		}
	}

	// The browser (this user) gets the whole URL, both verifiers intact.
	body, err := os.ReadFile(page) //nolint:gosec // G304: the path is the handoff page this test just had written
	if err != nil {
		t.Fatal(err)
	}
	escaped := html.EscapeString(ceremony)
	if !strings.Contains(string(body), `http-equiv="refresh" content="0;url=`+escaped+`"`) ||
		!strings.Contains(string(body), `href="`+escaped+`"`) {
		t.Fatalf("handoff page does not move the browser on to the ceremony:\n%s", body)
	}

	cleanup()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("handoff directory %s survives the ceremony: %v", dir, err)
	}
}

// TestCeremonyWithNoHandoffPageOpensNothing: when the page cannot be written
// the ceremony reports that nothing opened (so the URL prints to this user's
// terminal) and never falls back to handing the URL to the opener.
func TestCeremonyWithNoHandoffPageOpensNothing(t *testing.T) {
	argvLog := standInOpeners(t)
	missing := filepath.Join(t.TempDir(), "absent")
	ceremonyHandoffBase = func() (string, error) { return missing, nil }
	t.Cleanup(func() { ceremonyHandoffBase = defaultHandoffBase })

	opened, cleanup := openCeremonyURL("https://platform.example/auth/cli?state=abc")
	cleanup()
	if opened {
		t.Fatal("openCeremonyURL reported an opener started with no handoff page")
	}
	time.Sleep(200 * time.Millisecond) // a wrongly started opener would have written by now
	if b, err := os.ReadFile(argvLog); err == nil {
		t.Fatalf("an opener ran with no handoff page: %q", b)
	}
}

// TestCeremonyUnderBrowserNoneOpensNothing keeps the suppression contract for
// the ceremony path, and the scheme guard in front of it.
func TestCeremonyUnderBrowserNoneOpensNothing(t *testing.T) {
	t.Setenv("BROWSER", "none")
	if opened, cleanup := openCeremonyURL("https://platform.example/auth/cli?state=abc"); opened {
		cleanup()
		t.Fatal("openCeremonyURL reported an opener started under BROWSER=none")
	}
	t.Setenv("BROWSER", "")
	for _, bad := range rejectedOpenTargets {
		if opened, cleanup := openCeremonyURL(bad); opened {
			cleanup()
			t.Errorf("openCeremonyURL(%q) reported an opener started", bad)
		}
	}
}

func TestHandoffFileURL(t *testing.T) {
	for in, want := range map[string]string{
		"/home/u/.config/cilock/ceremony-1/open.html": "file:///home/u/.config/cilock/ceremony-1/open.html",
		"/tmp/a b/open.html":                          "file:///tmp/a%20b/open.html",
	} {
		if got := handoffFileURL(in); got != want {
			t.Errorf("handoffFileURL(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestARelativeHandoffBaseStillNamesThePage: a relative TMPDIR must not hand
// the opener a file: URL that names another path than the page it wrote,
// which would open nothing while the terminal withholds the verifier.
func TestARelativeHandoffBaseStillNamesThePage(t *testing.T) {
	argvLog := standInOpeners(t)
	t.Chdir(t.TempDir())
	if err := os.Mkdir("rel", 0o700); err != nil {
		t.Fatal(err)
	}
	ceremonyHandoffBase = func() (string, error) { return "rel", nil }
	t.Cleanup(func() { ceremonyHandoffBase = defaultHandoffBase })

	opened, cleanup := openCeremonyURL("https://platform.example/auth/cli?state=abc")
	defer cleanup()
	if !opened {
		t.Fatal("openCeremonyURL reported that nothing opened")
	}
	argv := waitForArgv(t, argvLog)
	u, err := url.Parse(argv[len(argv)-1])
	if err != nil || u.Scheme != "file" || !filepath.IsAbs(u.Path) {
		t.Fatalf("opener was handed %q, want an absolute file: URL", argv)
	}
	if _, err := os.Stat(u.Path); err != nil {
		t.Fatalf("the file: URL names no page: %v", err)
	}
}

// TestWindowsKeepsTheURLOutOfEveryFile: on Windows mode bits set no ACL, so a
// handoff page could inherit read access for other users from its directory.
// The ceremony there writes no page and keeps the URL in the opener's argv,
// which Windows shows only to the process's owner, SYSTEM and administrators.
func TestWindowsKeepsTheURLOutOfEveryFile(t *testing.T) {
	argvLog := standInOpeners(t)
	base := t.TempDir()
	ceremonyHandoffBase = func() (string, error) { return base, nil }
	t.Cleanup(func() { ceremonyHandoffBase = defaultHandoffBase })

	const ceremony = "https://platform.example/auth/cli?state=abc"
	opened, cleanup := openCeremonyURLOn("windows", ceremony)
	defer cleanup()
	if !opened {
		t.Fatal("the windows ceremony reported that nothing opened")
	}
	if argv := waitForArgv(t, argvLog); argv[len(argv)-1] != ceremony {
		t.Fatalf("windows opener argv = %q, want the ceremony URL", argv)
	}
	if entries, err := os.ReadDir(base); err != nil || len(entries) != 0 {
		t.Fatalf("the windows ceremony wrote into the handoff base: %v %v", entries, err)
	}
}

// TestBothCeremoniesOpenThroughTheHandoff is the ratchet on the call sites:
// the login and enrollment ceremonies open their URL with openCeremonyURL, and
// openBrowserURL, which puts its URL in argv, is called only by OpenURL (the
// secret-free review link). Switching either ceremony back turns this red.
func TestBothCeremoniesOpenThroughTheHandoff(t *testing.T) {
	fset := token.NewFileSet()
	calls := map[string][]string{} // callee -> calling funcs
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if c, ok := n.(*ast.CallExpr); ok {
					if id, ok := c.Fun.(*ast.Ident); ok && (id.Name == "openBrowserURL" || id.Name == "openCeremonyURL") {
						calls[id.Name] = append(calls[id.Name], fn.Name.Name)
					}
				}
				return true
			})
		}
	}
	if got := calls["openBrowserURL"]; len(got) != 1 || got[0] != "OpenURL" {
		t.Fatalf("openBrowserURL is called from %v, want only OpenURL", got)
	}
	got := strings.Join(calls["openCeremonyURL"], ",")
	for _, want := range []string{"BrowserLogin", "BrowserEnroll"} {
		if !strings.Contains(","+got+",", ","+want+",") {
			t.Fatalf("%s does not open through openCeremonyURL (callers: %s)", want, got)
		}
	}
}

// TestAHandoffTheFilesystemLeavesReadableOpensNothing: a filesystem that
// ignores the modes asked for (exFAT or vfat mounted umask=022) leaves the
// directory or the page readable by group and other. The ceremony must then
// take the no-opener path, and the URL must never be written into a page
// another user could read.
func TestAHandoffTheFilesystemLeavesReadableOpensNothing(t *testing.T) {
	realMode := handoffMode
	for _, leaky := range []string{"dir", "page"} {
		t.Run(leaky, func(t *testing.T) {
			argvLog := standInOpeners(t)
			base := t.TempDir()
			ceremonyHandoffBase = func() (string, error) { return base, nil }
			var pages []string
			handoffMode = func(path string) (os.FileMode, error) {
				if filepath.Base(path) == "open.html" {
					pages = append(pages, path)
					if leaky == "page" {
						return 0o644, nil
					}
					return 0o600, nil
				}
				if leaky == "dir" {
					return 0o755, nil
				}
				return 0o700, nil
			}
			t.Cleanup(func() { ceremonyHandoffBase, handoffMode = defaultHandoffBase, realMode })

			const state = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
			opened, cleanup := openCeremonyURL("https://platform.example/auth/cli?state=" + state)
			cleanup()
			if opened {
				t.Fatal("the ceremony opened through a handoff other users can read")
			}
			if b, err := os.ReadFile(argvLog); err == nil {
				t.Fatalf("an opener ran: %q", b)
			}
			if leaky == "dir" && len(pages) != 0 {
				t.Fatalf("a page was created in a directory other users can read: %v", pages)
			}
			if entries, err := os.ReadDir(base); err != nil || len(entries) != 0 {
				t.Fatalf("the refused handoff left %v behind (%v)", entries, err)
			}
		})
	}
}

// TestTheHandoffLivesInTheStateDirectory: by default the page is made inside
// cilock's own state directory, beside the agent store, and a state directory
// that is not owner-only takes the no-opener path.
func TestTheHandoffLivesInTheStateDirectory(t *testing.T) {
	argvLog := standInOpeners(t)
	state, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(state, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv(stateDirectoryEnv, state)
	// The user's own file, named like a handoff and old: never pruned.
	notes := filepath.Join(state, "ceremony-notes", "open.html")
	if err := os.MkdirAll(filepath.Dir(notes), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(notes, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Dir(notes), old, old); err != nil {
		t.Fatal(err)
	}

	opened, cleanup := openCeremonyURL("https://platform.example/auth/cli?state=abc")
	if !opened {
		t.Fatal("openCeremonyURL reported that nothing opened")
	}
	argv := waitForArgv(t, argvLog)
	u, err := url.Parse(argv[len(argv)-1])
	handoffs := filepath.Join(state, "browser-handoff")
	if err != nil || filepath.Dir(filepath.Dir(u.Path)) != handoffs {
		t.Fatalf("handoff page %q is not in %s", argv, handoffs)
	}
	cleanup()
	if entries, _ := os.ReadDir(handoffs); len(entries) != 0 {
		t.Fatalf("cleanup left %v in %s", entries, handoffs)
	}
	if _, err := os.Stat(notes); err != nil {
		t.Fatalf("the ceremony removed the user's own %s: %v", notes, err)
	}

	if err := os.Chmod(state, 0o755); err != nil { //nolint:gosec // G302: the non-private state directory under test
		t.Fatal(err)
	}
	if err := os.Remove(argvLog); err != nil {
		t.Fatal(err)
	}
	if opened, cleanup := openCeremonyURL("https://platform.example/auth/cli?state=abc"); opened {
		cleanup()
		t.Fatal("the ceremony opened through a state directory other users can read")
	}
	if _, err := os.ReadFile(argvLog); err == nil {
		t.Fatal("an opener ran")
	}
}

// TestAKilledCeremonysPageIsPrunedLater: a ceremony killed while it waits
// never runs its cleanup, so the next one removes handoffs older than every
// ceremony's timeout and leaves a live one and anything not a handoff alone.
func TestAKilledCeremonysPageIsPrunedLater(t *testing.T) {
	base := t.TempDir()
	mk := func(name string, age time.Duration) string {
		d := filepath.Join(base, name)
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "open.html"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		old := time.Now().Add(-age)
		if err := os.Chtimes(d, old, old); err != nil {
			t.Fatal(err)
		}
		return d
	}
	stale, live, other := mk("ceremony-stale", time.Hour), mk("ceremony-live", time.Minute), mk("agents", time.Hour)
	// A base whose name is a glob pattern: "h[1]" must not select its
	// sibling "h1".
	bracket, sibling := filepath.Join(base, "h[1]"), mk("h1", time.Hour)
	if err := os.Mkdir(bracket, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(sibling, "ceremony-x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sibling, "ceremony-x", "open.html"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(sibling, "ceremony-x"), time.Now().Add(-time.Hour), time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	pruneStaleHandoffs(bracket, time.Now())
	if _, err := os.Stat(filepath.Join(sibling, "ceremony-x", "open.html")); err != nil {
		t.Fatalf("pruning %s reached its sibling: %v", bracket, err)
	}
	pruneStaleHandoffs(base, time.Now())
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("a stale handoff survives: %v", err)
	}
	for _, d := range []string{live, other} {
		if _, err := os.Stat(filepath.Join(d, "open.html")); err != nil {
			t.Fatalf("pruning removed %s: %v", d, err)
		}
	}
}

// TestCleanupRemovesOnlyWhatTheCeremonyMade: if the handoff directory is
// renamed away and something else is put under its name, cleanup must not
// delete that entry or anything in it, even a file named like the page.
func TestCleanupRemovesOnlyWhatTheCeremonyMade(t *testing.T) {
	argvLog := standInOpeners(t)
	base := t.TempDir()
	ceremonyHandoffBase = func() (string, error) { return base, nil }
	t.Cleanup(func() { ceremonyHandoffBase = defaultHandoffBase })

	opened, cleanup := openCeremonyURL("https://platform.example/auth/cli?state=abc")
	if !opened {
		t.Fatal("openCeremonyURL reported that nothing opened")
	}
	argv := waitForArgv(t, argvLog)
	u, err := url.Parse(argv[len(argv)-1])
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(u.Path)
	if err := os.Rename(dir, filepath.Join(base, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"open.html", "keep"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("not cilock's"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cleanup()
	for _, name := range []string{"open.html", "keep"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("cleanup deleted %s from an entry it did not make: %v", name, err)
		}
	}
}
