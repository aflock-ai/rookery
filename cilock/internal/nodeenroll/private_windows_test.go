// jade:ring local

//go:build windows

package nodeenroll

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The directory the node makes for itself passes its own check, a file made
// in it inherits the same grant, and a directory made the ordinary way (it
// inherits the temp directory's ACEs, which name more than one account) is
// refused: the real Windows ACL decides, not a mode.
func TestMkdirPrivateIsPrivateAndOrdinaryDirsAreNot(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "node")
	if err := mkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	if err := checkPrivatePath(dir); err != nil {
		t.Fatalf("the directory the node made is not private: %v", err)
	}
	f := filepath.Join(dir, "node.json")
	if err := os.WriteFile(f, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkPrivatePath(f); err != nil {
		t.Fatalf("a file created in it is not private: %v", err)
	}
	ordinary := filepath.Join(t.TempDir(), "plain")
	if err := os.Mkdir(ordinary, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := checkPrivatePath(ordinary); err == nil {
		t.Fatal("a directory that inherits its parent's DACL was credited as private")
	}
	if err := checkPrivatePath(filepath.Join(dir, "absent")); !os.IsNotExist(err) {
		t.Fatalf("a missing path is %v; want not-exist", err)
	}
}

// A state directory given with a trailing separator is made private, not
// created as its own parent with inherited permissions.
func TestMkdirPrivateWithTrailingSeparator(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a", "node") + string(filepath.Separator)
	if err := mkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	if err := checkPrivatePath(filepath.Clean(dir)); err != nil {
		t.Fatalf("the directory made from a path with a trailing separator is not private: %v", err)
	}
}

// A parent that is a junction is refused, so a planted ProgramData\cilockd
// link cannot redirect where the node writes.
func TestMkdirPrivateRefusesAJunctionParent(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "elsewhere")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "cilockd")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("cannot make a junction here: %v %s", err, out)
	}
	if err := mkdirPrivate(filepath.Join(link, "node")); err == nil {
		t.Fatal("mkdirPrivate created node state through a junction")
	}
	if _, err := os.Stat(filepath.Join(target, "node")); err == nil {
		t.Fatal("state was created in the junction's target")
	}
}

// A direct read (cilock node status, vouch-agent, the device key) through a
// junction higher up the path is refused, as mkdirPrivate refuses to create
// through one: otherwise the link points the read at another private
// directory, where the state dir and node.json checks both pass.
func TestLoadStateRefusesAJunctionAncestor(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "real")
	dir := filepath.Join(target, "cilockd", "node")
	if err := mkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	if err := saveState(dir, &State{RegistrationGitoid: "g"}); err != nil {
		t.Fatal(err)
	}
	if st, err := LoadState(dir); err != nil || st == nil {
		t.Fatalf("the state read by its own path = %v, %v; want it", st, err)
	}
	// The junction is the grandparent, so a check of the parent alone misses it.
	link := filepath.Join(root, "vendor")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("cannot make a junction here: %v %s", err, out)
	}
	if st, err := LoadState(filepath.Join(link, "cilockd", "node")); err == nil {
		t.Fatalf("LoadState read node state through a junction ancestor: %+v", st)
	}
}

// An ancestor swapped for a junction after mkdirPrivate judged it is never
// followed (#25398): the walk holds a handle to each component it judged and
// makes the next one relative to that handle, never by path. A walk by path
// creates a\b in the junction's target.
func TestMkdirPrivateDoesNotFollowAnAncestorSwappedAfterItsCheck(t *testing.T) {
	root := t.TempDir()
	a := filepath.Join(root, "a")
	if err := mkdirPrivate(filepath.Join(a, "seed")); err != nil {
		t.Fatal(err)
	}
	elsewhere := filepath.Join(root, "elsewhere")
	if err := os.Mkdir(elsewhere, 0o700); err != nil {
		t.Fatal(err)
	}
	swapped, renamed := false, false
	testHookJudged = func(p string) {
		if p != a || swapped {
			return
		}
		swapped = true
		// The swap: move a aside and plant a junction where it was. The walk
		// holds a for metadata only, which Windows does not share-check, so the
		// rename is expected to succeed.
		if err := os.Rename(a, a+".old"); err != nil {
			t.Logf("rename refused while the walk holds a: %v", err)
			return
		}
		renamed = true
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", a, elsewhere).CombinedOutput(); err != nil {
			t.Errorf("cannot make a junction here: %v %s", err, out)
		}
	}
	t.Cleanup(func() { testHookJudged = nil })
	err := mkdirPrivate(filepath.Join(a, "b", "node"))
	if !swapped {
		t.Fatal("the swap was never injected: the hook did not see the ancestor judged")
	}
	if _, statErr := os.Stat(filepath.Join(elsewhere, "b")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("elsewhere\\b: %v; want it absent: node state followed the swapped-in junction (mkdirPrivate err=%v)", statErr, err)
	}
	if err != nil {
		t.Fatalf("mkdirPrivate: %v; the judged ancestor is held, so the walk should finish in it", err)
	}
	// The state directory is a child of the object that was judged, wherever it moved.
	held := a
	if renamed {
		held = a + ".old"
	}
	if err := checkPrivatePath(filepath.Join(held, "b", "node")); err != nil {
		t.Fatalf("the state directory under the judged ancestor (%s): %v", held, err)
	}
}

// swapAfterJudged arms testHookJudged to move a aside and plant a junction to
// target where it was, once, the first time the walk judges a. The walk holds
// a for metadata only, which Windows does not share-check, so the rename and
// the junction must both succeed: a swap that did not happen proves nothing.
// The returned func reports whether the swap was made.
func swapAfterJudged(t *testing.T, a, target string) func() bool {
	t.Helper()
	swapped := false
	testHookJudged = func(p string) {
		if p != a || swapped {
			return
		}
		if err := os.Rename(a, a+".old"); err != nil {
			t.Fatalf("rename %s while the walk holds it: %v", a, err)
		}
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", a, target).CombinedOutput(); err != nil {
			t.Fatalf("cannot make a junction here: %v %s", err, out)
		}
		swapped = true
	}
	t.Cleanup(func() { testHookJudged = nil })
	return func() bool { return swapped }
}

// twoStates makes root\real\cilockd\node holding registration "real" and
// root\forged\cilockd\node holding "forged", both private.
func twoStates(t *testing.T) (root, real, forged string) {
	t.Helper()
	root = t.TempDir()
	for _, name := range []string{"real", "forged"} {
		dir := filepath.Join(root, name, "cilockd", "node")
		if err := mkdirPrivate(dir); err != nil {
			t.Fatal(err)
		}
		if err := saveState(dir, &State{RegistrationGitoid: name}); err != nil {
			t.Fatal(err)
		}
	}
	return root, filepath.Join(root, "real", "cilockd", "node"), filepath.Join(root, "forged", "cilockd", "node")
}

// LoadState reads node.json from the directory its walk judged (#25445): an
// ancestor swapped for a junction after its check does not point the read at
// another private state directory. A read by path returns "forged".
func TestLoadStateDoesNotFollowAnAncestorSwappedAfterItsCheck(t *testing.T) {
	root, real, _ := twoStates(t)
	result := swapAfterJudged(t, filepath.Join(root, "real"), filepath.Join(root, "forged"))
	st, err := LoadState(real)
	if !result() {
		t.Fatal("the swap was never injected: the hook did not see the ancestor judged")
	}
	if err != nil {
		t.Fatalf("LoadState: %v; the judged ancestor is held, so the read should finish in it", err)
	}
	if st == nil || st.RegistrationGitoid != "real" {
		t.Fatalf("LoadState read %+v; want the state under the judged ancestor (real)", st)
	}
}

// saveState writes node.json into the directory its walk judged (#25445): an
// ancestor swapped for a junction after its check does not redirect the write
// into another state directory. A write by path overwrites "forged".
func TestSaveStateDoesNotFollowAnAncestorSwappedAfterItsCheck(t *testing.T) {
	root, real, forged := twoStates(t)
	a := filepath.Join(root, "real")
	result := swapAfterJudged(t, a, filepath.Join(root, "forged"))
	err := saveState(real, &State{RegistrationGitoid: "new"})
	if !result() {
		t.Fatal("the swap was never injected: the hook did not see the ancestor judged")
	}
	testHookJudged = nil
	if err != nil {
		t.Fatalf("saveState: %v; the judged ancestor is held, so the write should finish in it", err)
	}
	if st, err := LoadState(forged); err != nil || st == nil || st.RegistrationGitoid != "forged" {
		t.Fatalf("the other state directory now reads %+v, %v; want it untouched (forged)", st, err)
	}
	held := filepath.Join(a+".old", "cilockd", "node") // the judged ancestor, moved aside
	if st, err := LoadState(held); err != nil || st == nil || st.RegistrationGitoid != "new" {
		t.Fatalf("the judged state directory (%s) reads %+v, %v; want the new state", held, st, err)
	}
}

// Through the handle walk, a missing state directory is still os.ErrNotExist,
// a directory with no node.json is still "no state" (nil, nil), and saveState
// leaves no temp file beside node.json.
func TestLoadStateMissingDirAndFileOnWindows(t *testing.T) {
	root := t.TempDir()
	if _, err := LoadState(filepath.Join(root, "absent", "node")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadState of a missing state dir = %v; want os.ErrNotExist", err)
	}
	dir := filepath.Join(root, "cilockd", "node")
	if err := mkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	if st, err := LoadState(dir); st != nil || err != nil {
		t.Fatalf("LoadState of an empty state dir = %+v, %v; want nil, nil", st, err)
	}
	if err := saveState(dir, &State{RegistrationGitoid: "g"}); err != nil {
		t.Fatal(err)
	}
	if err := checkPrivatePath(filepath.Join(dir, stateFile)); err != nil {
		t.Fatalf("node.json is not private: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != stateFile {
		t.Fatalf("state dir holds %v; want only %s", entries, stateFile)
	}
}

// A write whose rename cannot land (node.json is a directory, which a rename
// never replaces) fails and removes its temp file by handle.
func TestSaveStateRemovesItsTempFileWhenTheRenameFails(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cilockd", "node")
	if err := mkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, stateFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := saveState(dir, &State{RegistrationGitoid: "g"}); err == nil {
		t.Fatal("saveState renamed a file over a directory named node.json")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != stateFile {
		t.Fatalf("state dir holds %v after a failed save; want only the %s directory (the temp file removed)", entries, stateFile)
	}
}
