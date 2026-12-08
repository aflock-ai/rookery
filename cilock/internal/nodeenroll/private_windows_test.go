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
