// jade:ring local

//go:build unix

package leanbuild

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// childDirEnv tells a re-executed test binary to act as one caller of Build.
const childDirEnv = "LEANBUILD_TEST_CHILD_DIR"

// TestBuildsInSeparateProcessesSerialize: callers in separate test binaries
// (separate rookery modules' suites, #12742) never run lake in one project at
// once. Each child is this test binary building one shared project with a
// lake that exits non-zero when it finds another build in progress.
func TestBuildsInSeparateProcessesSerialize(t *testing.T) {
	if dir := os.Getenv(childDirEnv); dir != "" {
		Build(t, dir, "eval", "no lake")
		return
	}
	bin := t.TempDir()
	script := `#!/bin/sh
mkdir -p .lake/build/bin
mkdir .lake/building || { echo "another lake build is running in this project" >&2; exit 3; }
sleep 0.2
printf '#!/bin/sh\necho built\n' > .lake/build/bin/"$2"
chmod +x .lake/build/bin/"$2"
rmdir .lake/building
`
	if err := os.WriteFile(filepath.Join(bin, "lake"), []byte(script), 0o755); err != nil { //nolint:gosec // G306: the fake lake must be executable
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	dir := t.TempDir()

	const callers = 4
	cmds := make([]*exec.Cmd, callers)
	outs := make([]*bytes.Buffer, callers)
	for i := range cmds {
		cmd := exec.Command(os.Args[0], "-test.run=^TestBuildsInSeparateProcessesSerialize$", "-test.count=1") //nolint:gosec // G204: re-executes this test binary
		cmd.Env = append(os.Environ(), childDirEnv+"="+dir)
		outs[i] = &bytes.Buffer{}
		cmd.Stdout, cmd.Stderr = outs[i], outs[i]
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		cmds[i] = cmd
	}
	for i, cmd := range cmds {
		if err := cmd.Wait(); err != nil {
			t.Errorf("caller %d: %v\n%s", i, err, outs[i])
		}
	}
}
