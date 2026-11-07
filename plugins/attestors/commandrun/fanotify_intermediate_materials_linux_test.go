// jade:ring local
// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package commandrun

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"golang.org/x/sys/unix"
)

// TestFanotify_IntermediatesAreDeterministicMaterials runs one build shape
// several times under eBPF + fanotify: short-lived writers each create an
// object, then one reader reads them all, as compilers and a linker do. Every
// object is an intermediate, a material carrying the content read (README
// "4-way file classification"), and the same build must sign the same
// material set every time. On tracebench-1 (2026-10-24) a 301-object
// `make -j` recorded 79 to 98 objects, a different set each run; with
// CILOCK_FANOTIFY=0 it recorded all 301 every run.
func TestFanotify_IntermediatesAreDeterministicMaterials(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	if os.Getuid() != 0 {
		t.Skip("requires root for fanotify FAN_OPEN_PERM (run under sudo)")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	t.Setenv(EnvVarFanotify, "1")
	skipIfNoEBPFCaps(t)

	const objects, runs = 40, 5
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o755)
	obj := filepath.Join(dir, "obj")
	script := fmt.Sprintf(`set -e
rm -rf %[1]s && mkdir %[1]s
i=0
while [ $i -lt %[2]d ]; do sh -c "printf 'object %%s\n' $i > %[1]s/u$i.o" & i=$((i+1)); done
wait
cat %[1]s/*.o > /dev/null
`, obj, objects)

	want := make(map[string]string, objects)
	for i := 0; i < objects; i++ {
		sum := sha256.Sum256([]byte(fmt.Sprintf("object %d\n", i)))
		want[filepath.Join(obj, fmt.Sprintf("u%d.o", i))] = hex.EncodeToString(sum[:])
	}
	var first map[string]string
	for run := 0; run < runs; run++ {
		rc := runUnderEBPFRun(t, []string{"/bin/sh", "-c", script})
		got := make(map[string]string, objects)
		for path, e := range rc.TraceInputs() {
			if filepath.Dir(path) == obj {
				got[path] = e.Digest["sha256"]
			}
		}
		if !reflect.DeepEqual(got, want) {
			missing := 0
			for p := range want {
				if got[p] != want[p] {
					missing++
				}
			}
			t.Fatalf("run %d: %d of %d intermediates missing or wrong in the materials", run, missing, objects)
		}
		if first == nil {
			first = got
		} else if !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d: material set differs from run 0", run)
		}
	}
}

// A readable open that creates the file (O_CREAT|O_EXCL) or empties it
// (O_TRUNC) reads nothing that existed before: whatever it finds is empty or
// the process's own writes. git's lock files are opened this way, written and
// renamed away. Recorded as a material, such a file's digest depended on
// whether the hasher pool reached the open before or after the writes, so it
// came and went between identical runs (tracebench java-small: config.lock,
// pack tmp_idx).
func TestEBPF_CreatingOpenIsNeverAMaterial(t *testing.T) {
	for _, tc := range []struct {
		flags uint32
		want  bool
	}{
		{unix.O_RDONLY, false},
		{unix.O_RDWR, false},
		{unix.O_RDWR | unix.O_CREAT, false}, // may open an existing file and read it
		{unix.O_RDWR | unix.O_APPEND, false},
		{unix.O_RDWR | unix.O_CREAT | unix.O_EXCL, true},
		{unix.O_RDWR | unix.O_TRUNC, true},
		{unix.O_RDWR | unix.O_CREAT | unix.O_TRUNC, true},
	} {
		if got := opensNoPriorContent(tc.flags); got != tc.want {
			t.Errorf("opensNoPriorContent(%#o) = %v, want %v", tc.flags, got, tc.want)
		}
	}
}

func TestFanotify_LockFileIsNeverAMaterial(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	if os.Getuid() != 0 {
		t.Skip("requires root for fanotify FAN_OPEN_PERM (run under sudo)")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	t.Setenv(EnvVarFanotify, "1")
	skipIfNoEBPFCaps(t)

	dir := t.TempDir()
	_ = os.Chmod(dir, 0o755)
	bin := compileC(t, dir, "lockwriter", `
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
    char lock[4096], final[4096];
    for (int i = 0; i < 20; i++) {
        snprintf(lock, sizeof lock, "%s/f%d.lock", argv[1], i);
        snprintf(final, sizeof final, "%s/f%d", argv[1], i);
        int fd = open(lock, O_RDWR | O_CREAT | O_EXCL, 0644);
        if (fd < 0) return 2;
        for (int j = 0; j < 64; j++) write(fd, "lockfile content\n", 17);
        close(fd);
        if (rename(lock, final) != 0) return 3;
    }
    return 0;
}
`)
	for run := 0; run < 5; run++ {
		work := filepath.Join(dir, fmt.Sprintf("w%d", run))
		if err := os.Mkdir(work, 0o777); err != nil {
			t.Fatal(err)
		}
		rc := runUnderEBPFRun(t, []string{bin, work})
		for path := range rc.TraceInputs() {
			if filepath.Dir(path) == work {
				t.Fatalf("run %d: %s, a file this run created, is a material", run, path)
			}
		}
	}
}

// TestFanotify_WriterReadBackCarriesTheDigest is tracecheck's paths read-back
// in one shell: it creates a file, closes it, and reads it back through a
// new read-only open (`read x < f`). That read came after the shell's own
// close-write, so it read the bytes fanotify's digest holds, and the record
// carries them. On d25a55006d (#16308) through ff00150251 it carried no
// digest and, with the born ledger crediting it build-written, no gap
// either (WRONG_DIGEST in all 8 paths cases).
func TestFanotify_WriterReadBackCarriesTheDigest(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	if os.Getuid() != 0 {
		t.Skip("requires root for fanotify FAN_OPEN_PERM (run under sudo)")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	t.Setenv(EnvVarFanotify, "1")
	skipIfNoEBPFCaps(t)

	dir := t.TempDir()
	_ = os.Chmod(dir, 0o755)
	f := filepath.Join(dir, "made")
	rc := runUnderEBPFRun(t, []string{"/bin/sh", "-c", `printf built > "$1"; read x < "$1"; [ "$x" = built ]`, "sh", f})
	if rc.ExitCode != 0 {
		t.Fatalf("exit %d: %s", rc.ExitCode, rc.Stderr)
	}
	sum := sha256.Sum256([]byte("built"))
	want := hex.EncodeToString(sum[:])
	for _, p := range rc.Processes {
		if !p.wroteOpen(f) {
			continue
		}
		if got := p.OpenedFiles[f][cryptoutil.DigestValue{Hash: crypto.SHA256}]; got != want {
			var unhashed []UnhashedOpen
			for _, u := range p.UnhashedOpens {
				if u.Path == f {
					unhashed = append(unhashed, u)
				}
			}
			t.Fatalf("pid %d read %s back after its own close-write; digest %q, want %q (unhashed %+v)", p.ProcessID, f, got, want, unhashed)
		}
		return
	}
	t.Fatalf("no process recorded a write-open of %s", f)
}

// TestFanotify_WriterReadBackOnAnotherThreadCarriesTheDigest is the JVM and
// libuv shape: a pool thread writes and closes each file, then the main
// thread reads it back through a new read-only open. Every read came after
// the file's last close-write, so it read the bytes fanotify's digest holds.
// Matching the process's opens by count alone cannot show which open was the
// read once two threads made them, so before the handler named threads
// (FAN_REPORT_TID) every such read stayed unhashed: Maven's target/classes,
// npm's extracted package.json, rustc's codegen objects (lane mvnab A/B,
// 2026-11-06: 0.72 of cilock f8337ee's materials on the same box).
func TestFanotify_WriterReadBackOnAnotherThreadCarriesTheDigest(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	if os.Getuid() != 0 {
		t.Skip("requires root for fanotify FAN_OPEN_PERM (run under sudo)")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	t.Setenv(EnvVarFanotify, "1")
	skipIfNoEBPFCaps(t)

	if _, err := exec.LookPath("cc"); err != nil {
		t.Skipf("cc not available: %v", err)
	}
	const files = 16
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o755)
	bin := compileCWithFlags(t, dir, "poolwriter", `
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
static char path[4096];
static void *writer(void *arg) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return (void *)1;
    if (write(fd, path, strlen(path)) < 0) return (void *)1;
    close(fd);
    return NULL;
}
int main(int argc, char **argv) {
    for (int i = 0; i < `+fmt.Sprint(files)+`; i++) {
        snprintf(path, sizeof path, "%s/c%d.class", argv[1], i);
        pthread_t t;
        void *rc;
        if (pthread_create(&t, NULL, writer, NULL) || pthread_join(t, &rc) || rc) return 2;
        char buf[4096];
        int fd = open(path, O_RDONLY);
        if (fd < 0 || read(fd, buf, sizeof buf) < 0) return 3;
        close(fd);
    }
    return 0;
}
`, []string{"-pthread"})
	work := filepath.Join(dir, "classes")
	if err := os.Mkdir(work, 0o777); err != nil {
		t.Fatal(err)
	}
	rc := runUnderEBPFRun(t, []string{bin, work})
	if rc.ExitCode != 0 {
		t.Fatalf("exit %d: %s", rc.ExitCode, rc.Stderr)
	}
	var writer *ProcessInfo
	for i := range rc.Processes {
		if rc.Processes[i].wroteOpen(filepath.Join(work, "c0.class")) {
			writer = &rc.Processes[i]
		}
	}
	if writer == nil {
		t.Fatal("no process recorded a write-open of c0.class")
	}
	var missing []string
	for i := 0; i < files; i++ {
		f := filepath.Join(work, fmt.Sprintf("c%d.class", i))
		sum := sha256.Sum256([]byte(f))
		if got := writer.OpenedFiles[f][cryptoutil.DigestValue{Hash: crypto.SHA256}]; got != hex.EncodeToString(sum[:]) {
			missing = append(missing, filepath.Base(f))
		}
	}
	if len(missing) > 0 {
		var reasons []string
		for _, u := range writer.UnhashedOpens {
			if filepath.Dir(u.Path) == work {
				reasons = append(reasons, filepath.Base(u.Path)+": "+u.Reason)
			}
		}
		t.Fatalf("%d of %d read-backs on the main thread carry no digest: %v (unhashed %v)", len(missing), files, missing, reasons)
	}
}
