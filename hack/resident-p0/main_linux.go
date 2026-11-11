// Copyright 2026 The Rookery Contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

var subcommands = map[string]func([]string) error{
	"tags-root":    cmdTagsRoot,
	"tags-offline": cmdTagsOffline,
	"tags-compare": cmdTagsCompare,
	"helper":       cmdHelper,
	"client":       cmdClient,
	"bench":        cmdBench,
	"dhelper":      cmdDHelper,
	"dadopt":       cmdDAdopt,
	"rcuprobe":     cmdRCUProbe,
	"targets":      cmdTargets,
}

func main() {
	if len(os.Args) >= 2 {
		if f, ok := subcommands[os.Args[1]]; ok {
			if err := f(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "resident-p0:", os.Args[1]+":", err)
				os.Exit(1)
			}
			return
		}
	}
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: run <outdir> | run <subcommand> ...")
		os.Exit(2)
	}
	if err := orchestrate(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "resident-p0:", err)
		os.Exit(1)
	}
}

// capless is the argv prefix that runs a command as nobody with no
// capabilities in any set and no_new_privs.
var capless = []string{"setpriv", "--reuid=65534", "--regid=65534", "--clear-groups",
	"--inh-caps=-all", "--bounding-set=-all", "--no-new-privs"}

func step(outdir, name string, argv ...string) string {
	cmd := exec.Command(argv[0], argv[1:]...)
	logf, _ := os.Create(filepath.Join(outdir, name+".log"))
	defer logf.Close()
	cmd.Stdout, cmd.Stderr = logf, logf
	t := time.Now()
	err := cmd.Run()
	res := fmt.Sprintf("%s: %v (%dms)", name, err, time.Since(t).Milliseconds())
	fmt.Println(res)
	return res
}

func sysctl(key, val string) string {
	p := "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
	if err := os.WriteFile(p, []byte(val), 0o644); err != nil {
		return key + "=" + val + ": " + err.Error()
	}
	b, _ := os.ReadFile(p)
	return key + "=" + strings.TrimSpace(string(b))
}

func orchestrate(outdir string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	work := filepath.Dir(self)
	obj := filepath.Join(work, "openat_kprobe_x86.bpf.o")
	_ = os.MkdirAll(outdir, 0o755)
	_ = os.Chmod(outdir, 0o777)
	ob, _ := os.ReadFile(obj)
	sum := sha256.Sum256(ob)
	env := map[string]any{"object_sha256": hex.EncodeToString(sum[:]), "object_bytes": len(ob)}
	for _, f := range []string{"/proc/version", "/proc/cmdline", "/proc/sys/kernel/unprivileged_bpf_disabled",
		"/proc/sys/kernel/perf_event_paranoid", "/proc/sys/kernel/hung_task_timeout_secs"} {
		b, err := os.ReadFile(f)
		if err != nil {
			env[f] = err.Error()
		} else {
			env[f] = strings.TrimSpace(string(b))
		}
	}
	var log []string
	log = append(log, sysctl("kernel.hung_task_timeout_secs", "10"), sysctl("kernel.perf_event_paranoid", "4"))

	// (e)
	log = append(log, step(outdir, "e-targets", self, "targets", "-obj", obj, "-out", filepath.Join(outdir, "e-targets.json")))
	// (a): the kernel's tags as root, then the offline tags as nobody with no
	// capabilities and unprivileged BPF disabled the way the mint workers have it.
	log = append(log, step(outdir, "a-kernel", self, "tags-root", "-obj", obj, "-out", filepath.Join(outdir, "a-kernel.json")))
	log = append(log, sysctl("kernel.unprivileged_bpf_disabled", "2"))
	log = append(log, step(outdir, "a-offline", append(capless, self, "tags-offline", "-obj", obj,
		"-out", filepath.Join(outdir, "a-offline.json"))...))
	log = append(log, step(outdir, "a-compare", self, "tags-compare", "-kernel", filepath.Join(outdir, "a-kernel.json"),
		"-offline", filepath.Join(outdir, "a-offline.json"), "-out", filepath.Join(outdir, "a-summary.json")))

	// (b): helper in the initial pid namespace, client with no capabilities,
	// under unprivileged_bpf_disabled=0 and then =2 (2 can be lowered again; 1 cannot).
	ready := filepath.Join(outdir, "b-helper-ready.json")
	h := exec.Command(self, "helper", "-ready", ready)
	hl, _ := os.Create(filepath.Join(outdir, "b-helper.log"))
	h.Stdout, h.Stderr = hl, hl
	if hp, err := startProc(h); err == nil {
		if waitFile(ready, 60*time.Second, hp.done) {
			for _, ubd := range []string{"0", "2"} {
				log = append(log, sysctl("kernel.unprivileged_bpf_disabled", ubd))
				log = append(log, step(outdir, "b-client-ubd"+ubd, append(capless, self, "client",
					"-out", filepath.Join(outdir, "b-client-ubd"+ubd+".json"))...))
			}
		} else {
			log = append(log, fmt.Sprintf("b: helper not ready (exited: %v)", hp.exited()))
		}
		_ = h.Process.Kill()
		<-hp.done // closed, never consumed: safe even if waitFile saw the exit
		// Release from this live task in the initial namespace.
		ents, _ := os.ReadDir("/sys/fs/bpf/p0b")
		for _, e := range ents {
			_ = os.Remove(filepath.Join("/sys/fs/bpf/p0b", e.Name()))
		}
	}
	log = append(log, sysctl("kernel.unprivileged_bpf_disabled", "2"))

	// (c)
	log = append(log, step(outdir, "c-bench", self, "bench", "-out", filepath.Join(outdir, "c-bench.json")))

	// (d), the control last. Baseline D-state tasks first, so an idle kthread
	// is not mistaken for a stuck one.
	env["d_state_baseline"] = dStateTasks()
	_ = writeJSON(filepath.Join(outdir, "env.json"), map[string]any{"env": env, "log": log})
	for _, c := range []dCase{
		{"init-pinned", false, true},
		{"pidns-pinned", true, true},
		{"init-unpinned", false, false},
		{"pidns-unpinned-control", true, false},
	} {
		t := time.Now()
		r := runDCase(self, outdir, c)
		log = append(log, fmt.Sprintf("d %s: reaped=%v wedged=%v (%dms)", c.Name, r.Reaped, r.Wedged, time.Since(t).Milliseconds()))
		_ = writeJSON(filepath.Join(outdir, "d-"+c.Name+".json"), r)
		_ = writeJSON(filepath.Join(outdir, "env.json"), map[string]any{"env": env, "log": log})
		if r.Wedged {
			break
		}
	}
	return nil
}
