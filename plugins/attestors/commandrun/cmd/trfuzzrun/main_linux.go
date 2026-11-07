// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

// Command trfuzzrun is the Linux harness for the command-run tracer
// differential fuzzer (internal/trfuzz). It has two modes:
//
//	trfuzzrun exec  -seed N [-maxops M] [-program ops.json] -ws DIR -truth OUT
//	    Generate the program for seed N (or read an explicit op list from
//	    -program), run its file I/O in DIR, and write the run record (ground
//	    truth plus the effective op list) to OUT. This is the command cilock
//	    wraps: cilock traces the file I/O, and OUT is written outside cilock's
//	    workspace so the truth channel is never counted as build I/O.
//
//	trfuzzrun judge -att ATT.json -truth REC.json [-arm NAME] [-ws DIR]
//	    Parse the command-run attestation ATT.json, diff it against the run
//	    record REC.json using the effective ops, and print the findings (and a
//	    reproducer when there are any) as JSON on stdout.
//
// The campaign driver minimizes by re-running exec on op subsets and re-judging
// until the smallest subset that still diverges remains.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/internal/trfuzz"
)

func main() {
	if trfuzz.ChildMain() {
		return // this process was a namespace/mount/chroot child of exec
	}
	if len(os.Args) < 2 {
		fail("usage: trfuzzrun <exec|judge> [flags]")
	}
	switch os.Args[1] {
	case "exec":
		runExec(os.Args[2:])
	case "judge":
		runJudge(os.Args[2:])
	default:
		fail("unknown mode %q (want exec or judge)", os.Args[1])
	}
}

func runExec(args []string) {
	fs := flag.NewFlagSet("exec", flag.ExitOnError)
	seed := fs.Int64("seed", 0, "program seed")
	maxOps := fs.Int("maxops", 40, "max ops per program")
	programPath := fs.String("program", "", "explicit op list (JSON) instead of a seed")
	exclude := fs.String("exclude", "", "comma-separated op kinds the generator must not draw")
	ws := fs.String("ws", "", "workspace directory the program's I/O runs in")
	truthOut := fs.String("truth", "", "where to write the run record (outside -ws)")
	_ = fs.Parse(args)
	if *ws == "" || *truthOut == "" {
		fail("exec needs -ws and -truth")
	}

	var ops []trfuzz.Op
	if *programPath != "" {
		b, err := os.ReadFile(*programPath)
		must(err)
		must(json.Unmarshal(b, &ops))
	} else {
		known := map[trfuzz.OpKind]bool{}
		for _, k := range trfuzz.AllOpKinds {
			known[k] = true
		}
		var ex []trfuzz.OpKind
		for _, k := range strings.Split(*exclude, ",") {
			if k == "" {
				continue
			}
			if !known[trfuzz.OpKind(k)] {
				fail("-exclude: unknown op kind %q", k) // a typo must not silently exclude nothing
			}
			ex = append(ex, trfuzz.OpKind(k))
		}
		prog, err := trfuzz.Generate(*seed, trfuzz.GenConfig{MaxOps: *maxOps, Exclude: ex})
		must(err)
		ops = prog.Flatten()
	}

	tr, eff, err := trfuzz.Run(*ws, ops)
	must(err)
	rec, err := trfuzz.MarshalRecord(*seed, tr, eff)
	must(err)
	must(os.WriteFile(*truthOut, rec, 0o644))
}

func runJudge(args []string) {
	fs := flag.NewFlagSet("judge", flag.ExitOnError)
	attPath := fs.String("att", "", "command-run attestation JSON")
	truthPath := fs.String("truth", "", "run record from exec")
	arm := fs.String("arm", "", "label for the cilock build under test")
	ws := fs.String("ws", "/work", "the workspace (cilock -d) the program ran in; relative recorded paths join it")
	_ = fs.Parse(args)
	if *attPath == "" || *truthPath == "" {
		fail("judge needs -att and -truth")
	}
	attBytes, err := os.ReadFile(*attPath)
	must(err)
	recBytes, err := os.ReadFile(*truthPath)
	must(err)
	rec, err := trfuzz.UnmarshalRecord(recBytes)
	must(err)
	obs, err := trfuzz.ParseObserved(attBytes)
	must(err)
	obs = trfuzz.Normalize(obs, *ws)

	findings := trfuzz.Diff(rec.Truth, obs, rec.EffectiveOps)
	out := struct {
		Seed    int64    `json:"seed"`
		Arm     string   `json:"arm"`
		Backend string   `json:"backend"`
		Gaps    []string `json:"gaps"`
		// WritesChecked is false when the trace recorded no written files,
		// so the run's writes were not judged (the write tap was inactive).
		WritesChecked bool             `json:"writesChecked"`
		Findings      []trfuzz.Finding `json:"findings"`
	}{Seed: rec.Seed, Arm: *arm, Backend: obs.Backend, Gaps: obs.Gaps, WritesChecked: obs.WritesRecorded > 0, Findings: findings}
	b, err := json.Marshal(out)
	must(err)
	fmt.Println(string(b))
	if len(findings) > 0 {
		os.Exit(3) // a finding: the campaign driver minimizes, then records it
	}
}

func must(err error) {
	if err != nil {
		fail("%v", err)
	}
}

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "trfuzzrun: "+format+"\n", a...)
	os.Exit(1)
}
