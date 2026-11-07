// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package commandrun

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/fanotify"
)

// cilock run inside a container (docker's default: its own pid namespace)
// sees two numbers for every build process. The eBPF tracer records the
// kernel-global tgid as ProcessID; fanotify reports the pid as cilock's
// namespace shows it (pid_vnr), and the handler keys its open order and its
// readers-after-close by that number. The merge looked the readers up by
// ProcessID, so in a container no reader of a file the build itself wrote
// ever matched: `bundle install`'s gems, npm's node_modules, pip's
// site-packages and Maven's ~/.m2 jars lost their digests and reached the
// attestation as opens-unhashed (gem rubyvis: 2,523 hashed materials on
// cilock f8337ee, 854 on 4.9.0, every haml file unhashed; the prod matcher
// then said possibly_affected for 296 of 563 affected targets). The join
// uses the number fanotify reports.
func nestedReader(global, ns int, path string) ProcessInfo {
	p := ProcessInfo{ProcessID: global, UnhashedOpens: []UnhashedOpen{{Path: path}}}
	p.noteListenerPID(uint32(ns))
	return p
}

func TestNestedPidNS_ReaderAfterAClosedWriteTakesTheDigest(t *testing.T) {
	const out = "/usr/local/bundle/gems/haml-4.0.7/lib/haml.rb"
	final := sha256.Sum256([]byte("module Haml; end\n"))
	writer := func() ProcessInfo {
		p := ProcessInfo{ProcessID: 239001} // eBPF: a write-only open leaves no OpenedFiles entry, only the write intent
		p.noteListenerPID(40)
		p.noteWriteOpen(out)
		return p
	}
	for name, procs := range map[string][]ProcessInfo{
		"writer first": {writer(), nestedReader(239198, 57, out)},
		"writer last":  {nestedReader(239198, 57, out), writer()},
	} {
		t.Run(name, func(t *testing.T) {
			order := &fanotifyOrder{readers: map[string]map[int]bool{out: {57: true}}}
			mergeFanotifyDigests(procs, map[string][32]byte{out: final}, order)
			for _, p := range procs {
				if p.ProcessID != 239198 {
					continue
				}
				if got := p.OpenedFiles[out][cryptoutil.DigestValue{Hash: crypto.SHA256}]; got != hex.EncodeToString(final[:]) || len(p.UnhashedOpens) != 0 {
					t.Errorf("reader (global 239198, ns 57) after the close-write was not given the digest: %+v", p)
				}
			}
		})
	}
}

// The writer's own read-back through a later read-only open is matched with
// the handler's opens by pid as well (writerReadsAfterClose).
func TestNestedPidNS_WriterReadBackTakesTheDigest(t *testing.T) {
	const out = "/root/.m2/repository/org/apache/shiro/shiro-core/1.4.0/shiro-core-1.4.0.jar"
	final := sha256.Sum256([]byte("PK jar\n"))
	p := ProcessInfo{ProcessID: 310442, UnhashedOpens: []UnhashedOpen{{Path: out}}}
	p.noteListenerPID(88)
	p.noteWriteOpen(out)
	p.noteOpenOrder(out, openOrder{ts: 1, tid: 310442, write: true})
	p.noteOpenOrder(out, openOrder{ts: 2, tid: 310442, read: true})
	procs := []ProcessInfo{p}
	order := &fanotifyOrder{
		readers: map[string]map[int]bool{out: {}},
		closed:  map[string]uint64{out: 5},
		opens:   map[string]map[int][]fanotify.Open{out: {88: queued(3, 9)}},
	}
	mergeFanotifyDigests(procs, map[string][32]byte{out: final}, order)
	if got := procs[0].OpenedFiles[out][cryptoutil.DigestValue{Hash: crypto.SHA256}]; got != hex.EncodeToString(final[:]) {
		t.Errorf("writer's read-back after its close-write (ns pid 88) was not given the digest: %+v", procs[0])
	}
}

// A reader the trace has no record of opening the path is found by the
// number fanotify reports too (readsTheTraceMissed).
func TestNestedPidNS_UnrecordedReaderIsFound(t *testing.T) {
	const src = "/work/node_modules/minimatch/minimatch.js"
	final := sha256.Sum256([]byte("module.exports = minimatch\n"))
	w := ProcessInfo{ProcessID: 500100, OpenedFiles: map[string]cryptoutil.DigestSet{src: nil}}
	w.noteListenerPID(3)
	w.noteWriteOpen(src)
	r := ProcessInfo{ProcessID: 500200, OpenedFiles: map[string]cryptoutil.DigestSet{"/work/index.js": nil}}
	r.noteListenerPID(9)
	procs := []ProcessInfo{w, r}
	order := &fanotifyOrder{readers: map[string]map[int]bool{src: {9: true}}}
	mergeFanotifyDigests(procs, map[string][32]byte{src: final}, order)
	if got := procs[1].OpenedFiles[src][cryptoutil.DigestValue{Hash: crypto.SHA256}]; got != hex.EncodeToString(final[:]) {
		t.Errorf("unrecorded reader (ns pid 9) of a build-written file was not given the digest: %+v", procs[1].OpenedFiles)
	}
}

// Outside a nested namespace (or when the kernel could not read ns_tgid) the
// two numbers agree and ProcessID stays the join key.
func TestNestedPidNS_NoNamespaceNumberKeepsProcessID(t *testing.T) {
	const out = "/ws/obj/u0.o"
	final := sha256.Sum256([]byte("object 0\n"))
	r := ProcessInfo{ProcessID: 2, UnhashedOpens: []UnhashedOpen{{Path: out}}}
	r.noteListenerPID(0)
	w := ProcessInfo{ProcessID: 1}
	w.noteWriteOpen(out)
	procs := []ProcessInfo{w, r}
	mergeFanotifyDigests(procs, map[string][32]byte{out: final}, &fanotifyOrder{readers: map[string]map[int]bool{out: {2: true}}})
	if got := procs[1].OpenedFiles[out][cryptoutil.DigestValue{Hash: crypto.SHA256}]; got != hex.EncodeToString(final[:]) {
		t.Errorf("host-namespace reader lost the digest: %+v", procs[1])
	}
}
