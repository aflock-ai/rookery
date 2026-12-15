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

//go:build linux

package cirun

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
)

// procTable reads every process's parent, group and session from
// /proc/<pid>/stat, fields 4, 5 and 6. A process that exits during the read
// is left out.
func procTable() map[int]proc {
	stats, _ := filepath.Glob("/proc/[0-9]*/stat")
	out := make(map[int]proc, len(stats))
	for _, st := range stats {
		pid, err := strconv.Atoi(filepath.Base(filepath.Dir(st)))
		if err != nil {
			continue
		}
		b, err := os.ReadFile(st) // #nosec G304 -- a /proc stat file
		if err != nil {
			continue
		}
		if p, ok := parseStat(b); ok {
			out[pid] = p
		}
	}
	return out
}

// parseStat reads ppid, pgrp and session from one /proc/<pid>/stat. The
// command name in field 2 may hold spaces and parentheses, so the fields are
// read after its last ')'.
func parseStat(b []byte) (proc, bool) {
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return proc{}, false
	}
	f := bytes.Fields(b[i+1:])
	if len(f) < 4 {
		return proc{}, false
	}
	ppid, err1 := strconv.Atoi(string(f[1]))
	pgid, err2 := strconv.Atoi(string(f[2]))
	sid, err3 := strconv.Atoi(string(f[3]))
	if err1 != nil || err2 != nil || err3 != nil {
		return proc{}, false
	}
	return proc{ppid: ppid, pgid: pgid, sid: sid}, true
}
