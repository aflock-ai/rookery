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

// Package filecap keeps a cilock that runs from Linux file capabilities from
// using them for its caller (docs/design/planned/cilock-file-capabilities.md).
//
// Any process with the invoking uid can exec such a binary with any argv and
// environment. The kernel marks it AT_SECURE and not dumpable, but nothing
// stops cilock's own code from opening a path the caller chose while a
// capability is effective. So: the effective set is empty except on a thread
// inside Privileged; DropAndReexec empties every set and execs cilock again,
// which ends every other thread; and DropAllBut empties every set but a kept
// permitted one on the thread the build forks from.
package filecap

import (
	"fmt"
	"math/bits"
	"strconv"
	"strings"
)

// Capability numbers this package names (linux/capability.h).
const (
	CapSetpcap    = 8
	CapSysChroot  = 18
	CapSysAdmin   = 21
	CapPerfmon    = 38
	CapBPF        = 39
	SourceFileCap = "file-capabilities"
)

// Mask returns the bit of each capability number.
func Mask(caps ...int) uint64 {
	var m uint64
	for _, c := range caps {
		m |= 1 << uint(c) //nolint:gosec // G115: a capability number is 0..63
	}
	return m
}

// Report is what a verifier needs to tell a trace that ran from file
// capabilities: the permitted set the kernel gave, what setup kept past the
// first drop, how many threads the last drop read back, the permitted set
// some thread still held then (Retained: no thread held anything effective,
// inheritable or ambient, and only a dropped thread can raise), whether the
// final drop to nothing held on the thread the build forked from
// (ForkThreadDropped), and whether every thread then held nothing at all
// (Dropped: every set empty, bounding included, and no_new_privs on every
// thread, which a per-thread drop leaves false while Retained is not 0).
type Report struct {
	Source            string
	Permitted         uint64
	KeptPastSetup     uint64
	Threads           int
	Retained          uint64
	ForkThreadDropped bool
	Dropped           bool
}

// caps is one thread's read-back from /proc/<tid>/status.
type caps struct {
	prm, eff, inh, amb, bnd uint64
	nnp                     bool
}

// Sets is one thread's or process's capability sets and no_new_privs, as
// /proc/<pid>/status reports them.
type Sets struct {
	Permitted, Effective, Inheritable, Ambient, Bounding uint64
	NoNewPrivs                                           bool
}

func (c caps) sets() Sets { return Sets{c.prm, c.eff, c.inh, c.amb, c.bnd, c.nnp} }

// ParseStatus reads the capability sets and NoNewPrivs from the text of a
// /proc/<pid>/status file; every one of the six lines must be there.
func ParseStatus(status string) (Sets, error) {
	c, err := parseStatus(status)
	return c.sets(), err
}

// parseStatus reads CapPrm, CapEff, CapInh, CapAmb, CapBnd and NoNewPrivs
// from a /proc status file. Every one must be present and parse.
func parseStatus(status string) (caps, error) {
	var c caps
	seen := map[string]bool{}
	for _, line := range strings.Split(status, "\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		var dst *uint64
		switch key {
		case "CapPrm":
			dst = &c.prm
		case "CapEff":
			dst = &c.eff
		case "CapInh":
			dst = &c.inh
		case "CapAmb":
			dst = &c.amb
		case "CapBnd":
			dst = &c.bnd
		case "NoNewPrivs":
			n, err := strconv.Atoi(val)
			if err != nil {
				return caps{}, fmt.Errorf("NoNewPrivs %q: %w", val, err)
			}
			c.nnp = n != 0
			seen[key] = true
			continue
		default:
			continue
		}
		v, err := strconv.ParseUint(val, 16, 64)
		if err != nil {
			return caps{}, fmt.Errorf("%s %q: %w", key, val, err)
		}
		*dst = v
		seen[key] = true
	}
	for _, k := range []string{"CapPrm", "CapEff", "CapInh", "CapAmb", "CapBnd", "NoNewPrivs"} {
		if !seen[k] {
			return caps{}, fmt.Errorf("no %s line", k)
		}
	}
	return c, nil
}

// Names lists the capabilities in mask, lowest first, as cap_<name>.
func Names(mask uint64) []string {
	out := []string{}
	for mask != 0 {
		i := bits.TrailingZeros64(mask)
		mask &^= 1 << uint(i) //nolint:gosec // G115: 0..63
		if i < len(capNames) {
			out = append(out, capNames[i])
		} else {
			out = append(out, "CAP_"+strconv.Itoa(i))
		}
	}
	return out
}

var capNames = []string{
	"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL",
	"CAP_SETGID", "CAP_SETUID", "CAP_SETPCAP", "CAP_LINUX_IMMUTABLE", "CAP_NET_BIND_SERVICE",
	"CAP_NET_BROADCAST", "CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_IPC_LOCK", "CAP_IPC_OWNER", "CAP_SYS_MODULE",
	"CAP_SYS_RAWIO", "CAP_SYS_CHROOT", "CAP_SYS_PTRACE", "CAP_SYS_PACCT", "CAP_SYS_ADMIN", "CAP_SYS_BOOT",
	"CAP_SYS_NICE", "CAP_SYS_RESOURCE", "CAP_SYS_TIME", "CAP_SYS_TTY_CONFIG", "CAP_MKNOD", "CAP_LEASE",
	"CAP_AUDIT_WRITE", "CAP_AUDIT_CONTROL", "CAP_SETFCAP", "CAP_MAC_OVERRIDE", "CAP_MAC_ADMIN", "CAP_SYSLOG",
	"CAP_WAKE_ALARM", "CAP_BLOCK_SUSPEND", "CAP_AUDIT_READ", "CAP_PERFMON", "CAP_BPF", "CAP_CHECKPOINT_RESTORE",
}
