// jade:ring local
// Copyright 2026 The Rookery Contributors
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

package commandrun

import (
	"fmt"
	"os"
)

// pendingVMAccess is a process_vm_readv or process_vm_writev call between its
// entry and exit stops: the pid it names, and whether that pid was a live
// task of the trace, in the tracer's pid namespace, at the entry.
type pendingVMAccess struct {
	target int
	inTree bool
}

// vmAccessEntry runs at the entry stop of process_vm_readv or
// process_vm_writev(pid, ...).
func (p *ptraceContext) vmAccessEntry(caller, target int) {
	if p.pendingVM == nil {
		p.pendingVM = make(map[int]pendingVMAccess)
	}
	p.pendingVM[caller] = pendingVMAccess{target: target, inTree: p.vmTargetInTree(caller, target)}
}

// vmAccessExit runs at the exit stop. A call that moved bytes (ret > 0) is
// counted unless its target was a task of the trace at the entry, stayed one
// to the exit, and was not reaped in between: a reaped pid is free for an
// outside process to take before the kernel looked it up. A call whose entry
// was not seen is counted: its target is unknown.
func (p *ptraceContext) vmAccessExit(caller int, ret int64) {
	e, entered := p.pendingVM[caller]
	delete(p.pendingVM, caller)
	if ret <= 0 {
		return // an error, or nothing copied: no bytes moved
	}
	if entered && e.inTree && p.vmTargetInTree(caller, e.target) {
		return
	}
	p.memoryCrossProcess++
}

// vmTargetReaped runs when tid is reaped. A call of tid's still in flight
// had no exit stop: the kernel may have copied the bytes before a SIGKILL
// took tid, into memory a surviving process shares, so it is counted
// whatever its target. Every call in flight that names tid is marked
// outside the tree: its number is free from here.
func (p *ptraceContext) vmTargetReaped(tid int) {
	if _, inFlight := p.pendingVM[tid]; inFlight {
		delete(p.pendingVM, tid)
		p.memoryCrossProcess++
	}
	for caller, e := range p.pendingVM {
		if e.target == tid {
			e.inTree = false
			p.pendingVM[caller] = e
		}
	}
}

// drainVMAccessInFlight counts every call still in flight when the trace
// ends: no exit stop says what it copied (vmTargetReaped).
func (p *ptraceContext) drainVMAccessInFlight() {
	p.memoryCrossProcess += uint64(len(p.pendingVM))
	p.pendingVM = nil
}

// vmTargetInTree reports whether target, as caller's pid namespace numbers
// it, is a task the trace is tracing and has not reaped. A caller in another
// pid namespace than the tracer's numbers its pids differently, so the
// number proves nothing and the answer is no; so is a namespace that cannot
// be read.
func (p *ptraceContext) vmTargetInTree(caller, target int) bool {
	if target <= 0 {
		return false
	}
	if _, ok := p.threadGroup[target]; !ok {
		return false
	}
	self, err := os.Readlink("/proc/self/ns/pid")
	if err != nil {
		return false
	}
	theirs, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/pid", caller))
	return err == nil && theirs == self
}
