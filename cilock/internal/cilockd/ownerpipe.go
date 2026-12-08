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

package cilockd

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
)

// The Windows owner-only door (docs/design/planned/cilockd-windows-service.md):
// cilockd runs as its own service account and serves MCP on one named pipe
// whose DACL grants the service account and exactly one user SID, the person
// who ran the install. Everything here is pure, so it is tested on every host;
// ownerpipe_windows.go applies it.

// OwnerPipeName is the pipe cilockd serves MCP on. The name is fixed; what
// keeps it from being squatted is the first-instance create at start and the
// client's check of the server's process (cilock mcp), never the name.
const OwnerPipeName = `\\.\pipe\cilockd-mcp`

// Access masks of the two ACEs, spelled as numbers so the DACL read back from
// the live pipe compares equal and no generic mapping is involved.
const (
	// pipeServiceMask is FILE_ALL_ACCESS.
	pipeServiceMask uint32 = 0x001f01ff
	// pipeOwnerMask is FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES
	// | SYNCHRONIZE. It leaves out FILE_CREATE_PIPE_INSTANCE (the append bit
	// of FILE_GENERIC_WRITE), so the owner, and any agent running as the
	// owner, cannot add a server instance to the pipe. The dialer asks for
	// exactly these rights.
	pipeOwnerMask uint32 = 0x00100083

	aceAccessAllowed uint8 = 0

	// reasonNotOwnerSID is the audit reason for a client whose token is not
	// the install's owner.
	reasonNotOwnerSID = "not-owner-sid"
)

var (
	// accountSID is a local or domain account, S-1-5-21-a-b-c-RID (group 3 is
	// the RID), or an Entra account, S-1-12-1-a-b-c-d.
	accountSID = regexp.MustCompile(`^(?:S-1-5-21(?:-[0-9]+){3}-([0-9]+)|S-1-12-1(?:-[0-9]+){4})$`)
	// serviceSID is a service SID (NT SERVICE\<name>): S-1-5-80 and five
	// sub-authorities derived from the name.
	serviceSID = regexp.MustCompile(`^S-1-5-80(-[0-9]+){5}$`)
)

// ValidateOwnerSID refuses a SID that is not one person's account: a
// well-known group (Everyone, Authenticated Users, Users, Guests), a service
// or the machine's SYSTEM would let more than the installing user in. A
// local or domain RID below 1000 is a group or a built-in other than
// Administrator (500).
func ValidateOwnerSID(sid string) error {
	m := accountSID.FindStringSubmatch(sid)
	if m == nil {
		return fmt.Errorf("owner SID %q is not a user account SID (S-1-5-21-..., S-1-12-1-...)", sid)
	}
	if m[1] != "" {
		rid, err := strconv.ParseUint(m[1], 10, 32)
		if err != nil || (rid != 500 && rid < 1000) {
			return fmt.Errorf("owner SID %q has RID %s, which is a group or a built-in account, not a user", sid, m[1])
		}
	}
	return nil
}

// OwnerPipeSDDL is the pipe's descriptor: protected, two ACEs, no inheritance.
func OwnerPipeSDDL(service, owner string) (string, error) {
	if !serviceSID.MatchString(service) {
		return "", fmt.Errorf("service SID %q is not an NT SERVICE SID", service)
	}
	if err := ValidateOwnerSID(owner); err != nil {
		return "", err
	}
	return fmt.Sprintf("D:P(A;;0x%x;;;%s)(A;;0x%x;;;%s)", pipeServiceMask, service, pipeOwnerMask, owner), nil
}

// pipeACE is one ACE as read back from the pipe.
type pipeACE struct {
	Type  uint8
	Flags uint8
	Mask  uint32
	SID   string
}

// CheckOwnerPipeDACL compares the descriptor read back from the live pipe
// with what OwnerPipeSDDL asked for: protected, exactly the two allow ACEs
// with those masks and no flags, nothing else. It names the first difference.
func CheckOwnerPipeDACL(protected bool, aces []pipeACE, service, owner string) error {
	want := []pipeACE{{aceAccessAllowed, 0, pipeServiceMask, service}, {aceAccessAllowed, 0, pipeOwnerMask, owner}}
	if !protected {
		return errors.New("the pipe's DACL inherits ACEs; it must be protected")
	}
	if len(aces) != len(want) {
		return fmt.Errorf("the pipe's DACL has %d ACEs, want %d", len(aces), len(want))
	}
	for _, w := range want {
		found := false
		for _, a := range aces {
			if !strings.EqualFold(a.SID, w.SID) {
				continue
			}
			if a.Type != w.Type || a.Flags != w.Flags || a.Mask != w.Mask {
				return fmt.Errorf("the pipe's ACE for %s is type %d flags %#x mask %#x, want type %d flags %#x mask %#x",
					a.SID, a.Type, a.Flags, a.Mask, w.Type, w.Flags, w.Mask)
			}
			found = true
		}
		if !found {
			return fmt.Errorf("the pipe's DACL has no ACE for %s", w.SID)
		}
	}
	return nil
}

// admitPipeClient is the accept decision of the owner pipe: the one SID the
// install recorded is admitted, any other closes. With the self-test failed
// no SID is read and no caller is admitted, so the handler serves only the
// failed status reply (ACC-2). An unreadable token closes. cookie is the
// daemon's own per-connection number; a pipe has no kernel connection cookie.
func admitPipeClient(selfTestPassed bool, sid string, serr error, owner string, cookie uint64) (*mcptools.Caller, string) { //nolint:unparam // only the tests call it off Windows; ownerpipe_windows.go passes the install record SID
	if !selfTestPassed {
		return nil, ""
	}
	if serr != nil || sid == "" {
		return nil, reasonLookupError
	}
	if !strings.EqualFold(sid, owner) {
		return nil, reasonNotOwnerSID
	}
	return &mcptools.Caller{OS: "windows", SID: sid, VerifiedBy: mcptools.VerifiedByPipeToken,
		Cookie: strconv.FormatUint(cookie, 10)}, ""
}
