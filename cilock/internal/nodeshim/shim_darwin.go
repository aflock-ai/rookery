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

package nodeshim

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path"
	"strconv"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodectl"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"golang.org/x/sys/unix"
)

// SandboxExec is Apple's sandbox-exec, on the SIP-protected volume.
const SandboxExec = "/usr/bin/sandbox-exec"

// Shim is one launch inside a Mac box, in two execs of one pid
// (macos-es-observer.md section 13.3): Enter connects ctl.sock unsandboxed
// and re-execs itself under sandbox-exec with that connection kept open;
// Resume, now sandboxed, measures the agent, sends hello, and on go execs
// the agent. The node reads the sandbox on that pid after hello, so the
// reading is of a pid already under the profile. A connection made before
// sandbox-exec stays usable under (deny network*), and a fresh connect to
// ctl.sock is refused (M8 leg 3, measured on macOS 14.8.9).
type Shim struct {
	Agent      string
	Dial       func() (net.Conn, error)
	Environ    []string
	SelfExe    string // the root-owned cilock the plist runs (nodeunit.DarwinShimPath)
	Owners     []int  // besides root, who may own the agent and every directory to it: the node
	SignSocket string // exported to the agent as nodeevidence.SignerSocketEnv
	Exec       func(path string, argv, env []string) error
}

// New is agent's shim. A ctl.sock peer that is not node is refused.
func New(agent, node string) (Shim, error) {
	if _, err := nodeunit.BoxLabel(agent); err != nil {
		return Shim{}, err
	}
	u, err := user.Lookup(node)
	if err != nil {
		return Shim{}, err
	}
	nodeUID, err := strconv.Atoi(u.Uid)
	if err != nil {
		return Shim{}, err
	}
	return Shim{
		Agent:      agent,
		Dial:       func() (net.Conn, error) { return dialNode(nodeunit.DarwinCtlSocket(agent), nodeUID, 10*time.Second) },
		Environ:    os.Environ(),
		SelfExe:    nodeunit.DarwinShimPath,
		Owners:     []int{nodeUID},
		SignSocket: nodeunit.DarwinSignSocket(agent),
		Exec:       unix.Exec,
	}, nil
}

// Enter connects to the node and execs sandbox-exec over the published
// profile, handing the resumed shim the connection by descriptor number.
// The shim checks its own image as it checks the agent's: no account but
// root or the node may be able to change what sandbox-exec will run.
func (s Shim) Enter() error {
	if err := trustedExecutable(s.SelfExe, s.Owners...); err != nil {
		return err
	}
	conn, err := s.Dial()
	if err != nil {
		return fmt.Errorf("reaching the node: %w", err)
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		return fmt.Errorf("node socket is a %T, not a unix socket", conn)
	}
	f, err := uc.File() // a dup the runtime does not poll
	_ = conn.Close()
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	fd := int(f.Fd()) // #nosec G115 -- a descriptor fits an int
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, 0); err != nil {
		return fmt.Errorf("keeping the node connection across exec: %w", err)
	}
	argv := []string{SandboxExec, "-p", nodeunit.SeatbeltProfile, s.SelfExe, "node", "shim",
		"--instance", s.Agent, "--resume-fd", strconv.Itoa(fd)}
	return s.Exec(SandboxExec, argv, s.Environ)
}

// Resume is the shim under the sandbox, on the descriptor Enter handed it.
func (s Shim) Resume(fd int) error {
	f := os.NewFile(uintptr(fd), "ctl.sock") // #nosec G115 -- a descriptor fits a uintptr
	conn, err := net.FileConn(f)             // a close-on-exec dup
	_ = f.Close()                            // so the agent inherits no node connection
	if err != nil {
		return fmt.Errorf("the node connection: %w", err)
	}
	defer func() { _ = conn.Close() }()
	return s.resume(conn)
}

func (s Shim) resume(conn net.Conn) error {
	_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
	r := nodectl.NewReader(conn)
	var spec nodectl.Spec
	if err := nodectl.Read(r, &spec); err != nil {
		return err
	}
	if spec.Type != nodectl.TypeSpec || len(spec.Argv) == 0 || !path.IsAbs(spec.Argv[0]) || path.Clean(spec.Argv[0]) != spec.Argv[0] {
		return errors.New("spec: want a spec whose argv[0] is a clean absolute path")
	}
	if !launchID.MatchString(spec.LaunchID) {
		return errors.New("spec: launch id is not a lowercase uuid")
	}
	agent, err := measure(spec.Argv[0], s.Owners)
	if err != nil {
		return err
	}
	self, err := measure(s.SelfExe, s.Owners)
	if err != nil {
		return err
	}
	// A Mac box has no workspace (nodelaunch/prepare_darwin.go), so no
	// collection directory: the agent gets its launch and its sign.sock.
	env := append(without(without(without(without(s.Environ, LaunchIDEnv), CollectionDirEnv), staleSessionKeyEnv), nodeevidence.SignerSocketEnv),
		LaunchIDEnv+"="+spec.LaunchID, nodeevidence.SignerSocketEnv+"="+s.SignSocket)
	hello := nodectl.Hello{Type: nodectl.TypeHello, AgentExeSHA256: agent.sum, CilockExeSHA256: self.sum,
		EnvNamesSHA256: EnvNamesDigest(env), AgentCDHash: agent.cdhash}
	if err := agent.unchanged(); err != nil {
		return err
	}
	if err := nodectl.Write(conn, hello); err != nil {
		return err
	}
	var v nodectl.Verdict
	if err := nodectl.Read(r, &v); err != nil {
		return err
	}
	if err := v.Validate(); err != nil {
		return err
	}
	if v.Type == nodectl.TypeRefuse {
		return fmt.Errorf("the node refused the launch: %s", v.Code)
	}
	if err := agent.unchanged(); err != nil { // again, as late as user space can look
		return err
	}
	// The connection stays open, close-on-exec, into execve: the kernel
	// closes it once the agent image is in place, and that EOF is when the
	// node holds the pid to agent_cdhash (nodelaunch afterGo). Closing it
	// here would let the node look while this pid still runs the shim.
	return s.Exec(agent.path, spec.Argv, env)
}

// dialNode connects to the node's socket, retrying while it is not yet
// listening, and refuses a peer whose LOCAL_PEERCRED uid is not the node's.
func dialNode(sock string, nodeUID int, wait time.Duration) (net.Conn, error) {
	deadline := time.Now().Add(wait)
	for {
		c, err := net.Dial("unix", sock)
		if err == nil {
			if err = peerIs(c, nodeUID); err != nil {
				_ = c.Close()
			}
			return c, err
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func peerIs(c net.Conn, uid int) error {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("node socket is a %T, not a unix socket", c)
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Xucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED) // #nosec G115 -- a descriptor fits an int
	}); err != nil {
		return err
	}
	if cerr != nil {
		return cerr
	}
	if int(cred.Uid) != uid {
		return fmt.Errorf("node socket peer is uid %d, not the node (%d)", cred.Uid, uid)
	}
	return nil
}
