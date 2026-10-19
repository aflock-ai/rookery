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

package nodeshim

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path"
	"regexp"
	"strconv"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/nodectl"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/aflock-ai/rookery/cilock/internal/safefs"
	"golang.org/x/sys/unix"
)

// SessionKeyEnv names the key file for `cilock run` inside the box (lane G1).
const SessionKeyEnv = "CILOCK_SESSION_KEY_FILE" //nolint:gosec // G101: a variable name, not a credential.

// KeyPath is in the unit's private /tmp, which no other unit shares.
const KeyPath = "/tmp/cilock-session.key"

// LaunchIDEnv and CollectionDirEnv tell the agent its launch and where to
// write its collection: <workspace>/.cilock/launches/<launch id>, owner-only.
const (
	LaunchIDEnv      = "CILOCK_LAUNCH_ID"
	CollectionDirEnv = "CILOCK_COLLECTION_DIR"
)

var launchID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Shim is one launch from inside the unit. Run returns only on failure.
type Shim struct {
	Dial          func() (net.Conn, error)
	Environ       []string
	KeyPath       string
	SelfExe       string
	UID           uint32                     // the agent uid: only it or root may own what runs
	Workspace     string                     // the unit's WorkingDirectory, as the agent will name it
	OpenWorkspace func() (safefs.Dir, error) // the same directory, held by descriptor
	Exec          func(exe *os.File, argv, env []string) error
}

// New is agent's shim. A node socket peer that is not cilock-node is refused.
func New(agent string) (Shim, error) {
	if _, err := nodeunit.UnitName(agent); err != nil {
		return Shim{}, err
	}
	node, err := user.Lookup("cilock-node")
	if err != nil {
		return Shim{}, err
	}
	nodeUID, err := strconv.ParseUint(node.Uid, 10, 32)
	if err != nil {
		return Shim{}, err
	}
	ws, err := os.Getwd()
	return Shim{
		Dial:          func() (net.Conn, error) { return dialNode(nodectl.SocketPath(agent), uint32(nodeUID), 10*time.Second) }, // #nosec G115 -- ParseUint bounded it to 32 bits
		Environ:       os.Environ(),
		KeyPath:       KeyPath,
		SelfExe:       "/proc/self/exe",
		UID:           uint32(os.Getuid()), // #nosec G115 -- a uid fits
		Workspace:     ws,
		OpenWorkspace: func() (safefs.Dir, error) { return safefs.OpenDir(".") },
		Exec:          safefs.Exec,
	}, err
}

// Run handshakes and execs the agent on go, undoing on any failure, exec's too.
func (s Shim) Run() (err error) {
	undo := make([]func(), 0, 2)
	defer func() {
		for i := len(undo) - 1; err != nil && i >= 0; i-- {
			undo[i]()
		}
	}()
	conn, err := s.Dial()
	if err != nil {
		return fmt.Errorf("reaching the node: %w", err)
	}
	defer func() { _ = conn.Close() }()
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
	agent, err := measure(spec.Argv[0], s.UID)
	if err != nil {
		return err
	}
	defer func() { _ = agent.f.Close() }()
	ws, err := s.OpenWorkspace()
	if err != nil {
		return fmt.Errorf("workspace: %w", err)
	}
	defer func() { _ = ws.Close() }()
	launch, err := ws.MakeLaunchDir(spec.LaunchID)
	if err != nil {
		return fmt.Errorf("collection directory: %w", err)
	}
	undo = append(undo, func() { _ = launch.Remove() }) // its descriptors are close-on-exec
	dir := path.Join(s.Workspace, ".cilock", "launches", spec.LaunchID)
	environ := append(without(without(s.Environ, LaunchIDEnv), CollectionDirEnv), LaunchIDEnv+"="+spec.LaunchID, CollectionDirEnv+"="+dir)
	env, err := s.handshake(conn, r, agent, environ, &undo)
	if err != nil {
		return err
	}
	if err := agent.unchanged(); err != nil { // again, as late as user space can look
		return err
	}
	_ = conn.Close()
	return s.Exec(agent.f, spec.Argv, env)
}

// handshake writes the session key, sends hello if the agent is unchanged and
// waits for go. It returns our environment with SessionKeyEnv naming the key.
func (s Shim) handshake(conn net.Conn, r *bufio.Reader, agent *measured, environ []string, undo *[]func()) ([]string, error) {
	selfSum, err := sumSelf(s.SelfExe)
	if err != nil {
		return nil, err
	}
	pub, removeKey, err := s.writeKey()
	if err != nil {
		return nil, err
	}
	*undo = append(*undo, removeKey) // a refused launch leaves no usable key behind
	env := append(without(environ, SessionKeyEnv), SessionKeyEnv+"="+s.KeyPath)
	if err := agent.unchanged(); err != nil {
		return nil, err
	}
	hello := nodectl.Hello{Type: nodectl.TypeHello, AgentExeSHA256: agent.sum, CilockExeSHA256: selfSum,
		EnvNamesSHA256: EnvNamesDigest(env), SessionPubDERB64: base64.StdEncoding.EncodeToString(pub)}
	if err := nodectl.Write(conn, hello); err != nil {
		return nil, err
	}
	var v nodectl.Verdict
	if err := nodectl.Read(r, &v); err != nil {
		return nil, err
	}
	if err := v.Validate(); err != nil {
		return nil, err
	}
	if v.Type == nodectl.TypeRefuse {
		return nil, fmt.Errorf("the node refused the launch: %s", v.Code)
	}
	return env, nil
}

// writeKey creates the P-256 session key beneath its directory's descriptor,
// refusing an existing file; it returns the SPKI DER and an undo for that file.
func (s Shim) writeKey() ([]byte, func(), error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	dir, err := unix.Open(path.Dir(s.KeyPath), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("session key: %w", err)
	}
	name := path.Base(s.KeyPath)
	fd, err := unix.Openat(dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		_ = unix.Close(dir)
		return nil, nil, fmt.Errorf("session key: %w", err)
	}
	remove := func() { _ = unix.Unlinkat(dir, name, 0); _ = unix.Close(dir) }
	f := os.NewFile(uintptr(fd), s.KeyPath) // #nosec G115 -- a descriptor fits a uintptr
	err = pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	var pub []byte
	if err == nil {
		pub, err = x509.MarshalPKIXPublicKey(&key.PublicKey)
	}
	if err != nil {
		remove()
		return nil, nil, fmt.Errorf("session key: %w", err)
	}
	return pub, remove, nil
}

// dialNode connects to the node's socket, retrying while it is not yet
// listening, and refuses a peer whose SO_PEERCRED uid is not cilock-node's.
func dialNode(sock string, nodeUID uint32, wait time.Duration) (net.Conn, error) {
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

func peerIs(c net.Conn, uid uint32) error {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("node socket is a %T, not a unix socket", c)
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) // #nosec G115 -- a descriptor fits an int
	}); err != nil {
		return err
	}
	if serr != nil {
		return serr
	}
	if cred.Uid != uid {
		return fmt.Errorf("node socket peer is uid %d, not cilock-node (%d)", cred.Uid, uid)
	}
	return nil
}
