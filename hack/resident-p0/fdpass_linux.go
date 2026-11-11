// Copyright 2026 The Rookery Contributors
// SPDX-License-Identifier: Apache-2.0

package main

// Item (b): a root helper loads, attaches and pins the session object and
// serves descriptors over a unix socket with SCM_RIGHTS; a client with no
// capabilities checks what it can do with them.

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// loaded is the session object as a helper holds it.
type loaded struct {
	coll    *ebpf.Collection
	links   map[string]link.Link
	inner   *ebpf.Map
	sizeErr string // putting a differently sized inner ring into session_rings
}

// loadSession loads the session program plus noop fentry/fexit programs on
// extraTargets (when extras), attaches them and puts a fresh ring in slot 0.
func loadSession(extras bool) (*loaded, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, err
	}
	spec := &ebpf.CollectionSpec{Maps: sessionMaps(sessionRingSz), Programs: map[string]*ebpf.ProgramSpec{
		"p0_session": tracingSpec("p0_session", ebpf.AttachTraceFEntry, "do_sys_openat2", sessionProg()),
	}}
	if extras {
		for i, t := range extraTargets {
			spec.Programs[fmt.Sprintf("p0_fe%d", i)] = tracingSpec(fmt.Sprintf("p0_fe%d", i), ebpf.AttachTraceFEntry, t, noopProg())
			spec.Programs[fmt.Sprintf("p0_fx%d", i)] = tracingSpec(fmt.Sprintf("p0_fx%d", i), ebpf.AttachTraceFExit, t, noopProg())
		}
	}
	// Load what loads; a target missing on one kernel is dropped, not fatal.
	l := &loaded{links: map[string]link.Link{}}
	for {
		coll, err := ebpf.NewCollection(spec)
		if err == nil {
			l.coll = coll
			break
		}
		var dropped bool
		for n := range spec.Programs {
			if n == "p0_session" {
				continue
			}
			if one, e := ebpf.NewCollection(&ebpf.CollectionSpec{Maps: spec.Maps, Programs: map[string]*ebpf.ProgramSpec{n: spec.Programs[n]}}); e != nil {
				delete(spec.Programs, n)
				dropped = true
			} else {
				one.Close()
			}
		}
		if !dropped {
			return nil, err
		}
	}
	for n, p := range l.coll.Programs {
		lk, err := link.AttachTracing(link.TracingOptions{Program: p})
		if err != nil {
			if n == "p0_session" {
				return nil, fmt.Errorf("attach %s: %w", n, err)
			}
			continue
		}
		l.links[n] = lk
	}
	inner, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.RingBuf, MaxEntries: sessionRingSz})
	if err != nil {
		return nil, err
	}
	l.inner = inner
	if err := l.coll.Maps["session_rings"].Put(uint32(0), inner); err != nil {
		return nil, fmt.Errorf("put inner ring: %w", err)
	}
	// Section 2.2 says a session's ring is created "at the size asked for".
	other, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.RingBuf, MaxEntries: 2 * sessionRingSz})
	if err == nil {
		if perr := l.coll.Maps["session_rings"].Put(uint32(1), other); perr != nil {
			l.sizeErr = perr.Error()
		} else {
			l.sizeErr = "accepted"
			_ = l.coll.Maps["session_rings"].Delete(uint32(1))
		}
		other.Close()
	}
	return l, nil
}

func (l *loaded) close() {
	for _, lk := range l.links {
		_ = lk.Close()
	}
	_ = l.inner.Close()
	l.coll.Close()
}

func (l *loaded) pin(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for n, m := range l.coll.Maps {
		if err := m.Pin(filepath.Join(dir, "map_"+n)); err != nil {
			return err
		}
	}
	for n, p := range l.coll.Programs {
		if err := p.Pin(filepath.Join(dir, "prog_"+n)); err != nil {
			return err
		}
	}
	for n, lk := range l.links {
		if err := lk.Pin(filepath.Join(dir, "link_"+n)); err != nil {
			return err
		}
	}
	return l.inner.Pin(filepath.Join(dir, "ring_slot0"))
}

type helperReady struct {
	Pid       int               `json:"pid"`
	ProgIDs   map[string]uint32 `json:"prog_ids"`
	LinkIDs   map[string]uint32 `json:"link_ids"`
	MapIDs    map[string]uint32 `json:"map_ids"`
	RingID    uint32            `json:"ring_id"`
	ProgTags  map[string]string `json:"prog_tags"`
	SizeErr   string            `json:"inner_ring_other_size"`
	AttachErr string            `json:"attach_err,omitempty"`
}

func (l *loaded) ready() helperReady {
	r := helperReady{Pid: os.Getpid(), ProgIDs: map[string]uint32{}, LinkIDs: map[string]uint32{},
		MapIDs: map[string]uint32{}, ProgTags: map[string]string{}, SizeErr: l.sizeErr}
	for n, p := range l.coll.Programs {
		if info, err := p.Info(); err == nil {
			id, _ := info.ID()
			r.ProgIDs[n] = uint32(id)
			r.ProgTags[n] = info.Tag
		}
	}
	for n, lk := range l.links {
		if info, err := lk.Info(); err == nil {
			r.LinkIDs[n] = uint32(info.ID)
		}
	}
	for n, m := range l.coll.Maps {
		if info, err := m.Info(); err == nil {
			id, _ := info.ID()
			r.MapIDs[n] = uint32(id)
		}
	}
	if info, err := l.inner.Info(); err == nil {
		id, _ := info.ID()
		r.RingID = uint32(id)
	}
	return r
}

// cmdHelper: load, attach, pin, then serve sessions until killed.
func cmdHelper(args []string) error {
	fs := flag.NewFlagSet("helper", flag.ExitOnError)
	dir := fs.String("dir", "/sys/fs/bpf/p0b", "pin dir")
	sock := fs.String("sock", "/run/p0/trace.sock", "socket")
	readyPath := fs.String("ready", "", "ready file")
	_ = fs.Parse(args)
	l, err := loadSession(false)
	if err != nil {
		return err
	}
	if err := l.pin(*dir); err != nil {
		return err
	}
	_ = os.MkdirAll(filepath.Dir(*sock), 0o755)
	_ = os.Remove(*sock)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: *sock, Net: "unix"})
	if err != nil {
		return err
	}
	_ = os.Chmod(*sock, 0o666)
	if err := writeJSON(*readyPath, l.ready()); err != nil {
		return err
	}
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			return err
		}
		serveSession(c, *dir, l)
	}
}

type sessionAnswer struct {
	Slot      int      `json:"slot"`
	PeerPid   int32    `json:"peer_pid"`
	PeerUID   uint32   `json:"peer_uid"`
	RingBytes int      `json:"ring_bytes"`
	Names     []string `json:"fd_names"`
	Errors    []string `json:"errors,omitempty"`
}

func serveSession(c *net.UnixConn, dir string, l *loaded) {
	defer c.Close()
	ans := sessionAnswer{Slot: 0, RingBytes: sessionRingSz}
	raw, _ := c.SyscallConn()
	_ = raw.Control(func(fd uintptr) {
		if cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); err == nil {
			ans.PeerPid, ans.PeerUID = cred.Pid, cred.Uid
		}
	})
	// Arm slot 0 for the peer: section 2.3 step 3 records the SO_PEERCRED pid.
	v := make([]byte, cfgValueSize)
	binary.LittleEndian.PutUint32(v[0:], uint32(ans.PeerPid))
	binary.LittleEndian.PutUint32(v[4:], 1)
	binary.LittleEndian.PutUint64(v[8:], 1)
	if err := l.coll.Maps["session_cfg"].Put(uint32(0), v); err != nil {
		ans.Errors = append(ans.Errors, "arm: "+err.Error())
	}
	var fds []int
	add := func(name string, fd int, err error) {
		if err != nil {
			ans.Errors = append(ans.Errors, name+": "+err.Error())
			return
		}
		ans.Names = append(ans.Names, name)
		fds = append(fds, fd)
	}
	// The session ring read-write: the consumer page must be writable.
	ringRW, err := ebpf.LoadPinnedMap(filepath.Join(dir, "ring_slot0"), nil)
	if err == nil {
		defer ringRW.Close()
		add("ring_rw", ringRW.FD(), nil)
	} else {
		add("ring_rw", -1, err)
	}
	for _, m := range []string{"session_rings", "session_cfg", "session_drops"} {
		ro, err := ebpf.LoadPinnedMap(filepath.Join(dir, "map_"+m), &ebpf.LoadPinOptions{ReadOnly: true})
		if err == nil {
			defer ro.Close()
			add(m+"_ro", ro.FD(), nil)
		} else {
			add(m+"_ro", -1, err)
		}
	}
	// Section 2.3 asks for read-only program and link fds. Try that first and
	// record what the kernel says; fall back to plain fds so the rest runs.
	p, err := ebpf.LoadPinnedProgram(filepath.Join(dir, "prog_p0_session"), &ebpf.LoadPinOptions{ReadOnly: true})
	if err != nil {
		ans.Errors = append(ans.Errors, "prog_ro: "+err.Error())
		p, err = ebpf.LoadPinnedProgram(filepath.Join(dir, "prog_p0_session"), nil)
	}
	if err == nil {
		defer p.Close()
		add("prog_p0_session", p.FD(), nil)
	} else {
		add("prog_p0_session", -1, err)
	}
	lk, err := link.LoadPinnedLink(filepath.Join(dir, "link_p0_session"), &ebpf.LoadPinOptions{ReadOnly: true})
	if err != nil {
		ans.Errors = append(ans.Errors, "link_ro: "+err.Error())
		lk, err = link.LoadPinnedLink(filepath.Join(dir, "link_p0_session"), nil)
	}
	if err == nil {
		defer lk.Close()
		fd := -1
		if fl, ok := lk.(interface{ FD() int }); ok {
			fd = fl.FD()
		}
		add("link_p0_session", fd, nil)
	} else {
		add("link_p0_session", -1, err)
	}
	b, _ := json.Marshal(ans)
	_, _, _ = c.WriteMsgUnix(append(b, '\n'), unix.UnixRights(fds...), nil)
	// Hold the connection until the client hangs up (section 2.3 step 5).
	buf := make([]byte, 1)
	_ = c.SetReadDeadline(time.Now().Add(60 * time.Second))
	_, _ = c.Read(buf)
}

type check struct {
	OK     bool   `json:"ok"`
	Errno  string `json:"errno,omitempty"`
	Detail any    `json:"detail,omitempty"`
}

func ck(err error, detail any) check {
	return check{OK: err == nil, Errno: errnoName(err), Detail: detail}
}

type clientReport struct {
	Caps        map[string]string `json:"caps"`
	Session     sessionAnswer     `json:"session"`
	FDInfo      map[string]any    `json:"fdinfo"`
	ObjInfo     map[string]check  `json:"obj_get_info_by_fd"`
	Lookups     map[string]check  `json:"map_lookup_ro"`
	WriteDenied map[string]check  `json:"map_update_on_ro_fd"`
	Mmap        map[string]check  `json:"mmap"`
	Epoll       check             `json:"epoll_readable"`
	Events      check             `json:"events_own_tgid"`
	InnerIDEq   check             `json:"session_rings_slot_equals_ring_id"`
	TagSource   map[string]string `json:"tag_by_source"`
	LinkDetach  check             `json:"link_detach_refused"`
}

// cmdClient runs with no capabilities and reports what the fds allow.
func cmdClient(args []string) error {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	sock := fs.String("sock", "/run/p0/trace.sock", "socket")
	n := fs.Int("n", 200, "opens to generate")
	out := fs.String("out", "", "report path (stdout if empty)")
	_ = fs.Parse(args)
	rep := clientReport{Caps: capsLine(), FDInfo: map[string]any{}, ObjInfo: map[string]check{},
		Lookups: map[string]check{}, WriteDenied: map[string]check{}, Mmap: map[string]check{}, TagSource: map[string]string{}}
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: *sock, Net: "unix"})
	if err != nil {
		return err
	}
	defer c.Close()
	buf := make([]byte, 4096)
	oob := make([]byte, unix.CmsgSpace(4*16))
	nb, noob, _, _, err := c.ReadMsgUnix(buf, oob)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(buf[:nb], &rep.Session); err != nil {
		return err
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:noob])
	if err != nil || len(msgs) == 0 {
		return fmt.Errorf("no SCM_RIGHTS: %v", err)
	}
	fdl, err := unix.ParseUnixRights(&msgs[0])
	if err != nil {
		return err
	}
	fd := map[string]int{}
	for i, name := range rep.Session.Names {
		if i < len(fdl) {
			fd[name] = fdl[i]
		}
	}
	for name, f := range fd {
		info, err := fdinfo(f)
		if err != nil {
			rep.FDInfo[name] = err.Error()
		} else {
			rep.FDInfo[name] = info
		}
		switch {
		case name == "prog_p0_session":
			b, ids, err := objInfo(f, true)
			var d any
			if err == nil {
				pi := decodeProgInfo(b, ids)
				d = pi
				rep.TagSource["obj_get_info"] = pi.Tag
			}
			rep.ObjInfo[name] = ck(err, d)
			if info != nil {
				rep.TagSource["fdinfo"] = info["prog_tag"]
			}
		case name == "link_p0_session":
			b, _, err := objInfo(f, false)
			var d any
			if err == nil {
				d = decodeLinkInfo(b)
			}
			rep.ObjInfo[name] = ck(err, d)
		default:
			b, _, err := objInfo(f, false)
			var d any
			if err == nil {
				d = decodeMapInfo(b)
			}
			rep.ObjInfo[name] = ck(err, d)
		}
	}
	key := make([]byte, 4)
	// session_rings[0] through the read-only fd returns the inner map id.
	inner := make([]byte, 4)
	err = mapLookup(fd["session_rings_ro"], key, inner)
	rep.Lookups["session_rings[0]"] = ck(err, binary.LittleEndian.Uint32(inner))
	cfg := make([]byte, cfgValueSize)
	err = mapLookup(fd["session_cfg_ro"], key, cfg)
	rep.Lookups["session_cfg[0]"] = ck(err, map[string]uint32{"root_tgid": binary.LittleEndian.Uint32(cfg), "own_pid": uint32(os.Getpid())})
	drops := make([]byte, 8*512)
	err = mapLookup(fd["session_drops_ro"], key, drops)
	rep.Lookups["session_drops[0]"] = ck(err, nil)
	err = mapUpdate(fd["session_cfg_ro"], key, cfg)
	rep.WriteDenied["session_cfg"] = check{OK: err != nil, Errno: errnoName(err), Detail: "ok means the write was refused"}
	// The ring's own id, from fdinfo when the syscall is refused.
	ringID := 0
	if m, ok := rep.FDInfo["ring_rw"].(map[string]string); ok {
		ringID = atoiOr(m["map_id"], 0)
	}
	if rep.Lookups["session_rings[0]"].OK {
		got := int(binary.LittleEndian.Uint32(inner))
		rep.InnerIDEq = check{OK: ringID != 0 && got == ringID, Detail: map[string]int{"slot0_inner_id": got, "ring_fd_map_id": ringID}}
	} else {
		rep.InnerIDEq = check{OK: false, Errno: rep.Lookups["session_rings[0]"].Errno, Detail: map[string]int{"ring_fd_map_id": ringID}}
	}
	// mmap of the ring, and the protections that must hold.
	size := rep.Session.RingBytes
	r, err := openRing(fd["ring_rw"], size)
	rep.Mmap["ring_consumer_rw_producer_ro"] = ck(err, nil)
	_, werr := unix.Mmap(fd["ring_rw"], int64(os.Getpagesize()), os.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	rep.Mmap["producer_page_writable_refused"] = check{OK: werr != nil, Errno: errnoName(werr)}
	_, rerr := unix.Mmap(fd["session_cfg_ro"], 0, os.Getpagesize(), unix.PROT_READ, unix.MAP_SHARED)
	rep.Mmap["session_cfg_ro_mmap"] = ck(rerr, "array maps are mmapable only with BPF_F_MMAPABLE")
	if r != nil {
		ep, _ := unix.EpollCreate1(0)
		_ = unix.EpollCtl(ep, unix.EPOLL_CTL_ADD, fd["ring_rw"], &unix.EpollEvent{Events: unix.EPOLLIN, Fd: int32(fd["ring_rw"])})
		r.consume(nil)
		for i := 0; i < *n; i++ {
			if f, err := os.Open("/etc/hostname"); err == nil {
				f.Close()
			}
		}
		evs := make([]unix.EpollEvent, 1)
		ne, eerr := unix.EpollWait(ep, evs, 2000)
		rep.Epoll = check{OK: eerr == nil && ne == 1, Errno: errnoName(eerr), Detail: ne}
		own, other := 0, 0
		r.consume(func(b []byte) {
			if binary.LittleEndian.Uint32(b) == uint32(os.Getpid()) {
				own++
			} else {
				other++
			}
		})
		rep.Events = check{OK: own >= *n, Detail: map[string]int{"opens": *n, "own": own, "other": other}}
	}
	// Last, because success would detach the program for every session: can a
	// capability-less holder of the link fd detach it? ok means refused.
	attr := struct{ fd uint32 }{uint32(fd["link_p0_session"])}
	_, derr := bpfSyscall(cmdLinkDetach, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	rep.LinkDetach = check{OK: derr != nil, Errno: errnoName(derr), Detail: "ok means BPF_LINK_DETACH was refused"}
	if *out == "" {
		return json.NewEncoder(os.Stdout).Encode(rep)
	}
	return writeJSON(*out, rep)
}
