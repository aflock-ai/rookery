// Copyright 2026 The Rookery Contributors
// SPDX-License-Identifier: Apache-2.0

package main

// Raw bpf(2) calls, /proc fdinfo and a minimal ring buffer reader. Raw so the
// harness records the exact errno a capability-less caller gets, rather than
// whatever a library turns it into.

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	cmdMapLookupElem   = 1
	cmdMapUpdateElem   = 2
	cmdObjGetInfoByFD  = 15
	cmdLinkDetach      = 34
	ringbufBusyBit     = 1 << 31
	ringbufDiscardBit  = 1 << 30
	ringbufHeaderBytes = 8
)

func bpfSyscall(cmd int, attr unsafe.Pointer, size uintptr) (uintptr, error) {
	r, _, e := unix.Syscall(unix.SYS_BPF, uintptr(cmd), uintptr(attr), size)
	if e != 0 {
		return r, e
	}
	return r, nil
}

func errnoName(err error) string {
	if err == nil {
		return ""
	}
	var en unix.Errno
	if errors.As(err, &en) {
		return unix.ErrnoName(en)
	}
	return err.Error()
}

// objInfo calls BPF_OBJ_GET_INFO_BY_FD with a zeroed 512-byte buffer. For a
// program it also asks for up to 32 map ids.
func objInfo(fd int, isProg bool) ([]byte, []uint32, error) {
	buf := make([]byte, 512)
	var mapIDs []uint32
	if isProg {
		mapIDs = make([]uint32, 32)
		binary.LittleEndian.PutUint32(buf[52:], 32) // nr_map_ids
		binary.LittleEndian.PutUint64(buf[56:], uint64(uintptr(unsafe.Pointer(&mapIDs[0]))))
	}
	attr := struct {
		fd   uint32
		len  uint32
		info uint64
	}{uint32(fd), uint32(len(buf)), uint64(uintptr(unsafe.Pointer(&buf[0])))}
	_, err := bpfSyscall(cmdObjGetInfoByFD, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	if err != nil {
		return nil, nil, err
	}
	if isProg {
		n := binary.LittleEndian.Uint32(buf[52:])
		if int(n) < len(mapIDs) {
			mapIDs = mapIDs[:n]
		}
	}
	return buf, mapIDs, nil
}

type progInfo struct {
	Type      uint32   `json:"type"`
	ID        uint32   `json:"id"`
	Tag       string   `json:"tag"`
	LoadTime  uint64   `json:"load_time_ns"`
	MapIDs    []uint32 `json:"map_ids"`
	Name      string   `json:"name"`
	BTFID     uint32   `json:"btf_id"`
	XlatedLen uint32   `json:"xlated_prog_len"`
	RunTimeNS uint64   `json:"run_time_ns"`
	RunCnt    uint64   `json:"run_cnt"`
}

func decodeProgInfo(b []byte, mapIDs []uint32) progInfo {
	le := binary.LittleEndian
	return progInfo{
		Type: le.Uint32(b[0:]), ID: le.Uint32(b[4:]), Tag: hex.EncodeToString(b[8:16]),
		XlatedLen: le.Uint32(b[20:]), LoadTime: le.Uint64(b[40:]), MapIDs: mapIDs,
		Name: strings.TrimRight(string(b[64:80]), "\x00"), BTFID: le.Uint32(b[128:]),
		RunTimeNS: le.Uint64(b[192:]), RunCnt: le.Uint64(b[200:]),
	}
}

type linkInfo struct {
	Type        uint32 `json:"type"`
	ID          uint32 `json:"id"`
	ProgID      uint32 `json:"prog_id"`
	AttachType  uint32 `json:"tracing_attach_type"`
	TargetObjID uint32 `json:"tracing_target_obj_id"`
	TargetBTFID uint32 `json:"tracing_target_btf_id"`
}

func decodeLinkInfo(b []byte) linkInfo {
	le := binary.LittleEndian
	return linkInfo{Type: le.Uint32(b[0:]), ID: le.Uint32(b[4:]), ProgID: le.Uint32(b[8:]),
		AttachType: le.Uint32(b[16:]), TargetObjID: le.Uint32(b[20:]), TargetBTFID: le.Uint32(b[24:])}
}

type mapInfo struct {
	Type       uint32 `json:"type"`
	ID         uint32 `json:"id"`
	KeySize    uint32 `json:"key_size"`
	ValueSize  uint32 `json:"value_size"`
	MaxEntries uint32 `json:"max_entries"`
	Flags      uint32 `json:"flags"`
}

func decodeMapInfo(b []byte) mapInfo {
	le := binary.LittleEndian
	return mapInfo{Type: le.Uint32(b[0:]), ID: le.Uint32(b[4:]), KeySize: le.Uint32(b[8:]),
		ValueSize: le.Uint32(b[12:]), MaxEntries: le.Uint32(b[16:]), Flags: le.Uint32(b[20:])}
}

func mapLookup(fd int, key, value []byte) error {
	attr := struct {
		fd    uint32
		_     uint32
		key   uint64
		value uint64
		flags uint64
	}{fd: uint32(fd), key: uint64(uintptr(unsafe.Pointer(&key[0]))), value: uint64(uintptr(unsafe.Pointer(&value[0])))}
	_, err := bpfSyscall(cmdMapLookupElem, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	return err
}

func mapUpdate(fd int, key, value []byte) error {
	attr := struct {
		fd    uint32
		_     uint32
		key   uint64
		value uint64
		flags uint64
	}{fd: uint32(fd), key: uint64(uintptr(unsafe.Pointer(&key[0]))), value: uint64(uintptr(unsafe.Pointer(&value[0])))}
	_, err := bpfSyscall(cmdMapUpdateElem, unsafe.Pointer(&attr), unsafe.Sizeof(attr))
	return err
}

// fdinfo returns /proc/self/fdinfo/<fd> as key/value pairs.
func fdinfo(fd int) (map[string]string, error) {
	f, err := os.Open(fmt.Sprintf("/proc/self/fdinfo/%d", fd))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out, sc.Err()
}

// ring is a consumer of one BPF ring buffer, mapped the way libbpf maps it:
// the consumer page read-write, the producer page and twice the data read-only.
type ring struct {
	cons, prod []byte
	data       []byte
	mask       uint64
}

func openRing(fd int, size int) (*ring, error) {
	ps := os.Getpagesize()
	cons, err := unix.Mmap(fd, 0, ps, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("mmap consumer page: %w", err)
	}
	prod, err := unix.Mmap(fd, int64(ps), ps+2*size, unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		_ = unix.Munmap(cons)
		return nil, fmt.Errorf("mmap producer+data: %w", err)
	}
	return &ring{cons: cons, prod: prod, data: prod[ps:], mask: uint64(size - 1)}, nil
}

func (r *ring) consPos() *uint64 { return (*uint64)(unsafe.Pointer(&r.cons[0])) }
func (r *ring) prodPos() *uint64 { return (*uint64)(unsafe.Pointer(&r.prod[0])) }

// consume calls fn for each committed record and advances the consumer.
func (r *ring) consume(fn func([]byte)) int {
	n := 0
	cp := atomic.LoadUint64(r.consPos())
	for {
		pp := atomic.LoadUint64(r.prodPos())
		if cp >= pp {
			break
		}
		off := cp & r.mask
		hdr := atomic.LoadUint32((*uint32)(unsafe.Pointer(&r.data[off])))
		if hdr&ringbufBusyBit != 0 {
			break
		}
		l := uint64(hdr &^ (ringbufBusyBit | ringbufDiscardBit))
		if hdr&ringbufDiscardBit == 0 && fn != nil {
			fn(r.data[off+ringbufHeaderBytes : off+ringbufHeaderBytes+l])
		}
		n++
		cp += (l + ringbufHeaderBytes + 7) &^ 7
		atomic.StoreUint64(r.consPos(), cp)
	}
	return n
}

// skipAll moves the consumer to the producer without reading (bench drainer).
func (r *ring) skipAll() { atomic.StoreUint64(r.consPos(), atomic.LoadUint64(r.prodPos())) }

func (r *ring) close() { _ = unix.Munmap(r.cons); _ = unix.Munmap(r.prod) }

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		return err
	}
	unix.Sync()
	return nil
}

func atoiOr(s string, d int) int {
	v, err := strconv.Atoi(s)
	if err != nil {
		return d
	}
	return v
}

// capsLine returns the Cap* and Uid lines of /proc/self/status.
func capsLine() map[string]string {
	b, err := os.ReadFile("/proc/self/status")
	out := map[string]string{}
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, ":")
		if ok && (strings.HasPrefix(k, "Cap") || k == "Uid" || k == "Gid" || k == "NoNewPrivs") {
			out[k] = strings.TrimSpace(v)
		}
	}
	return out
}
