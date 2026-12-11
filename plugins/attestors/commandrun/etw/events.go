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

// Package etw turns Windows Event Tracing events into a process tree and the
// files each process opened. Nothing here touches Windows: events arrive as a
// Header plus a Props reader, so the decoders and the tree run, and are tested,
// on every host. The Windows session that produces them is session_windows.go.
// Design: docs/design/planned/cilock-windows-etw-tracer.md.
package etw

import (
	"encoding/binary"
	"fmt"
	"unicode/utf16"
)

// Providers, as lowercase GUID strings.
const (
	ProviderKernelProcess  = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716" // Microsoft-Windows-Kernel-Process
	ProviderKernelFile     = "edd08927-9cc4-4e65-b970-c2560fb5c289" // Microsoft-Windows-Kernel-File
	ProviderClassicProcess = "3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c" // classic kernel Process class (has the command line)
	ProviderEventTrace     = "68fdd900-4a3e-11d1-84f4-0000f80464e3" // EventTraceGuid: the session's header records (not activity)
	ProviderSystemConfig   = "01853a65-418f-4f36-aefc-dc0f1d2fd235" // EventTraceConfigGuid: system configuration rundown (not activity)
	ProviderRTLost         = "6a399ae0-4bc6-4de9-870b-3657f8947e7e" // LostEventGuid: real-time loss records
)

// Header is the part of an event record every event has.
type Header struct {
	Provider string // lowercase GUID
	ID       uint16 // manifest event id; 0 for classic events
	Opcode   uint8
	Version  uint8
	PID, TID uint32
	Time     uint64 // FILETIME: 100 ns ticks since 1601
}

// Props reads an event's named properties as raw bytes (TdhGetProperty on
// Windows). A missing property is not found: it is never zero.
type Props interface {
	U32(name string) (uint32, bool)
	U64(name string) (uint64, bool)
	// WStr is a NUL-terminated UTF-16 string; AStr a NUL-terminated byte string.
	WStr(name string) (string, bool)
	AStr(name string) (string, bool)
}

// MapProps is a Props over raw property bytes, for fixtures and for the TDH
// reader's cache.
type MapProps map[string][]byte

func (m MapProps) U32(n string) (uint32, bool) {
	b, ok := m[n]
	if !ok || len(b) != 4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(b), true
}

func (m MapProps) U64(n string) (uint64, bool) {
	b, ok := m[n]
	if !ok || len(b) != 8 {
		return 0, false
	}
	return binary.LittleEndian.Uint64(b), true
}

func (m MapProps) WStr(n string) (string, bool) {
	b, ok := m[n]
	if !ok || len(b) < 2 || len(b)%2 != 0 {
		return "", false
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	if u[len(u)-1] != 0 {
		return "", false // unterminated: the buffer was cut
	}
	for i, c := range u {
		if c == 0 {
			return string(utf16.Decode(u[:i])), true
		}
	}
	return "", false
}

func (m MapProps) AStr(n string) (string, bool) {
	b, ok := m[n]
	if !ok || len(b) < 1 || b[len(b)-1] != 0 {
		return "", false
	}
	for i, c := range b {
		if c == 0 {
			return string(b[:i]), true
		}
	}
	return "", false
}

// Kind classifies a decoded event.
type Kind uint8

const (
	KindIgnored Kind = iota // a known event this package does not use
	KindProcStart
	KindProcStop
	KindProcRundown // a process that was already running when the session began
	KindFileCreate
	KindFileCleanup
	KindFileClose
	KindFileRead
	KindFileWrite
	KindFileSetInfo
	KindFileRename
	KindFileDelete
	KindFileOpEnd // an IRP completed: its status says whether a create succeeded
	// KindFileRequest: any other Kernel-File request that begins with an IRP (a
	// query, a directory enumeration, a flush...). It has no use of its own; it
	// competes with a create for the completion of a reused IRP.
	KindFileRequest
	KindLost       // the session's real-time delivery dropped an event (RT_LostEvent)
	KindLostBuffer // ... a whole buffer (RT_LostBuffer)
	// KindNonActivity: a record of a provider that says nothing about the
	// build (the session header, the system configuration rundown). Counted,
	// not decoded, so a provider this package does not know still errors.
	KindNonActivity
)

// Event is one decoded event. Only the fields of its Kind are set.
type Event struct {
	Kind     Kind
	PID, TID uint32
	Time     uint64
	// ID is the manifest event id of a Kernel-File event (0 for the rest).
	ID uint16

	// Processes.
	ParentPID      uint32
	Seq, ParentSeq uint64 // Kernel-Process sequence numbers; 0 when the event has none
	Image, Cmdline string
	Classic        bool // from the classic provider, the only one with a command line
	ExitCode       uint32

	// Files.
	FileObject, FileKey uint64
	Irp                 uint64 // the request a create and its OperationEnd share
	Status              uint32 // NTSTATUS of an OperationEnd
	Path                string
	CreateOptions       uint32
	New                 bool // CreateNewFile

	Lost uint64
}

// Kernel-File event ids (the provider's manifest).
const (
	fileCreate        = 12
	fileCleanup       = 13
	fileClose         = 14
	fileRead          = 15
	fileWrite         = 16
	fileSetInfo       = 17
	fileDelete        = 18
	fileRename        = 19
	fileDeletePath    = 26
	fileRenamePath    = 27
	fileSetLinkPath   = 28
	fileCreateNewFile = 30
	fileOpEnd         = 24
)

// Decode reads one event. An event of a provider or shape it does not know, or
// missing a property it needs, is an error: the caller counts it, so a
// session that delivers what this package cannot read shows as a gap and is
// never read as an empty trace.
func Decode(h Header, p Props) (Event, error) {
	ev := Event{PID: h.PID, TID: h.TID, Time: h.Time}
	switch h.Provider {
	case ProviderKernelProcess:
		return decodeKernelProcess(h, p, ev)
	case ProviderClassicProcess:
		return decodeClassicProcess(h, p, ev)
	case ProviderKernelFile:
		return decodeKernelFile(h, p, ev)
	case ProviderEventTrace, ProviderSystemConfig:
		ev.Kind = KindNonActivity
		return ev, nil
	case ProviderRTLost:
		switch h.Opcode {
		case 32:
			ev.Kind, ev.Lost = KindLost, 1
		case 33:
			ev.Kind, ev.Lost = KindLostBuffer, 1
		default:
			ev.Kind = KindIgnored
		}
		return ev, nil
	}
	return ev, fmt.Errorf("etw: event from unknown provider %s", h.Provider)
}

func missing(h Header, name string) error {
	return fmt.Errorf("etw: provider %s event %d opcode %d: property %q missing or malformed", h.Provider, h.ID, h.Opcode, name)
}

func decodeKernelProcess(h Header, p Props, ev Event) (Event, error) {
	switch h.ID {
	case 1, 15: // ProcessStart, ProcessRundown
		ev.Kind = KindProcStart
		if h.ID == 15 {
			ev.Kind = KindProcRundown
		}
		var ok bool
		if ev.PID, ok = p.U32("ProcessID"); !ok {
			return ev, missing(h, "ProcessID")
		}
		if ev.ParentPID, ok = p.U32("ParentProcessID"); !ok {
			return ev, missing(h, "ParentProcessID")
		}
		if ev.Image, ok = p.WStr("ImageName"); !ok {
			return ev, missing(h, "ImageName")
		}
		ev.Seq, _ = p.U64("ProcessSequenceNumber")
		ev.ParentSeq, _ = p.U64("ParentProcessSequenceNumber")
	case 2: // ProcessStop
		ev.Kind = KindProcStop
		pid, ok := p.U32("ProcessID")
		if !ok {
			return ev, missing(h, "ProcessID")
		}
		ev.PID = pid
		ev.ExitCode, _ = p.U32("ExitCode")
	default:
		ev.Kind = KindIgnored
	}
	return ev, nil
}

func decodeClassicProcess(h Header, p Props, ev Event) (Event, error) {
	switch h.Opcode {
	case 1, 3: // Start, DCStart
		ev.Kind, ev.Classic = KindProcStart, true
		if h.Opcode == 3 {
			ev.Kind = KindProcRundown
		}
		var ok bool
		if ev.PID, ok = p.U32("ProcessId"); !ok {
			return ev, missing(h, "ProcessId")
		}
		if ev.ParentPID, ok = p.U32("ParentId"); !ok {
			return ev, missing(h, "ParentId")
		}
		if ev.Image, ok = p.AStr("ImageFileName"); !ok {
			return ev, missing(h, "ImageFileName")
		}
		if ev.Cmdline, ok = p.WStr("CommandLine"); !ok {
			return ev, missing(h, "CommandLine")
		}
	case 2: // End
		ev.Kind = KindProcStop
		pid, ok := p.U32("ProcessId")
		if !ok {
			return ev, missing(h, "ProcessId")
		}
		ev.PID = pid
		ev.ExitCode, _ = p.U32("ExitStatus")
	default: // DCEnd and the rest
		ev.Kind = KindIgnored
	}
	return ev, nil
}

func decodeKernelFile(h Header, p Props, ev Event) (Event, error) {
	ev.ID = h.ID
	kinds := map[uint16]Kind{
		fileCleanup: KindFileCleanup, fileClose: KindFileClose, fileRead: KindFileRead, fileWrite: KindFileWrite,
		fileSetInfo: KindFileSetInfo, fileDelete: KindFileDelete, fileRename: KindFileRename,
		fileDeletePath: KindFileDelete, fileRenamePath: KindFileRename, fileSetLinkPath: KindFileRename,
	}
	switch h.ID {
	case fileCreate, fileCreateNewFile:
		ev.Kind, ev.New = KindFileCreate, h.ID == fileCreateNewFile
		var ok bool
		if ev.FileObject, ok = p.U64("FileObject"); !ok {
			return ev, missing(h, "FileObject")
		}
		if ev.CreateOptions, ok = p.U32("CreateOptions"); !ok {
			return ev, missing(h, "CreateOptions")
		}
		if ev.Path, ok = p.WStr("FileName"); !ok {
			return ev, missing(h, "FileName")
		}
		ev.Irp, _ = p.U64("Irp")
		return ev, nil
	case fileOpEnd:
		ev.Kind = KindFileOpEnd
		var ok bool
		if ev.Irp, ok = p.U64("Irp"); !ok {
			return ev, missing(h, "Irp")
		}
		if ev.Status, ok = p.U32("NtStatus"); !ok {
			if ev.Status, ok = p.U32("Status"); !ok {
				return ev, missing(h, "NtStatus")
			}
		}
		return ev, nil
	}
	k, ok := kinds[h.ID]
	if !ok {
		// Not one this tree reads, but a request all the same when it has an IRP.
		ev.Kind = KindIgnored
		if h.ID != 10 && h.ID != 11 { // the name events have no request
			if irp, has := p.U64("Irp"); has && irp != 0 {
				ev.Kind, ev.Irp = KindFileRequest, irp
			}
		}
		return ev, nil
	}
	ev.Kind = k
	ev.Irp, _ = p.U64("Irp")
	fo, ok := p.U64("FileObject")
	if !ok {
		return ev, missing(h, "FileObject")
	}
	ev.FileObject = fo
	ev.FileKey, _ = p.U64("FileKey")
	return ev, nil
}
