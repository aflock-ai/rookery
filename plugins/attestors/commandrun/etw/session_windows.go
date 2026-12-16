//go:build windows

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

package etw

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// advapi32 is declared in token_windows.go.
var (
	procStartTrace    = advapi32.NewProc("StartTraceW")
	procQPF           = windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryPerformanceFrequency")
	procQPC           = windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryPerformanceCounter")
	procControlTrace  = advapi32.NewProc("ControlTraceW")
	procEnableTraceEx = advapi32.NewProc("EnableTraceEx2")
	procOpenTrace     = advapi32.NewProc("OpenTraceW")
	procProcessTrace  = advapi32.NewProc("ProcessTrace")
	procCloseTrace    = advapi32.NewProc("CloseTrace")
	procQueryAll      = advapi32.NewProc("QueryAllTracesW")
)

const (
	wnodeFlagTracedGUID        = 0x00020000
	eventTraceRealTimeMode     = 0x00000100
	eventTraceSystemLoggerMode = 0x02000000

	controlStop  = 1
	controlFlush = 3

	enableProvider = 1

	processTraceModeRealTime    = 0x00000100
	processTraceModeEventRecord = 0x10000000
	// processTraceModeRawTimestamp delivers each event's timestamp as the session wrote it. Without it the
	// consumer converts a counter timestamp to a FILETIME of its own, and the tree would take a wall time
	// for a counter count (found on the r87 host: the converted starts came out as wall times, and the
	// displayed times were years out).
	processTraceModeRawTimestamp = 0x00001000

	invalidProcessTraceHandle = ^uint64(0)

	errorNotFound = 1168
)

// wnodeHeader is WNODE_HEADER, 48 bytes.
type wnodeHeader struct {
	BufferSize        uint32
	ProviderID        uint32
	HistoricalContext uint64
	TimeStamp         int64
	GUID              windows.GUID
	ClientContext     uint32
	Flags             uint32
}

// eventTraceProperties is EVENT_TRACE_PROPERTIES, 120 bytes on 64-bit.
type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadID      uintptr
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

// eventRecord is EVENT_RECORD, 112 bytes on 64-bit.
type eventRecord struct {
	Size              uint16
	HeaderType        uint16
	Flags             uint16
	EventProperty     uint16
	ThreadID          uint32
	ProcessID         uint32
	TimeStamp         int64
	ProviderID        windows.GUID
	ID                uint16
	Version           uint8
	Channel           uint8
	Level             uint8
	Opcode            uint8
	Task              uint16
	Keyword           uint64
	ProcessorTime     uint64
	ActivityID        windows.GUID
	BufferContext     [4]byte
	ExtendedDataCount uint16
	UserDataLength    uint16
	ExtendedData      unsafe.Pointer
	UserData          unsafe.Pointer
	UserContext       unsafe.Pointer
}

// eventTraceLogfile is EVENT_TRACE_LOGFILEW, 448 bytes on 64-bit. The embedded
// EVENT_TRACE (88 bytes) and TRACE_LOGFILE_HEADER (280 bytes) are never read.
type eventTraceLogfile struct {
	LogFileName    *uint16
	LoggerName     *uint16
	CurrentTime    int64
	BuffersRead    uint32
	ProcessTrace   uint32
	_              [88]byte
	_              [280]byte
	BufferCallback uintptr
	BufferSize     uint32
	Filled         uint32
	EventsLost     uint32
	EventCallback  uintptr
	IsKernelTrace  uint32
	Context        uintptr
}

// layoutOK: a wrong size would corrupt the kernel's reads of these structs, so
// a build for another pointer width refuses to start a session.
func layoutOK() bool {
	return unsafe.Sizeof(wnodeHeader{}) == 48 && unsafe.Sizeof(eventTraceProperties{}) == 120 &&
		unsafe.Sizeof(eventRecord{}) == 112 && unsafe.Sizeof(eventTraceLogfile{}) == 448
}

// Counters are the session's own loss counters from its final STOP.
type Counters struct {
	// ClockMismatch: the first event's timestamp was not near the session's start on the performance
	// counter, so the session is not stamping with it and the run's times cannot be trusted.
	ClockMismatch                                   bool
	EventsLost, RealTimeBuffersLost, LogBuffersLost uint32
	CallbackDropped                                 uint64
}

// Config names the session and what it enables.
type Config struct {
	// Name is the session's fixed name; an orphan of it is stopped first.
	Name string
	// SecureControl gives the session its own control GUID and a DACL of
	// SYSTEM, Administrators and Performance Log Users only (secure_windows.go),
	// so a token without those cannot query, update or stop it. The descriptor
	// is removed when the session stops.
	SecureControl bool
	// ReapPrefix, when set, stops sessions of that name prefix followed by a
	// pid that is no longer running: leftovers of a killed run, which would
	// otherwise use up the host's few system logger slots.
	ReapPrefix string
	// Classic enables the classic kernel process class (command lines and
	// rundown). Its failure is not fatal: Result.ClassicErr says why.
	Classic bool
}

// A rawEvent is a private copy of an event record, valid after the callback.
type rawEvent struct {
	buf []byte
}

// Session is one running real-time ETW session and its consumer.
type Session struct {
	cfg      Config
	handle   uint64
	consumer uint64
	props    []byte
	name     *uint16

	events  chan rawEvent
	done    chan uint32 // ProcessTrace's return
	dropped atomic.Uint64
	// controlGuid is the session's control GUID under SecureControl.
	controlGuid windows.GUID
	id          uint64 // the key the one process-wide callback finds this session by (the logfile's Context)

	// Providers are the providers whose enable succeeded; EnableErrs the
	// Windows error of each that failed, by name.
	Providers  []string
	EnableErrs map[string]uint32

	// stopOnce runs the stop once; stopped and stopErr are its result, which every Stop returns.
	stopOnce sync.Once
	stopped  Counters
	stopErr  error

	// freq is the performance counter's frequency and anchor one instant on both clocks: events are
	// stamped with the counter (monotonic) and converted to 100 ns ticks when the callback copies them
	// (review round 54).
	freq   uint64
	anchor Anchor
	// clockChecked and clockBad: the first event's tick count must be near the session's start on the
	// counter; if it is not, the timestamps are not the counter's and every time in the trace is wrong.
	clockChecked atomic.Bool
	clockBad     atomic.Bool
}

func errno(r uintptr) uint32 { return uint32(r) }

func propsBuf(name string) ([]byte, *eventTraceProperties, *uint16, error) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, nil, nil, err
	}
	size := int(unsafe.Sizeof(eventTraceProperties{})) + 2*(len(name)+1)
	buf := make([]byte, size)
	p := (*eventTraceProperties)(unsafe.Pointer(&buf[0]))
	p.Wnode.BufferSize = uint32(size)
	p.LoggerNameOffset = uint32(unsafe.Sizeof(eventTraceProperties{}))
	return buf, p, n, nil
}

var (
	guidClassicProcess = windows.GUID{Data1: 0x151f55dc, Data2: 0x467d, Data3: 0x471f, Data4: [8]byte{0x83, 0xb5, 0x5f, 0x88, 0x9d, 0x46, 0xff, 0x66}} // SystemProcessProvider
	guidKernelProcess  = windows.GUID{Data1: 0x22fb2cd6, Data2: 0x0e7b, Data3: 0x422b, Data4: [8]byte{0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16}}
	guidKernelFile     = windows.GUID{Data1: 0xedd08927, Data2: 0x9cc4, Data3: 0x4e65, Data4: [8]byte{0xb9, 0x70, 0xc2, 0x56, 0x0f, 0xb5, 0xc2, 0x89}}
)

// Kernel-Process keyword 0x10 (process); Kernel-File: filename, fileio, create,
// write, delete-path, rename-path, create-new-file (the design's list). Read
// (0x100) is left out: the open is the read evidence.
const (
	kwKernelProcess = 0x10
	kwKernelFile    = 0x10 | 0x20 | 0x80 | 0x200 | 0x400 | 0x800 | 0x1000
	kwSystemProcess = 0x1 // SYSTEM_PROCESS_KW_GENERAL
)

// Start creates the session, enables the providers and starts consuming. The
// caller must call Stop. A privilege failure is windows.ERROR_ACCESS_DENIED.
func Start(cfg Config) (*Session, error) {
	if cfg.Name == "" {
		return nil, errors.New("etw: session needs a name")
	}
	if !layoutOK() {
		return nil, errors.New("etw: struct layout does not match the Windows ABI (64-bit only)")
	}
	s := &Session{cfg: cfg, events: make(chan rawEvent, 1<<17), done: make(chan uint32, 1)}
	buf, p, name, err := propsBuf(cfg.Name)
	if err != nil {
		return nil, err
	}
	s.props, s.name = buf, name

	if cfg.ReapPrefix != "" {
		reapAbandoned(cfg.ReapPrefix)
	}
	// An orphan of an earlier crashed run holds the name.
	ob, _, _, _ := propsBuf(cfg.Name)
	_, _, _ = procControlTrace.Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&ob[0])), controlStop)

	if cfg.SecureControl {
		s.controlGuid = controlGUID()
		if err := secureControl(s.controlGuid); err != nil {
			removeControlSecurity(s.controlGuid)
			return nil, fmt.Errorf("etw: securing the session: %w", err)
		}
		p.Wnode.GUID = s.controlGuid
	}
	p.Wnode.Flags = wnodeFlagTracedGUID
	p.Wnode.ClientContext = 1 // performance counter: monotonic, where the system clock can step backward
	p.BufferSize = 256        // KB
	p.MinimumBuffers = 64
	p.MaximumBuffers = 512
	p.FlushTimer = 1 // seconds
	p.LogFileMode = eventTraceRealTimeMode | eventTraceSystemLoggerMode
	r, _, _ := procStartTrace.Call(uintptr(unsafe.Pointer(&s.handle)), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&s.props[0])))
	if e := errno(r); e != 0 {
		if cfg.SecureControl {
			removeControlSecurity(s.controlGuid)
		}
		return nil, fmt.Errorf("etw: StartTrace %q: %w", cfg.Name, windows.Errno(e))
	}
	var freq, qpc int64
	if r, _, e := procQPF.Call(uintptr(unsafe.Pointer(&freq))); r == 0 || freq <= 0 {
		s.abort()
		return nil, fmt.Errorf("etw: QueryPerformanceFrequency: %w", e)
	}
	if r, _, e := procQPC.Call(uintptr(unsafe.Pointer(&qpc))); r == 0 {
		s.abort()
		return nil, fmt.Errorf("etw: QueryPerformanceCounter: %w", e)
	}
	var ft windows.Filetime
	windows.GetSystemTimeAsFileTime(&ft)
	s.freq = uint64(freq)
	s.anchor = Anchor{Ticks: QPCTicks(qpc, s.freq), Filetime: uint64(ft.HighDateTime)<<32 | uint64(ft.LowDateTime)}

	enable := func(g windows.GUID, kw uint64) func(uint32) uint32 {
		return func(timeoutMS uint32) uint32 {
			r, _, _ := procEnableTraceEx.Call(uintptr(s.handle), uintptr(unsafe.Pointer(&g)), enableProvider, 255, uintptr(kw), 0,
				uintptr(timeoutMS), 0)
			return errno(r)
		}
	}
	list := []providerEnable{
		{label: ProviderKernelFile, required: true, enable: enable(guidKernelFile, kwKernelFile)},
		{label: ProviderKernelProcess, required: true, enable: enable(guidKernelProcess, kwKernelProcess)},
	}
	if cfg.Classic {
		list = append(list, providerEnable{label: ProviderClassicProcess, enable: enable(guidClassicProcess, kwSystemProcess)})
	}
	s.Providers, s.EnableErrs, err = enableProviders(list)
	if err != nil {
		s.abort()
		return nil, err
	}

	s.id = sessionSeq.Add(1)
	lf := &eventTraceLogfile{LoggerName: name, ProcessTrace: processTraceModeRealTime | processTraceModeEventRecord | processTraceModeRawTimestamp,
		EventCallback: eventCallback(), Context: uintptr(s.id)}
	h, _, e := procOpenTrace.Call(uintptr(unsafe.Pointer(lf)))
	if uint64(h) == invalidProcessTraceHandle {
		s.abort()
		return nil, fmt.Errorf("etw: OpenTrace: %w", e)
	}
	s.consumer = uint64(h)
	sessions.Store(s.id, s) // after OpenTrace succeeded: a failure leaves nothing in the map; the callback runs only inside ProcessTrace, below
	go func() {
		r, _, _ := procProcessTrace.Call(uintptr(unsafe.Pointer(&s.consumer)), 1, 0, 0)
		// The callback runs inside ProcessTrace, so nothing sends after it
		// returns: closing here cannot race a send, as closing in Stop did
		// when the wait timed out.
		close(s.events)
		sessions.Delete(s.id)
		s.done <- errno(r)
	}()
	return s, nil
}

func (s *Session) abort() {
	_, _, _ = procControlTrace.Call(uintptr(s.handle), 0, uintptr(unsafe.Pointer(&s.props[0])), controlStop)
	if s.cfg.SecureControl {
		removeControlSecurity(s.controlGuid)
	}
}

var (
	sessions   sync.Map // id -> *Session
	sessionSeq atomic.Uint64
	cbOnce     sync.Once
	cbPtr      uintptr
)

// eventCallback is the one callback every session uses: Go keeps each
// registered callback for the life of the process, so a callback per session
// would exhaust the table (about a thousand) over a long-lived cilockd.
func eventCallback() uintptr {
	cbOnce.Do(func() {
		cbPtr = syscall.NewCallback(func(rec *eventRecord) uintptr {
			if v, ok := sessions.Load(uint64(uintptr(rec.UserContext))); ok {
				if s, ok := v.(*Session); ok {
					return s.callback(rec)
				}
			}
			return 0
		})
	})
	return cbPtr
}

// callback runs on ETW's consumer thread. It copies the record and returns:
// it never blocks, and a full channel is a counted loss.
func (s *Session) callback(rec *eventRecord) uintptr {
	n := int(unsafe.Sizeof(*rec))
	ul := int(rec.UserDataLength)
	b := make([]byte, n+ul)
	copy(b, unsafe.Slice((*byte)(unsafe.Pointer(rec)), n))
	ticks := QPCTicks(rec.TimeStamp, s.freq)
	(*eventRecord)(unsafe.Pointer(&b[0])).TimeStamp = int64(ticks)
	if s.clockChecked.CompareAndSwap(false, true) && !ClockPlausible(ticks, s.anchor.Ticks) {
		s.clockBad.Store(true)
	}
	if ul > 0 && rec.UserData != nil {
		copy(b[n:], unsafe.Slice((*byte)(rec.UserData), ul))
	}
	select {
	case s.events <- rawEvent{buf: b}:
	default:
		s.dropped.Add(1)
	}
	return 0
}

// Stop flushes and stops the session, waits for the consumer to deliver the
// tail, and returns the loss counters. Events delivered up to then are in
// Events() until it closes. A second or concurrent call waits for the first
// and returns the same counters and error (review of slice 7a, 27151d658bb).
func (s *Session) Stop() (Counters, error) {
	s.stopOnce.Do(func() {
		var c Counters
		var err error
		_, _, _ = procControlTrace.Call(uintptr(s.handle), 0, uintptr(unsafe.Pointer(&s.props[0])), controlFlush)
		r, _, _ := procControlTrace.Call(uintptr(s.handle), 0, uintptr(unsafe.Pointer(&s.props[0])), controlStop)
		if e := errno(r); e != 0 {
			err = fmt.Errorf("etw: ControlTrace stop: %w", windows.Errno(e))
		}
		p := (*eventTraceProperties)(unsafe.Pointer(&s.props[0]))
		c = Counters{EventsLost: p.EventsLost, RealTimeBuffersLost: p.RealTimeBuffersLost, LogBuffersLost: p.LogBuffersLost}
		select {
		case code := <-s.done:
			// ERROR_SUCCESS after a stop; anything else is a stream that ended early.
			if code != 0 {
				err = errors.Join(err, fmt.Errorf("etw: ProcessTrace returned: %w", windows.Errno(code)))
			}
		case <-time.After(30 * time.Second):
			err = errors.Join(err, errors.New("etw: ProcessTrace did not return after stop"))
		}
		_, _, _ = procCloseTrace.Call(uintptr(s.consumer))
		if s.cfg.SecureControl {
			removeControlSecurity(s.controlGuid)
		}
		c.CallbackDropped = s.dropped.Load()
		c.ClockMismatch = s.clockBad.Load()
		s.stopped, s.stopErr = c, err
	})
	return s.stopped, s.stopErr
}

// Clock is the session's start on both clocks, for turning an event's tick into a wall time to display.
func (s *Session) Clock() Anchor { return s.anchor }

// Events is the stream of raw events; it closes after Stop.
func (s *Session) Events() <-chan rawEvent { return s.events }

// Decode reads one raw event into an Event with the TDH property reader.
func (r rawEvent) Decode() (Event, error) {
	rec := (*eventRecord)(unsafe.Pointer(&r.buf[0]))
	n := int(unsafe.Sizeof(*rec))
	rec.ExtendedData, rec.ExtendedDataCount = nil, 0
	if rec.UserDataLength > 0 {
		rec.UserData = unsafe.Pointer(&r.buf[n])
	} else {
		rec.UserData = nil
	}
	h := Header{Provider: guidString(rec.ProviderID), ID: rec.ID, Opcode: rec.Opcode, Version: rec.Version,
		PID: rec.ProcessID, TID: rec.ThreadID, Time: uint64(rec.TimeStamp)}
	return Decode(h, &tdhProps{rec: rec})
}

func guidString(g windows.GUID) string {
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x", g.Data1, g.Data2, g.Data3,
		g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3], g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7])
}
