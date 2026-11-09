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

package commandrun

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
)

// The macOS Endpoint Security event stream as `eslogger --format json`
// serialises it: one es_message_t per JSON object. Only the fields this
// backend reads are declared; everything else (the exec event's env in
// particular, which carries every secret the build has) is dropped by the
// decoder and never kept.
//
// This file is platform-neutral so the parser and the state machine built on
// it (es_tree.go) are unit-tested on every OS from recorded-shape fixtures;
// only the live session (a later change) talks to the real eslogger.
//
// Field names follow Apple's es_message_t / es_process_t / es_file_t
// structure names, which is what eslogger's JSON uses. Any name the bench
// Mac's eslogger spells differently shows up as an empty field here, and the
// tests in es_tree_test.go are the place to correct it against a real
// capture.

// esToken is an audit token's process identity: pid plus pidversion. The
// kernel assigns a fresh pidversion to every process creation AND to every
// exec, so two incarnations of a pid are never the same token, and a
// process's token before an exec differs from its token after. A pid alone
// is a name that wraps; this does not.
type esToken struct {
	PID     int
	Version uint32
}

// valid reports whether the token names a process at all. An absent or
// zeroed audit_token decodes to pid 0, and keying a process under it would
// file every such process under one name.
func (t esToken) valid() bool { return t.PID > 0 }

type esAuditToken struct {
	PID        int    `json:"pid"`
	PIDVersion uint32 `json:"pidversion"`
}

func (a esAuditToken) token() esToken { return esToken{PID: a.PID, Version: a.PIDVersion} }

// esFile is es_file_t: the path the kernel resolved, whether it cut it, and
// the vnode's stat when the event carried one.
type esFile struct {
	Path          string  `json:"path"`
	PathTruncated bool    `json:"path_truncated"`
	Stat          *esStat `json:"stat"`
}

// esStat is the part of the vnode's struct stat this backend reads.
type esStat struct {
	Dev  int64  `json:"st_dev"`
	Ino  uint64 `json:"st_ino"`
	Mode uint32 `json:"st_mode"`
	Size int64  `json:"st_size"`
	// CTime is st_ctimespec as eslogger prints it (RFC 3339, nanoseconds).
	// Any write, truncate or metadata change moves it, so with Size it shows
	// whether bytes hashed later are the bytes the event saw.
	CTime string `json:"st_ctimespec"`
}

const (
	esSIFMT  = 0o170000
	esSIFREG = 0o100000
)

// esRegular reports whether a mode names a regular file. A mode with no type
// bits (create's new_path mode may be permission bits only) is taken as
// regular, so the write is recorded rather than lost.
func esRegular(mode uint32) bool { return mode&esSIFMT == 0 || mode&esSIFMT == esSIFREG }

// regular is esRegular for a file; an absent stat is taken as regular too.
func (f *esFile) regular() bool { return f.Stat == nil || esRegular(f.Stat.Mode) }

// esDestination is the union rename and create carry: an existing file, or a
// directory plus a new name.
type esDestination struct {
	ExistingFile *esFile `json:"existing_file"`
	NewPath      *struct {
		Dir      esFile `json:"dir"`
		Filename string `json:"filename"`
		Mode     uint32 `json:"mode"`
	} `json:"new_path"`
}

// path is the destination's path, whether the kernel cut it, and whether it
// is a regular file. A new name is cut when its directory is; the filename
// carries no flag of its own. "" means the event named no destination.
func (d *esDestination) path() (path string, truncated, regular bool) {
	switch {
	case d == nil:
	case d.ExistingFile != nil && d.ExistingFile.Path != "":
		return d.ExistingFile.Path, d.ExistingFile.PathTruncated, d.ExistingFile.regular()
	case d.NewPath != nil:
		return esJoin(d.NewPath.Dir.Path, d.NewPath.Filename), d.NewPath.Dir.PathTruncated, esRegular(d.NewPath.Mode)
	}
	return "", false, false
}

// esJoin names the entry name in directory dir, or "" when the pair cannot
// place it: dir must be absolute and name one path component. A relative
// result would name a file whose location is unknown.
func esJoin(dir, name string) string {
	if !filepath.IsAbs(dir) || name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
		return ""
	}
	return filepath.Join(dir, name)
}

// esProcess is es_process_t.
type esProcess struct {
	AuditToken       esAuditToken `json:"audit_token"`
	ParentAuditToken esAuditToken `json:"parent_audit_token"`
	PPID             int          `json:"ppid"`
	Executable       esFile       `json:"executable"`
	CDHash           string       `json:"cdhash"`
	SigningID        string       `json:"signing_id"`
	TeamID           string       `json:"team_id"`
	IsPlatformBinary bool         `json:"is_platform_binary"`
	StartTime        string       `json:"start_time"`
}

type esExecEvent struct {
	Target esProcess `json:"target"`
	Args   []string  `json:"args"`
}

type esForkEvent struct {
	Child esProcess `json:"child"`
}

type esExitEvent struct {
	Stat int `json:"stat"`
}

type esCloseEvent struct {
	Modified bool `json:"modified"`
	// WasMappedWritable is set when the file was mapped writable while the
	// descriptor was open (eslogger 11+): stores through such a mapping
	// change the file without a write(2) and may leave Modified false, so
	// the state machine treats it as a write too.
	WasMappedWritable bool   `json:"was_mapped_writable"`
	Target            esFile `json:"target"`
}

// esOpenEvent's FFlag is the open's flags in the kernel's FFLAGS form
// (FREAD/FWRITE rather than O_RDONLY/O_WRONLY).
type esOpenEvent struct {
	FFlag int    `json:"fflag"`
	File  esFile `json:"file"`
}

type esCreateEvent struct {
	Destination *esDestination `json:"destination"`
}

type esRenameEvent struct {
	Source      esFile         `json:"source"`
	Destination *esDestination `json:"destination"`
}

type esUnlinkEvent struct {
	Target esFile `json:"target"`
}

type esLinkEvent struct {
	Source         esFile `json:"source"`
	TargetDir      esFile `json:"target_dir"`
	TargetFilename string `json:"target_filename"`
}

type esUIPCConnectEvent struct {
	File esFile `json:"file"`
}

// esTargetEvent is the shape of truncate and write: one file the process
// changed.
type esTargetEvent struct {
	Target esFile `json:"target"`
}

// esCloneEvent is clonefile(2): the destination is target_dir plus
// target_name, and its bytes are the source's. cargo makes its final binary
// this way, and uv clones whole package directories out of its cache.
type esCloneEvent struct {
	Source     esFile `json:"source"`
	TargetDir  esFile `json:"target_dir"`
	TargetName string `json:"target_name"`
}

// esCopyfileEvent is copyfile(3)'s kernel half: like clone, except that the
// destination may already exist, and then target_file names it.
type esCopyfileEvent struct {
	Source     esFile  `json:"source"`
	TargetFile *esFile `json:"target_file"`
	TargetDir  esFile  `json:"target_dir"`
	TargetName string  `json:"target_name"`
}

// esExchangedataEvent is exchangedata(2): the two files swap contents.
type esExchangedataEvent struct {
	File1 esFile `json:"file1"`
	File2 esFile `json:"file2"`
}

// esXPCConnectEvent is a connection to an XPC service: work the build hands
// to a process outside its subtree.
type esXPCConnectEvent struct {
	ServiceName       string `json:"service_name"`
	ServiceDomainType int    `json:"service_domain_type"`
}

// esEventBody is the `event` object: exactly one key, named after the event.
// The name is what routes the event; the numeric event_type is recorded but
// not relied on, so a renumbering in a new OS cannot misroute silently.
type esEventBody struct {
	Exec         *esExecEvent         `json:"exec"`
	Fork         *esForkEvent         `json:"fork"`
	Exit         *esExitEvent         `json:"exit"`
	Open         *esOpenEvent         `json:"open"`
	Close        *esCloseEvent        `json:"close"`
	Create       *esCreateEvent       `json:"create"`
	Rename       *esRenameEvent       `json:"rename"`
	Unlink       *esUnlinkEvent       `json:"unlink"`
	Link         *esLinkEvent         `json:"link"`
	UIPCConnect  *esUIPCConnectEvent  `json:"uipc_connect"`
	Truncate     *esTargetEvent       `json:"truncate"`
	Write        *esTargetEvent       `json:"write"`
	Clone        *esCloneEvent        `json:"clone"`
	Copyfile     *esCopyfileEvent     `json:"copyfile"`
	Exchangedata *esExchangedataEvent `json:"exchangedata"`
	XPCConnect   *esXPCConnectEvent   `json:"xpc_connect"`
}

// esMessage is es_message_t.
type esMessage struct {
	Version      int         `json:"version"`
	SeqNum       *uint64     `json:"seq_num"`
	GlobalSeqNum *uint64     `json:"global_seq_num"`
	Time         string      `json:"time"`
	EventType    int         `json:"event_type"`
	Process      esProcess   `json:"process"`
	Event        esEventBody `json:"event"`
}

// kind names the event, or "" for one this backend did not subscribe to.
func (m *esMessage) kind() string {
	e := &m.Event
	switch {
	case e.Exec != nil:
		return "exec"
	case e.Fork != nil:
		return "fork"
	case e.Exit != nil:
		return "exit"
	case e.Open != nil:
		return "open"
	case e.Close != nil:
		return "close"
	case e.Create != nil:
		return "create"
	case e.Rename != nil:
		return "rename"
	case e.Unlink != nil:
		return "unlink"
	case e.Link != nil:
		return "link"
	case e.UIPCConnect != nil:
		return "uipc_connect"
	case e.Truncate != nil:
		return "truncate"
	case e.Write != nil:
		return "write"
	case e.Clone != nil:
		return "clone"
	case e.Copyfile != nil:
		return "copyfile"
	case e.Exchangedata != nil:
		return "exchangedata"
	case e.XPCConnect != nil:
		return "xpc_connect"
	}
	return ""
}

var errESNotAnObject = errors.New("not a JSON object")

// decodeESMessage decodes one eslogger record. A line that is not an object
// is not an event (eslogger writes its diagnostics to stderr, but a stdout
// banner must not be read as a dropped event either way).
func decodeESMessage(b []byte) (*esMessage, error) {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || b[0] != '{' {
		return nil, errESNotAnObject
	}
	var m esMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// esSeqTracker turns the kernel's per-client sequence numbers into a drop
// count. ES stamps every message with global_seq_num (consecutive across all
// events for this client) and seq_num (consecutive per event type); a hole
// in either is the kernel saying it dropped messages. The global number is
// the authority when present, with the per-type numbers as the fallback for
// an older message version that lacks it.
//
// Both counters start at 0 for a fresh client, so the first message seen is
// measured against that baseline, not taken as the start of the sequence: a
// stream whose first global_seq_num is 4 lost the four before it. Without
// the baseline the only drops counted would be those after the first
// delivery, and a client that was starved from its first event would report
// none.
type esSeqTracker struct {
	nextGlobal uint64
	nextType   map[int]uint64
	tracked    bool
	dropped    uint64
	gaps       uint64
}

func newESSeqTracker() *esSeqTracker { return &esSeqTracker{nextType: make(map[int]uint64)} }

// observe records the message's numbers and returns how many events the
// kernel dropped immediately before it (0 when none). A number below the one
// expected (a repeat, or a counter that restarted) drops nothing and resets
// the expectation to the message, so a restarted stream is not read as a
// huge gap.
func (t *esSeqTracker) observe(m *esMessage) uint64 {
	switch {
	case m.GlobalSeqNum != nil:
		t.tracked = true
		cur := *m.GlobalSeqNum
		var missing uint64
		if cur > t.nextGlobal {
			missing = cur - t.nextGlobal
		}
		t.nextGlobal = cur + 1
		return t.count(missing)
	case m.SeqNum != nil:
		t.tracked = true
		cur := *m.SeqNum
		var missing uint64
		if want := t.nextType[m.EventType]; cur > want {
			missing = cur - want
		}
		t.nextType[m.EventType] = cur + 1
		return t.count(missing)
	}
	return 0
}

func (t *esSeqTracker) count(missing uint64) uint64 {
	if missing > 0 {
		t.dropped += missing
		t.gaps++
	}
	return missing
}
