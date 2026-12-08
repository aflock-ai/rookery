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
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The install record (ProgramData\cilockd\install.json) is where the owner
// pipe's one admitted SID comes from, and the proof of what the install
// created. The daemon and uninstall trust it only when Administrators or
// SYSTEM own it and nobody else can write it, because a user who could edit it
// would choose who the daemon serves and what uninstall deletes.

const (
	sidSystem         = "S-1-5-18"
	sidAdministrators = "S-1-5-32-544"

	// recordWriteBits are the rights that change a file or its descriptor:
	// FILE_WRITE_DATA, FILE_APPEND_DATA, FILE_WRITE_EA, FILE_DELETE_CHILD,
	// FILE_WRITE_ATTRIBUTES, DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_WRITE and
	// GENERIC_ALL.
	recordWriteBits uint32 = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x40000000 | 0x10000000

	installRecordVersion = 2

	// Entry kinds. A tree is removed with everything under it; a dir only when
	// it is empty; a file is one file.
	KindTree = "tree"
	KindFile = "file"
	KindDir  = "dir"

	installLogsDir = "install-logs"
	recordFile     = "install.json"
	binaryFile     = "cilock.exe"
)

// RecordEntry is one thing the install created. Uninstall removes these and
// only these.
type RecordEntry struct {
	Root InstallRoot `json:"root"`
	Path string      `json:"path"`
	Kind string      `json:"kind"`
}

// InstallRecord is the body of install.json.
type InstallRecord struct {
	Version  int           `json:"version"`
	OwnerSID string        `json:"owner_sid"`
	Created  []RecordEntry `json:"created"`
}

// recordKinds lists, for every path the install plan can create, the one kind
// it creates it as. A record entry outside this table is a forgery or a bug:
// the table is what keeps a record from naming `cilockd\..\..\Users`, a
// deeper path, a short name, a stream, or a tree where the plan makes a file.
func recordKinds(e RecordEntry) []string {
	rel := e.Path
	switch e.Root {
	case RootProgramFiles:
		switch rel {
		case installDir:
			// Never a tree: other files may sit beside the binary (a backup a
			// deployment tool made, say), and they are not the install's.
			return []string{KindDir}
		case installDir + `\` + binaryFile:
			return []string{KindFile}
		}
	case RootProgramData:
		switch rel {
		case installDir:
			return []string{KindDir}
		case installDir + `\` + recordFile:
			return []string{KindFile}
		case installDir + `\` + installLogsDir:
			// Removed only when empty: a file a deployment tool keeps beside the
			// logs is not the install's, and each log is named on its own.
			return []string{KindDir}
		}
		if name, ok := strings.CutPrefix(rel, installDir+`\`); ok {
			if slices.Contains(stateTrees(), name) {
				return []string{KindTree}
			}
			if id, ok := strings.CutPrefix(name, installLogsDir+`\`); ok && logFileRE.MatchString(id) {
				return []string{KindFile}
			}
		}
	}
	return nil
}

// stateTrees are the directories the install plan creates under ProgramData\cilockd.
func stateTrees() []string {
	return append(append([]string{}, stateSubdirs...), "public", "logs")
}

func validateEntry(e RecordEntry) error {
	if !slices.Contains(recordKinds(e), e.Kind) {
		return fmt.Errorf("install record: entry %s\\%s as %q is not something the install creates", e.Root, e.Path, e.Kind)
	}
	return nil
}

func validateCreated(created []RecordEntry) error {
	if len(created) == 0 {
		return fmt.Errorf("install record: it names nothing the install created")
	}
	seen := map[RecordEntry]bool{}
	for _, e := range created {
		if err := validateEntry(e); err != nil {
			return err
		}
		if seen[e] {
			return fmt.Errorf("install record: %s\\%s is named twice", e.Root, e.Path)
		}
		seen[e] = true
	}
	return nil
}

// CreatedPlaceholder stands for the JSON array of created entries in the
// write-install-record step's content.
const CreatedPlaceholder = "{created}"

// BuildInstallRecord is the body the installer writes. It refuses to build a
// record ParseInstallRecordFull would refuse.
func BuildInstallRecord(owner string, created []RecordEntry) (string, error) {
	if created == nil {
		created = []RecordEntry{}
	}
	if err := ValidateOwnerSID(owner); err != nil {
		return "", fmt.Errorf("install record: %w", err)
	}
	if err := validateCreated(created); err != nil {
		return "", err
	}
	b, err := json.Marshal(InstallRecord{Version: installRecordVersion, OwnerSID: owner, Created: created})
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ParseInstallRecordFull returns the record in a body. A record with an
// unknown version, an unknown field, trailing data, an owner that is not one
// user's account, or an entry the install never creates is refused, never read
// as "no owner" or "nothing to delete".
func ParseInstallRecordFull(b []byte) (InstallRecord, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var r InstallRecord
	if err := dec.Decode(&r); err != nil {
		return InstallRecord{}, fmt.Errorf("install record: %w", err)
	}
	if dec.More() {
		return InstallRecord{}, fmt.Errorf("install record: trailing data")
	}
	if r.Version != installRecordVersion {
		return InstallRecord{}, fmt.Errorf("install record: version %d, this cilockd reads %d", r.Version, installRecordVersion)
	}
	if err := ValidateOwnerSID(r.OwnerSID); err != nil {
		return InstallRecord{}, fmt.Errorf("install record: %w", err)
	}
	if err := validateCreated(r.Created); err != nil {
		return InstallRecord{}, err
	}
	return r, nil
}

// ParseInstallRecord returns the owner SID of a record body.
func ParseInstallRecord(b []byte) (string, error) {
	r, err := ParseInstallRecordFull(b)
	if err != nil {
		return "", err
	}
	return r.OwnerSID, nil
}

// RemovalOrder is the order uninstall works in: files and trees first, then
// the directories the install made inside the state directory, then the record
// (so a run that leaves something behind still has its proof), then the state
// directory itself. Program Files' own directory is last of its root.
func RemovalOrder(created []RecordEntry) []RecordEntry {
	var body, subdirs, rec, roots []RecordEntry
	for i := len(created) - 1; i >= 0; i-- {
		switch e := created[i]; {
		case e.Root == RootProgramData && e.Path == installDir && e.Kind == KindDir:
			roots = append(roots, e)
		case e.Kind == KindDir && e.Root == RootProgramFiles:
			roots = append(roots, e)
		case e.Kind == KindDir:
			subdirs = append(subdirs, e)
		case e.Root == RootProgramData && e.Path == installDir+`\`+recordFile:
			rec = append(rec, e)
		default:
			body = append(body, e)
		}
	}
	return append(append(append(body, subdirs...), rec...), roots...)
}

// CheckStateDirDescriptor holds the state root to what the plan wrote: owned
// by SYSTEM or Administrators, and no allow ACE that changes it for anyone but
// those two and the service.
func CheckStateDirDescriptor(ownerSID string, aces []pipeACE, service string) error {
	if ownerSID != sidSystem && ownerSID != sidAdministrators {
		return fmt.Errorf("the state directory is owned by %s, not SYSTEM or Administrators", ownerSID)
	}
	for _, a := range aces {
		if !grantsAccess(a) || a.Mask&recordWriteBits == 0 {
			continue
		}
		if !strings.EqualFold(a.SID, sidSystem) && !strings.EqualFold(a.SID, sidAdministrators) && !strings.EqualFold(a.SID, service) {
			return fmt.Errorf("the state directory grants %#x to %s, who could plant or replace what uninstall trusts", a.Mask, a.SID)
		}
	}
	return nil
}

var logIDRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// logFileRE is a log file name the install makes: <id>.log.
var logFileRE = regexp.MustCompile(`^[0-9a-f]{32}\.log$`)

// ValidateLogID admits only the 32 lowercase hex characters the unelevated
// caller picks, so the name the elevated child creates can never carry a path.
func ValidateLogID(id string) error {
	if !logIDRE.MatchString(id) {
		return fmt.Errorf("log id %q is not 32 lowercase hex characters", id)
	}
	return nil
}

// InstallLogRel is the log file's path under ProgramData.
func InstallLogRel(id string) string { return installDir + `\` + installLogsDir + `\` + id + ".log" }

// CheckRecordDescriptor holds the record to what the install plan wrote: owned
// by SYSTEM or Administrators, and no allow ACE that writes it for anyone but
// those two.
func CheckRecordDescriptor(ownerSID string, aces []pipeACE) error {
	if ownerSID != sidSystem && ownerSID != sidAdministrators {
		return fmt.Errorf("install record is owned by %s, not SYSTEM or Administrators", ownerSID)
	}
	for _, a := range aces {
		if !grantsAccess(a) {
			continue
		}
		if a.Mask&recordWriteBits != 0 && !strings.EqualFold(a.SID, sidSystem) && !strings.EqualFold(a.SID, sidAdministrators) {
			return fmt.Errorf("install record grants %#x to %s, which could change who cilockd serves", a.Mask, a.SID)
		}
	}
	return nil
}

// grantsAccess reports whether an ACE can give access: a plain allow, or a
// conditional (callback) allow, whose condition this check does not evaluate
// and so reads as granting.
func grantsAccess(a pipeACE) bool {
	return a.Type == aceAccessAllowed || a.Type == aceAccessAllowedCallback
}

// aceAccessAllowedCallback is ACCESS_ALLOWED_CALLBACK_ACE_TYPE.
const aceAccessAllowedCallback = 9
