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
	"fmt"
	"sort"
	"strings"
)

// The coverage model of the Endpoint Security backend (#13428 slice 4;
// docs/design/planned/macos-es-build-tracer.md section 3.4). Platform-neutral,
// so a verifier anywhere recomputes the gaps from the diagnostics block.

// ESTraceDiagnostics is the Endpoint Security backend's record of what its
// stream delivered (summary.diagnostics.endpointSecurity). Nil on every
// other backend.
type ESTraceDiagnostics struct {
	// Observer and ObserverVersion name the program that held the client,
	// Client its kind ("descendants": the kernel scopes it to the command's
	// subtree).
	Observer        string `json:"observer"`
	ObserverVersion string `json:"observerVersion"`
	Client          string `json:"client"`
	// Messages is every message decoded; EventsDropped the holes the kernel's
	// global sequence numbers showed, counted by cilock and by the observer
	// alike (the run is refused when the two disagree).
	Messages      uint64 `json:"messages"`
	EventsDropped uint64 `json:"eventsDropped"`
	// ReadOpens are the read opens hashed or recorded unhashed;
	// ReadsBuildWritten those of files the build itself created and wrote.
	ReadOpens         uint64 `json:"readOpens"`
	ReadsBuildWritten uint64 `json:"readsBuildWritten,omitempty"`
	// ImagesUnhashed: exec images with no digest (unreadable, or replaced
	// at their path before the hash).
	ImagesUnhashed uint64 `json:"imagesUnhashed,omitempty"`
	// Outlived: processes of the subtree still alive when its root exited.
	Outlived uint64 `json:"outlived,omitempty"`
	// UnixSocketConnects: connects to a unix-domain socket; the process on
	// the other end is outside the subtree.
	UnixSocketConnects uint64 `json:"unixSocketConnects,omitempty"`
	// XPCConnects: connects to an XPC service, by service name. The service
	// runs outside the subtree.
	XPCConnects map[string]uint64 `json:"xpcConnects,omitempty"`
	// ClonesNotFiles: clones of a directory (uv installing a package); the
	// files under it are recorded when read.
	ClonesNotFiles uint64 `json:"clonesNotFiles,omitempty"`
	// PostExecCloses: closes the kernel delivered under a pre-exec token,
	// filed on that image.
	PostExecCloses uint64 `json:"postExecCloses,omitempty"`
}

// esXPCServicesListed are the XPC services a build reaches that hand it no
// file's bytes: logging, user and group lookups, preferences, analytics,
// Spotlight metadata and notifications. Each was measured in a real build
// (macos-es-build-tracer.md section 2.2); the list grows by measurement only.
// A name ending in "*" matches that prefix.
var esXPCServicesListed = []string{
	"com.apple.analyticsd",
	"com.apple.cfprefsd.agent",
	"com.apple.cfprefsd.daemon",
	"com.apple.distributed_notifications@*",
	"com.apple.logd",
	"com.apple.metadata.mds",
	"com.apple.system.opendirectoryd.libinfo",
	"com.apple.system.opendirectoryd.membership",
}

func esXPCServiceListed(name string) bool {
	for _, l := range esXPCServicesListed {
		if p, ok := strings.CutSuffix(l, "*"); ok && strings.HasPrefix(name, p) || l == name {
			return true
		}
	}
	return false
}

// deriveESCoverage adds the Endpoint Security backend's gaps. A run with
// anything the backend cannot bound (a truncated path, a token with no pid,
// an unread event kind, a stream with no trailer) never reaches here: the
// session refuses it as not attestable.
func deriveESCoverage(dd *ESTraceDiagnostics, d TraceDiagnostics, add, addCount func(string, uint64, string)) {
	if dd == nil {
		add(GapDiagnosticsMissing, 0, "Endpoint Security trace carries no diagnostics.endpointSecurity block")
		return
	}
	addCount(GapEventsDropped, dd.EventsDropped,
		"Endpoint Security messages the kernel dropped (holes in global_seq_num); what they carried is not in the trace")
	addCount(GapOpensUnhashed, d.UnhashedOpensTotal,
		"opens recorded without a content digest (see processes[].unhashedOpens for reasons)")
	addCount(GapImagesUnhashed, dd.ImagesUnhashed, "exec'd images with no digest bound to the vnode the kernel ran")
	addCount(GapDescendantsOutlived, dd.Outlived,
		"processes of the command's subtree were still running when it exited; what they did after is not in the trace")
	addCount(GapUnixPeersUnobserved, dd.UnixSocketConnects,
		"connects to unix-domain sockets: the process on the other end runs outside the subtree, and what it read for the build is not in the trace")
	add(GapNetworkInetUnobserved, 0,
		"Endpoint Security has no event for inet connections, so the trace lists none; files the build opened are recorded whatever produced them")
	var listed, unlisted uint64
	names := make([]string, 0, len(dd.XPCConnects))
	for name, n := range dd.XPCConnects {
		if esXPCServiceListed(name) {
			listed += n
		} else {
			unlisted += n
			names = append(names, name)
		}
	}
	addCount(GapXPCServicesUnobserved, listed,
		"connects to Apple platform XPC services that take log messages and answer user, group, preference and analytics queries; what those services did is not in the trace")
	if unlisted > 0 {
		sort.Strings(names)
		add(GapXPCServicesUnlisted, unlisted, fmt.Sprintf("connects to XPC services outside the measured list (%s): "+
			"work handed to them is not in the trace", strings.Join(names, ", ")))
	}
}
