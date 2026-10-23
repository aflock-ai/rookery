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

//go:build unix

package nodestatus

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// The checklist facts beyond the TPM and the installed files: which agents
// the node may launch, and whether its agent principal is enrolled.
const (
	IDAgents    = "agents"
	IDPrincipal = "principal"

	StateEnabled  = "enabled"
	StateEnrolled = "enrolled"
	StateInvalid  = "invalid"
)

// unitDir holds every agent's drop-in directory that enable-agent writes,
// cilock-agent@<agent>.service.d/10-agent.conf.
const unitDir = "/etc/systemd/system"

// Agents reads the drop-ins: one evidence item per agent, its workspace as
// the value. The directories are listed with their errors kept, so a
// directory or drop-in that cannot be read makes the fact unknown rather
// than dropping that agent from the list (filepath.Glob ignores them).
func (r Reader) Agents() Fact {
	entries, err := os.ReadDir(r.path(unitDir))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return describe(IDAgents, StateAbsent, nil)
	case err != nil:
		return unknown(IDAgents, err)
	}
	var paths []string
	for _, e := range entries {
		if ok, _ := path.Match("cilock-agent@*.service.d", e.Name()); ok {
			paths = append(paths, filepath.Join(r.path(unitDir), e.Name(), "10-agent.conf"))
		}
	}
	sort.Strings(paths)
	ev := make([]Item, 0, len(paths))
	for _, p := range paths {
		b, err := os.ReadFile(p) // #nosec G304 -- a drop-in under the reader's root
		if errors.Is(err, fs.ErrNotExist) {
			continue // a drop-in directory without the agent's file enables no agent
		}
		if err != nil {
			return unknown(IDAgents, err, ev...)
		}
		if who, ws := dropInAgent(b); who != "" {
			ev = append(ev, Item{who, ws})
		}
	}
	if len(ev) == 0 {
		return describe(IDAgents, StateAbsent, nil)
	}
	return describe(IDAgents, StateEnabled, ev)
}

// dropInAgent is the User and WorkingDirectory a drop-in sets.
func dropInAgent(b []byte) (who, ws string) {
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			switch k {
			case "User":
				who = v
			case "WorkingDirectory":
				ws = v
			}
		}
	}
	return who, ws
}

// agentStoreFile is the agent store's credential file
// (internal/auth/agentstore.go), inside the node's agent directory.
const agentStoreFile = "agent-credentials.json"

// PrincipalFact says whether the node's agent store holds a credential
// cilock would load: a plain file, decoded with every check loading it
// applies, holding an enrolled agent that has not expired at now. The store
// is the node account's, so a user who cannot read it gets unknown, never
// absent. Status does not ask the platform whether the agent is revoked.
func PrincipalFact(stateDir string, now time.Time) Fact {
	p := filepath.Join(stateDir, "agent", agentStoreFile)
	ev := []Item{{"store", p}}
	fi, err := os.Lstat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return describe(IDPrincipal, StateAbsent, ev)
	case err != nil:
		return unknown(IDPrincipal, err, ev...)
	case !fi.Mode().IsRegular():
		return describe(IDPrincipal, StateUnsafe, ev)
	}
	b, err := os.ReadFile(p) // #nosec G304 -- the node's own agent store, checked a plain file above
	if err != nil {
		return unknown(IDPrincipal, err, ev...)
	}
	agents, err := auth.ParseAgentStore(b)
	if err != nil {
		f := describe(IDPrincipal, StateInvalid, ev)
		f.Why = err.Error()
		return f
	}
	if len(agents) == 0 {
		return describe(IDPrincipal, StateAbsent, ev)
	}
	state := StateStale
	for _, a := range agents {
		ev = append(ev, Item{"agent", a.AgentID}, Item{itemPlatform, a.PlatformURL})
		if !a.Expired(now) {
			state = StateEnrolled
		}
	}
	return describe(IDPrincipal, state, ev)
}

// problem states are the ones that stop the node launching or being credited.
var problem = map[string]bool{
	StateAbsent: true, StateDiffers: true, StateUnsafe: true, StateStale: true,
	StateLoadFailed: true, StateIncomplete: true, StateInvalid: true,
	StateRevoked: true, StateExpired: true, StatePending: true,
}

// verdict is the last line of the human form. Only a live platform answer
// lets "Ready to launch" stand without a caveat; an unknown one is the
// caveat, never a pass.
func verdict(facts []Fact) string {
	n, unk := 0, 0
	var platform *Fact
	for i, f := range facts {
		switch {
		case problem[f.State]:
			n++
		case f.ID == IDPlatform:
			platform = &facts[i]
		case f.State == StateUnknown:
			unk++
		}
	}
	switch {
	case n == 1:
		return "Not ready: 1 part is not in place."
	case n > 1:
		return "Not ready: " + strconv.Itoa(n) + " parts are not in place."
	case unk > 0:
		return "Not known: " + strconv.Itoa(unk) + " part(s) could not be read. Run as the node account or root to see them."
	}
	return "Ready to launch. " + platformCaveat(platform)
}

func platformCaveat(p *Fact) string {
	switch {
	case p == nil:
		return "Status has not asked the platform whether the registration is still valid."
	case p.State == StateLive:
		return "The platform holds this registration live."
	}
	return "The platform could not confirm the registration: " + p.Why
}
