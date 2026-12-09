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

// jade:ring local

package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
)

// With no cilockd service, status and doctor name the service, not only a quiet
// loopback port; a socket channel (Linux, macOS) has nothing to add.
func TestPipeAbsenceNamesTheServiceForAPipeOnly(t *testing.T) {
	gone := errors.New("the cilockd service is not installed or cannot be queried")
	pipe := cilockd.OwnerChannel{Noun: "pipe", Check: func() error { return gone }}
	if got := pipeAbsence(pipe); got != gone.Error() {
		t.Errorf("pipe absence %q", got)
	}
	up := cilockd.OwnerChannel{Noun: "pipe", Check: func() error { return nil }}
	if got := pipeAbsence(up); got != "" {
		t.Errorf("a reachable service reported absent: %q", got)
	}
	sock := cilockd.OwnerChannel{Noun: "socket", Check: func() error { return gone }}
	if got := pipeAbsence(sock); got != "" {
		t.Errorf("a socket channel reported a pipe absence: %q", got)
	}
}

// The service's absence is added only where nothing answered the port; a
// cilockd or a stranger that did answer is reported as it was seen.
func TestWithServiceAbsenceKeepsWhatAnsweredThePort(t *testing.T) {
	quiet := cilockd.ListenerState{Status: doctorFail, State: "not-listening", URL: "http://127.0.0.1:7717"}
	if got := withServiceAbsence(quiet, "the cilockd service is not installed", `\\.\pipe\cilockd-mcp`); got.URL != `\\.\pipe\cilockd-mcp` || got.State != "not-listening" || !strings.Contains(got.Detail, "not installed") {
		t.Errorf("quiet port: %+v", got)
	}
	for _, seen := range []cilockd.ListenerState{
		{Status: doctorFail, State: "not-cilockd", URL: "http://127.0.0.1:7717", Detail: "something answers"},
		{Status: doctorPass, State: "listening", URL: "http://127.0.0.1:7717"},
	} {
		if got := withServiceAbsence(seen, "the cilockd service is not installed", "pipe"); got != seen {
			t.Errorf("an answering port was rewritten: %+v -> %+v", seen, got)
		}
	}
	if got := withServiceAbsence(quiet, "", "pipe"); got != quiet {
		t.Errorf("with a service present the loopback report is unchanged: %+v", got)
	}
}

// A stopped service does not hide a cilockd that answers the loopback port.
func TestStoppedOrLoopbackKeepsAnAnsweringPort(t *testing.T) {
	stopped := cilockd.ListenerState{Status: doctorFail, State: "not-listening", URL: "pipe:x", Detail: "not running (state 1)", Kind: cilockd.DownStopped}
	up := cilockd.ListenerState{Status: doctorPass, State: "listening", URL: "http://127.0.0.1:7717"}
	if got := stoppedOrLoopback(stopped, up); got != up {
		t.Errorf("a cilockd on loopback was hidden: %+v", got)
	}
	stranger := cilockd.ListenerState{Status: doctorFail, State: "not-cilockd", URL: "http://127.0.0.1:7717"}
	if got := stoppedOrLoopback(stopped, stranger); got != stranger {
		t.Errorf("a stranger on the port was hidden: %+v", got)
	}
	quiet := cilockd.ListenerState{Status: doctorFail, State: "not-listening", URL: "http://127.0.0.1:7717"}
	if got := stoppedOrLoopback(stopped, quiet); got != stopped {
		t.Errorf("a quiet port should keep the stopped-service report: %+v", got)
	}
}

func TestDoctorHintFollowsTheProbeKind(t *testing.T) {
	ch := cilockd.OwnerChannel{FixHint: "switch", FixHintFor: func(k string) string {
		if k == cilockd.DownUnresponsive {
			return "retry"
		}
		return ""
	}}
	if ch.HintFor(cilockd.DownUnresponsive) != "retry" || ch.HintFor(cilockd.DownOtherAccount) != "switch" || ch.HintFor("") != "switch" {
		t.Errorf("hint by kind: %q %q", ch.HintFor(cilockd.DownUnresponsive), ch.HintFor(cilockd.DownOtherAccount))
	}
}

// Every combination of what the owner channel says and what the loopback port
// says reports what answered, and names the service only when nothing did.
func TestDaemonStateComposesEveryCombination(t *testing.T) {
	const where = "pipe:x"
	pipes := map[string]struct {
		st  cilockd.ListenerState
		ok  bool
		why string
	}{
		"no service":    {cilockd.ListenerState{}, false, "the cilockd service is not installed"},
		"stopped":       {cilockd.ListenerState{Status: doctorFail, State: "not-listening", URL: where, Kind: cilockd.DownStopped}, true, ""},
		"other account": {cilockd.ListenerState{Status: doctorFail, State: "refused", URL: where, Kind: cilockd.DownOtherAccount}, true, ""},
		"unresponsive":  {cilockd.ListenerState{Status: doctorFail, State: "not-listening", URL: where, Kind: cilockd.DownUnresponsive}, true, ""},
		"refused":       {cilockd.ListenerState{Status: doctorFail, State: "refused", URL: where, Kind: cilockd.DownPipeRefused}, true, ""},
		"answers":       {cilockd.ListenerState{Status: doctorPass, State: "listening", URL: where}, true, ""},
	}
	loops := map[string]cilockd.ListenerState{
		"quiet":    {Status: doctorFail, State: "not-listening", URL: "http://127.0.0.1:7717"},
		"cilockd":  {Status: doctorPass, State: "listening", URL: "http://127.0.0.1:7717"},
		"stranger": {Status: doctorFail, State: "not-cilockd", URL: "http://127.0.0.1:7717"},
	}
	for pn, p := range pipes {
		for ln, l := range loops {
			got := composeDaemonState(p.st, p.ok, func() cilockd.ListenerState { return l }, p.why, where)
			// With a service that has a standing of its own (running, owned by
			// another, unresponsive, answering) the channel decides; the port is not asked.
			serviceDecides := p.ok && p.st.Kind != cilockd.DownStopped
			switch {
			case serviceDecides:
				if got != p.st {
					t.Errorf("%s/%s: the channel's own answer was replaced: %+v", pn, ln, got)
				}
			case l.State != "not-listening":
				if got != l {
					t.Errorf("%s/%s: what answered the port was hidden: %+v", pn, ln, got)
				}
			case p.ok:
				if got != p.st {
					t.Errorf("%s/%s: a quiet port should keep the stopped report: %+v", pn, ln, got)
				}
			default:
				if got.URL != where || got.State != "not-listening" || !strings.Contains(got.Detail, p.why) {
					t.Errorf("%s/%s: no service and a quiet port should name the service: %+v", pn, ln, got)
				}
			}
		}
	}
}

// "no cilockd runs here" needs the service confirmed absent; a denied or
// unreadable query says the state is unknown.
func TestServiceAbsenceDetailClaimsAbsenceOnlyWhenConfirmed(t *testing.T) {
	denied := errors.New("the cilockd service is not installed or cannot be queried: Access is denied.")
	mk := func(found bool) cilockd.OwnerChannel {
		return cilockd.OwnerChannel{Noun: cilockd.NounPipe, Check: func() error { return denied },
			Probe: func(context.Context) (cilockd.ListenerState, bool) { return cilockd.ListenerState{}, found }}
	}
	if got := serviceAbsenceDetail(t.Context(), mk(false), "127.0.0.1:7717"); !strings.Contains(got, "no cilockd runs here") {
		t.Errorf("a confirmed absence: %q", got)
	}
	got := serviceAbsenceDetail(t.Context(), mk(true), "127.0.0.1:7717")
	if strings.Contains(got, "no cilockd runs here") || !strings.Contains(got, "could not be read") || !strings.Contains(got, "Access is denied") {
		t.Errorf("a denied query claimed absence: %q", got)
	}
	sock := cilockd.OwnerChannel{Noun: cilockd.NounSocket, Check: func() error { return denied }}
	if got := serviceAbsenceDetail(t.Context(), sock, "x"); got != "" {
		t.Errorf("a socket channel: %q", got)
	}
}
