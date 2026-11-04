// jade:ring local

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
	"io/fs"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v5"
)

// fakeHost is a Linux host as files; a value that is an error is returned as one.
func fakeHost(files map[string]any) hostSource {
	get := func(name string) ([]byte, error) {
		switch v := files[name].(type) {
		case string:
			return []byte(v), nil
		case error:
			return nil, &fs.PathError{Op: "open", Path: name, Err: v}
		}
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return hostSource{
		linux:    true,
		readFile: get,
		stat:     func(name string) error { _, err := get(name); return err },
		uname: func() (string, string, string, string, error) {
			return "Linux", "6.8.0-1014-aws", "#16-Ubuntu SMP PREEMPT_DYNAMIC", "x86_64", nil
		},
	}
}

func hostJSON(t *testing.T, h *V02Host) string {
	t.Helper()
	b, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A boot cmdline carries whatever the boot loader was given. Only an exact
// allowlisted key with a short setting value is recorded; every other
// parameter, near misses included, is only counted.
func TestHostCmdlineRecordsOnlyAllowlistedSettings(t *testing.T) {
	const secret = "s3cr3t-token-value"
	cmdline := strings.Join([]string{
		"BOOT_IMAGE=/vmlinuz", "root=UUID=0f1e2d3c", "vault_token=" + secret,
		"mitigations=off", "Mitigations=auto", "mitigations_x=1", "xmitigations=1",
		"audit=1", "nosmt", "spectre_v2=", `quoted="a b ` + secret + `"`,
		"ima_policy=$(curl)", "lsm=" + strings.Repeat("a", 65), `selinux="` + secret + `"`,
		"preempt=dynamic", "lockdown=" + secret + "/../x",
	}, " ")
	h := collectHost(fakeHost(map[string]any{"/proc/cmdline": cmdline + "\n"}))

	want := map[string]string{"mitigations": "off", "audit": "1", "nosmt": "", "spectre_v2": "", "preempt": "dynamic"}
	if !reflect.DeepEqual(h.Kernel.Cmdline, want) {
		t.Fatalf("cmdline = %v, want %v", h.Kernel.Cmdline, want)
	}
	if h.Kernel.CmdlineOtherParams == nil || *h.Kernel.CmdlineOtherParams != 11 {
		t.Fatalf("cmdlineOtherParams = %v, want 11", h.Kernel.CmdlineOtherParams)
	}
	for _, leak := range []string{secret, "UUID", "vmlinuz", "curl", "Mitigations", "xmitigations"} {
		if s := hostJSON(t, h); strings.Contains(s, leak) {
			t.Errorf("host block carries %q: %s", leak, s)
		}
	}
}

// What cilock could not read is absent and named, never a zero; what it read
// as false or empty is present.
func TestHostUnreadableIsAbsentNeverZero(t *testing.T) {
	h := collectHost(fakeHost(map[string]any{
		"/proc/sys/kernel/perf_event_paranoid":       syscall.EACCES,
		"/proc/sys/kernel/kptr_restrict":             "0\n",
		"/proc/sys/kernel/unprivileged_bpf_disabled": "two\n",
		"/sys/kernel/btf/vmlinux":                    syscall.EACCES,
	}))

	if _, ok := h.Sysctl["kernel.perf_event_paranoid"]; ok {
		t.Error("an unreadable sysctl was recorded")
	}
	if h.Unreadable["sysctl.kernel.perf_event_paranoid"] != "permission denied" {
		t.Errorf("unreadable = %v", h.Unreadable)
	}
	if v, ok := h.Sysctl["kernel.kptr_restrict"]; !ok || v != 0 {
		t.Errorf("a read zero sysctl was lost: %v", h.Sysctl)
	}
	if _, ok := h.Sysctl["kernel.unprivileged_bpf_disabled"]; ok || h.Unreadable["sysctl.kernel.unprivileged_bpf_disabled"] == "" {
		t.Errorf("a non-integer sysctl was recorded: %v / %v", h.Sysctl, h.Unreadable)
	}
	if h.Kernel.BTF != nil || h.Unreadable["kernel.btf"] != "permission denied" {
		t.Errorf("btf = %v, unreadable %q: EACCES must not read as absent", h.Kernel.BTF, h.Unreadable["kernel.btf"])
	}
	if h.Kernel.Lockdown != "" || h.Unreadable["kernel.lockdown"] == "" {
		t.Errorf("lockdown = %q, unreadable %q", h.Kernel.Lockdown, h.Unreadable["kernel.lockdown"])
	}
	if s := hostJSON(t, h); strings.Contains(s, "/proc/") || strings.Contains(s, "/sys/") {
		t.Errorf("an error carries a path: %s", s)
	}
}

func TestHostOffLinuxSaysSo(t *testing.T) {
	h := collectHost(hostSource{})
	if h.Kernel != nil || h.Unreadable["kernel"] != "not linux" {
		t.Errorf("host = %s", hostJSON(t, h))
	}
}

// _meta.host round-trips through the signed predicate and validates
// against Schema(), and an untraced run carries none.
func TestHostRoundTripsAndValidatesAgainstSchema(t *testing.T) {
	rc := New()
	rc.Cmd = []string{"make"}
	rc.Processes = []ProcessInfo{{ProcessID: 1, Program: "/usr/bin/make"}}
	rc.host = collectHost(fakeHost(map[string]any{
		"/proc/cmdline": "mitigations=off quiet",
	}))

	body, err := json.Marshal(rc)
	if err != nil {
		t.Fatal(err)
	}
	back := New()
	if err := back.UnmarshalJSON(body); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.host, rc.host) {
		t.Fatalf("host did not round-trip:\n got %s\nwant %s", hostJSON(t, back.host), hostJSON(t, rc.host))
	}

	raw, err := json.Marshal(New().Schema())
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("s.json", bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	schema, err := c.Compile("s.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(doc); err != nil {
		t.Errorf("a predicate with _meta.host does not validate: %v", err)
	}

	untraced := New()
	untraced.Cmd = []string{"true"}
	plain, err := json.Marshal(untraced)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plain), `"host"`) {
		t.Errorf("an untraced run carries _meta.host: %s", plain)
	}
}
