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

package cilockd

import (
	_ "embed"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// plistValue is a decoded property-list value: a string for <string> and
// <integer>, a bool for <true/> and <false/>, []plistValue for <array>, and
// map[string]plistValue for <dict>.
type plistValue any

// decodePlist reads the one top-level <dict> of a property list strictly: an
// element this renderer never writes is an error, not a skip.
func decodePlist(t *testing.T, s string) map[string]plistValue {
	t.Helper()
	d := xml.NewDecoder(strings.NewReader(s))
	d.Strict = true
	for {
		tok, err := d.Token()
		if err != nil {
			t.Fatalf("no <plist>: %v", err)
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "plist" {
			break
		}
	}
	v, err := plistElem(d, nextStart(t, d))
	if err != nil {
		t.Fatal(err)
	}
	m, ok := v.(map[string]plistValue)
	if !ok {
		t.Fatalf("top level is %T, want a dict", v)
	}
	return m
}

func nextStart(t *testing.T, d *xml.Decoder) xml.StartElement {
	t.Helper()
	for {
		tok, err := d.Token()
		if err != nil {
			t.Fatal(err)
		}
		if se, ok := tok.(xml.StartElement); ok {
			return se
		}
	}
}

func plistElem(d *xml.Decoder, se xml.StartElement) (plistValue, error) {
	switch se.Name.Local {
	case "string", "integer":
		var s string
		err := d.DecodeElement(&s, &se)
		return s, err
	case "true", "false":
		return se.Name.Local == "true", d.Skip()
	case "array", "dict":
		var arr []plistValue
		m := map[string]plistValue{}
		key := ""
		for {
			tok, err := d.Token()
			if err != nil {
				return nil, err
			}
			switch tt := tok.(type) {
			case xml.EndElement:
				if se.Name.Local == "array" {
					return arr, nil
				}
				if key != "" {
					return nil, errors.New("dict ends after a key with no value")
				}
				return m, nil
			case xml.StartElement:
				if se.Name.Local == "dict" && tt.Name.Local == "key" {
					if key != "" {
						return nil, errors.New("two keys in a row")
					}
					if err := d.DecodeElement(&key, &tt); err != nil {
						return nil, err
					}
					if _, dup := m[key]; dup {
						return nil, errors.New("duplicate key " + key)
					}
					continue
				}
				v, err := plistElem(d, tt)
				if err != nil {
					return nil, err
				}
				if se.Name.Local == "array" {
					arr = append(arr, v)
				} else if key == "" {
					return nil, errors.New("dict value with no key")
				} else {
					m[key], key = v, ""
				}
			}
		}
	}
	return nil, errors.New("unexpected element <" + se.Name.Local + ">")
}

// launchdGolden is embedded, not read from disk, because the cilockd-matrix
// macOS and Windows legs run a compiled test binary with no source tree.
//
//go:embed testdata/darwin/dev.cilock.cilockd.plist
var launchdGolden string

// TestLaunchdPlistMatchesGolden pins the rendered text byte for byte.
// Regenerate with CILOCKD_UPDATE_GOLDEN=1 and review the diff.
func TestLaunchdPlistMatchesGolden(t *testing.T) {
	got, err := Render("darwin")
	if err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "darwin", LaunchdLabel+".plist")
	if os.Getenv("CILOCKD_UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(golden, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Skipf("rewrote %s; rerun without CILOCKD_UPDATE_GOLDEN to compare", golden)
	}
	if got != launchdGolden {
		t.Fatalf("render differs from %s; review and regenerate with CILOCKD_UPDATE_GOLDEN=1", golden)
	}
}

// TestLaunchdPlistSaysWhatTheDesignSays checks each key the design names and
// the ones it forbids, on the decoded property list rather than the text.
func TestLaunchdPlistSaysWhatTheDesignSays(t *testing.T) {
	m := decodePlist(t, LaunchdPlist)
	want := map[string]plistValue{
		"Label":            LaunchdLabel,
		"UserName":         "_cilockd",
		"GroupName":        "_cilockd",
		"WorkingDirectory": "/var/db/cilockd",
		"RunAtLoad":        true,
		"ThrottleInterval": "10",
		"ExitTimeOut":      "30",
		"Umask":            "63", // 0077
		"ProcessType":      "Background",
	}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %#v, want %#v", k, m[k], v)
		}
	}
	args, _ := m["ProgramArguments"].([]plistValue)
	if len(args) != 3 || args[0] != "/usr/local/libexec/cilockd/cilock" || args[1] != "daemon" || args[2] != "_serve" {
		t.Errorf("ProgramArguments = %#v", m["ProgramArguments"])
	}
	env, _ := m["EnvironmentVariables"].(map[string]plistValue)
	if len(env) != 2 || env["CILOCKD_LISTEN"] != "127.0.0.1:7717" || env["CILOCK_EXPERIMENTAL_DAEMON"] != "1" {
		t.Errorf("EnvironmentVariables = %#v; only the listen address and the gate may reach the daemon", env)
	}
	ka, _ := m["KeepAlive"].(map[string]plistValue)
	if len(ka) != 1 || ka["SuccessfulExit"] != false {
		t.Errorf("KeepAlive = %#v, want restart on failure only", m["KeepAlive"])
	}
	for _, k := range []string{"StandardOutPath", "StandardErrorPath"} {
		if p, _ := m[k].(string); !strings.HasPrefix(p, "/var/log/cilockd/") {
			t.Errorf("%s = %q, want under /var/log/cilockd", k, p)
		}
	}
	// What the design forbids (macos.md §3.1, cilockd.md §11.2).
	for _, banned := range []string{"Sockets", "EnableTransactions", "MachServices", "inetdCompatibility", "SessionCreate", "LimitLoadToSessionType", "Program"} {
		if _, ok := m[banned]; ok {
			t.Errorf("plist sets %s", banned)
		}
	}
	if len(m) != len(want)+5 {
		t.Errorf("plist has %d keys; a key no test names was added", len(m))
	}
}

// On a Mac, plutil(1) is the authority on whether launchd can read the file.
func TestLaunchdPlistLintsWithPlutil(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("plutil is macOS only")
	}
	cmd := exec.Command("/usr/bin/plutil", "-lint", "-")
	cmd.Stdin = strings.NewReader(LaunchdPlist)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("plutil -lint: %v\n%s", err, out)
	}
}

func TestDecodePlistRefusesWhatItDoesNotKnow(t *testing.T) {
	for _, bad := range []string{
		`<plist><dict><key>A</key><data>AA==</data></dict></plist>`,
		`<plist><dict><key>A</key><key>B</key><string/></dict></plist>`,
		`<plist><dict><key>A</key><string>x</string><key>A</key><string>y</string></dict></plist>`,
		`<plist><dict><string>x</string></dict></plist>`,
	} {
		d := xml.NewDecoder(strings.NewReader(bad))
		var err error
		for {
			tok, terr := d.Token()
			if terr != nil {
				err = terr
				break
			}
			if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "dict" {
				_, err = plistElem(d, se)
				break
			}
		}
		if err == nil || errors.Is(err, io.EOF) {
			t.Errorf("decoded %s", bad)
		}
	}
}
