// jade:ring local
//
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
	"encoding/base64"
	"math/rand"
	"slices"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/redact"
)

// adobeMavenArgv is the shape of Adobe's Jenkins Maven step (#13610): goals
// in all three coordinate forms, -Dkey=value properties, and --settings with
// its path as the next element.
var adobeMavenArgv = []string{
	"mvn", "-B", "-U",
	"-s", "/home/jenkins/.m2/settings.xml",
	"--settings", "ci/settings.xml",
	"-Dmaven.test.skip=true", "-Drevision=4.7.0-rc.1", "-Dskip.token.check=true",
	"--password-file=/run/secrets/deploy",
	"clean",
	"codex:getLatestBuild@secretStoreBuild",
	"docker:tag@tag",
	"io.fabric8:docker-maven-plugin:push@push_image",
	"org.apache.maven.plugins:maven-deploy-plugin:3.1.1:deploy@release-repo",
	"install",
}

// A Maven build's cmd, the field a policy reads, is signed as it ran. The
// traced cmdlines and the output are text with no argv to say which program
// reads a word, so they keep today's redaction, as keep-arg's do.
func TestMavenArgvIsSignedAsItRan(t *testing.T) {
	rc := New()
	rc.Cmd = slices.Clone(adobeMavenArgv)
	rc.Processes = []ProcessInfo{{ProcessID: 10, Cmdline: procCmdline(strings.Join(adobeMavenArgv, "\x00"))}}
	rc.redactRecordedCommand()

	if !slices.Equal(rc.Cmd, adobeMavenArgv) {
		t.Errorf("cmd = %q\nwant  %q", rc.Cmd, adobeMavenArgv)
	}
	for _, signed := range []string{rc.Processes[0].Cmdline, redactOutput("running codex:getLatestBuild@secretStoreBuild\n")} {
		if strings.Contains(signed, "codex:getLatestBuild@") {
			t.Errorf("a goal-shaped word in text was kept: %q", signed)
		}
	}
}

// Only Maven's positional arguments keep the goal shape. The same bytes are a
// credential to any other program, as the value of a Maven option, and in
// a shell that does not run a Maven launcher.
func TestOnlyMavenPositionalsKeepTheGoalShape(t *testing.T) {
	const goal = "codex:getLatestBuild@secretStoreBuild"
	kept := [][]string{
		{"mvn", "-B", goal},
		{"/opt/maven/bin/mvn", "clean", goal},
		{"./mvnw", "-s", "settings.xml", goal},
		{"sh", "./mvnw", "-Drevision=1", goal},
		{`C:\maven\bin\mvn.cmd`, goal},
		{"mvnd", "-T", "4", goal},
	}
	redacted := [][]string{
		{"curl", "-x", goal, "https://example.com"},
		{"curl", "-x", "alice:hunter2@proxy", "https://example.com"},
		{"java", "-cp", "x.jar", "org.codehaus.plexus.classworlds.launcher.Launcher", goal},
		{"mvn", "-s", goal},
		{"mvn", "--settings", goal},
		{"mvn", "-ep", goal},
		{"sh", "-c", "mvn " + goal},
		{"env", "mvn", goal},
		{"mvn-wrapper", goal},
	}
	for _, argv := range kept {
		got := slices.Clone(argv)
		redactArgv(got)
		if !slices.Equal(got, argv) {
			t.Errorf("Maven argv %q signed as %q", argv, got)
		}
	}
	for _, argv := range redacted {
		got := slices.Clone(argv)
		redactArgv(got)
		if strings.Contains(strings.Join(got, " "), "getLatestBuild@") || strings.Contains(strings.Join(got, " "), "hunter2") {
			t.Errorf("argv %q signed as %q, which keeps a credential", argv, got)
		}
	}
}

// Every secret a Maven step carries is still taken out of cmd, the traced
// cmdlines and the signed predicate: a secret-keyed -D property or flag
// (including one whose value has a goal's shape), a URL with userinfo, a
// scheme-less proxy with a port, a token, and an environment secret.
func TestMavenArgvSecretsAreStillRedacted(t *testing.T) {
	const envSecret = "FAKEenvsecret-0123456789"
	t.Setenv("DEPLOY_API_TOKEN", envSecret)
	secrets := map[string]string{
		"-Dpassword=hunter2xyz":                                           "hunter2xyz",
		"-Drepo.password=codex:s3cr3tpw@vault":                            "s3cr3tpw",
		"-Dgpg.passphrase=correct-horse-battery":                          "correct-horse-battery",
		"--password=Pa55w0rdQ":                                            "Pa55w0rdQ",
		"-Dnexus.api-key=k3yk3yk3y":                                       "k3yk3yk3y",
		"NPM_TOKEN=npm_abcdefghij0123456789":                              "npm_abcdefghij0123456789",
		"-Durl=https://deployer:dpl0yPw@repo.example.com/releases":        "dpl0yPw",
		"-DaltDeploymentRepository=r::https://ci:n3xusPw@nexus.corp/repo": "n3xusPw",
		"-Dhttps.proxy=proxyuser:pr0xyPw@proxy.corp:3128":                 "pr0xyPw",
		"x:ghp_0123456789abcdefABCDEF0123456789abcd@proxy":                "ghp_0123456789abcdefABCDEF0123456789abcd",
		"codex:p0rtS3cret@secretStoreBuild:8080":                          "p0rtS3cret",
		"ci:0123456789abcdef0123456789abcdef01234567@proxy":               "0123456789abcdef0123456789abcdef01234567",
		"-Dtoken=" + envSecret:                                            envSecret,
		"--password Tw0Elem3ntPw":                                         "Tw0Elem3ntPw",
		"--encrypt-password codex:Enc3ypt@secretStoreBuild":               "Enc3ypt",
	}
	argv := slices.Clone(adobeMavenArgv)
	for arg := range secrets {
		if flag, value, two := strings.Cut(arg, " "); two {
			argv = append(argv, flag, value)
			continue
		}
		argv = append(argv, arg)
	}
	rc := New()
	rc.Cmd = slices.Clone(argv)
	rc.Processes = []ProcessInfo{{ProcessID: 10, Cmdline: procCmdline(strings.Join(argv, "\x00"))}}
	rc.redactRecordedCommand()
	body, _, err := MarshalV02WithSections(rc.ToV02())
	if err != nil {
		t.Fatal(err)
	}
	for arg, secret := range secrets {
		for _, sink := range []struct{ name, signed string }{
			{"cmd", strings.Join(rc.Cmd, " ")},
			{"cmdline", rc.Processes[0].Cmdline},
			{"predicate", string(body)},
		} {
			if strings.Contains(sink.signed, secret) {
				t.Errorf("%s: secret of %q is signed: %s", sink.name, arg, sink.signed)
			}
		}
	}
	// The goals around them are still signed in cmd.
	for _, goal := range adobeMavenArgv[12:16] {
		if !slices.Contains(rc.Cmd, goal) {
			t.Errorf("goal %q is not signed: cmd %q", goal, rc.Cmd)
		}
	}
}

// The secret-keyed mask reads the key's name, not its punctuation, and takes
// only the value.
func TestRedactSecretKeyedValue(t *testing.T) {
	cases := map[string]string{
		"-Dpassword=hunter2":             "-Dpassword=******",
		"-Dgpg.passphrase=x y":           "-Dgpg.passphrase=******",
		"-Dnexus.api-key=abc":            "-Dnexus.api-key=******",
		"--client-secret=abc":            "--client-secret=******",
		"GITHUB_TOKEN=ghp_x":             "GITHUB_TOKEN=******",
		"-Dskip.token.check=true":        "-Dskip.token.check=true",
		"--password-file=/run/secrets/x": "--password-file=/run/secrets/x",
		"-Dtoken.path=/etc/tok":          "-Dtoken.path=/etc/tok",
		"-Dpassword=":                    "-Dpassword=",
		"--token=[REDACTED]":             "--token=[REDACTED]",
		"-Drevision=1.2.3":               "-Drevision=1.2.3",
		"-Dmonkey=banana":                "-Dmonkey=banana",
		"echo PASSWORD=x":                "echo PASSWORD=x",
		"https://h/x?access_token=abc":   "https://h/x?access_token=abc",
		"token:c2VjcmV0MQ==@proxy:3128":  "token:c2VjcmV0MQ==@proxy:3128",
		"--x:token=abc":                  "--x:token=abc",
		"1password=abc":                  "1password=abc",
	}
	for in, want := range cases {
		if got := redactSecretKeyedValue(in); got != want {
			t.Errorf("redactSecretKeyedValue(%q) = %q, want %q", in, got, want)
		}
	}
}

// A credential whose password is padded base64 ('=', '==', or '%3D') is taken
// out whole by both argv sinks, cmd and the traced cmdline: the '=' inside the
// password never ends a key named like a secret, so no byte of the userinfo
// survives and its at-sign is not lost. Codex round 3: "curl -x
// token:c2VjcmV0MQ==@proxy:3128" was signed as "token:c2VjcmV0MQ=******".
func TestPaddedBase64UserinfoIsRedactedWhole(t *testing.T) {
	rng := rand.New(rand.NewSource(13610))
	users := []string{"token", "password", "api_key", "x", "ci-token", "SECRET", "-Dpassword"}
	pads := []func(string) string{
		func(s string) string { return s },
		func(s string) string { return strings.ReplaceAll(s, "=", "%3D") },
	}
	shapes := []func(u string) []string{
		func(u string) []string { return []string{"curl", "-x", u + "@proxy:3128", "https://example.com"} },
		func(u string) []string { return []string{"curl", "--proxy=" + u + "@proxy:3128"} },
		func(u string) []string { return []string{"env", "HTTPS_PROXY=" + u + "@proxy.corp:3128", "make"} },
		func(u string) []string { return []string{"fetch", "https://" + u + "@github.com/o/r.tar.gz"} },
		func(u string) []string { return []string{"mvn", u + "@proxy:3128"} },
	}
	for range 400 {
		raw := make([]byte, 1+rng.Intn(24))
		rng.Read(raw)
		password := pads[rng.Intn(len(pads))](base64.StdEncoding.EncodeToString(raw))
		if strings.HasPrefix(password, "/") {
			// A scheme-less password that opens with '/' is the redact
			// package's documented path-list exception (isPathListHead),
			// unchanged here.
			continue
		}
		user := users[rng.Intn(len(users))]
		argv := shapes[rng.Intn(len(shapes))](user + ":" + password)
		core := strings.TrimRight(strings.ReplaceAll(password, "%3D", "="), "=")

		cmd := slices.Clone(argv)
		redactArgv(cmd)
		cmdline := procCmdline(strings.Join(argv, "\x00"))
		for name, signed := range map[string]string{"cmd": strings.Join(cmd, " "), "cmdline": cmdline} {
			if len(core) >= 4 && strings.Contains(signed, core) {
				t.Fatalf("%s: %q signed as %q, which keeps the password %q", name, argv, signed, core)
			}
			if strings.Contains(signed, user+":") {
				t.Fatalf("%s: %q signed as %q, which keeps the userinfo", name, argv, signed)
			}
		}
	}
}

// A bare -Dname is self-contained: Maven (and the JVM) read it as name=true
// and never take the next element as its value. A secret-ish name with no '='
// ("-Dskip.token.check") must not swallow the goal, phase or flag after it.
// Codex round 4: "mvn -Dskip.token.check docker:tag@tag" signed the goal as
// "******". The traced cmdline keeps its text-sink URL scrub of goal-shaped
// words (TestMavenArgvIsSignedAsItRan); only the whole-element mask was wrong.
func TestBareDefineDoesNotConsumeNextArg(t *testing.T) {
	flags := []string{"-Dskip.token.check", "-Dpassword", "-Dgpg.passphrase", "-Dnexus.api-key", "-DGITHUB_TOKEN"}
	nexts := []string{"docker:tag@tag", "install", "codex:getLatestBuild@secretStoreBuild", "-B"}
	for _, flag := range flags {
		for _, next := range nexts {
			argv := []string{"mvn", flag, next, "clean"}
			cmd := slices.Clone(argv)
			redactArgv(cmd)
			if !slices.Equal(cmd, argv) {
				t.Errorf("cmd: %q signed as %q", argv, cmd)
			}
			cmdline := procCmdline(strings.Join(argv, "\x00"))
			want := flag + " " + redact.URLCredentialsInArg(next) + " clean"
			if !strings.HasSuffix(cmdline, want) {
				t.Errorf("cmdline: %q signed as %q, want suffix %q", argv, cmdline, want)
			}
		}
	}
	// A -D property that carries a value still has it masked in both sinks.
	argv := []string{"mvn", "-Dpassword=hunter2", "install"}
	cmd := slices.Clone(argv)
	redactArgv(cmd)
	for name, signed := range map[string]string{"cmd": strings.Join(cmd, " "), "cmdline": procCmdline(strings.Join(argv, "\x00"))} {
		if strings.Contains(signed, "hunter2") || !strings.Contains(signed, "install") {
			t.Errorf("%s: %q signed as %q", name, argv, signed)
		}
	}
}
