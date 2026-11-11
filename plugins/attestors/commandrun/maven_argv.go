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

import "strings"

// mavenLaunchers are the basenames of the programs that start Maven.
var mavenLaunchers = map[string]bool{
	"mvn": true, "mvnw": true, "mvnd": true, "mvnDebug": true,
	"mvn.cmd": true, "mvnw.cmd": true, "mvnd.cmd": true,
}

// mavenShells run a Maven launcher script given as their first argument
// ("sh ./mvnw clean install").
var mavenShells = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true}

// mavenValueOptions are the Maven 3 and 4 options that take the next element
// as their value, so that element is not a goal.
var mavenValueOptions = map[string]bool{
	"-f": true, "--file": true, "-s": true, "--settings": true,
	"-gs": true, "--global-settings": true, "-t": true, "--toolchains": true,
	"-gt": true, "--global-toolchains": true, "-l": true, "--log-file": true,
	"-pl": true, "--projects": true, "-P": true, "--activate-profiles": true,
	"-rf": true, "--resume-from": true, "-T": true, "--threads": true,
	"-b": true, "--builder": true, "-D": true, "--define": true,
	"-emp": true, "--encrypt-master-password": true, "-ep": true, "--encrypt-password": true,
	"--color": true,
}

// mavenPositionals marks the elements of argv that Maven reads as a goal or
// phase (#13610): the positional arguments of an invocation whose program is
// a Maven launcher, directly or as the script a shell runs. Only those
// elements may keep the goal shape redact.URLCredentialsInMavenArg admits;
// for any other program the same bytes are a scheme-less proxy credential.
// A program merely named mvn that reads its argv some other way is not told
// apart; such a wrapper would also have to take a credential positionally.
func mavenPositionals(argv []string) []bool {
	out := make([]bool, len(argv))
	start := 0
	switch {
	case len(argv) > 0 && mavenLaunchers[argvBase(argv[0])]:
		start = 1
	case len(argv) > 1 && mavenShells[argvBase(argv[0])] && mavenLaunchers[argvBase(argv[1])]:
		start = 2
	default:
		return out
	}
	for i := start; i < len(argv); i++ {
		if strings.HasPrefix(argv[i], "-") {
			if mavenValueOptions[argv[i]] {
				i++
			}
			continue
		}
		out[i] = true
	}
	return out
}

// isAttachedDefine reports whether flag is -D with a property name attached
// ("-Dname"). The detached "-D" alone does take the next element ("mvn -D
// k=v"), as mavenValueOptions records.
func isAttachedDefine(flag string) bool {
	return len(flag) > 2 && strings.HasPrefix(flag, "-D")
}

func argvBase(s string) string {
	return s[strings.LastIndexAny(s, `/\`)+1:]
}

// secretFlagValues marks each element that is the value of the flag before
// it, when that flag names a secret ("--password hunter2", "--client-secret
// x"): the two-element form of what redactSecretKeyedValue masks.
//
// A property definition with its name attached ("-Dskip.token.check",
// "-Dpassword") takes no next element: Maven, the JVM, Gradle and C
// compilers all read a bare -Dname as self-contained (name=true, or a macro
// defined to 1), so the element after it is a goal, a phase or another
// argument. Its value, when it has one, is in the same element
// ("-Dpassword=x"), where redactSecretKeyedValue masks it.
func secretFlagValues(argv []string) []bool {
	out := make([]bool, len(argv))
	for i := 1; i < len(argv); i++ {
		flag := argv[i-1]
		if isAttachedDefine(flag) {
			continue
		}
		if strings.HasPrefix(flag, "-") && isAssignmentKey(flag) &&
			!strings.HasPrefix(argv[i], "-") && argv[i] != "" && isSecretKeyName(flag) {
			out[i] = true
		}
	}
	return out
}
