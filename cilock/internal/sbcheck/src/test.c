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
//
//
// test: regression cases for an unsigned cilock-sbcheck, run by `make test`.
// No signing, no root, no prompt: M2 measured that sandbox_check on another
// pid needs none of them (cilockd-node-everywhere.md section 8.1).
//
//   test <reader>
//
// It starts /bin/sleep under /usr/bin/sandbox-exec with a profile shaped
// like the box's (nodeunit.SeatbeltProfile: no IP, one unix path allowed,
// one file denied), and a second /bin/sleep with no sandbox, then checks the
// reader's answers for both, for a dead pid, and its refusals of malformed
// arguments. Exit 0 when every case passes.

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int failed;

static const char *profile =
	"(version 1)\n"
	"(allow default)\n"
	"(deny network*)\n"
	"(allow network-outbound (remote unix-socket (path-literal \"/private/tmp/sbcheck-test/sign.sock\")))\n"
	"(deny file-read* file-write* (literal \"/private/etc/hosts\"))\n";

// spawn starts argv and returns its pid.
static pid_t spawn(char *const argv[]) {
	pid_t pid = fork();
	if (pid < 0) {
		perror("fork");
		exit(2);
	}
	if (pid == 0) {
		execv(argv[0], argv);
		_exit(127);
	}
	return pid;
}

// runIn runs the reader on argv with stdin holding in, and returns its
// stdout; *status is its exit code.
static char *runIn(char *const argv[], const char *in, int *status) {
	static char buf[1 << 16];
	int p[2];
	if (pipe(p)) {
		perror("pipe");
		exit(2);
	}
	int q[2];
	if (pipe(q)) {
		perror("pipe");
		exit(2);
	}
	pid_t pid = fork();
	if (pid == 0) {
		dup2(q[0], 0);
		close(q[0]);
		close(q[1]);
		dup2(p[1], 1);
		close(p[0]);
		close(p[1]);
		execv(argv[0], argv);
		_exit(127);
	}
	close(p[1]);
	close(q[0]);
	if (write(q[1], in, strlen(in)) < 0) {
		perror("write");
	}
	close(q[1]);
	size_t n = 0;
	ssize_t r;
	while ((r = read(p[0], buf + n, sizeof buf - 1 - n)) > 0) {
		n += (size_t)r;
	}
	buf[n] = '\0';
	close(p[0]);
	int ws;
	waitpid(pid, &ws, 0);
	*status = WIFEXITED(ws) ? WEXITSTATUS(ws) : -1;
	return buf;
}

// testNonce is the go line's nonce, which every reading must echo.
#define testNonce "0123456789abcdef0123456789abcdef"

// run is runIn with the node's go byte and a nonce.
static char *run(char *const argv[], int *status) { return runIn(argv, "g" testNonce, status); }

static void want(const char *name, int ok) {
	printf("%s %s\n", ok ? "ok  " : "FAIL", name);
	if (!ok) {
		failed = 1;
	}
}

// answer is the result the reader printed for the check at index i, or -9.
static int answer(const char *out, int i) {
	const char *p = out;
	for (int k = 0; k <= i; k++) {
		p = strstr(p, "\"result\":");
		if (!p) {
			return -9;
		}
		p += strlen("\"result\":");
	}
	return atoi(p);
}

int main(int argc, char **argv) {
	if (argc != 2) {
		fprintf(stderr, "usage: test <reader>\n");
		return 2;
	}
	char *reader = argv[1];
	// The allowed unix path must exist: M2 measured that a check on a
	// missing path answers 1 whatever the profile says.
	mkdir("/private/tmp/sbcheck-test", 0700);
	unlink("/private/tmp/sbcheck-test/sign.sock");
	int ls = socket(AF_UNIX, SOCK_STREAM, 0);
	struct sockaddr_un sa = {.sun_family = AF_UNIX, .sun_path = "/private/tmp/sbcheck-test/sign.sock"};
	if (ls < 0 || bind(ls, (struct sockaddr *)&sa, sizeof sa)) {
		perror("sign.sock");
		return 2;
	}
	char self[16];
	snprintf(self, sizeof self, "%d", (int)getpid());
	char *boxed_argv[] = {"/usr/bin/sandbox-exec", "-p", (char *)profile, "/bin/sleep", "30", NULL};
	char *free_argv[] = {"/bin/sleep", "30", NULL};
	pid_t boxed = spawn(boxed_argv), loose = spawn(free_argv);
	char bp[16], lp[16];
	snprintf(bp, sizeof bp, "%d", (int)boxed);
	snprintf(lp, sizeof lp, "%d", (int)loose);

	// sandbox-exec applies the profile, then execs sleep: poll until the
	// NULL check says the pid is sandboxed, bounded at 5 s.
	int status;
	char *out = NULL;
	for (int i = 0; i < 100; i++) {
		char *a[] = {reader, bp, "-", NULL};
		out = run(a, &status);
		if (status == 0 && answer(out, 0) == 1) {
			break;
		}
		usleep(50000);
	}
	want("the boxed pid reads as sandboxed", status == 0 && answer(out, 0) == 1);

	char *checks[] = {reader, bp, "-", "file-read-data=/private/etc/hosts", "file-read-data=/private/etc/passwd",
		"network-outbound", "network-outbound=/private/tmp/sbcheck-test/sign.sock",
		"network-outbound=/private/tmp/sbcheck-test/other.sock", NULL};
	out = run(checks, &status);
	printf("     %s", out);
	want("one reading exits 0", status == 0);
	want("it echoes the nonce first", strstr(out, "{\"nonce\":\"" testNonce "\",\"pid\":") == out);
	want("it names the pid it read", atoi(out + strlen("{\"nonce\":\"" testNonce "\",\"pid\":")) == boxed);
	want("sandboxed: 1", answer(out, 0) == 1);
	want("the denied file: 1", answer(out, 1) == 1);
	want("an allowed file: 0 (the positive control)", answer(out, 2) == 0);
	want("network, no filter: 1", answer(out, 3) == 1);
	want("the one allowed unix path: 0", answer(out, 4) == 0);
	want("another unix path: 1", answer(out, 5) == 1);
	want("answers in argument order, path carried", strstr(out, "\"operation\":\"file-read-data\",\"path\":\"/private/etc/hosts\"") != NULL);

	char *loose_args[] = {reader, lp, "-", "file-read-data=/private/etc/hosts", NULL};
	out = run(loose_args, &status);
	want("an unsandboxed pid: 0 and 0", status == 0 && answer(out, 0) == 0 && answer(out, 1) == 0);

	kill(boxed, SIGKILL);
	waitpid(boxed, NULL, 0);
	kill(loose, SIGKILL);
	waitpid(loose, NULL, 0);
	// M2: a dead pid answers 1, indistinguishable from a denial, which is
	// why the node needs a 0 in the same reading.
	char *dead[] = {reader, bp, "-", "file-read-data=/private/etc/passwd", NULL};
	out = run(dead, &status);
	want("a dead pid: 1 for everything, no 0", status == 0 && answer(out, 0) == 1 && answer(out, 1) == 1);

	char *nogo[] = {reader, self, "-", NULL};
	out = runIn(nogo, "", &status);
	want("without the go byte: exit 3, nothing printed", status == 3 && out[0] == '\0');
	out = runIn(nogo, "g", &status);
	want("go without a nonce: exit 3, nothing printed", status == 3 && out[0] == '\0');
	out = runIn(nogo, "g0123456789ABCDEF0123456789abcdef", &status);
	want("a nonce that is not lowercase hex: exit 3, nothing printed", status == 3 && out[0] == '\0');
	out = runIn(nogo, "x", &status);
	want("with another byte: exit 3, nothing printed", status == 3 && out[0] == '\0');

	char *quote[] = {reader, lp, "file-read-data=/tmp/a\"b\\c", NULL};
	out = run(quote, &status);
	want("a path is JSON-escaped", status == 0 && strstr(out, "\"path\":\"/tmp/a\\\"b\\\\c\"") != NULL);

	struct {
		const char *name;
		char *argv[4];
	} bad[] = {
		{"no checks", {reader, lp, NULL}},
		{"pid zero", {reader, "0", "-", NULL}},
		{"negative pid", {reader, "-1", "-", NULL}},
		{"pid with a leading zero", {reader, "07", "-", NULL}},
		{"pid past int", {reader, "99999999999", "-", NULL}},
		{"pid with trailing text", {reader, "12x", "-", NULL}},
		{"relative path", {reader, lp, "file-read-data=etc/hosts", NULL}},
		{"empty path", {reader, lp, "file-read-data=", NULL}},
		{"uppercase operation", {reader, lp, "File-read-data", NULL}},
		{"operation with a space", {reader, lp, "file read", NULL}},
		{"empty operation", {reader, lp, "=/etc/hosts", NULL}},
	};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		out = run(bad[i].argv, &status);
		char name[128];
		snprintf(name, sizeof name, "refuses %s, printing nothing", bad[i].name);
		want(name, status == 2 && out[0] == '\0');
	}

	char *many[70] = {reader, self}; // this process: alive, not sandboxed
	for (int i = 2; i < 67; i++) {
		many[i] = "-";
	}
	out = run(many, &status);
	want("refuses 65 checks", status == 2 && out[0] == '\0');
	many[66] = NULL;
	out = run(many, &status);
	want("reads 64 checks", status == 0 && answer(out, 63) == 0);

	close(ls);
	unlink("/private/tmp/sbcheck-test/sign.sock");
	rmdir("/private/tmp/sbcheck-test");
	printf(failed ? "FAIL\n" : "PASS\n");
	return failed;
}
