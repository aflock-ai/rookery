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
// cilock-sbcheck: read another process's Seatbelt sandbox for the node
// (macos-es-observer.md sections 13.2 and 13.3, decided by Cole 2026-10-24).
// The node is built CGO_ENABLED=0 and sandbox_check is a private, variadic
// libSystem call, so this reader makes the calls and the node decides what
// they mean. It decides nothing itself: it prints every answer as the kernel
// gave it.
//
//   cilock-sbcheck <pid> <check>...
//
//   <check> is <operation>        sandbox_check(pid, operation, NONE)
//           -                     sandbox_check(pid, NULL, NONE): is pid sandboxed
//           <operation>=<path>    sandbox_check(pid, operation, PATH, path)
//
// Every call carries SANDBOX_CHECK_NO_REPORT, so no denial is logged. It
// prints one JSON line,
//
//   {"nonce":"<32 hex>","pid":N,"answers":[{"operation":"...","path":"...","result":R,"errno":E},...]}
//
// in argument order ("path" only for a path check; "operation" is "-" for
// the NULL check), led by "nonce", and exits 0. A malformed argument prints nothing and exits
// 2. It makes no call until it reads the byte 'g' and then a 32-character
// lowercase hex nonce on stdin, and exits 3 printing nothing without both. It
// echoes the nonce, so the node takes only output written by the process that
// read it: anything else holding stdin (a swapped image's child) could learn
// the nonce only by taking it from this reader, which then exits 3 (Codex on
// #15551). Before the go: the node starts it, checks the cdhash of the
// live pid (csops), and only then lets it read (macos-es-observer.md section
// 13.4). M2 (cilockd-node-everywhere.md section 8.1) measured that 1 means
// "denied or not evaluated": a dead pid and a missing path answer 1 with
// errno 0. So a reading means something only with a 0 for the same pid in
// it, and with the pid held across it; both are the node's to require.

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

// The private interface, as WebKit declares it (SandboxSPI.h). The two flag
// values are exported constants, not literals.
enum sandbox_filter_type { SANDBOX_FILTER_NONE = 0, SANDBOX_FILTER_PATH = 1 };
extern const enum sandbox_filter_type SANDBOX_CHECK_NO_REPORT;
int sandbox_check(pid_t pid, const char *operation, enum sandbox_filter_type type, ...);

// maxChecks bounds one reading: the receipt carries at most 64 denied paths.
enum { maxChecks = 64 };

static int usage(const char *why) {
	fprintf(stderr, "cilock-sbcheck: %s\nusage: cilock-sbcheck <pid> <check>...\n", why);
	return 2;
}

// parsePID accepts a positive decimal pid with no sign, space or leading zero.
static int parsePID(const char *s, pid_t *out) {
	if (s[0] < '1' || s[0] > '9') {
		return -1;
	}
	long v = 0;
	for (const char *p = s; *p; p++) {
		if (*p < '0' || *p > '9') {
			return -1;
		}
		v = v * 10 + (*p - '0');
		if (v > INT_MAX) {
			return -1;
		}
	}
	*out = (pid_t)v;
	return 0;
}

// validOperation: a Seatbelt operation name, lowercase letters, digits,
// '-' and a trailing '*' (file-read*), at most 64 bytes.
static int validOperation(const char *s, size_t n) {
	if (n == 0 || n > 64) {
		return 0;
	}
	for (size_t i = 0; i < n; i++) {
		char c = s[i];
		int ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || (c == '*' && i == n - 1);
		if (!ok) {
			return 0;
		}
	}
	return 1;
}

// putJSON writes s as a JSON string. Bytes >= 0x80 pass through: paths are
// UTF-8 on APFS, and the node parses the line with a UTF-8 decoder.
static void putJSON(const char *s) {
	putchar('"');
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		if (*p == '"' || *p == '\\') {
			printf("\\%c", *p);
		} else if (*p < 0x20) {
			printf("\\u%04x", *p);
		} else {
			putchar(*p);
		}
	}
	putchar('"');
}

struct check {
	char op[65];       // "" for the NULL check
	const char *path;  // NULL for a NONE check
	int result, err;
};

int main(int argc, char **argv) {
	if (argc < 3) {
		return usage("want a pid and at least one check");
	}
	if (argc - 2 > maxChecks) {
		return usage("too many checks");
	}
	pid_t pid;
	if (parsePID(argv[1], &pid)) {
		return usage("pid must be a positive decimal number");
	}
	static struct check checks[maxChecks];
	int n = argc - 2;
	for (int i = 0; i < n; i++) {
		const char *a = argv[i + 2];
		const char *eq = strchr(a, '=');
		size_t oplen = eq ? (size_t)(eq - a) : strlen(a);
		if (!eq && strcmp(a, "-") == 0) {
			checks[i].op[0] = '\0';
			continue;
		}
		if (!validOperation(a, oplen)) {
			return usage("an operation must be lowercase letters, digits and '-'");
		}
		memcpy(checks[i].op, a, oplen);
		checks[i].op[oplen] = '\0';
		if (eq) {
			if (eq[1] != '/') {
				return usage("a path must be absolute");
			}
			checks[i].path = eq + 1;
		}
	}
	// Every argument is read before any call, so a malformed one makes none.
	// Then wait for the node's go: until it arrives, this pid has been
	// checked by nobody, so it must not have answered anything yet.
	char go = 0;
	if (read(0, &go, 1) != 1 || go != 'g') {
		return 3;
	}
	char nonce[33];
	size_t got = 0;
	while (got < 32) {
		ssize_t r = read(0, nonce + got, 32 - got);
		if (r <= 0) {
			return 3;
		}
		got += (size_t)r;
	}
	nonce[32] = '\0';
	for (int i = 0; i < 32; i++) {
		if (!((nonce[i] >= '0' && nonce[i] <= '9') || (nonce[i] >= 'a' && nonce[i] <= 'f'))) {
			return 3;
		}
	}
	for (int i = 0; i < n; i++) {
		struct check *c = &checks[i];
		const char *op = c->op[0] ? c->op : NULL;
		enum sandbox_filter_type flag = SANDBOX_CHECK_NO_REPORT;
		errno = 0;
		if (c->path) {
			c->result = sandbox_check(pid, op, (enum sandbox_filter_type)(SANDBOX_FILTER_PATH | flag), c->path);
		} else {
			c->result = sandbox_check(pid, op, (enum sandbox_filter_type)(SANDBOX_FILTER_NONE | flag));
		}
		c->err = errno;
	}
	printf("{\"nonce\":\"%s\",\"pid\":%d,\"answers\":[", nonce, (int)pid);
	for (int i = 0; i < n; i++) {
		struct check *c = &checks[i];
		printf("%s{\"operation\":", i ? "," : "");
		putJSON(c->op[0] ? c->op : "-");
		if (c->path) {
			printf(",\"path\":");
			putJSON(c->path);
		}
		printf(",\"result\":%d,\"errno\":%d}", c->result, c->err);
	}
	printf("]}\n");
	return fflush(stdout) == 0 ? 0 : 1;
}
