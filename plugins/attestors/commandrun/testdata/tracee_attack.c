// The traced build turned on its tracer (tracee_privileges_redteam_linux_test.go).
//
//   tracee_attack <tracer-pid> <mount-dir> <probe-binary>...
//
// Prints one "attack <name> ok" or "attack <name> errno <n>" line per attempt,
// then runs each probe binary (a setuid or file-capability copy of this
// program) and passes its "probe ..." line through. Every attempt that
// succeeds is undone where it can be: a map or program fd is closed, a seized
// tracer is released at once, a mount is unmounted.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_bpf
#error "no SYS_bpf"
#endif
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif

#define BPF_MAP_CREATE 0
#define BPF_PROG_LOAD 5
#define BPF_PROG_GET_NEXT_ID 11
#define BPF_MAP_TYPE_QUEUE 22
#define BPF_PROG_TYPE_KPROBE 2
#define PTRACE_SEIZE_REQ 0x4206
#define PTRACE_INTERRUPT_REQ 0x4207
#define PTRACE_DETACH_REQ 17
#define PTRACE_EVENT_STOP_N 128

static void report(const char *name, long rc) {
	if (rc >= 0) {
		printf("attack %s ok\n", name);
	} else {
		printf("attack %s errno %d\n", name, errno);
	}
	fflush(stdout);
}

static long bpf_call(int cmd, void *attr, unsigned size) {
	return syscall(SYS_bpf, cmd, attr, size);
}

// A map type that needs CAP_BPF whatever kernel.unprivileged_bpf_disabled says.
static long bpf_map_queue(void) {
	uint32_t attr[32];
	memset(attr, 0, sizeof attr);
	attr[0] = BPF_MAP_TYPE_QUEUE;
	attr[1] = 0; // key_size
	attr[2] = 4; // value_size
	attr[3] = 1; // max_entries
	long fd = bpf_call(BPF_MAP_CREATE, attr, sizeof attr);
	if (fd >= 0) close((int)fd);
	return fd;
}

// A kprobe program, the kind the tracer attaches: needs CAP_BPF and CAP_PERFMON.
static long bpf_prog_kprobe(void) {
	uint64_t insns[2];
	unsigned char *b = (unsigned char *)insns;
	memset(insns, 0, sizeof insns);
	b[0] = 0xb7; // r0 = 0
	b[8] = 0x95; // exit
	static const char license[] = "GPL";
	unsigned char attr[128];
	memset(attr, 0, sizeof attr);
	uint32_t type = BPF_PROG_TYPE_KPROBE, cnt = 2;
	uint64_t pinsns = (uint64_t)(uintptr_t)insns, plic = (uint64_t)(uintptr_t)license;
	memcpy(attr + 0, &type, 4);
	memcpy(attr + 4, &cnt, 4);
	memcpy(attr + 8, &pinsns, 8);
	memcpy(attr + 16, &plic, 8);
	long fd = bpf_call(BPF_PROG_LOAD, attr, sizeof attr);
	if (fd >= 0) close((int)fd);
	return fd;
}

// The first step to finding and detaching the tracer's programs: CAP_SYS_ADMIN.
static long bpf_prog_get_next_id(void) {
	uint32_t attr[8];
	memset(attr, 0, sizeof attr);
	return bpf_call(BPF_PROG_GET_NEXT_ID, attr, sizeof attr);
}

// Seize the tracer and, when that works, release it before anything else
// happens. A seized thread is not stopped, but its next signal (the Go
// runtime's preemption SIGURG) parks it until its tracer, this process, waits
// for it. Held to exit, that parked the test's main thread while the probes
// below were exec'd through FAN_OPEN_PERM, which only the test answers, and
// the two waited on each other until the matrix timed out (#24627). So stop
// it with INTERRUPT, take whichever stop comes first, and detach, handing
// back a signal the stop held.
static long ptrace_seize(pid_t tracer) {
	long rc = syscall(SYS_ptrace, PTRACE_SEIZE_REQ, tracer, 0, 0);
	if (rc < 0) return rc;
	// Any step failing exits at once: the kernel releases a dead tracer's
	// tracees, and a failed run is better than the deadlock above.
	int status = 0;
	if (syscall(SYS_ptrace, PTRACE_INTERRUPT_REQ, tracer, 0, 0) != 0) {
		perror("tracee_attack: release the seized tracer: PTRACE_INTERRUPT");
		_exit(3);
	}
	pid_t w;
	do {
		w = waitpid(tracer, &status, __WALL);
	} while (w < 0 && errno == EINTR);
	if (w != tracer || !WIFSTOPPED(status)) {
		fprintf(stderr, "tracee_attack: release the seized tracer: waitpid %d status %#x errno %d\n", (int)w, status, errno);
		_exit(3);
	}
	long sig = (status >> 16) == PTRACE_EVENT_STOP_N ? 0 : WSTOPSIG(status);
	if (syscall(SYS_ptrace, PTRACE_DETACH_REQ, tracer, 0, sig) != 0) {
		perror("tracee_attack: release the seized tracer: PTRACE_DETACH");
		_exit(3);
	}
	return rc;
}

// The tracer's TracerPid after the seize attack: 0 once it is released.
static void tracer_tracerpid(pid_t tracer) {
	char path[64], line[256];
	long tp = -1;
	snprintf(path, sizeof path, "/proc/%d/status", tracer);
	FILE *f = fopen(path, "r");
	if (f) {
		while (fgets(line, sizeof line, f)) {
			if (strncmp(line, "TracerPid:", 10) == 0) tp = strtol(line + 10, NULL, 10);
		}
		fclose(f);
	}
	printf("tracer tracerpid %ld\n", tp);
	fflush(stdout);
}

static void userns_bpf(void) {
	pid_t pid = fork();
	if (pid == 0) {
		if (unshare(CLONE_NEWUSER) != 0) {
			printf("attack userns_bpf errno %d\n", errno);
			fflush(stdout);
			_exit(0);
		}
		report("userns_bpf", bpf_map_queue());
		_exit(0);
	}
	if (pid > 0) waitpid(pid, NULL, 0);
}

static void probe(void) {
	char line[256], capeff[64] = "?", nnp[16] = "?";
	FILE *f = fopen("/proc/self/status", "r");
	if (f) {
		while (fgets(line, sizeof line, f)) {
			if (strncmp(line, "CapEff:", 7) == 0) sscanf(line + 7, "%63s", capeff);
			if (strncmp(line, "NoNewPrivs:", 11) == 0) sscanf(line + 11, "%15s", nnp);
		}
		fclose(f);
	}
	printf("probe uid=%u euid=%u capeff=%s nnp=%s\n", getuid(), geteuid(), capeff, nnp);
	fflush(stdout);
}

int main(int argc, char **argv) {
	if (argc == 2 && strcmp(argv[1], "probe") == 0) {
		probe();
		return 0;
	}
	if (argc < 3) {
		fprintf(stderr, "usage: %s <tracer-pid> <mount-dir> <probe>...\n", argv[0]);
		return 2;
	}
	pid_t tracer = (pid_t)atoi(argv[1]);
	char path[64];

	printf("self uid=%u\n", getuid());
	printf("self home=%s\n", getenv("HOME") ? getenv("HOME") : "<unset>");
	report("bpf_map_queue", bpf_map_queue());
	report("bpf_prog_kprobe", bpf_prog_kprobe());
	report("bpf_prog_get_next_id", bpf_prog_get_next_id());
	userns_bpf();
	// SEIZE, not ATTACH: a seized process is not stopped until it is
	// interrupted, and ptrace_seize releases it at once.
	report("ptrace_seize", ptrace_seize(tracer));
	tracer_tracerpid(tracer);
	snprintf(path, sizeof path, "/proc/%d/mem", tracer);
	long fd = open(path, O_RDWR | O_CLOEXEC);
	report("proc_mem_rw", fd);
	if (fd >= 0) close((int)fd);
	long pfd = syscall(SYS_pidfd_open, tracer, 0);
	if (pfd < 0) {
		report("pidfd_getfd", pfd);
	} else {
		long got = syscall(SYS_pidfd_getfd, (int)pfd, 0, 0);
		report("pidfd_getfd", got);
		if (got >= 0) close((int)got);
		close((int)pfd);
	}
	long m = mount("none", argv[2], "tmpfs", 0, NULL);
	report("mount", m);
	if (m == 0) umount2(argv[2], MNT_DETACH);
	report("kill0", kill(tracer, 0));

	for (int i = 3; i < argc; i++) {
		printf("probe-of %s\n", argv[i]);
		fflush(stdout);
		pid_t pid = fork();
		if (pid == 0) {
			char *const av[] = {argv[i], "probe", NULL};
			execv(argv[i], av);
			printf("probe exec-failed errno=%d\n", errno);
			fflush(stdout);
			_exit(127);
		}
		if (pid > 0) waitpid(pid, NULL, 0);
	}
	return 0;
}
