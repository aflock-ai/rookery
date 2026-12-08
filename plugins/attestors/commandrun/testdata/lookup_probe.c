/* lookup_probe: issue one lookup syscall class by number, so libc cannot
 * substitute another call. Usage: lookup_probe MODE PATH [ARG].
 * The exit status is always 0: what the kernel answered is the tracer's to
 * record, not this program's to report. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/socket.h>
#include <sched.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/mman.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static char buf[1 << 16];

static long listdir(const char *path, long bufsize, int calls, int legacy) {
    long fd = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_DIRECTORY, 0);
    if (fd < 0) return fd;
    for (int i = 0; calls <= 0 || i < calls; i++) {
        long n;
#ifdef SYS_getdents
        if (legacy) n = syscall(SYS_getdents, fd, buf, bufsize); else
#endif
        n = syscall(SYS_getdents64, fd, buf, bufsize);
        if (n <= 0) break;
    }
    return fd;
}

static volatile int stop;
static char flip[32] = "/probe-race-a";
static void *flipper(void *arg) {
    (void)arg;
    volatile char *c = &flip[12];
    while (!stop) {
        *c = 'a';
        *c = 'b';
    }
    return NULL;
}

static int gate[2];
static int child_gated(void *arg) {
    char x;
    (void)arg;
    return read(gate[0], &x, 1) == 1 ? 0 : 1;
}

static void *idler(void *arg) {
    (void)arg;
    while (!stop) usleep(1000);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *mode = argv[1], *path = argv[2];
    long arg = argc > 3 ? atol(argv[3]) : 0;
    if (!strcmp(mode, "stat")) syscall(SYS_newfstatat, AT_FDCWD, path, buf, 0);
    else if (!strcmp(mode, "lstat")) syscall(SYS_newfstatat, AT_FDCWD, path, buf, AT_SYMLINK_NOFOLLOW);
    else if (!strcmp(mode, "statx")) syscall(SYS_statx, AT_FDCWD, path, 0, 0x7ff, buf);
    else if (!strcmp(mode, "statx-nofollow")) syscall(SYS_statx, AT_FDCWD, path, AT_SYMLINK_NOFOLLOW, 0x7ff, buf);
    else if (!strcmp(mode, "faccessat")) syscall(SYS_faccessat, AT_FDCWD, path, F_OK);
#ifdef SYS_faccessat2
    else if (!strcmp(mode, "faccessat2")) syscall(SYS_faccessat2, AT_FDCWD, path, F_OK, 0);
#endif
    else if (!strcmp(mode, "access-x")) syscall(SYS_faccessat, AT_FDCWD, path, X_OK);
    else if (!strcmp(mode, "access-rw")) syscall(SYS_faccessat, AT_FDCWD, path, R_OK | W_OK);
#ifdef SYS_faccessat2
    else if (!strcmp(mode, "faccessat2-nofollow")) syscall(SYS_faccessat2, AT_FDCWD, path, F_OK, AT_SYMLINK_NOFOLLOW);
#endif
    else if (!strcmp(mode, "readlinkat")) syscall(SYS_readlinkat, AT_FDCWD, path, buf, sizeof buf);
#ifdef SYS_stat
    else if (!strcmp(mode, "stat-legacy")) syscall(SYS_stat, path, buf);
#endif
#ifdef SYS_lstat
    else if (!strcmp(mode, "lstat-legacy")) syscall(SYS_lstat, path, buf);
#endif
#ifdef SYS_access
    else if (!strcmp(mode, "access-legacy")) syscall(SYS_access, path, F_OK);
#endif
#ifdef SYS_readlink
    else if (!strcmp(mode, "readlink-legacy")) syscall(SYS_readlink, path, buf, sizeof buf);
#endif
    else if (!strcmp(mode, "dirfd")) {
        /* PATH is a directory; ARG names the entry looked up relative to it. */
        long fd = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_DIRECTORY, 0);
        syscall(SYS_newfstatat, fd, argv[3], buf, 0);
    }
    else if (!strcmp(mode, "emptyname")) {
        long fd = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY, 0);
        syscall(SYS_newfstatat, fd, "", buf, AT_EMPTY_PATH);
    }
    else if (!strcmp(mode, "badptr")) syscall(SYS_newfstatat, AT_FDCWD, (void *)1, buf, 0);
    else if (!strcmp(mode, "list")) listdir(path, arg ? arg : sizeof buf, 0, 0);
    else if (!strcmp(mode, "list-legacy")) listdir(path, arg ? arg : sizeof buf, 0, 1);
    else if (!strcmp(mode, "list-partial")) listdir(path, 64, 1, 0);
    else if (!strcmp(mode, "list-then-create")) {
        /* read the directory to its end, then add a file: the digest must be
         * of what was received, not of the directory afterwards. */
        listdir(path, arg ? arg : sizeof buf, 0, 0);
        long fd = syscall(SYS_openat, AT_FDCWD, argv[4], O_WRONLY | O_CREAT, 0600);
        (void)fd;
    }
    else if (!strcmp(mode, "list-dup-split")) {
        /* A reads one call's worth, a dup of A's description reads the rest to
         * the end, then A reads again and gets 0: neither descriptor saw the
         * whole directory. */
        long a = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_DIRECTORY, 0);
        long b = syscall(SYS_dup, a);
        syscall(SYS_getdents64, a, buf, 64);
        while (syscall(SYS_getdents64, b, buf, sizeof buf) > 0) {}
        syscall(SYS_getdents64, a, buf, sizeof buf);
    }
    else if (!strcmp(mode, "list-dup-eof")) {
        /* A lists the directory whole; a dup of it then reads and gets 0: that
         * is the end of A's read, not an empty directory. */
        long a = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_DIRECTORY, 0);
        long b = syscall(SYS_dup, a);
        while (syscall(SYS_getdents64, a, buf, sizeof buf) > 0) {}
        syscall(SYS_getdents64, b, buf, sizeof buf);
    }
    else if (!strcmp(mode, "threaded-stat")) {
        /* A second thread exists for the whole run, so no result buffer of this
         * process is trusted; a failed lookup has no buffer. */
        pthread_t t;
        pthread_create(&t, NULL, idler, NULL);
        syscall(SYS_newfstatat, AT_FDCWD, path, buf, 0);
        syscall(SYS_newfstatat, AT_FDCWD, argv[3], buf, 0);
        listdir(argv[4], 4096, 0, 0);
        stop = 1;
        pthread_join(t, NULL);
    }
    else if (!strcmp(mode, "stat-shared")) {
        /* the result buffer is a MAP_SHARED mapping another process could write */
        void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        syscall(SYS_newfstatat, AT_FDCWD, path, m, 0);
    }
    else if (!strcmp(mode, "threaded-rel")) {
        /* a relative name, with a sibling thread that could chdir under the call */
        pthread_t t;
        pthread_create(&t, NULL, idler, NULL);
        if (chdir(path) == 0) syscall(SYS_newfstatat, AT_FDCWD, argv[3], buf, 0);
        stop = 1;
        pthread_join(t, NULL);
    }
    else if (!strcmp(mode, "readlink-empty")) {
        long fd = syscall(SYS_openat, AT_FDCWD, path, O_PATH | O_NOFOLLOW, 0);
        syscall(SYS_readlinkat, fd, "", buf, sizeof buf);
    }
    else if (!strcmp(mode, "clone-vm")) {
        /* a child that shares this address space and is not a thread nor a vfork:
         * it runs beside the caller and can write its result buffers */
        static char stack[1 << 16];
        int status = 0;
        /* the child stays until the parent's stat has returned: sharing is then a
         * fact of the whole call, not of the scheduler */
        if (pipe(gate) < 0) return 3;
        long pid = clone(child_gated, stack + sizeof stack, CLONE_VM | SIGCHLD, NULL);
        if (pid < 0) return 3;
        syscall(SYS_newfstatat, AT_FDCWD, path, buf, 0);
        if (write(gate[1], "x", 1) != 1) return 4;
        if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) return 4;
    }
    else if (!strcmp(mode, "list-churn-eof")) {
        /* a sibling thread swaps the descriptor for one already at its end */
        long a = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_DIRECTORY, 0);
        long b = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_DIRECTORY, 0);
        while (syscall(SYS_getdents64, b, buf, sizeof buf) > 0) {}
        syscall(SYS_dup3, b, a, 0);
        syscall(SYS_getdents64, a, buf, sizeof buf);
    }
    else if (!strcmp(mode, "stat-empty")) syscall(SYS_newfstatat, AT_FDCWD, argc > 2 ? argv[2] : "", buf, 0);
    else if (!strcmp(mode, "access-cwd")) {
        if (chdir(path) == 0) syscall(SYS_faccessat2, AT_FDCWD, "", W_OK, AT_EMPTY_PATH);
    }
    else if (!strcmp(mode, "getdents-file")) {
        long fd = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY, 0);
        syscall(SYS_getdents64, fd, buf, sizeof buf);
    }
    else if (!strcmp(mode, "list-after-fork")) {
        /* the description is in two processes from the fork on, whoever reads */
        long fd = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_DIRECTORY, 0);
        long pid = fork();
        if (pid == 0) _exit(0);
        if (pid > 0) waitpid(pid, 0, 0);
        while (syscall(SYS_getdents64, fd, buf, sizeof buf) > 0) {}
    }
    else if (!strcmp(mode, "rel-after-clone-fs")) {
        /* a separate process shares this one's cwd, and stays until the stat has
         * returned: a child that exited first shares nothing by the time the
         * tracer asks the kernel (its fs is gone), and the stat was then safe to
         * record, so the race the test is about exists only on one scheduling */
        static char stack[1 << 16];
        int status = 0;
        if (pipe(gate) < 0) return 3;
        long pid = clone(child_gated, stack + sizeof stack, CLONE_FS | SIGCHLD, NULL);
        if (pid < 0) return 3;
        if (chdir(path) == 0) syscall(SYS_newfstatat, AT_FDCWD, argv[3], buf, 0);
        if (write(gate[1], "x", 1) != 1) return 4;
        if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) return 4;
    }
    else if (!strcmp(mode, "stat-after-thread")) {
        /* a thread that existed, could have written the buffer, and is gone before the stop reads Threads: */
        pthread_t t;
        stop = 1;
        pthread_create(&t, NULL, idler, NULL);
        pthread_join(t, NULL);
        syscall(SYS_newfstatat, AT_FDCWD, path, buf, 0);
    }
    else if (!strcmp(mode, "list-dup-after-fork")) {
        /* an alias of an inherited description: a new number, the same position */
        long fd = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_DIRECTORY, 0);
        long pid = fork();
        if (pid == 0) _exit(0);
        if (pid < 0) return 3;
        waitpid(pid, 0, 0);
        long alias = syscall(SYS_dup, fd);
        while (syscall(SYS_getdents64, alias, buf, sizeof buf) > 0) {}
    }
    else if (!strcmp(mode, "list-own-after-fork")) {
        /* a descriptor opened after the fork is this process's alone */
        long pid = fork();
        if (pid == 0) _exit(0);
        if (pid < 0) return 3;
        waitpid(pid, 0, 0);
        listdir(path, sizeof buf, 0, 0);
    }
    else if (!strcmp(mode, "vfork-then-stat")) {
        long pid = vfork();
        if (pid == 0) _exit(0);
        if (pid < 0) return 3;
        waitpid(pid, 0, 0);
        syscall(SYS_newfstatat, AT_FDCWD, path, buf, 0);
    }
    else if (!strcmp(mode, "vfork-threaded")) {
        /* the sibling thread stays alive across the vfork: the child shares its
         * memory, and the child's own stat is what must be lost */
        pthread_t t;
        pthread_create(&t, NULL, idler, NULL);
        long pid = vfork();
        if (pid == 0) {
            syscall(SYS_newfstatat, AT_FDCWD, path, buf, 0);
            _exit(0);
        }
        if (pid < 0) return 3;
        waitpid(pid, 0, 0);
        stop = 1;
        pthread_join(t, NULL);
    }
    else if (!strcmp(mode, "access-badmode")) syscall(SYS_faccessat, AT_FDCWD, path, 8);
    else if (!strcmp(mode, "open-absent")) syscall(SYS_openat, AT_FDCWD, path, O_RDONLY, 0);
    else if (!strcmp(mode, "open-denied-mode")) syscall(SYS_openat, AT_FDCWD, path, O_RDWR, 0);
    else if (!strcmp(mode, "exec-absent")) {
        char *av[] = {(char *)path, NULL};
        execve(path, av, environ);
    }
    else if (!strcmp(mode, "list-inherited")) {
        /* ARG is a directory descriptor the launcher passed down: a positive read,
         * then the end, or the scenario did not run */
        if (syscall(SYS_getdents64, arg, buf, sizeof buf) <= 0) return 5;
        while (syscall(SYS_getdents64, arg, buf, sizeof buf) > 0) {}
    }
    else if (!strcmp(mode, "execveat-flag")) {
        char *av[] = {(char *)path, NULL};
        syscall(SYS_execveat, AT_FDCWD, path, av, environ, AT_EMPTY_PATH);
    }
    else if (!strcmp(mode, "open-nofollow")) syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_NOFOLLOW, 0);
    else if (!strcmp(mode, "open-creat")) syscall(SYS_openat, AT_FDCWD, path, O_WRONLY | O_CREAT, 0600);
    else if (!strcmp(mode, "open-dir-flag")) syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_DIRECTORY, 0);
    else if (!strcmp(mode, "dirfd-open")) {
        long fd = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_DIRECTORY, 0);
        syscall(SYS_openat, fd, argv[3], O_RDONLY, 0);
    }
    else if (!strcmp(mode, "list-sent-fd")) {
        /* the descriptor goes to another process over a socket, then is read here */
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) return 3;
        long fd = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_DIRECTORY, 0);
        char cbuf[CMSG_SPACE(sizeof(int))];
        memset(cbuf, 0, sizeof cbuf);
        char x = 'x';
        struct iovec iov = {&x, 1};
        struct msghdr m = {0};
        m.msg_iov = &iov; m.msg_iovlen = 1; m.msg_control = cbuf; m.msg_controllen = sizeof cbuf;
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(sizeof(int));
        int ifd = (int)fd;
        memcpy(CMSG_DATA(c), &ifd, sizeof ifd);
        if (sendmsg(sv[0], &m, 0) < 0) return 4;
        while (syscall(SYS_getdents64, fd, buf, sizeof buf) > 0) {}
    }
    else if (!strcmp(mode, "readlink-zero")) syscall(SYS_readlinkat, AT_FDCWD, path, buf, 0);
    else if (!strcmp(mode, "stat-badflags")) syscall(SYS_newfstatat, AT_FDCWD, path, buf, 0x4000000);
    else if (!strcmp(mode, "open-empty")) syscall(SYS_openat, AT_FDCWD, path, O_RDONLY, 0);
    else if (!strcmp(mode, "exec-script-nointerp")) {
        char *av[] = {(char *)path, NULL};
        execve(path, av, environ);
    }
    else if (!strcmp(mode, "fexecve-script-nointerp")) {
        long fd = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY, 0);
        char *av[] = {(char *)path, NULL};
        syscall(SYS_execveat, fd, "", av, environ, AT_EMPTY_PATH);
    }
    else if (!strcmp(mode, "list-rename-then-eof")) {
        /* read one batch, rename the directory, then read to its end: the position
         * survives the rename, the name does not */
        long fd = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_DIRECTORY, 0);
        if (syscall(SYS_getdents64, fd, buf, 64) <= 0) return 5;
        char moved[4096];
        snprintf(moved, sizeof moved, "%s.moved", path);
        if (rename(path, moved) < 0) return 6;
        while (syscall(SYS_getdents64, fd, buf, sizeof buf) > 0) {}
    }
    else if (!strcmp(mode, "chroot-list")) {
        /* ARG is a directory to list after chrooting into PATH */
        if (chdir(path) < 0 || chroot(path) < 0) return 5;
        syscall(SYS_newfstatat, AT_FDCWD, "/gen.h", buf, 0);
        listdir(argv[3], sizeof buf, 0, 0);
    }
    else if (!strcmp(mode, "seccomp-fake-stat")) {
        /* a filter that answers newfstatat with success without running it */
        struct sock_filter f[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_newfstatat, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 0),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog prog = {.len = 4, .filter = f};
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) return 5;
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) < 0) return 6;
        syscall(SYS_newfstatat, AT_FDCWD, path, buf, 0);
    }
    else if (!strcmp(mode, "seccomp-fake-getdents")) {
        long fd = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_DIRECTORY, 0);
        struct sock_filter f[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getdents64, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 0),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog prog = {.len = 4, .filter = f};
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) return 5;
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) < 0) return 6;
        while (syscall(SYS_getdents64, fd, buf, sizeof buf) > 0) {}
    }
    else if (!strcmp(mode, "list-own-dup")) {
        /* fdopendir(dup(fd)): opened here, duplicated here, read only through the copy */
        long fd = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_DIRECTORY, 0);
        long copy = arg == 1 ? fcntl((int)fd, F_DUPFD, 20) : arg == 2 ? dup3((int)fd, 21, 0) : syscall(SYS_dup, fd);
        if (copy < 0) return 3;
        close((int)fd);
        while (syscall(SYS_getdents64, copy, buf, sizeof buf) > 0) {}
    }
    else if (!strcmp(mode, "list-dup2-self")) {
        /* dup2(fd, fd) is a successful no-op and must not cost the read its standing */
        long fd = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_DIRECTORY, 0);
#ifdef SYS_dup2
        syscall(SYS_dup2, fd, fd);
#else
        dup2((int)fd, (int)fd);
#endif
        while (syscall(SYS_getdents64, fd, buf, sizeof buf) > 0) {}
    }
    else if (!strcmp(mode, "list-dup2-fails")) {
        /* a dup2 that fails leaves the descriptor and its scan as they were */
        long fd = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_DIRECTORY, 0);
        if (syscall(SYS_getdents64, fd, buf, 128) <= 0) return 5;
        if (dup3(-1, (int)fd, 0) >= 0) return 6;
        while (syscall(SYS_getdents64, fd, buf, sizeof buf) > 0) {}
    }
    else if (!strcmp(mode, "list-eof-twice")) {
        long fd = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_DIRECTORY, 0);
        while (syscall(SYS_getdents64, fd, buf, sizeof buf) > 0) {}
        syscall(SYS_getdents64, fd, buf, sizeof buf);
    }
    else if (!strcmp(mode, "list-rewind")) {
        long fd = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_DIRECTORY, 0);
        while (syscall(SYS_getdents64, fd, buf, sizeof buf) > 0) {}
        lseek(fd, 0, SEEK_SET);
        while (syscall(SYS_getdents64, fd, buf, sizeof buf) > 0) {}
    }
    else if (!strcmp(mode, "race")) {
        pthread_t t;
        pthread_create(&t, NULL, flipper, NULL);
        for (long i = 0; i < arg; i++) syscall(SYS_newfstatat, AT_FDCWD, flip, buf, 0);
        stop = 1;
        pthread_join(t, NULL);
    }
    return 0;
}
