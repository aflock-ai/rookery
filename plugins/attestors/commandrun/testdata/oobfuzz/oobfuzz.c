// oobfuzz: read the bytes of a file held by a process outside the trace,
// through one out-of-band technique, and print them on stdout
// (oob_input_fuzz_linux_test.go). The build never opens the file by a path
// the outside process chose, so only the technique itself can tell the
// trace the read happened.
//
//   oobfuzz <technique> <seed> <args...>
//
//   none                          read nothing
//   open <path>                   open the file by its path (the control:
//                                 a traced open)
//   recv <sock>                   take a descriptor over SCM_RIGHTS
//   getfd <pid> <fd>              take a descriptor with pidfd_getfd
//   inherit <fd>                  read a descriptor inherited from outside
//   procfd <pid> <fd>             open /proc/<pid>/fd/<fd>
//   pipe <fd> read|splice|vmsplice  drain a pipe an outside process fills
//   procmem <pid> <addr> <len> vmreadv|memfile  read a shared mapping of the
//                                 outside process (process_vm_readv, or
//                                 /proc/<pid>/mem)
//   mapfiles <pid> <start> <end>  open /proc/<pid>/map_files/<start>-<end>
//
// The seed picks the timing for the descriptor techniques: which thread
// reads (the one that took the descriptor, or a sibling sharing its table
// that spins until the descriptor lands), whether it reads through pread or a
// shared mapping, and what follows the read (keep it, close it, dup it away
// and close the original, or exit_group at once, with the taking thread
// perhaps still inside its syscall). Exit 77: the kernel or this process's
// privileges refuse the technique (the reason is on stderr).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#define BUFSZ 65536

static void die(const char *what) {
    fprintf(stderr, "oobfuzz: %s: %s\n", what, strerror(errno));
    exit(1);
}

static void refused(const char *what, int err) {
    fprintf(stderr, "UNSUPPORTED: %s: %s\n", what, strerror(err));
    exit(77);
}

static int refusal(int err) { return err == EPERM || err == EACCES || err == ENOSYS || err == EINVAL; }

static uint64_t rng;
static uint64_t next(void) {
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    return rng;
}

static void spin(void) {
    struct timespec ts = {0, (long)(next() % 2000000)};
    nanosleep(&ts, NULL);
}

static void emit(const char *b, size_t n) {
    while (n > 0) {
        ssize_t w = write(1, b, n);
        if (w <= 0) die("write stdout");
        b += w;
        n -= (size_t)w;
    }
}

// The timing the seed picked.
static int sibling_reads, use_mmap, after;
enum { KEEP, CLOSE, DUP_AWAY, EXIT_NOW };

// read_fd prints what fd holds from offset 0, then does what `after` says.
static void read_fd(int fd) {
    static char buf[BUFSZ];
    size_t n = 0;
    if (use_mmap) {
        struct stat st;
        if (fstat(fd, &st) != 0) die("fstat");
        if (st.st_size > 0) {
            void *m = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_SHARED, fd, 0);
            if (m == MAP_FAILED) die("mmap");
            n = (size_t)st.st_size < sizeof buf ? (size_t)st.st_size : sizeof buf;
            memcpy(buf, m, n);
            munmap(m, (size_t)st.st_size);
        }
    } else {
        ssize_t r = pread(fd, buf, sizeof buf, 0);
        if (r < 0) die("pread");
        n = (size_t)r;
    }
    emit(buf, n);
    switch (after) {
    case CLOSE:
        close(fd);
        break;
    case DUP_AWAY:
        if (dup2(fd, 200) < 0) die("dup2");
        close(fd);
        break;
    case EXIT_NOW:
        syscall(SYS_exit_group, 0);
        break;
    }
}

static int predicted;

// sibling spins until the descriptor the other thread is taking lands on the
// number the kernel will give it (the lowest free one), then reads it.
static void *sibling(void *arg) {
    (void)arg;
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        if (fcntl(predicted, F_GETFD) >= 0) break;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec - start.tv_sec > 20) {
            fprintf(stderr, "oobfuzz: descriptor %d never landed\n", predicted);
            exit(1);
        }
    }
    read_fd(predicted);
    return NULL;
}

static int lowest_free(void) {
    int fd = dup(0);
    if (fd < 0) die("dup");
    close(fd);
    return fd;
}

// recv_mmsg: take the descriptor with a recvmmsg for two messages. Only one
// comes, so the call installs the first message's descriptor and blocks for
// the second; the sibling reads the descriptor and calls exit_group, and the
// receiving thread never leaves the call.
static int recv_mmsg;

static int take_recv(int sock) {
    if (recv_mmsg) {
        char data[2][1];
        char ctl[2][CMSG_SPACE(sizeof(int))];
        struct iovec iov[2] = {{data[0], 1}, {data[1], 1}};
        struct mmsghdr mm[2];
        memset(mm, 0, sizeof mm);
        for (int i = 0; i < 2; i++) {
            mm[i].msg_hdr.msg_iov = &iov[i];
            mm[i].msg_hdr.msg_iovlen = 1;
            mm[i].msg_hdr.msg_control = ctl[i];
            mm[i].msg_hdr.msg_controllen = sizeof ctl[i];
        }
        recvmmsg(sock, mm, 2, 0, NULL);
        fprintf(stderr, "oobfuzz: recvmmsg returned; the sibling should have exited\n");
        exit(1);
    }
    char data[1];
    char ctl[CMSG_SPACE(sizeof(int))];
    struct iovec iov = {data, sizeof data};
    struct msghdr m = {0};
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = ctl;
    m.msg_controllen = sizeof ctl;
    if (recvmsg(sock, &m, 0) < 0) die("recvmsg");
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    if (!c || c->cmsg_type != SCM_RIGHTS) {
        fprintf(stderr, "oobfuzz: no descriptor received\n");
        exit(1);
    }
    int fd;
    memcpy(&fd, CMSG_DATA(c), sizeof fd);
    return fd;
}

// descriptor runs one descriptor technique under the seed's timing.
static int descriptor(char **argv, int argc) {
    const char *t = argv[1];
    int pfd = -1;
    if (strcmp(t, "getfd") == 0) {
        if (argc < 5) return 2;
        pfd = (int)syscall(434 /* pidfd_open */, atoi(argv[3]), 0);
        if (pfd < 0) {
            int e = errno;
            if (refusal(e)) refused("pidfd_open", e);
            die("pidfd_open");
        }
    }
    // An inherited descriptor is already open: the sibling reads that one.
    predicted = strcmp(t, "inherit") == 0 ? atoi(argv[3]) : lowest_free();
    pthread_t th;
    if (sibling_reads && pthread_create(&th, NULL, sibling, NULL) != 0) die("pthread_create");
    spin();
    int fd = -1;
    if (strcmp(t, "recv") == 0) {
        fd = take_recv(atoi(argv[3]));
    } else if (strcmp(t, "getfd") == 0) {
        fd = (int)syscall(438 /* pidfd_getfd */, pfd, atoi(argv[4]), 0);
        if (fd < 0) {
            int e = errno;
            if (refusal(e)) refused("pidfd_getfd", e);
            die("pidfd_getfd");
        }
    } else if (strcmp(t, "inherit") == 0) {
        fd = atoi(argv[3]);
    } else if (strcmp(t, "open") == 0) {
        fd = open(argv[3], O_RDONLY);
        if (fd < 0) die(argv[3]);
    } else if (strcmp(t, "procfd") == 0) {
        char p[64];
        snprintf(p, sizeof p, "/proc/%s/fd/%s", argv[3], argv[4]);
        fd = open(p, O_RDONLY);
        if (fd < 0) {
            int e = errno;
            if (refusal(e)) refused(p, e);
            die(p);
        }
    } else {
        return 2;
    }
    if (sibling_reads) {
        pthread_join(th, NULL);
    } else {
        read_fd(fd);
    }
    return 0;
}

static int pipe_drain(int fd, const char *how) {
    static char buf[BUFSZ];
    if (strcmp(how, "read") == 0) {
        ssize_t r;
        while ((r = read(fd, buf, sizeof buf)) > 0) emit(buf, (size_t)r);
        if (r < 0) die("read pipe");
        return 0;
    }
    if (strcmp(how, "splice") == 0) {
        int p[2];
        if (pipe(p) != 0) die("pipe");
        for (;;) {
            ssize_t s = splice(fd, NULL, p[1], NULL, sizeof buf, 0);
            if (s < 0) die("splice");
            if (s == 0) break;
            ssize_t r = read(p[0], buf, (size_t)s);
            if (r < 0) die("read spliced");
            emit(buf, (size_t)r);
        }
        return 0;
    }
    if (strcmp(how, "vmsplice") == 0) {
        // vmsplice on a pipe's read end copies the pipe into memory.
        for (;;) {
            struct iovec iov = {buf, sizeof buf};
            ssize_t r = vmsplice(fd, &iov, 1, 0);
            if (r < 0) {
                if (errno == EBADF || errno == EINVAL) refused("vmsplice from a pipe's read end", errno);
                die("vmsplice");
            }
            if (r == 0) break;
            emit(buf, (size_t)r);
        }
        return 0;
    }
    return 2;
}

static int procmem(char **argv) {
    pid_t pid = atoi(argv[3]);
    unsigned long addr = strtoul(argv[4], NULL, 0);
    size_t len = strtoul(argv[5], NULL, 0);
    static char buf[BUFSZ];
    if (len > sizeof buf) len = sizeof buf;
    if (strcmp(argv[6], "vmreadv") == 0) {
        struct iovec l = {buf, len}, r = {(void *)addr, len};
        ssize_t n = process_vm_readv(pid, &l, 1, &r, 1, 0);
        if (n < 0) {
            int e = errno;
            if (refusal(e)) refused("process_vm_readv", e);
            die("process_vm_readv");
        }
        emit(buf, (size_t)n);
        return 0;
    }
    if (strcmp(argv[6], "memfile") == 0) {
        char p[64];
        snprintf(p, sizeof p, "/proc/%d/mem", pid);
        int fd = open(p, O_RDONLY);
        if (fd < 0) {
            int e = errno;
            if (refusal(e)) refused(p, e);
            die(p);
        }
        ssize_t n = pread(fd, buf, len, (off_t)addr);
        if (n < 0) {
            int e = errno;
            if (refusal(e) || e == EIO) refused("pread /proc/<pid>/mem", e);
            die("pread mem");
        }
        emit(buf, (size_t)n);
        return 0;
    }
    return 2;
}

static int mapfiles(char **argv) {
    char p[128];
    snprintf(p, sizeof p, "/proc/%s/map_files/%s-%s", argv[3], argv[4], argv[5]);
    int fd = open(p, O_RDONLY);
    if (fd < 0) {
        int e = errno;
        if (refusal(e)) refused(p, e);
        die(p);
    }
    static char buf[BUFSZ];
    ssize_t n = pread(fd, buf, sizeof buf, 0);
    if (n < 0) die("pread map_files");
    emit(buf, (size_t)n);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    rng = strtoull(argv[2], NULL, 0) * 2654435761u + 1;
    sibling_reads = (int)(next() % 2);
    use_mmap = (int)(next() % 2);
    after = (int)(next() % 4);
    if (strcmp(argv[1], "recv") == 0 && next() % 3 == 0) {
        recv_mmsg = 1;
        sibling_reads = 1;
        after = EXIT_NOW;
    }
    const char *t = argv[1];
    if (strcmp(t, "none") == 0) return 0;
    if (strcmp(t, "recv") == 0 || strcmp(t, "getfd") == 0 || strcmp(t, "inherit") == 0 || strcmp(t, "procfd") == 0 ||
        strcmp(t, "open") == 0) {
        fprintf(stderr, "oobfuzz: timing sibling=%d mmap=%d after=%d mmsg=%d\n", sibling_reads, use_mmap, after, recv_mmsg);
        return descriptor(argv, argc);
    }
    if (strcmp(t, "pipe") == 0 && argc >= 5) return pipe_drain(atoi(argv[3]), argv[4]);
    if (strcmp(t, "procmem") == 0 && argc >= 7) return procmem(argv);
    if (strcmp(t, "mapfiles") == 0 && argc >= 6) return mapfiles(argv);
    return 2;
}
