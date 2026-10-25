// chanio: read an input file and write two output files through exactly one
// I/O channel, so a test can ask each tracer whether the input became a
// material and the outputs became products (io_channel_matrix_linux_test.go).
// The test compiles this directory's .c files concatenated in name order;
// each channel file registers its channels with CHANNEL or RAW_CHANNEL.
//
//   chanio <channel> <in> <out> <outx>
//
// Every output receives the input's bytes. Exit 77 means the kernel or the
// process lacks the channel (the reason is on stderr); any other non-zero exit
// is a helper failure.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <linux/io_uring.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_io_uring_setup
#define SYS_io_uring_setup 425
#define SYS_io_uring_enter 426
#define SYS_io_uring_register 427
#endif
#ifndef SYS_openat2
#define SYS_openat2 437
#endif
#ifndef SYS_execveat
#define SYS_execveat 322
#endif

extern char **environ;

#define MAXSZ (1 << 20)
static unsigned char buf[MAXSZ];

static void die(const char *what) {
    fprintf(stderr, "chanio: %s: %s\n", what, strerror(errno));
    exit(1);
}

__attribute__((unused)) static void unsupported(const char *what, int err) {
    fprintf(stderr, "UNSUPPORTED: %s: %s\n", what, strerror(err));
    exit(77);
}

static size_t read_all(int fd, unsigned char *dst) {
    size_t n = 0;
    for (;;) {
        ssize_t r = read(fd, dst + n, MAXSZ - n);
        if (r < 0) die("read");
        if (r == 0) return n;
        n += (size_t)r;
    }
}

static void write_all(int fd, const unsigned char *src, size_t n) {
    while (n > 0) {
        ssize_t w = write(fd, src, n);
        if (w < 0) die("write");
        src += w;
        n -= (size_t)w;
    }
}

static int open_out(const char *p) {
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) die(p);
    return fd;
}

__attribute__((unused)) static size_t file_size(int fd) {
    struct stat st;
    if (fstat(fd, &st) < 0) die("fstat");
    return (size_t)st.st_size;
}

// ---- channel registry -------------------------------------------------------
// A copy channel copies <in> to <out> and to <outx>; a raw channel gets argv.
typedef void (*copyfn)(const char *, const char *);
typedef int (*rawfn)(char **);
static struct chan { const char *name; copyfn copy; rawfn raw; } chans[32];
static int nchans;

static void reg(const char *name, copyfn c, rawfn r) {
    if (nchans == (int)(sizeof(chans) / sizeof(chans[0]))) abort();
    chans[nchans].name = name;
    chans[nchans].copy = c;
    chans[nchans].raw = r;
    nchans++;
}

#define CHANNEL(name, fn) \
    __attribute__((constructor)) static void reg_##fn(void) { reg(name, fn, NULL); }
#define RAW_CHANNEL(name, fn) \
    __attribute__((constructor)) static void reg_##fn(void) { reg(name, NULL, fn); }

int main(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr, "usage: %s <channel> <in> <out> <outx>\n", argv[0]);
        return 2;
    }
    for (int i = 0; i < nchans; i++) {
        if (strcmp(chans[i].name, argv[1]) != 0) continue;
        if (chans[i].raw) return chans[i].raw(argv);
        chans[i].copy(argv[2], argv[3]);
        chans[i].copy(argv[2], argv[4]);
        return 0;
    }
    fprintf(stderr, "chanio: unknown channel %s\n", argv[1]);
    return 2;
}

// ---- plain open/read/write ------------------------------------------------
static void plain(const char *in, const char *out) {
    int fd = open(in, O_RDONLY);
    if (fd < 0) die(in);
    size_t n = read_all(fd, buf);
    close(fd);
    int o = open_out(out);
    write_all(o, buf, n);
    close(o);
}
CHANNEL("plain", plain)
