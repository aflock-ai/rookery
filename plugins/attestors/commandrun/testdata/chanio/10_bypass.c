// Opens other than openat(2), vectored I/O, io_uring, the in-kernel copies
// and mmap: channels that move bytes without the openat, read(2) or write(2)
// a tracer hooks first. Part of chanio (00_core.c).

// ---- legacy open(2)/creat(2), not openat ----------------------------------
static void legacy_open(const char *in, const char *out) {
#ifdef SYS_open
    int fd = (int)syscall(SYS_open, in, O_RDONLY);
    if (fd < 0) die(in);
    size_t n = read_all(fd, buf);
    close(fd);
    int o = (int)syscall(SYS_creat, out, 0644);
    if (o < 0) die(out);
    write_all(o, buf, n);
    close(o);
#else
    (void)in; (void)out;
    unsupported("open(2) and creat(2) do not exist on this architecture", ENOSYS);
#endif
}
CHANNEL("legacy-open", legacy_open)

// ---- readv/writev ---------------------------------------------------------
static void vectored(const char *in, const char *out) {
    int fd = open(in, O_RDONLY);
    if (fd < 0) die(in);
    size_t n = 0;
    for (;;) {
        struct iovec iov[2] = {{buf + n, 4096}, {buf + n + 4096, 4096}};
        ssize_t r = readv(fd, iov, 2);
        if (r < 0) die("readv");
        if (r == 0) break;
        n += (size_t)r;
    }
    close(fd);
    int o = open_out(out);
    size_t half = n / 2;
    struct iovec wv[2] = {{buf, half}, {buf + half, n - half}};
    if (writev(o, wv, 2) != (ssize_t)n) die("writev");
    close(o);
}
CHANNEL("readv-writev", vectored)

// pwritev and pwritev2 at explicit offsets, three iovecs per call, the file
// offset never moved (#15832).
static size_t read_whole(const char *in) {
    int fd = open(in, O_RDONLY);
    if (fd < 0) die(in);
    size_t n = read_all(fd, buf);
    close(fd);
    return n;
}

static void positioned(const char *in, const char *out, int v2) {
    size_t n = read_whole(in);
    int o = open_out(out);
    size_t third = n / 3;
    struct iovec wv[3] = {{buf, third}, {buf + third, third}, {buf + 2 * third, n - 2 * third}};
    ssize_t w = v2 ? pwritev2(o, wv, 3, 0, 0) : pwritev(o, wv, 3, 0);
    if (w < 0 && v2 && errno == ENOSYS) unsupported("pwritev2", errno);
    if (w != (ssize_t)n) die(v2 ? "pwritev2" : "pwritev");
    close(o);
}
static void do_pwritev(const char *in, const char *out) { positioned(in, out, 0); }
static void do_pwritev2(const char *in, const char *out) { positioned(in, out, 1); }
CHANNEL("pwritev", do_pwritev)
CHANNEL("pwritev2", do_pwritev2)

// ---- io_uring (raw syscalls, no liburing) ---------------------------------
struct ring {
    int fd;
    unsigned *sq_tail, *sq_mask, *sq_array, *cq_head, *cq_tail, *cq_mask;
    struct io_uring_sqe *sqes;
    struct io_uring_cqe *cqes;
};

static void ring_init(struct ring *r) {
    struct io_uring_params p;
    memset(&p, 0, sizeof(p));
    r->fd = (int)syscall(SYS_io_uring_setup, 8, &p);
    if (r->fd < 0) unsupported("io_uring_setup", errno);
    size_t sqsz = p.sq_off.array + p.sq_entries * sizeof(unsigned);
    size_t cqsz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    unsigned char *sq = mmap(0, sqsz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, r->fd, IORING_OFF_SQ_RING);
    unsigned char *cq = mmap(0, cqsz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, r->fd, IORING_OFF_CQ_RING);
    r->sqes = mmap(0, p.sq_entries * sizeof(struct io_uring_sqe), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, r->fd, IORING_OFF_SQES);
    if (sq == MAP_FAILED || cq == MAP_FAILED || r->sqes == MAP_FAILED) die("mmap io_uring rings");
    r->sq_tail = (unsigned *)(sq + p.sq_off.tail);
    r->sq_mask = (unsigned *)(sq + p.sq_off.ring_mask);
    r->sq_array = (unsigned *)(sq + p.sq_off.array);
    r->cq_head = (unsigned *)(cq + p.cq_off.head);
    r->cq_tail = (unsigned *)(cq + p.cq_off.tail);
    r->cq_mask = (unsigned *)(cq + p.cq_off.ring_mask);
    r->cqes = (struct io_uring_cqe *)(cq + p.cq_off.cqes);
}

// submit1 runs one sqe to completion and returns its cqe result.
static int submit1(struct ring *r, const struct io_uring_sqe *in) {
    unsigned tail = *r->sq_tail;
    unsigned idx = tail & *r->sq_mask;
    r->sqes[idx] = *in;
    r->sq_array[idx] = idx;
    __atomic_store_n(r->sq_tail, tail + 1, __ATOMIC_RELEASE);
    if (syscall(SYS_io_uring_enter, r->fd, 1, 1, IORING_ENTER_GETEVENTS, NULL, 0) < 0) die("io_uring_enter");
    unsigned head = __atomic_load_n(r->cq_head, __ATOMIC_ACQUIRE);
    if (head == __atomic_load_n(r->cq_tail, __ATOMIC_ACQUIRE)) {
        errno = EAGAIN;
        die("io_uring: no completion");
    }
    int res = r->cqes[head & *r->cq_mask].res;
    __atomic_store_n(r->cq_head, head + 1, __ATOMIC_RELEASE);
    return res;
}

static int uring_openat(struct ring *r, const char *path, int flags) {
    struct io_uring_sqe s;
    memset(&s, 0, sizeof(s));
    s.opcode = IORING_OP_OPENAT;
    s.fd = AT_FDCWD;
    s.addr = (uint64_t)(uintptr_t)path;
    s.open_flags = (uint32_t)flags;
    s.len = 0644;
    int fd = submit1(r, &s);
    if (fd == -EINVAL || fd == -EOPNOTSUPP) unsupported("IORING_OP_OPENAT (Linux 5.6)", -fd);
    if (fd < 0) { errno = -fd; die(path); }
    return fd;
}

static int uring_rw(struct ring *r, int op, int fd, unsigned flags, void *p, unsigned len, uint64_t off, int bufidx) {
    struct io_uring_sqe s;
    memset(&s, 0, sizeof(s));
    s.opcode = (uint8_t)op;
    s.flags = (uint8_t)flags;
    s.fd = fd;
    s.addr = (uint64_t)(uintptr_t)p;
    s.len = len;
    s.off = off;
    s.buf_index = (uint16_t)bufidx;
    int res = submit1(r, &s);
    if (res == -EINVAL || res == -EOPNOTSUPP) unsupported("io_uring read/write opcode", -res);
    if (res < 0) { errno = -res; die("io_uring rw"); }
    return res;
}

static void uring_close(struct ring *r, int fd) {
    struct io_uring_sqe s;
    memset(&s, 0, sizeof(s));
    s.opcode = IORING_OP_CLOSE;
    s.fd = fd;
    if (submit1(r, &s) < 0) close(fd);
}

static void iouring(const char *in, const char *out) {
    struct ring r;
    ring_init(&r);
    int fd = uring_openat(&r, in, O_RDONLY);
    size_t n = 0;
    for (;;) {
        int got = uring_rw(&r, IORING_OP_READ, fd, 0, buf + n, 16384, n, 0);
        if (got == 0) break;
        n += (size_t)got;
    }
    uring_close(&r, fd);
    int o = uring_openat(&r, out, O_WRONLY | O_CREAT | O_TRUNC);
    size_t done = 0;
    while (done < n) {
        unsigned chunk = (unsigned)(n - done > 16384 ? 16384 : n - done);
        done += (size_t)uring_rw(&r, IORING_OP_WRITE, o, 0, buf + done, chunk, done, 0);
    }
    uring_close(&r, o);
    close(r.fd);
}

// Registered files and fixed buffers: the opens are plain openat, every
// byte moves through READ_FIXED / WRITE_FIXED on a registered file index.
static void iouring_fixed(const char *in, const char *out) {
    struct ring r;
    ring_init(&r);
    int fds[2];
    fds[0] = open(in, O_RDONLY);
    if (fds[0] < 0) die(in);
    fds[1] = open_out(out);
    if (syscall(SYS_io_uring_register, r.fd, IORING_REGISTER_FILES, fds, 2) < 0) unsupported("IORING_REGISTER_FILES", errno);
    // Anonymous memory: 5.15 and 6.1 refused the static buffer with
    // EOPNOTSUPP (kernel matrix 40241119218), as a file-backed mapping.
    unsigned char *fb = mmap(0, MAXSZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (fb == MAP_FAILED) die("mmap fixed buffer");
    struct iovec iov = {fb, MAXSZ};
    if (syscall(SYS_io_uring_register, r.fd, IORING_REGISTER_BUFFERS, &iov, 1) < 0) unsupported("IORING_REGISTER_BUFFERS", errno);
    close(fds[0]);
    close(fds[1]);
    size_t n = 0;
    for (;;) {
        int got = uring_rw(&r, IORING_OP_READ_FIXED, 0, IOSQE_FIXED_FILE, fb + n, 16384, n, 0);
        if (got == 0) break;
        n += (size_t)got;
    }
    size_t done = 0;
    while (done < n) {
        unsigned chunk = (unsigned)(n - done > 16384 ? 16384 : n - done);
        done += (size_t)uring_rw(&r, IORING_OP_WRITE_FIXED, 1, IOSQE_FIXED_FILE, fb + done, chunk, done, 0);
    }
    close(r.fd);
}

// ---- in-kernel copies -----------------------------------------------------
static void do_sendfile(const char *in, const char *out) {
    int fd = open(in, O_RDONLY);
    if (fd < 0) die(in);
    int o = open_out(out);
    size_t left = file_size(fd);
    while (left > 0) {
        ssize_t s = sendfile(o, fd, NULL, left);
        if (s <= 0) die("sendfile");
        left -= (size_t)s;
    }
    close(fd);
    close(o);
}

static void do_splice(const char *in, const char *out) {
    int fd = open(in, O_RDONLY);
    if (fd < 0) die(in);
    int o = open_out(out);
    int p[2];
    if (pipe(p) < 0) die("pipe");
    for (;;) {
        ssize_t s = splice(fd, NULL, p[1], NULL, 65536, 0);
        if (s < 0) die("splice in");
        if (s == 0) break;
        while (s > 0) {
            ssize_t w = splice(p[0], NULL, o, NULL, (size_t)s, 0);
            if (w <= 0) die("splice out");
            s -= w;
        }
    }
    close(fd);
    close(o);
}

// tee duplicates the pipe's contents into a second pipe; the copy is what
// reaches the output, the original is drained and dropped. tee may duplicate
// fewer bytes than the pipe holds, so each pass drains exactly what it copied.
static void do_tee(const char *in, const char *out) {
    int fd = open(in, O_RDONLY);
    if (fd < 0) die(in);
    int o = open_out(out);
    int a[2], b[2];
    if (pipe(a) < 0 || pipe(b) < 0) die("pipe");
    static unsigned char sink[65536];
    for (;;) {
        ssize_t s = splice(fd, NULL, a[1], NULL, 65536, 0);
        if (s < 0) die("splice in");
        if (s == 0) break;
        while (s > 0) {
            ssize_t t = tee(a[0], b[1], (size_t)s, 0);
            if (t <= 0) die("tee");
            for (ssize_t left = t; left > 0;) {
                ssize_t w = splice(b[0], NULL, o, NULL, (size_t)left, 0);
                if (w <= 0) die("splice out");
                left -= w;
            }
            for (ssize_t left = t; left > 0;) {
                ssize_t r = read(a[0], sink, (size_t)left);
                if (r <= 0) die("drain");
                left -= r;
            }
            s -= t;
        }
    }
    close(fd);
    close(o);
}

static void do_copy_file_range(const char *in, const char *out) {
    int fd = open(in, O_RDONLY);
    if (fd < 0) die(in);
    int o = open_out(out);
    size_t left = file_size(fd);
    while (left > 0) {
        ssize_t c = copy_file_range(fd, NULL, o, NULL, left, 0);
        if (c < 0 && (errno == ENOSYS || errno == EXDEV)) unsupported("copy_file_range", errno);
        if (c <= 0) die("copy_file_range");
        left -= (size_t)c;
    }
    close(fd);
    close(o);
}

// ---- mmap -----------------------------------------------------------------
static void mmap_read(const char *in, const char *out) {
    int fd = open(in, O_RDONLY);
    if (fd < 0) die(in);
    size_t n = file_size(fd);
    unsigned char *m = mmap(0, n, PROT_READ, MAP_PRIVATE, fd, 0);
    if (m == MAP_FAILED) die("mmap");
    close(fd);
    int o = open_out(out);
    write_all(o, m, n);
    close(o);
    munmap(m, n);
}

static void mmap_write(const char *in, const char *out) {
    int fd = open(in, O_RDONLY);
    if (fd < 0) die(in);
    size_t n = read_all(fd, buf);
    close(fd);
    int o = open(out, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (o < 0) die(out);
    if (ftruncate(o, (off_t)n) < 0) die("ftruncate");
    unsigned char *m = mmap(0, n, PROT_READ | PROT_WRITE, MAP_SHARED, o, 0);
    if (m == MAP_FAILED) die("mmap shared");
    close(o);
    memcpy(m, buf, n);
    if (msync(m, n, MS_SYNC) < 0) die("msync");
    munmap(m, n);
}
CHANNEL("iouring", iouring)
CHANNEL("iouring-fixed", iouring_fixed)
CHANNEL("sendfile", do_sendfile)
CHANNEL("splice", do_splice)
CHANNEL("tee", do_tee)
CHANNEL("copy-file-range", do_copy_file_range)
CHANNEL("mmap-read", mmap_read)
CHANNEL("mmap-shared-write", mmap_write)

// The other ends of a store through a shared mapping: unmapped with no msync,
// and left mapped with its descriptor closed after the stores, for exit to
// unmap (#15832). Neither makes a write(2).
static unsigned char *map_out(const char *out, size_t n, int *fd) {
    int o = open(out, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (o < 0) die(out);
    if (ftruncate(o, (off_t)n) < 0) die("ftruncate");
    unsigned char *m = mmap(0, n, PROT_READ | PROT_WRITE, MAP_SHARED, o, 0);
    if (m == MAP_FAILED) die("mmap shared");
    *fd = o;
    return m;
}

static void mmap_munmap(const char *in, const char *out) {
    size_t n = read_whole(in);
    int o;
    unsigned char *m = map_out(out, n, &o);
    close(o);
    memcpy(m, buf, n);
    munmap(m, n);
}

static void mmap_close(const char *in, const char *out) {
    size_t n = read_whole(in);
    int o;
    unsigned char *m = map_out(out, n, &o);
    memcpy(m, buf, n);
    close(o);
}
CHANNEL("mmap-shared-munmap", mmap_munmap)
CHANNEL("mmap-shared-close", mmap_close)
