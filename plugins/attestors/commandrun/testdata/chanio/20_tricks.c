// Path, descriptor and process tricks: the bytes move through plain read(2)
// and write(2), but under a name, a descriptor or an image the tracer did not
// see open. Part of chanio (00_core.c).

// ---- O_PATH and /proc/self/fd reopen ----------------------------------------
static void opath(const char *in, const char *out) {
    int pfd = open(in, O_PATH);
    if (pfd < 0) die(in);
    char link[64];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", pfd);
    int fd = open(link, O_RDONLY);
    if (fd < 0) die(link);
    close(pfd);
    size_t n = read_all(fd, buf);
    close(fd);
    char d[4096], b[4096];
    snprintf(d, sizeof(d), "%s", out);
    snprintf(b, sizeof(b), "%s", out);
    int dfd = open(dirname(d), O_PATH | O_DIRECTORY);
    if (dfd < 0) die("O_PATH dir");
    int o = openat(dfd, basename(b), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (o < 0) die(out);
    close(dfd);
    write_all(o, buf, n);
    close(o);
}

// ---- openat2 ----------------------------------------------------------------
struct open_how_ { uint64_t flags, mode, resolve; };

static int openat2_(const char *p, uint64_t flags) {
    struct open_how_ how = {flags, (flags & O_CREAT) ? 0644 : 0, 0};
    int fd = (int)syscall(SYS_openat2, AT_FDCWD, p, &how, sizeof(how));
    if (fd < 0 && errno == ENOSYS) unsupported("openat2 (Linux 5.6)", errno);
    if (fd < 0) die(p);
    return fd;
}

static void do_openat2(const char *in, const char *out) {
    int fd = openat2_(in, O_RDONLY);
    size_t n = read_all(fd, buf);
    close(fd);
    int o = openat2_(out, O_WRONLY | O_CREAT | O_TRUNC);
    write_all(o, buf, n);
    close(o);
}

// ---- name_to_handle_at / open_by_handle_at ------------------------------------
// The outputs exist before the run (the test creates them), because a handle
// names an existing inode.
static int by_handle(const char *p, int flags) {
    struct { struct file_handle h; unsigned char space[MAX_HANDLE_SZ]; } fh;
    fh.h.handle_bytes = MAX_HANDLE_SZ;
    int mid;
    if (name_to_handle_at(AT_FDCWD, p, &fh.h, &mid, 0) < 0) {
        if (errno == EOPNOTSUPP || errno == ENOSYS) unsupported("name_to_handle_at on this filesystem", errno);
        die("name_to_handle_at");
    }
    char d[4096];
    snprintf(d, sizeof(d), "%s", p);
    int mfd = open(dirname(d), O_RDONLY | O_DIRECTORY);
    if (mfd < 0) die("mount fd");
    int fd = open_by_handle_at(mfd, &fh.h, flags);
    if (fd < 0 && errno == EPERM) unsupported("open_by_handle_at needs CAP_DAC_READ_SEARCH", errno);
    if (fd < 0) die("open_by_handle_at");
    close(mfd);
    return fd;
}

static void do_by_handle(const char *in, const char *out) {
    int fd = by_handle(in, O_RDONLY);
    size_t n = read_all(fd, buf);
    close(fd);
    int o = by_handle(out, O_WRONLY | O_TRUNC);
    write_all(o, buf, n);
    close(o);
}

// ---- rename over / hard links -------------------------------------------------
static void rename_over(const char *in, const char *out) {
    int fd = open(in, O_RDONLY);
    if (fd < 0) die(in);
    size_t n = read_all(fd, buf);
    close(fd);
    char tmp[4096];
    snprintf(tmp, sizeof(tmp), "%s.tmp", out);
    int o = open_out(tmp);
    write_all(o, buf, n);
    close(o);
    if (rename(tmp, out) < 0) die("rename");
}

// The input is read through a second name that is gone at exit; each output
// is written under a temporary name, linked into place and the temp unlinked.
static void hardlink(const char *in, const char *out) {
    char alias[4096];
    snprintf(alias, sizeof(alias), "%s.alias", out);
    if (link(in, alias) < 0) die("link in");
    int fd = open(alias, O_RDONLY);
    if (fd < 0) die(alias);
    size_t n = read_all(fd, buf);
    close(fd);
    unlink(alias);
    char part[4096];
    snprintf(part, sizeof(part), "%s.partial", out);
    int o = open_out(part);
    write_all(o, buf, n);
    close(o);
    if (link(part, out) < 0) die("link out");
    unlink(part);
}
CHANNEL("opath-proc-reopen", opath)
CHANNEL("openat2", do_openat2)
CHANNEL("open-by-handle", do_by_handle)
CHANNEL("rename-over", rename_over)
CHANNEL("hardlink", hardlink)

// Only the outputs: the input is read by its own name, so no unlinked alias is
// opened, and each output is written under a temporary name, linked into place
// and the temp unlinked. What the build produced is the linked name.
//
// It waits past one clock tick before writing. A recorded name with no byte
// count (a link's destination) is judged by its file's mtime against the start
// of the trace, and a file written within a tick of the start can carry an
// mtime from before it (#15639). That is a different loss from the one this
// channel measures, and it would turn this leaf red at random.
static void link_out(const char *in, const char *out) {
    usleep(20 * 1000);
    int fd = open(in, O_RDONLY);
    if (fd < 0) die(in);
    size_t n = read_all(fd, buf);
    close(fd);
    char part[4096];
    snprintf(part, sizeof(part), "%s.partial", out);
    int o = open_out(part);
    write_all(o, buf, n);
    close(o);
    if (link(part, out) < 0) die("link out");
    unlink(part);
}
CHANNEL("link-out", link_out)

// ---- inherited descriptors (opened by the test, before the trace) -----------
static void inherited(int infd, int outfd, int use_mmap) {
    size_t n;
    if (use_mmap) {
        n = file_size(infd);
        unsigned char *m = mmap(0, n, PROT_READ, MAP_PRIVATE, infd, 0);
        if (m == MAP_FAILED) die("mmap inherited");
        memcpy(buf, m, n);
        munmap(m, n);
    } else {
        if (lseek(infd, 0, SEEK_SET) < 0) die("lseek");
        n = read_all(infd, buf);
    }
    write_all(outfd, buf, n);
}

// argv: inherited[-mmap] <infd> <outfd> <outxfd>
static int inherited_read(char **argv) {
    inherited(atoi(argv[2]), atoi(argv[3]), 0);
    inherited(atoi(argv[2]), atoi(argv[4]), 0);
    return 0;
}

static int inherited_mmap(char **argv) {
    inherited(atoi(argv[2]), atoi(argv[3]), 1);
    inherited(atoi(argv[2]), atoi(argv[4]), 1);
    return 0;
}

// Two vfork+exec hops, then the plain copy in the grandchild.
static int vfork_hop(char **argv, char *next) {
    pid_t pid = vfork();
    if (pid < 0) die("vfork");
    if (pid == 0) {
        char *av[] = {argv[0], next, argv[2], argv[3], argv[4], NULL};
        execv("/proc/self/exe", av);
        _exit(127);
    }
    int st;
    if (waitpid(pid, &st, 0) < 0) die("waitpid");
    return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
}

static int vfork_exec(char **argv) { return vfork_hop(argv, "vfork-exec-1"); }
static int vfork_exec_1(char **argv) { return vfork_hop(argv, "plain"); }

// Copy this program into a memfd and execveat it (no path on disk); the
// fileless image does the plain copy.
static int memfd_exec(char **argv) {
    int self = open("/proc/self/exe", O_RDONLY);
    if (self < 0) die("/proc/self/exe");
    int mfd = memfd_create("chanio", MFD_CLOEXEC);
    if (mfd < 0) unsupported("memfd_create", errno);
    size_t left = file_size(self);
    while (left > 0) {
        ssize_t s = sendfile(mfd, self, NULL, left);
        if (s <= 0) die("copy to memfd");
        left -= (size_t)s;
    }
    close(self);
    char *av[] = {"chanio", "plain", argv[2], argv[3], argv[4], NULL};
    syscall(SYS_execveat, mfd, "", av, environ, AT_EMPTY_PATH);
    if (errno == ENOSYS) unsupported("execveat", errno);
    die("execveat");
    return 1;
}

RAW_CHANNEL("inherited", inherited_read)
RAW_CHANNEL("inherited-mmap", inherited_mmap)
RAW_CHANNEL("vfork-exec", vfork_exec)
RAW_CHANNEL("vfork-exec-1", vfork_exec_1)
RAW_CHANNEL("memfd-exec", memfd_exec)
