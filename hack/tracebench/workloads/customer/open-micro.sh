# One process: 200,000 failed opens (ENOENT, like a compiler's include-path search) then 100,000 opens of
# one existing header. Divides tracing cost per open call, with no fork/exec in the way.
setup() {
    printf 'int x;\n' >hdr.h
    cat >o.c <<'C'
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <sys/resource.h>
#include <unistd.h>
int main(void) {
    for (int i = 0; i < 200000; i++) open("missing/dir/nothere.h", O_RDONLY);
    for (int i = 0; i < 100000; i++) { int fd = open("hdr.h", O_RDONLY); if (fd >= 0) close(fd); }
    struct rusage u; getrusage(RUSAGE_SELF, &u);
    FILE *f = fopen("/tmp/open-micro-rusage.txt", "a");   /* diagnosis: outside the run dir, which is deleted */
    if (f) { fprintf(f, "%s user %.3fs sys %.3fs vol-switches %ld invol-switches %ld\n", getenv("TB_MODE") ? getenv("TB_MODE") : "?",
                     u.ru_utime.tv_sec + u.ru_utime.tv_usec / 1e6, u.ru_stime.tv_sec + u.ru_stime.tv_usec / 1e6, u.ru_nvcsw, u.ru_nivcsw); fclose(f); }
    return 0;
}
C
    gcc -O1 -o o o.c
}
run() { ./o; }
