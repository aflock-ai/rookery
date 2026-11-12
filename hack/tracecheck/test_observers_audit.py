# jade:ring local
import os
import sys
import pathlib
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import observe  # noqa: E402

RAW = """type=SYSCALL msg=audit(1761770000.100:501): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7ffd a2=80000 a3=0 items=1 ppid=100 pid=101 auid=4294967295 uid=0 gid=0 ses=4294967295 comm="cat" exe="/usr/bin/cat" key="tc-1" SYSCALL=openat
type=CWD msg=audit(1761770000.100:501): cwd="/w"
type=PATH msg=audit(1761770000.100:501): item=0 name="in/a" inode=11 dev=fe:01 mode=0100644 nametype=NORMAL
type=SYSCALL msg=audit(1761770000.101:502): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7ffd a2=241 a3=1b6 items=2 ppid=100 pid=101 ses=4294967295 comm="sh" key="tc-1" SYSCALL=openat
type=CWD msg=audit(1761770000.101:502): cwd="/w"
type=PATH msg=audit(1761770000.101:502): item=0 name="in/" inode=10 dev=fe:01 nametype=PARENT
type=PATH msg=audit(1761770000.101:502): item=1 name="in/out.txt" inode=12 dev=fe:01 nametype=CREATE
type=SYSCALL msg=audit(1761770000.102:503): arch=c000003e syscall=257 success=no exit=-2 a0=ffffff9c a1=7ffd a2=0 a3=0 items=1 ppid=100 pid=101 ses=4294967295 comm="cat" key="tc-1" SYSCALL=openat
type=PATH msg=audit(1761770000.102:503): item=0 name="/missing" nametype=NORMAL
type=SYSCALL msg=audit(1761770000.103:504): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7ffd a2=2 a3=0 items=1 ppid=101 pid=102 ses=4294967295 comm="x" key="tc-1" SYSCALL=openat
type=PATH msg=audit(1761770000.103:504): item=0 name="/w/in/rw" inode=13 dev=fe:01 nametype=NORMAL
type=SYSCALL msg=audit(1761770000.104:505): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7ffd a2=0 a3=0 items=1 ppid=1 pid=999 ses=4294967295 comm="other" key="tc-1" SYSCALL=openat
type=PATH msg=audit(1761770000.104:505): item=0 name="/elsewhere" inode=14 dev=fe:01 nametype=NORMAL
type=SYSCALL msg=audit(1761770000.105:506): arch=c000003e syscall=59 success=yes exit=0 a0=1 a1=2 a2=3 a3=0 items=2 ppid=101 pid=102 ses=4294967295 comm="x" key="tc-1" SYSCALL=execve
type=PATH msg=audit(1761770000.105:506): item=0 name="/usr/bin/x" inode=15 dev=fe:01 nametype=NORMAL
type=PATH msg=audit(1761770000.105:506): item=1 name="/lib64/ld-linux-x86-64.so.2" inode=16 dev=fe:01 nametype=NORMAL
"""


class T(unittest.TestCase):
    def test_parse_groups_records_by_serial(self):
        evs = observe.parse_raw(RAW)
        assert len(evs) == 6
        e = next(e for e in evs if e["serial"] == 501)
        assert e["syscall"] == "openat" and e["success"] and e["cwd"] == "/w" and e["paths"][0]["name"] == "in/a"


    def test_node_prefixed_records_parse_as_the_bare_ones(self):
        """audit writes `node=<host> type=...` when name_format is set; the record type is read wherever it sits."""
        node = "\n".join("node=build-7 " + line for line in RAW.splitlines()) + "\n"
        assert observe.parse_raw(node) == observe.parse_raw(RAW)
        assert len(observe.parse_raw(node)) == 6

    def test_distinct_files_scopes_to_the_pid_tree_and_classifies_opens(self):
        f = observe.distinct_files(observe.parse_raw(RAW), root_pid=100)
        assert f["pids"] == [100, 101, 102]
        assert "/w/in/a" in f["reads"]                      # relative name resolved against CWD
        assert "/w/in/out.txt" in f["writes"] and "/w/in/out.txt" not in f["reads"]   # O_WRONLY|O_CREAT|O_TRUNC
        assert "/missing" not in f["reads"]                 # unsuccessful open
        assert "/w/in/rw" in f["reads"] and "/w/in/rw" in f["writes"]   # O_RDWR counts as both
        assert "/elsewhere" not in f["reads"]               # outside the tree
        assert "/usr/bin/x" in f["execs"]
        assert f["unsuccessful"] == 1


    def test_compare_counts_distinct_files_and_covers_by_files_gap(self):
        obs = {"reads": {"/w/in/a": {}, "/w/in/b": {}, "/proc/1/status": {}}, "writes": {"/w/out": {}}, "audit_lost": 0}
        tr = {"reads": {"/w/in/a"}, "writes": set(), "files_gaps": [], "files_complete": True}
        rep = observe.compare(obs, tr)
        assert rep["both_reads"] == 1 and rep["silent_loss_candidates"] == 1 and rep["false_complete_candidates"] == 1
        assert rep["observer_only_reads"]["noise:^/proc/"] == 1 and rep["observer_only_writes"]["file"] == 1
        tr["files_gaps"] = [("opens-unrecorded", 3)]
        tr["files_complete"] = False
        rep = observe.compare(obs, tr)
        assert rep["silent_loss_candidates"] == 0 and rep["gap_covered"] == 1 and rep["false_complete_candidates"] == 0
        rep = observe.compare(obs, tr, detail=True)
        assert rep["detail_observer_only_reads"] == ["/w/in/b"]


    def test_compare_applies_gap_capacity(self):
        obs = {"reads": {f"/w/f{i}": {} for i in range(10)}, "writes": {}, "audit_lost": 0}
        tr = {"reads": set(), "writes": set(), "files_gaps": [("products-unverified", 4)], "files_complete": False}
        rep = observe.compare(obs, tr)
        assert rep["gap_covered"] == 10 and rep["undercount"] == 6
        tr["files_gaps"] = [("products-unverified", 4), ("fanotify-disabled", None)]
        assert observe.compare(obs, tr)["undercount"] == 0


    def test_compare_normalizes_usrmerge_aliases(self):
        obs = {"reads": {"/lib/x86_64-linux-gnu/libc.so.6": {}, "/bin/sh": {}}, "writes": {}, "audit_lost": 0}
        tr = {"reads": {"/usr/lib/x86_64-linux-gnu/libc.so.6", "/usr/bin/sh"}, "writes": set(), "files_gaps": [], "files_complete": True}
        rep = observe.compare(obs, tr)
        assert rep["both_reads"] == 2 and rep["silent_loss_candidates"] == 0


    def test_unenriched_records_decode_the_syscall_number_by_arch(self):
        # raw audit records without the SYSCALL=<name> enrichment carry only numbers
        raw = "\n".join(line.split(" SYSCALL=")[0] for line in RAW.splitlines())
        f = observe.distinct_files(observe.parse_raw(raw), root_pid=100)
        assert "/w/in/out.txt" in f["writes"] and "/w/in/out.txt" not in f["reads"]   # openat 257, O_WRONLY|O_CREAT|O_TRUNC
        assert "/w/in/rw" in f["writes"]                                                # openat 257, O_RDWR
        assert "/usr/bin/x" in f["execs"] and "/usr/bin/x" not in f["reads"]           # execve 59
        # i386 (arch=40000003): open is 5, execve is 11; aarch64 (c00000b7): openat 56
        i386 = ('type=SYSCALL msg=audit(1.0:9): arch=40000003 syscall=5 success=yes exit=3 a0=1 a1=1 a2=0 a3=0 items=1 ppid=100 pid=101 ses=1 key="k"\n'
                'type=PATH msg=audit(1.0:9): item=0 name="/w/i386out" inode=1 dev=fe:01 nametype=NORMAL\n'
                'type=SYSCALL msg=audit(1.0:10): arch=c00000b7 syscall=56 success=yes exit=3 a0=ffffff9c a1=1 a2=1 a3=0 items=1 ppid=100 pid=101 ses=1 key="k"\n'
                'type=PATH msg=audit(1.0:10): item=0 name="/w/armout" inode=2 dev=fe:01 nametype=NORMAL\n')
        f = observe.distinct_files(observe.parse_raw(i386), root_pid=100)
        assert "/w/i386out" in f["writes"] and "/w/armout" in f["writes"]


    def test_arm_compat_records_decode_by_the_arm_table(self):
        # AArch64's b32 rule records 32-bit ARM tasks as arch=40000028: openat is 322, open 5, execve 11, clone 120.
        raw = ('type=SYSCALL msg=audit(1.0:1): arch=40000028 syscall=322 success=yes exit=3 a0=ffffff9c a1=1 a2=241 a3=0 items=1 ppid=1 pid=100 ses=1 key="k"\n'
               'type=CWD msg=audit(1.0:1): cwd="/w"\n'
               'type=PATH msg=audit(1.0:1): item=0 name="out.o" inode=1 dev=fe:01 nametype=NORMAL\n'
               'type=SYSCALL msg=audit(1.0:2): arch=40000028 syscall=322 success=yes exit=3 a0=4 a1=1 a2=0 a3=0 items=1 ppid=1 pid=100 ses=1 key="k"\n'
               'type=CWD msg=audit(1.0:2): cwd="/w"\n'
               'type=PATH msg=audit(1.0:2): item=0 name="dir.h" inode=2 dev=fe:01 nametype=NORMAL\n'
               'type=SYSCALL msg=audit(1.0:3): arch=40000028 syscall=5 success=yes exit=3 a0=1 a1=1 a2=0 a3=0 items=1 ppid=1 pid=100 ses=1 key="k"\n'
               'type=PATH msg=audit(1.0:3): item=0 name="/w/open.out" inode=3 dev=fe:01 nametype=NORMAL\n'
               'type=SYSCALL msg=audit(1.0:4): arch=40000028 syscall=11 success=yes exit=0 a0=1 a1=1 a2=0 a3=0 items=1 ppid=1 pid=100 ses=1 key="k"\n'
               'type=PATH msg=audit(1.0:4): item=0 name="/usr/bin/cc" inode=4 dev=fe:01 nametype=NORMAL\n'
               'type=SYSCALL msg=audit(1.0:5): arch=40000028 syscall=120 success=yes exit=200 a0=0 a1=0 a2=0 a3=0 items=0 ppid=1 pid=100 ses=1 key="k"\n'
               'type=SYSCALL msg=audit(1.0:6): arch=40000028 syscall=322 success=yes exit=3 a0=ffffff9c a1=1 a2=0 a3=0 items=1 ppid=1 pid=200 ses=1 key="k"\n'
               'type=PATH msg=audit(1.0:6): item=0 name="/w/child.h" inode=5 dev=fe:01 nametype=NORMAL\n')
        f = observe.distinct_files(observe.parse_raw(raw), root_pid=100)
        assert "/w/out.o" in f["writes"] and "/w/out.o" not in f["reads"]       # write-only openat is a write
        assert "/w/dir.h" not in f["reads"] and "dir.h" in f["unresolved"]     # dirfd-relative is not joined to CWD
        assert "/w/open.out" in f["writes"]
        assert "/usr/bin/cc" in f["execs"] and "/usr/bin/cc" not in f["reads"]
        # 200 is reached only by 100's clone return value, a namespace-local id: its names are unresolved, not reads.
        assert f["pids"] == [100] and f["unconfirmed_pids"] == [200]
        assert "/w/child.h" not in f["reads"] and "/w/child.h" in f["unresolved"]


    def test_an_unknown_syscall_is_unresolved_not_a_read(self):
        # A number no table decodes (an unknown arch, or a syscall missing from a known one) is never classified as a
        # read: its names are reported as unresolved.
        raw = ('type=SYSCALL msg=audit(1.0:1): arch=40000028 syscall=9999 success=yes exit=3 a0=ffffff9c a1=1 a2=1 a3=0 items=1 ppid=1 pid=100 ses=1 key="k"\n'
               'type=PATH msg=audit(1.0:1): item=0 name="/w/unknown" inode=1 dev=fe:01 nametype=NORMAL\n'
               'type=SYSCALL msg=audit(1.0:2): arch=deadbeef syscall=257 success=yes exit=3 a0=ffffff9c a1=1 a2=1 a3=0 items=1 ppid=1 pid=100 ses=1 key="k"\n'
               'type=PATH msg=audit(1.0:2): item=0 name="/w/otherarch" inode=2 dev=fe:01 nametype=NORMAL\n')
        f = observe.distinct_files(observe.parse_raw(raw), root_pid=100)
        assert not f["reads"] and not f["writes"] and not f["execs"]
        assert f["unresolved"] == ["/w/otherarch", "/w/unknown"]


    def test_fork_only_intermediate_does_not_hide_its_descendants(self):
        # 100 forks 200 (clone, no open/exec of its own); 200 forks 300; 300 opens a file. ppid links alone never
        # reach 200, so 300 would fall outside the tree.
        raw = ('type=SYSCALL msg=audit(1.0:1): arch=c000003e syscall=56 success=yes exit=200 a0=0 a1=0 a2=0 a3=0 items=0 ppid=1 pid=100 ses=1 key="k"\n'
               'type=SYSCALL msg=audit(1.0:2): arch=c000003e syscall=57 success=yes exit=300 a0=0 a1=0 a2=0 a3=0 items=0 ppid=100 pid=200 ses=1 key="k"\n'
               # 200 exited before 300 opened anything: 300 is reparented to init, so only 200's fork return value
               # (exit=300) links it into the tree.
               'type=SYSCALL msg=audit(1.0:3): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=1 a2=0 a3=0 items=1 ppid=1 pid=300 ses=1 key="k"\n'
               'type=PATH msg=audit(1.0:3): item=0 name="/w/grandchild" inode=1 dev=fe:01 nametype=NORMAL\n')
        f = observe.distinct_files(observe.parse_raw(raw), root_pid=100)
        # 200 is a host ppid-linked child of 100; 300 is linked only by a fork return value, which inside a pid
        # namespace is not a host pid. It is kept in view as unconfirmed and its names are unresolved, never reads.
        assert f["pids"] == [100, 200] and f["unconfirmed_pids"] == [300]
        assert "/w/grandchild" not in f["reads"] and f["unresolved"] == ["/w/grandchild"]
        # the run rules must collect process creation for this to be possible
        assert {"clone", "fork", "vfork", "clone3"} <= set(observe.PROC_SYSCALLS.split(","))


    def test_a_fork_return_colliding_with_an_unrelated_host_pid_fabricates_no_files(self):
        # 200 (ppid 100) runs inside a pid namespace; its clone returns the namespace-local id 5. Host pid 5 is an
        # unrelated process (ppid 1) with a child 6 of its own. Neither may contribute reads or writes to the witness.
        raw = ('type=SYSCALL msg=audit(1.0:1): arch=c000003e syscall=56 success=yes exit=5 a0=0 a1=0 a2=0 a3=0 items=0 ppid=100 pid=200 ses=1 key="k"\n'
               'type=SYSCALL msg=audit(1.0:2): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=1 a2=0 a3=0 items=1 ppid=1 pid=5 ses=1 key="k"\n'
               'type=PATH msg=audit(1.0:2): item=0 name="/etc/shadow" inode=1 dev=fe:01 nametype=NORMAL\n'
               'type=SYSCALL msg=audit(1.0:3): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=1 a2=1 a3=0 items=1 ppid=5 pid=6 ses=1 key="k"\n'
               'type=PATH msg=audit(1.0:3): item=0 name="/var/log/x" inode=2 dev=fe:01 nametype=NORMAL\n'
               'type=SYSCALL msg=audit(1.0:4): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=1 a2=0 a3=0 items=1 ppid=200 pid=300 ses=1 key="k"\n'
               'type=PATH msg=audit(1.0:4): item=0 name="/w/real.h" inode=3 dev=fe:01 nametype=NORMAL\n')
        f = observe.distinct_files(observe.parse_raw(raw), root_pid=100)
        assert f["pids"] == [100, 200, 300] and f["unconfirmed_pids"] == [5, 6]
        assert list(f["reads"]) == ["/w/real.h"] and not f["writes"]
        assert f["unresolved"] == ["/etc/shadow", "/var/log/x"]


    def test_relative_name_without_a_cwd_record_is_unresolved(self):
        raw = ('type=SYSCALL msg=audit(1.0:1): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=1 a2=0 a3=0 items=1 ppid=1 pid=100 ses=1 key="k"\n'
               'type=PATH msg=audit(1.0:1): item=0 name="src/a.h" inode=1 dev=fe:01 nametype=NORMAL\n')
        f = observe.distinct_files(observe.parse_raw(raw), root_pid=100)
        assert not f["reads"] and f["unresolved"] == ["src/a.h"]


    def test_relative_name_under_a_directory_fd_is_unresolved_not_joined_to_cwd(self):
        raw = ('type=SYSCALL msg=audit(1.0:1): arch=c000003e syscall=257 success=yes exit=4 a0=3 a1=1 a2=0 a3=0 items=1 ppid=1 pid=100 ses=1 key="k"\n'
               'type=CWD msg=audit(1.0:1): cwd="/build"\n'
               'type=PATH msg=audit(1.0:1): item=0 name="x.h" inode=1 dev=fe:01 nametype=NORMAL\n'
               'type=SYSCALL msg=audit(1.0:2): arch=c000003e syscall=257 success=yes exit=4 a0=ffffffffffffff9c a1=1 a2=0 a3=0 items=1 ppid=1 pid=100 ses=1 key="k"\n'
               'type=CWD msg=audit(1.0:2): cwd="/build"\n'
               'type=PATH msg=audit(1.0:2): item=0 name="y.h" inode=2 dev=fe:01 nametype=NORMAL\n')
        f = observe.distinct_files(observe.parse_raw(raw), root_pid=100)
        assert "/build/x.h" not in f["reads"] and f["unresolved"] == ["x.h"]
        assert "/build/y.h" in f["reads"]                  # AT_FDCWD (64-bit sign-extended) still joins CWD
        obs = {"reads": f["reads"], "writes": f["writes"], "unresolved": f["unresolved"], "audit_lost": 0}
        tr = {"reads": {"/build/y.h"}, "writes": set(), "files_gaps": [], "files_complete": True}
        assert observe.compare(obs, tr)["observer_unresolved"] == 1


    def test_audit_hex_encoded_names_and_cwd_are_decoded(self):
        # audit hex-encodes a value holding a space or control char and leaves it unquoted: 2F772F612062 is "/w/a b"
        raw = ('type=SYSCALL msg=audit(1.0:1): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=1 a2=0 a3=0 items=1 ppid=1 pid=100 ses=1 key="k"\n'
               'type=CWD msg=audit(1.0:1): cwd=2F7720646972\n'
               'type=PATH msg=audit(1.0:1): item=0 name=2F772F612062 inode=1 dev=fe:01 nametype=NORMAL\n'
               'type=SYSCALL msg=audit(1.0:2): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=1 a2=0 a3=0 items=1 ppid=1 pid=100 ses=1 key="k"\n'
               'type=CWD msg=audit(1.0:2): cwd=2F7720646972\n'
               'type=PATH msg=audit(1.0:2): item=0 name="rel" inode=2 dev=fe:01 nametype=NORMAL\n'
               'type=SYSCALL msg=audit(1.0:3): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=1 a2=0 a3=0 items=1 ppid=1 pid=100 ses=1 key="k"\n'
               'type=PATH msg=audit(1.0:3): item=0 name="ABCD" inode=3 dev=fe:01 nametype=NORMAL\n')
        f = observe.distinct_files(observe.parse_raw(raw), root_pid=100)
        assert "/w/a b" in f["reads"] and "/w dir/rel" in f["reads"]
        # a quoted name is literal even when it looks like hex; with no CWD record its directory is unknown
        assert "ABCD" in f["unresolved"] and "/ABCD" not in f["reads"]


class TestNullSentinel(unittest.TestCase):
    def test_no_quoted_name_is_dropped_as_the_null_sentinel(self):
        """Every quoted name, whatever it starts with, is a real file; only the bare unquoted (null) is no name."""
        for name in ("(null).h", "(null)", "(null)x/y", "a(null)"):
            raw = ('type=SYSCALL msg=audit(1.0:1): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=1 a2=0 a3=0 items=1 ppid=1 pid=100 ses=1 key="k"\n'
                   'type=CWD msg=audit(1.0:1): cwd="/w"\n'
                   f'type=PATH msg=audit(1.0:1): item=0 name="{name}" inode=1 dev=fe:01 nametype=NORMAL\n')
            f = observe.distinct_files(observe.parse_raw(raw), root_pid=100)
            assert os.path.normpath("/w/" + name) in f["reads"], (name, f)
        bare = raw.replace('name="a(null)"', "name=(null)")
        assert observe.parse_raw(bare)[0]["paths"] == []


class TestSweeps(unittest.TestCase):
    def test_no_known_open_syscall_with_an_undecodable_access_mode_is_reported_as_a_read(self):
        """Every syscall distinct_files knows as an open (#16208): the ones whose flags the record carries classify
        a write-only open as a write, and the rest (openat2) report the name as unresolved, never as a read."""
        for sc in sorted(observe.KNOWN_OPEN_SYSCALLS - {"execve", "execveat"}):
            ev = {"syscall": sc, "success": True, "pid": 7, "ppid": 1, "ses": "1", "cwd": "/w",
                  "a0": "ffffff9c", "a1": "1", "a2": "1", "paths": [{"name": "/w/f", "nametype": "NORMAL", "inode": "1", "dev": "1"}]}
            out = observe.distinct_files([ev], root_pid=7)
            assert "/w/f" not in out["reads"], sc
            assert "/w/f" in out["writes"] or "/w/f" in out["unresolved"], sc


class TestOpenFlagSweeps(unittest.TestCase):
    def test_no_open_whose_flags_void_the_access_mode_is_a_read_or_a_write(self):
        """Every flag that changes what the access-mode bits mean (O_PATH, O_TMPFILE), under every access mode and
        with creating/truncating bits (#16208): the name is unresolved, never a read or a write."""
        for void in (observe.O_PATH, observe.O_TMPFILE_BIT):
            for acc in (0, observe.O_WRONLY, observe.O_RDWR):
                for extra in (0, 0o100, 0o1000, 0o100 | 0o1000):
                    for sc in ("openat", "open"):
                        flags = "%x" % (void | acc | extra)
                        ev = {"syscall": sc, "success": True, "pid": 7, "ppid": 1, "ses": "1", "cwd": "/w",
                              "a0": "ffffff9c", "a1": flags, "a2": flags,
                              "paths": [{"name": "/w/f", "nametype": "NORMAL", "inode": "1", "dev": "1"}]}
                        out = observe.distinct_files([ev], root_pid=7)
                        assert "/w/f" not in out["reads"] and "/w/f" not in out["writes"], (sc, flags)
                        assert "/w/f" in out["unresolved"], (sc, flags)

    def test_every_open_lands_in_the_buckets_its_access_mode_names_whatever_creates_or_truncates(self):
        """Every access mode 0..3 x every subset of the common modifier flags x the two flags that void the mode x
        a created or an existing name (#16208). The model: a mode of 3, O_PATH or O_TMPFILE is only ever unresolved;
        otherwise the file is read iff the mode allows reading and written iff the mode allows writing or the open
        created or truncated it. Creating or truncating never removes a read, and nothing is dropped."""
        mods = [0o100, 0o1000, 0o2000, 0o200000, 0o2000000]   # O_CREAT O_TRUNC O_APPEND O_DIRECTORY O_CLOEXEC
        for acc in range(4):
            for void in (0, observe.O_PATH, observe.O_TMPFILE_BIT):
                for nametype in ("NORMAL", "CREATE"):
                    for mask in range(1 << len(mods)):
                        flags = acc | void | sum(m for i, m in enumerate(mods) if mask >> i & 1)
                        ev = {"syscall": "openat", "success": True, "pid": 7, "ppid": 1, "ses": "1", "cwd": "/w", "a0": "ffffff9c",
                              "a2": "%x" % flags, "paths": [{"name": "/w/f", "nametype": nametype, "inode": "1", "dev": "1"}]}
                        out = observe.distinct_files([ev], root_pid=7)
                        got = {b for b in ("reads", "writes", "unresolved") if "/w/f" in out[b]}
                        if acc == 3 or void:
                            want = {"unresolved"}
                        else:
                            want = set()
                            if acc in (0, 2):
                                want.add("reads")
                            if acc in (1, 2) or nametype == "CREATE" or flags & 0o1000:
                                want.add("writes")
                        assert got == want, (oct(flags), nametype, got, want)

    def test_a_plain_read_only_and_write_only_open_still_classify(self):
        for flags, bucket in (("0", "reads"), ("1", "writes"), ("2", "writes"), ("241", "writes")):
            ev = {"syscall": "openat", "success": True, "pid": 7, "ppid": 1, "ses": "1", "cwd": "/w", "a0": "ffffff9c", "a2": flags,
                  "paths": [{"name": "/w/f", "nametype": "NORMAL", "inode": "1", "dev": "1"}]}
            assert "/w/f" in observe.distinct_files([ev], root_pid=7)[bucket], flags


class TestPidReuse(unittest.TestCase):
    @staticmethod
    def _open(serial, pid, ppid, name):
        return (f'type=SYSCALL msg=audit(1.0:{serial}): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=1 a2=0 a3=0 items=1 '
                f'ppid={ppid} pid={pid} ses=1 key="k" SYSCALL=openat\n'
                f'type=PATH msg=audit(1.0:{serial}): item=0 name="{name}" inode={serial} dev=fe:01 nametype=NORMAL\n')

    def test_no_pid_seen_under_two_parents_is_confirmed_as_the_builds(self):
        """Pid 200 is a build child (parent 100), exits, and an unrelated process (parent 900) reuses 200 (#16208):
        every name opened by a pid with two parents, and by its descendants, is unresolved, never a read."""
        raw = (self._open(1, 100, 1, "/w/root.c") + self._open(2, 200, 100, "/w/child.c")
               + self._open(3, 200, 900, "/etc/unrelated") + self._open(4, 201, 200, "/w/grandchild.c"))
        out = observe.distinct_files(observe.parse_raw(raw), root_pid=100)
        assert sorted(out["reads"]) == ["/w/root.c"], out["reads"]
        assert sorted(out["unresolved"]) == ["/etc/unrelated", "/w/child.c", "/w/grandchild.c"], out["unresolved"]
        assert 200 not in out["pids"] and 201 not in out["pids"]

    def test_a_root_pid_seen_under_two_parents_confirms_nothing_and_is_refused(self):
        """Root 100 appears under parent 1 and later under parent 900 (#16208): the replacement's opens and its
        descendants' are not the build's, so nothing is confirmed and parse refuses the capture."""
        raw = (self._open(1, 100, 1, "/w/a.c") + self._open(2, 100, 900, "/etc/other") + self._open(3, 101, 100, "/w/b.c"))
        out = observe.distinct_files(observe.parse_raw(raw), root_pid=100)
        assert out["reads"] == {} and out["root_ambiguous"] and out["pids"] == []
        assert sorted(out["unresolved"]) == ["/etc/other", "/w/a.c", "/w/b.c"]
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "audit.raw")
            open(p, "w").write(raw)
            import contextlib, io
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                assert observe.main(["parse", p, "--root-pid", "100"]) == 2

    def test_an_unrelated_reused_pid_outside_the_tree_stays_out(self):
        raw = self._open(1, 100, 1, "/w/root.c") + self._open(2, 300, 800, "/x/a") + self._open(3, 300, 900, "/x/b")
        out = observe.distinct_files(observe.parse_raw(raw), root_pid=100)
        assert sorted(out["reads"]) == ["/w/root.c"] and out["unresolved"] == []


class TestSyscallTables(unittest.TestCase):
    def test_every_syscall_the_capture_rules_name_decodes_in_every_arch_table_that_has_it(self):
        """The open family and process creation (#16208): a number no table decodes is unresolved, so a table that
        silently lacks a syscall its arch has would turn that arch's opens into unresolved names."""
        wanted = set((observe.OPEN_SYSCALLS + "," + observe.PROC_SYSCALLS).split(","))
        absent = {"c00000b7": {"open", "creat", "fork", "vfork"}}   # AArch64's native table has only the *at forms
        for arch, table in observe.SYSCALL_NAMES.items():
            assert set(table.values()) == wanted - absent.get(arch, set()), arch


class TestCompareExecs(unittest.TestCase):
    def test_observer_only_exec_is_a_missing_file(self):
        obs = {"reads": {"/w/in/a": {}}, "writes": {}, "execs": {"/usr/bin/x": {}}, "audit_lost": 0}
        tr = {"reads": {"/w/in/a"}, "writes": set(), "files_gaps": [], "files_complete": True}
        rep = observe.compare(obs, tr, detail=True)
        assert rep["silent_loss_candidates"] == 1 and rep["detail_observer_only_reads"] == ["/usr/bin/x"]

    def test_exec_the_trace_recorded_is_not_missing(self):
        obs = {"reads": {}, "writes": {}, "execs": {"/bin/sh": {}}, "audit_lost": 0}
        tr = {"reads": {"/usr/bin/sh"}, "writes": set(), "files_gaps": [], "files_complete": True}
        rep = observe.compare(obs, tr)
        assert rep["silent_loss_candidates"] == 0 and rep["both_reads"] == 1


class TestStraceWitness(unittest.TestCase):
    """Under --strace the root pid is strace's, so its own opens are not the build's."""

    @staticmethod
    def _open(serial, pid, ppid, name):
        return (f'type=SYSCALL msg=audit(1.0:{serial}): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=1 a2=0 a3=0 items=1 '
                f'ppid={ppid} pid={pid} ses=1 key="k" SYSCALL=openat\n'
                f'type=PATH msg=audit(1.0:{serial}): item=0 name="{name}" inode={serial} dev=fe:01 nametype=NORMAL\n')

    def test_no_event_of_a_skipped_process_reaches_the_witness(self):
        raw = (self._open(1, 10, 1, "/usr/bin/strace") + self._open(2, 10, 1, "/lib/libstrace.so")
               + self._open(3, 11, 10, "/w/src/a.c") + self._open(4, 12, 11, "/w/src/b.c"))
        evs = observe.parse_raw(raw)
        plain = observe.distinct_files(evs, root_pid=10)
        assert "/usr/bin/strace" in plain["reads"], "control: without skip_pids the root's own opens are counted"
        f = observe.distinct_files(evs, root_pid=10, skip_pids={10})
        assert sorted(f["reads"]) == ["/w/src/a.c", "/w/src/b.c"]
        assert f["pids"] == [10, 11, 12], "the skipped process stays in the tree for ancestry"
        assert f["events"] == 2


class TestParseCli(unittest.TestCase):
    def test_a_capture_without_the_roots_tree_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            raw = os.path.join(d, "audit.raw")
            open(raw, "w").write(RAW)
            import contextlib, io
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                assert observe.main(["parse", raw, "--root-pid", "100"]) == 0
                assert observe.main(["parse", raw, "--root-pid", "55555"]) == 2, "no event of that tree: not a witness"

    def test_skip_pid_keeps_the_process_in_the_tree_but_drops_its_events(self):
        with tempfile.TemporaryDirectory() as d:
            raw = os.path.join(d, "audit.raw")
            open(raw, "w").write(RAW)
            import contextlib, io
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                assert observe.main(["parse", raw, "--root-pid", "100", "--skip-pid", "101"]) == 0
            assert "/w/in/a" not in buf.getvalue()


if __name__ == "__main__":
    unittest.main()
