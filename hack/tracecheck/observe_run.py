#!/usr/bin/env python3
"""Capture side of the audit observer (HARNESS-tbharn.md §4): run a build under kernel audit rules, collect the run's
audit records, and write the distinct-file witness with observe.py's reader. Blind spots: observers/BLINDSPOTS.md.

  observe_run.py run [--build-user U] [--pass-env NAME]... -- <command...>   run <command> under audit, write
        <out>/audit.raw, <out>/audit.lost.json, <out>/observer.json (distinct files); <out> is printed

Threat model (Cole-delegated decision, gov 2026-11-20): the observed build is our own CI on our own workers, run by a
trusted operator, but its code may be hostile. Three invariants keep that code from steering the root observer:
  1. every privileged helper (auditctl, ausearch) runs through run_priv(): an absolute path, a fixed argv, a fixed
     environment (PATH and LC_ALL only). The observer's own environment never reaches a root process.
  2. the build is the only process that gets the build's environment, through Popen(env=, user=), never an argv.
  3. the observer creates its own output directory (root-owned 0700, under a root-owned 0700 parent) and prints it.
     There is no caller-supplied output path to validate, and nothing the build can rename.
test_observers_run.py greps this file's source and fails when any other subprocess call site appears.

Audit rules (b64 + b32 twins) key `tc-<runid>` on the open family + exec + process creation. The command runs in its
own session (Popen start_new_session); the traced tree is the pid tree reconstructed from the run's fork/exec records
under the root pid (observe.distinct_files). Rules, backlog settings and the build tree are restored or stopped on
success, failure and interruption.
"""
# Before any other import: sys and posix are built into the interpreter, so nothing beside this script can stand in for
# them. As root, every module this program imports (the standard library too) comes from sys.path, which PYTHONPATH and
# a user site directory can extend. Refuse to go on unless the process is launched exactly as
#   /usr/bin/python3 -I /opt/tracecheck/observe_run.py
# (-I: sys.flags.isolated, so no PYTHONPATH, no user site, no script directory on sys.path), from the root-owned copy at
# that path, and that directory and every ancestor is owned by root and writable by no one else.
import posix
import sys

INSTALL_PATH = "/opt/tracecheck/observe_run.py"


def _refuse_untrusted_directory():
    if posix.geteuid() != 0:
        return
    if not sys.flags.isolated or sys.argv[0] != INSTALL_PATH:
        sys.stderr.write(f"observe: as root it runs only as `/usr/bin/python3 -I {INSTALL_PATH}` (isolated mode, from the "
                         "root-owned copy); nothing was changed\n")
        raise SystemExit(2)
    d = INSTALL_PATH
    while True:
        st = posix.lstat(d)
        if st.st_uid != 0 or st.st_mode & 0o022:
            sys.stderr.write(f"observe: {d} is owned by uid {st.st_uid} with mode {oct(st.st_mode & 0o7777)}: the observer's own code "
                             "and its imports must come from a root-owned directory only root can write; nothing was changed\n")
            raise SystemExit(2)
        if d in ("/", ""):
            return
        d = d.rsplit("/", 1)[0] or "/"


_refuse_untrusted_directory()

import argparse
import ctypes
import fcntl
import grp
import json
import os
import platform
import pwd
import resource
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import observe  # noqa: E402  (every module this program needs is imported here, before any build exists)
from observe import OPEN_SYSCALLS, PROC_SYSCALLS, parse_raw, distinct_files  # noqa: E402

# Syscalls a native (b64) table lacks, by machine: AArch64 has only the *at forms and clone/clone3, and auditctl
# refuses a rule that names a syscall the table does not have. Its 32-bit (compat) table has them all.
NATIVE_TABLE_LACKS = {"aarch64": {"open", "creat", "fork", "vfork"}, "arm64": {"open", "creat", "fork", "vfork"}}
def rule_syscalls(arch, machine):
    """The -S list of the audit rule for arch (b64 or b32) on this machine: every open-family and process-creation
    syscall that arch's table has."""
    names = (OPEN_SYSCALLS + "," + PROC_SYSCALLS).split(",")
    lacks = NATIVE_TABLE_LACKS.get(machine, set()) if arch == "b64" else set()
    return ",".join(n for n in names if n not in lacks)


# The observer runs as root and must never execute a program found through a search path or a variable the build (or
# whoever started the run) could shape. Each helper is resolved once, to an absolute path in the system directories
# below; a helper that is not there stops the run before any audit rule is installed. Only a non-root observer
# (tests, with stubs) may point OBSERVE_TEST_HELPER_PATH elsewhere; a root observer ignores the environment.
TRUSTED_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
_helpers = {}


def helper(name):
    """The absolute path of a trusted helper program, or raises FileNotFoundError."""
    if name not in _helpers:
        path = TRUSTED_PATH
        if os.geteuid() != 0 and os.environ.get("OBSERVE_TEST_HELPER_PATH"):
            path = os.environ["OBSERVE_TEST_HELPER_PATH"]
        found = shutil.which(name, path=path)
        if not found or not os.path.isabs(found):
            raise FileNotFoundError(f"{name} is not in {path}")
        _helpers[name] = found
    return _helpers[name]


PRIV_ENV = {"PATH": TRUSTED_PATH, "LC_ALL": "C"}


def run_priv(argv, **kw):
    """Run a privileged helper: argv[0] is an absolute path from helper(), the environment is the fixed PRIV_ENV and
    never anything the observer or the build inherited (LD_LIBRARY_PATH, LD_PRELOAD, PATH), and stdin is /dev/null: a
    pipe the runner handed the observer would otherwise be read by ausearch as its audit input and could block it
    while rules are installed. The one place a helper is started."""
    # with stdout=<file> the output goes to the caller's (bounded) file and only stderr is read back
    opts = {"stderr": subprocess.PIPE} if "stdout" in kw else {"capture_output": True}
    return subprocess.run(argv, env=dict(PRIV_ENV), stdin=subprocess.DEVNULL, text=True, **opts, **kw)


def audit_status():
    try:
        out = run_priv([helper("auditctl"), "-s"], check=True).stdout
    except (OSError, subprocess.CalledProcessError) as e:
        return {"error": str(e)}
    st = {}
    for line in out.splitlines():
        k, _, v = line.partition(" ")
        st[k] = v.strip()
    return st


BUILD_TIMEOUT = float(os.environ.get("OBSERVE_BUILD_TIMEOUT", str(4 * 3600)))   # seconds the build may run
STOP_GRACE = 5.0   # seconds each signal gets to empty the build's tree

FLUSH_TIMEOUT = float(os.environ.get("OBSERVE_FLUSH_TIMEOUT", "30"))


def create_marker(dfd, name):
    """Create the empty marker file `name` in the verified output directory (by descriptor, exclusive, no link
    followed). The observer's own open of it is what lands in the audit log."""
    os.close(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd))


def marker_seen(events, name):
    """True when the audit events hold this observer's own successful creation of the marker `name`. The name is a
    random token chosen after the build could not know it (the end marker, after the build stopped) or before it
    existed (the start marker), and the record must come from this process: a build cannot forge either."""
    me = os.getpid()
    return any(ev.get("pid") == me and ev.get("success") and p["nametype"] == "CREATE"
               and (p["name"] == name or p["name"].endswith("/" + name))
               for ev in events for p in ev["paths"])


# The most audit text one capture may hold. ausearch writes into a file in the run directory under RLIMIT_FSIZE, so a
# build that makes the log enormous costs a refused run, not the observer's memory (or the host's) while rules are on.
MAX_CAPTURE_BYTES = 512 * 1024 * 1024


def limit_file_size():
    """In the ausearch child, before exec: no file it writes may grow past MAX_CAPTURE_BYTES."""
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_CAPTURE_BYTES, MAX_CAPTURE_BYTES))


def collect_through_end_marker(runid, dfd, start_marker, timeout=None):
    """Collect the run's audit records only once auditd has written every record the build produced, and only if the
    capture still starts where the run did. While the rules are still installed the observer itself creates a marker
    with a random name; audit records are ordered by serial, so its PATH record in ausearch's output proves
    everything before it (the whole build tree, including descendants that ran during the stop grace period) has
    reached the log. The start marker, created before the build launched, must be in the same capture: when audit
    log rotation or retention dropped the head of the run the kernel's lost counter does not move, but the start
    marker is gone. Returns (raw, None), or (None, reason) when either marker is missing or ausearch fails: a head
    or tail that may be missing is not a witness. Both markers are removed."""
    end_marker = f".{runid}.{secrets.token_hex(16)}.end"
    create_marker(dfd, end_marker)
    deadline = time.time() + (FLUSH_TIMEOUT if timeout is None else timeout)
    reason = "end marker never reached the audit log"
    tmp_name = f".{runid}.ausearch"
    tmp = os.fdopen(os.open(tmp_name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd), "w+")
    try:
        while True:
            tmp.seek(0)
            tmp.truncate()
            try:
                res = run_priv([helper("ausearch"), "--input-logs", "-k", runid, "--raw"], stdout=tmp,
                               timeout=max(0.1, deadline - time.time()), preexec_fn=limit_file_size)
            except subprocess.TimeoutExpired:
                return None, "ausearch did not answer before the flush deadline"
            tmp.flush()
            if os.fstat(tmp.fileno()).st_size >= MAX_CAPTURE_BYTES:
                return None, f"the audit capture reached {MAX_CAPTURE_BYTES} bytes; refusing a capture that large"
            if res.returncode != 0:   # includes "<no matches>": the marker open itself matches the rules
                reason = f"ausearch rc={res.returncode}: {(res.stderr or '').strip()}"
            else:
                tmp.seek(0)
                raw = tmp.read()
                events = parse_raw(raw)
                if marker_seen(events, end_marker):
                    if not marker_seen(events, start_marker):
                        return None, ("the start marker, created before the build launched, is not in the capture: the "
                                      "head of the run was dropped (audit log rotation or retention), so the capture is incomplete")
                    return raw, None
                reason = "end marker never reached the audit log"
            if time.time() >= deadline:
                return None, reason
            time.sleep(0.2)
    finally:
        tmp.close()
        for name in (end_marker, start_marker, tmp_name):
            try:
                os.unlink(name, dir_fd=dfd)
            except OSError:
                pass


def become_subreaper():
    """Orphaned descendants of the build reparent to this process instead of init, so a child that called
    setsid() or setpgid() and then lost its parent is still ours to find and stop. True when registered (and on
    platforms without the call, where there is nothing to register); False when prctl failed, because a run without
    it would let a double-forked descendant escape both cleanup passes and keep touching files after the witness."""
    if not sys.platform.startswith("linux"):
        return True
    try:
        return ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) == 0   # PR_SET_CHILD_SUBREAPER
    except (OSError, AttributeError):
        return False


def descendants():
    """Every live (non-zombie) process descended from this one, found by walking /proc parent links: process
    groups and sessions do not matter, so a setsid() daemon is found as long as its ancestry reaches us."""
    ppid, state = {}, {}
    names = os.listdir("/proc")   # an unreadable /proc raises: "nothing left" must not be guessed
    for n in names:
        if not n.isdigit():
            continue
        try:
            with open(f"/proc/{n}/stat", "rb") as f:   # bytes: a process name need not be UTF-8
                rest = f.read().rsplit(b")", 1)[1].decode("ascii", "replace").split()
        except (OSError, IndexError):
            continue
        state[int(n)], ppid[int(n)] = rest[0], int(rest[1])
    found, frontier = [], [os.getpid()]
    while frontier:
        parent = frontier.pop()
        for pid, pp in ppid.items():
            if pp == parent and pid not in found:
                found.append(pid)
                frontier.append(pid)
    return found, state


def existing_rules():
    """The exit-filter rules already installed, as auditctl -l lists them. The kernel stops at the first exit rule
    that matches, so an earlier rule (another key, or a watch) can take a build's read before ours sees it, and
    ausearch -k <runid> would then miss it while the end marker still arrives. Returns (rules, None), or
    (None, reason) when the listing cannot be read."""
    try:
        res = run_priv([helper("auditctl"), "-l"])
    except OSError as e:
        return None, str(e)
    if res.returncode != 0:
        return None, f"auditctl -l rc={res.returncode}: {(res.stderr or '').strip()}"
    return [l.strip() for l in res.stdout.splitlines() if l.strip().startswith(("-a", "-w"))], None


def write_private(path, text, dir_fd=None):
    """Create path readable only by its owner from the first byte: audit.raw holds the command line of every
    process the rules matched, host-wide, before the build filter, and must never be world-readable."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    with os.fdopen(fd, "w") as f:
        f.write(text)


# Held from before the audit snapshot through restore: two captures on one host would each see an empty rule
# list, and the first one's rules would then take the second build's reads under the first one's key.
# Root (the only identity that can install rules) locks under /run; a non-root run (stubbed auditctl, tests) uses a
# per-uid file in the temp dir, since it cannot create one under /run.
LOCK_PATH = "/run/tracecheck-observe.lock" if os.geteuid() == 0 else (
    os.environ.get("OBSERVE_LOCK") or os.path.join(tempfile.gettempdir(), f"tracecheck-observe-{os.geteuid()}.lock"))   # root ignores the environment


ARTIFACTS = ("observer.json", "audit.lost.json", "audit.raw")


def cmd_run(args):
    # As root the build would inherit audit control and could rewrite the rules that witness it, or the artifacts.
    root = os.geteuid() == 0
    if root and not args.build_user:
        print("observe: running as root, so the build would hold audit control over its own witness; pass "
              "--build-user <unprivileged user> to run it as that user; nothing was changed", file=sys.stderr)
        return 2
    if args.build_user:
        try:
            if pwd.getpwnam(args.build_user).pw_uid == 0:
                print(f"observe: --build-user {args.build_user!r} is uid 0, which holds audit control over its own "
                      "witness; nothing was changed", file=sys.stderr)
                return 2
        except KeyError:
            print(f"observe: no such user {args.build_user!r}; nothing was changed", file=sys.stderr)
            return 2
    lock = os.fdopen(os.open(LOCK_PATH, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600), "a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return _run_in_dir(args, root)
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


# Where the observer keeps its runs. Root only: a non-root observer (tests, with stub helpers) may point
# OBSERVE_TEST_OUT_ROOT elsewhere; a root observer ignores the environment.
OUT_ROOT = "/run/tracecheck"


def out_root():
    if os.geteuid() != 0 and os.environ.get("OBSERVE_TEST_OUT_ROOT"):
        return os.environ["OBSERVE_TEST_OUT_ROOT"]
    return OUT_ROOT


def create_out_dir(runid):
    """Create this run's output directory and return an open descriptor on it, or (None, why). The parent is made
    0700 if missing, then must be a real directory the observer owns that nobody else can write; the run's directory
    is made exclusively (a leftover or planted name refuses), 0700, and every later access goes through the
    descriptor. The build user cannot enter either directory, so it can neither rename nor read them."""
    root = out_root()
    try:
        os.makedirs(root, mode=0o700, exist_ok=True)
        pfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as e:
        return None, f"cannot open the output root {root!r} ({e})"
    try:
        st = os.fstat(pfd)
        if st.st_uid != os.getuid() or st.st_mode & 0o022:
            return None, f"the output root {root!r} is not owned by the observer or is writable by others"
        os.mkdir(runid, 0o700, dir_fd=pfd)
        fd = os.open(runid, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=pfd)
    except OSError as e:
        return None, f"cannot create the run directory under {root!r} ({e})"
    finally:
        os.close(pfd)
    if os.fstat(fd).st_uid != os.getuid():
        os.close(fd)
        return None, "the run directory is not owned by the observer"
    return fd, None


# What a build is given when it runs as another user: the credentials the observer was started with (cloud keys,
# tokens) must not ride along. --pass-env names the extras.
BUILD_ENV_BASE = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TERM", "TMPDIR", "CI", "SOURCE_DATE_EPOCH")


def build_env(extra, build_user=None):
    env = {k: os.environ[k] for k in BUILD_ENV_BASE + tuple(extra) if k in os.environ}
    pw = pwd.getpwnam(build_user) if build_user else pwd.getpwuid(os.getuid())
    env.update({"HOME": pw.pw_dir, "USER": pw.pw_name, "LOGNAME": pw.pw_name})
    return env


def no_new_privs():
    """In the child, before exec: PR_SET_NO_NEW_PRIVS. Raises when the kernel refuses, so the build does not start."""
    if not sys.platform.startswith("linux"):
        return
    if ctypes.CDLL(None, use_errno=True).prctl(38, 1, 0, 0, 0) != 0:
        raise OSError("prctl(PR_SET_NO_NEW_PRIVS) failed")


def launch_build(cmd, env, build_user):
    """Start the build in its own session with exactly this environment, as the build user when there is one. The
    only Popen in this file."""
    drop = {"user": build_user, "group": pwd.getpwnam(build_user).pw_gid, "extra_groups": []} if build_user else {}
    # The build is given no descriptor of the observer's: stdin, stdout and stderr are /dev/null, because a descriptor a
    # runner handed the root observer (an appended log, a pipe) stays writable after the drop to the build user. A build
    # that wants a log writes it itself (sh -c 'make >build.log 2>&1'). no_new_privs is
    # set in the child before exec, so setuid binaries and sudo cannot hand the build root back (the build user may
    # have a sudoers grant, or the image a setuid helper); the prctl needs no privilege.
    return subprocess.Popen(cmd, start_new_session=True, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, close_fds=True, preexec_fn=no_new_privs, **drop)


# io_uring opens are audited by a separate kernel filter that the always,exit open rules never see: a build that
# reads its sources through io_uring would be missing from the witness while every marker still arrives and the lost
# counter stays put. The observer refuses unless the kernel can show the build has no io_uring. Linux 6.6+ exposes
# kernel.io_uring_disabled: 2 is off for everyone; 1 is off for everyone but members of kernel.io_uring_group (the
# build user must not be one, and -1 means no group). A kernel without the knob cannot show it, so it refuses.
KERNEL_SYSCTL = "/proc/sys/kernel"   # a non-root observer (tests) may point OBSERVE_TEST_SYSCTL_DIR elsewhere; root ignores it


def sysctl_dir():
    if os.geteuid() != 0 and os.environ.get("OBSERVE_TEST_SYSCTL_DIR"):
        return os.environ["OBSERVE_TEST_SYSCTL_DIR"]
    return KERNEL_SYSCTL


def io_uring_refusal():
    """Why the build could open files unseen through io_uring, or None when the kernel is shown to forbid it."""
    def read(path):
        try:
            with open(path) as f:
                return int(f.read().strip())
        except (OSError, ValueError):
            return None
    knob = os.path.join(sysctl_dir(), "io_uring_disabled")
    disabled = read(knob)
    if disabled is None:
        return (f"{knob} is unreadable (kernel older than 6.6, or no /proc), so io_uring cannot be shown to be off "
                "and a build could open files through it unseen by the audit rules")
    if disabled >= 2:
        return None
    if disabled == 1 and read(os.path.join(sysctl_dir(), "io_uring_group")) == -1:
        return None
    return (f"io_uring is enabled for the build (io_uring_disabled={disabled}); its opens are not audited by the open rules. "
            "Set kernel.io_uring_disabled=2 (or 1 with no kernel.io_uring_group) on the observing host")


MIN_BACKLOG = 8192
MIN_LOG_FREE_BYTES = 1 << 30
AUDITD_CONF = "/etc/audit/auditd.conf"
# auditd actions allowed for what happens when the audit log fills, errors or hits max_log_file: logging stays on, the
# host stays up. Anything else (suspend, halt, single, exec, a missing key whose default is suspend) is refused: a build
# that makes the log grow could otherwise switch off or stop host-wide auditing.
SAFE_AUDITD_ACTIONS = {"ignore", "syslog", "email", "rotate", "keep_logs"}
# max_log_file_action = rotate lets a build that writes enough audit data push earlier security records out of the log
# set. It is accepted only on a dedicated observer worker whose retention is sized so that cannot happen inside one run
# (see runbook): at least MIN_NUM_LOGS files, and the whole rotated set fits in the log filesystem's free space. keep_logs
# never deletes history and is the preferred setting.
MIN_NUM_LOGS = 5
AUDITD_ACTION_KEYS = ("disk_full_action", "disk_error_action", "space_left_action", "admin_space_left_action", "max_log_file_action")
# A build user in one of these groups holds, or can trivially gain, more than "an unprivileged user".
POWERFUL_GROUPS = {"root", "wheel", "sudo", "admin", "adm", "docker", "disk", "audit", "shadow", "lxd", "kvm", "libvirt"}


def auditd_conf_dir():
    if os.geteuid() != 0 and os.environ.get("OBSERVE_TEST_AUDITD_CONF"):
        return os.environ["OBSERVE_TEST_AUDITD_CONF"]
    return AUDITD_CONF


def audit_log_free(conf):
    """Free bytes on the filesystem holding auditd's log (log_file from auditd.conf, else the default), or None."""
    path = "/var/log/audit/audit.log"
    for line in conf.splitlines():
        k, _, v = line.partition("=")
        if k.strip().lower() == "log_file" and v.strip():
            path = v.strip()
    d = os.path.dirname(path) or "/"
    if os.geteuid() != 0 and os.environ.get("OBSERVE_TEST_AUDIT_LOG_DIR"):
        d = os.environ["OBSERVE_TEST_AUDIT_LOG_DIR"]
    try:
        st = os.statvfs(d)
    except OSError:
        return None
    return st.f_bavail * st.f_frsize


def rotate_refusal(conf, free):
    """Why max_log_file_action = rotate cannot be trusted not to rotate pre-existing history away, or None."""
    vals = {}
    for line in conf.splitlines():
        k, _, v = line.partition("=")
        vals[k.strip().lower()] = v.strip()
    try:
        num, size_mb = int(vals["num_logs"]), int(vals["max_log_file"])
    except (KeyError, ValueError):
        return ("auditd.conf has max_log_file_action = rotate without a readable num_logs and max_log_file, so how much "
                "history survives a busy build is unknown; set max_log_file_action = keep_logs on the observing host")
    if num < MIN_NUM_LOGS or size_mb <= 0:
        return (f"auditd.conf rotates after {size_mb} MiB keeping num_logs = {num} (need at least {MIN_NUM_LOGS}): a build could "
                "rotate earlier audit records away; set max_log_file_action = keep_logs or raise num_logs")
    if size_mb * num * (1 << 20) > free:
        return (f"num_logs * max_log_file ({num} x {size_mb} MiB) exceeds the {free} bytes free on the audit log filesystem, "
                "so the rotated set cannot be retained; set max_log_file_action = keep_logs or size the filesystem to the set")
    return None


def shared_with_build(conf, build_user):
    """A directory the build can write that sits on the audit log's filesystem, or None. A build that shares the log
    filesystem can fill it, let auditd drop records without moving the lost counter, and free it again: the log must
    be on a filesystem the build's home, TMPDIR, /tmp, /var/tmp and working directory are not on."""
    path = "/var/log/audit/audit.log"
    for line in conf.splitlines():
        k, _, v = line.partition("=")
        if k.strip().lower() == "log_file" and v.strip():
            path = v.strip()
    log_dir = os.path.dirname(path) or "/"
    if os.geteuid() != 0 and os.environ.get("OBSERVE_TEST_AUDIT_LOG_DIR"):
        log_dir = os.environ["OBSERVE_TEST_AUDIT_LOG_DIR"]
    try:
        log_dev = os.stat(log_dir).st_dev
    except OSError:
        return log_dir
    home = pwd.getpwnam(build_user).pw_dir if build_user else pwd.getpwuid(os.getuid()).pw_dir
    for d in (home, os.environ.get("TMPDIR"), "/tmp", "/var/tmp", os.getcwd()):
        try:
            if d and os.stat(d).st_dev == log_dev:
                return d
        except OSError:
            continue
    return None


def host_preflight(before, build_user):
    """Why this host is not one the observer will install host-wide rules on, or None. Read-only: every check reads
    a setting the observer then leaves alone (the operator sets it once), so none of them is a mutation a build could
    steer. Checked before the first change."""
    if before.get("enabled") == "2":
        return "audit is locked (enabled 2): rules cannot be installed until the next reboot"
    try:
        backlog = int(before["backlog_limit"])
    except (KeyError, ValueError):
        return "the audit backlog limit is unreadable"
    if backlog < MIN_BACKLOG:
        return (f"the audit backlog limit is {backlog}, below {MIN_BACKLOG}: a parallel build would overflow it and the run "
                f"would only ever be refused; set it (auditctl -b {MIN_BACKLOG} or audit.rules) on the observing host")
    try:
        with open(auditd_conf_dir()) as f:
            conf = f.read()
    except OSError as e:
        return f"{auditd_conf_dir()} is unreadable ({e}), so the host's disk-full behaviour cannot be shown safe"
    free = audit_log_free(conf)
    if free is None or free < MIN_LOG_FREE_BYTES:
        return (f"the audit log filesystem has {'an unreadable amount' if free is None else str(free) + ' bytes'} free, below "
                f"{MIN_LOG_FREE_BYTES}: a build could fill it and auditd would drop records without moving the lost counter")
    shared = None if (os.geteuid() != 0 and os.environ.get("OBSERVE_TEST_ALLOW_SHARED_LOG_FS")) else shared_with_build(conf, build_user)
    if shared:
        return (f"{shared} is on the same filesystem as the audit log, so the build could fill it and free it again while "
                "auditd drops records without moving the lost counter; put /var/log/audit on its own filesystem")
    actions = {}
    for line in conf.splitlines():
        k, _, v = line.partition("=")
        if k.strip().lower() in AUDITD_ACTION_KEYS:
            actions[k.strip().lower()] = v.strip().lower()
    if actions.get("max_log_file_action") == "rotate":
        why = rotate_refusal(conf, free)
        if why:
            return why
    # A write error on the audit log can drop one build record while the kernel's lost counter stays 0 and both markers
    # land, so a witness would silently miss a file. Nothing in the run can see that, so the host must make it loud: on
    # the dedicated observer worker disk_error_action is halt or single (the worker stops, no witness is published).
    if actions.get("disk_error_action") not in ("halt", "single"):
        return (f"auditd.conf has disk_error_action = {actions.get('disk_error_action', '(unset, so its default)')!r}; on the "
                "dedicated observer worker it must be halt or single, so a log write error that drops a record stops the "
                "worker instead of leaving a witness that misses a file")
    for k in AUDITD_ACTION_KEYS:
        if k == "disk_error_action":
            continue
        if actions.get(k) not in SAFE_AUDITD_ACTIONS:
            return (f"auditd.conf has {k} = {actions.get(k, '(unset, so its default)')!r}; it must be one of "
                    f"{', '.join(sorted(SAFE_AUDITD_ACTIONS))}, or a build that fills the audit log could stop or suspend host-wide auditing")
    if build_user:
        pw = pwd.getpwnam(build_user)
        try:
            names = {grp.getgrgid(g).gr_name for g in os.getgrouplist(build_user, pw.pw_gid)}
        except (KeyError, OSError, OverflowError) as e:
            return f"the groups of {build_user!r} are unreadable ({e})"
        bad = sorted(names & POWERFUL_GROUPS)
        if bad:
            return f"--build-user {build_user!r} is in {', '.join(bad)}, which are not unprivileged"
    return None


def untrusted_install(path=None):
    """Why this observer's own files are not safe to run as root, or None. A root process that imports Python modules
    from a directory somebody else can write runs that code as root: the directory holding this script (first on
    sys.path) and every ancestor must be owned by root and writable by no one else. Checked before anything changes;
    a non-root observer (tests, stub helpers) is not asked."""
    if os.geteuid() != 0:
        return None
    d = os.path.dirname(os.path.realpath(path or __file__))
    while True:
        st = os.lstat(d)
        if st.st_uid != 0 or st.st_mode & 0o022:
            return (f"{d} is owned by uid {st.st_uid} with mode {oct(st.st_mode & 0o7777)}: the observer's own code must be "
                    "installed where only root can write (a root-owned copy outside the build checkout)")
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent


def _run_in_dir(args, root):
    # Every program the run will execute as root resolves to an absolute path before any audit state is touched or a
    # directory is made.
    try:
        for name in ("auditctl", "ausearch"):
            helper(name)
    except FileNotFoundError as e:
        print(f"observe: {e}; nothing was changed", file=sys.stderr)
        return 2
    why = untrusted_install()
    if why:
        print(f"observe: {why}; nothing was changed", file=sys.stderr)
        return 2
    why = io_uring_refusal()
    if why:
        print(f"observe: {why}; nothing was changed", file=sys.stderr)
        return 2
    runid = f"tc-{int(time.time())}-{os.getpid()}"
    dfd, why = create_out_dir(runid)
    if dfd is None:
        print(f"observe: {why}; nothing was changed", file=sys.stderr)
        return 2
    out = os.path.join(out_root(), runid)
    print(f"observe: output directory {out}", file=sys.stderr)
    try:
        return _capture(args, root, dfd, runid, out)
    finally:
        os.close(dfd)


def _capture(args, root, dfd, runid, out):
    before = audit_status()
    # restore() puts these values back; without them a run would change the host's audit settings and leave them changed.
    missing = [k for k in ("lost", "backlog_limit", "failure") if not before.get(k)]
    if missing:
        print(f"observe: cannot snapshot the audit configuration ({before.get('error') or 'missing ' + ', '.join(missing)}); "
              "nothing was changed", file=sys.stderr)
        return 2
    # failure 2 is "panic when audit cannot keep up": with host-wide open and exec rules and no backlog wait, an
    # ordinary build could take the host down, and the lost check below runs too late to prevent it. Refuse it, and an
    # unreadable mode, before the first mutation.
    if before["failure"] not in ("0", "1"):
        print(f"observe: the audit failure mode is {before['failure']!r}, not 0 (silent) or 1 (printk); with 2 (panic) a build "
              "that outruns auditd could panic the host; nothing was changed", file=sys.stderr)
        return 2
    why = host_preflight(before, args.build_user)
    if why:
        print(f"observe: {why}; nothing was changed", file=sys.stderr)
        return 2
    if not become_subreaper():
        print("observe: cannot become a child subreaper (prctl PR_SET_CHILD_SUBREAPER failed); a descendant that "
              "double-forks could outlive the build unseen; nothing was changed", file=sys.stderr)
        return 2
    present, err = existing_rules()
    if present is None:
        print(f"observe: cannot list the installed audit rules ({err}); nothing was changed", file=sys.stderr)
        return 2
    if present:
        print("observe: audit rules are already installed, and the first exit rule that matches takes the record "
              "under its own key, so the capture could miss a build read and still look complete; remove them first "
              "(auditctl -D) or run on a host without them; nothing was changed:\n  " + "\n  ".join(present),
              file=sys.stderr)
        return 2
    # The observer only ever adds and removes its own two rules. It does not tune the host's backlog: --backlog_wait_time 0
    # makes the kernel drop other records during a burst, and a hostile build must not be able to steer host-wide audit
    # settings. A burst the host's own settings cannot absorb moves the lost counter, and the witness is refused.
    rules = []
    machine = platform.machine()
    for arch in ("b64", "b32"):
        rules.append([helper("auditctl"), "-a", "always,exit", "-F", f"arch={arch}", "-S", rule_syscalls(arch, machine), "-F", f"key={runid}"])

    installed = []   # the arch rules that went in: a failed delete of one of those is an error, of one that never went in is not

    def drop_rules():
        failed = []
        for arch in ("b64", "b32"):
            argv = [helper("auditctl"), "-d", "always,exit", "-F", f"arch={arch}", "-S", rule_syscalls(arch, machine), "-F", f"key={runid}"]
            try:
                res = run_priv(argv)
            except (OSError, subprocess.SubprocessError) as e:
                if arch in installed:
                    failed.append((" ".join(argv), str(e)))
                continue
            if res.returncode != 0 and arch in installed:
                failed.append((" ".join(argv), (res.stderr or "").strip()))
        return failed

    def restore():
        """Leave the host's audit config as we found it: our rules gone (the only thing this run changed). Every delete is
        attempted; the ones that failed are returned, because a host left auditing is not a clean run."""
        return drop_rules()

    def stop_build(proc):
        """The build runs in its own session (its pid is its process group), so a Ctrl-C at the terminal never
        reaches it and nothing else stops it once the observer is gone. The group is ended whether or not its leader
        still runs: a leader that exited can leave a background child (`sleep 300 &`), and one that obeyed SIGTERM can
        leave a descendant that ignores it. SIGTERM, then SIGKILL, each given up to 5 s for the group to empty; the
        leader is reaped either way. Returns True only when the whole tree is shown gone: a member that survived
        SIGKILL's deadline (uninterruptible I/O) may still act after collection, so the caller refuses the witness."""
        if proc is None:
            # A signal can land after Popen created the child and before this process held its handle: the
            # subreaper sweep still finds it.
            return stop_strays()
        pgid = proc.pid

        def reap_group():
            """A stopped background child of the build is a zombie of this process (its subreaper) until reaped, and
            killpg(pgid, 0) still answers for a zombie: left alone, the group never reads as empty. Reap what the
            group has already finished."""
            while True:
                try:
                    pid, _ = os.waitpid(-pgid, os.WNOHANG)
                except ChildProcessError:
                    return
                if pid == 0:
                    return

        def group_left():
            proc.poll()
            reap_group()
            try:
                os.killpg(pgid, 0)
            except ProcessLookupError:
                return False
            except PermissionError:
                return True
            return True

        for sig in (signal.SIGTERM, signal.SIGKILL):
            if not group_left():
                break
            try:
                os.killpg(pgid, sig)
            except ProcessLookupError:
                break
            deadline = time.time() + STOP_GRACE
            while group_left() and time.time() < deadline:
                time.sleep(0.05)
        gone = not group_left()
        try:
            proc.wait(timeout=STOP_GRACE)
        except subprocess.TimeoutExpired:
            gone = False
        return stop_strays() and gone

    def stop_strays():
        """A descendant that left the build's process group (setsid, setpgid) is not reached by killpg. Everything
        still descended from this process, found through /proc, is ended too: SIGTERM, then SIGKILL, and each
        victim reaped so a zombie never counts as alive. True when none is left; False when one outlived SIGKILL's
        deadline or /proc could not be read."""
        for sig in (signal.SIGTERM, signal.SIGKILL):
            deadline = time.time() + STOP_GRACE
            while True:
                try:
                    pids, state = descendants()
                except OSError:
                    return False
                for pid in pids:
                    if state.get(pid) == "Z":
                        try:
                            os.waitpid(pid, os.WNOHANG)
                        except ChildProcessError:
                            pass
                live = [p for p in pids if state.get(p) != "Z"]
                # A child forked after the /proc listing, and gone again before its stat was read, is not in it. This
                # process is the subreaper, so "no children at all" is the proof the tree is empty.
                if not live and no_children():
                    return True
                if sig == signal.SIGTERM and time.time() >= deadline:
                    break
                if sig == signal.SIGKILL and time.time() >= deadline:
                    return False
                for pid in live:
                    try:
                        os.kill(pid, sig)
                    except ProcessLookupError:
                        pass
                time.sleep(0.05)
        return False

    def no_children():
        """True when this process has no child left, after reaping every zombie one."""
        while True:
            try:
                pid, _ = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return True
            if pid == 0:
                return False

    def terminated(signum, _frame):
        raise SystemExit(128 + signum)

    # SIGTERM and SIGHUP would end the interpreter without running finally; as SystemExit they unwind like Ctrl-C.
    handlers = {sig: signal.signal(sig, terminated) for sig in (signal.SIGTERM, signal.SIGHUP)}
    proc = None
    finished = False
    after = {}
    restore_failed = []
    raw, collect_err = None, "build never started"
    start_marker = None
    # stop_build() and restore() run on success, failure and interruption (Ctrl-C, SIGTERM, SIGHUP): neither the
    # build nor host-wide open/exec auditing may outlive the observer.
    try:
        # A rule that did not install (audit locked, no CAP_AUDIT_CONTROL, unknown syscall) would yield an empty,
        # usable-looking witness. Refuse instead.
        for r in rules:
            res = run_priv(r)
            if res.returncode != 0:
                print(f"observe: audit setup failed: {' '.join(r)}: {(res.stderr or '').strip()}", file=sys.stderr)
                return 2
            if r[1] == "-a":
                installed.append(r[4].split("=", 1)[1])
        cmd = list(args.command)
        # The start marker: created, with the rules on, before the build can run (see collect_through_end_marker).
        start_marker = f".{runid}.{secrets.token_hex(16)}.start"
        create_marker(dfd, start_marker)
        t0 = time.time()
        # Every launch, with or without --build-user: the observer's own credentials never ride into the build, and
        # the build's environment reaches it through Popen(env=), never an argv.
        proc = launch_build(cmd, build_env(args.pass_env, args.build_user), args.build_user)
        root_pid = proc.pid
        try:
            rc = proc.wait(timeout=BUILD_TIMEOUT)
        except subprocess.TimeoutExpired:
            # A build that never exits would keep host-wide rules and the lock for good: stop it, restore, publish nothing.
            collect_err = f"the build ran past its {BUILD_TIMEOUT:g}s deadline and was stopped"
            raise SystemExit(f"observe: {collect_err}; not writing a witness")
        if rc < 0:   # killed by signal N: the shell's 128+N
            rc = 128 - rc
        wall = time.time() - t0
        finished = True
    finally:
        # A second signal must not cut the cleanup short.
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, signal.SIG_IGN)
        try:
            stopped = stop_build(proc)
            if finished and not stopped:
                collect_err = "a process of the build tree outlived SIGKILL (or /proc was unreadable); its last activity may be outside the capture"
            elif finished:
                # With the build tree gone and the rules still on: wait for auditd to have written the tail.
                raw, collect_err = collect_through_end_marker(runid, dfd, start_marker)
            # Sampled once the build tree is gone and auditing is still on: a descendant that kept opening files
            # during the termination grace period is counted, so the loss delta covers every record the rules saw.
            after = audit_status()
        finally:
            restore_failed = restore()
            # Reported here, not after the block: a setup failure returns from inside the try, past anything below.
            for cmd, err in restore_failed:
                print(f"observe: cleanup failed, the host's audit configuration may still be changed: {cmd}: {err}", file=sys.stderr)
            for sig, h in handlers.items():
                signal.signal(sig, h)
            signal.signal(signal.SIGINT, signal.default_int_handler)
    if restore_failed:
        return 2
    if raw is None:
        print(f"observe: audit collection failed: {collect_err}", file=sys.stderr)
        return 2
    # The loss counter is what says the capture is complete: a final snapshot that failed or carries no integer
    # "lost" cannot be told from a lossless run, so it publishes nothing.
    try:
        final_lost, first_lost = int(after["lost"]), int(before["lost"])
        if not after["backlog_limit"]:
            raise KeyError("backlog_limit")
    except (KeyError, ValueError):
        print(f"observe: the final audit status is unusable ({after.get('error') or 'no integer lost counter'}); capture "
              "completeness cannot be established; not writing a witness", file=sys.stderr)
        return 2
    # Loss is read before anything is published: a capture that lost records is not a witness of the build, whether or
    # not the missing ones were this build's, and a witness carrying audit_lost > 0 would be consumed as if usable.
    if final_lost != first_lost:
        print(f"observe: the audit subsystem lost {final_lost - first_lost} record(s) during the run (lost {first_lost} -> "
              f"{final_lost}); the capture may be missing build activity; not writing a witness", file=sys.stderr)
        return 2
    try:
        with open(auditd_conf_dir()) as f:
            end_free = audit_log_free(f.read())
    except OSError:
        end_free = None
    if end_free is None or end_free < MIN_LOG_FREE_BYTES:
        print("observe: the audit log filesystem is nearly full after the run, so auditd may have dropped records without "
              "moving the lost counter; not writing a witness", file=sys.stderr)
        return 2
    write_private("audit.raw", raw, dfd)
    events = parse_raw(raw)
    # The root's tree already holds every descendant, so it is walked once.
    files = distinct_files(events, root_pid=root_pid)
    # Records that all lie outside the build's tree are no witness of it: an unrecognized record format or rules
    # that matched other processes would otherwise publish "this build opened nothing".
    if files["root_ambiguous"]:
        print(f"observe: pid {root_pid} appears under more than one parent in the capture; it was reused, so no witness "
              "of the build's tree can be told from another process's; not writing a witness", file=sys.stderr)
        return 2
    if files["events"] == 0:
        print(f"observe: no audit record of the build's own process tree (pid {root_pid}) among {len(events)} parsed "
              "events; not writing a witness", file=sys.stderr)
        return 2
    lost = {"before": before.get("lost"), "after": after.get("lost"), "backlog_limit": after.get("backlog_limit"),
            "delta": final_lost - first_lost}
    write_private("audit.lost.json", json.dumps(lost, indent=1), dfd)
    files.update({"runid": runid, "exit": rc, "wall_s": round(wall, 2), "audit_lost": lost["delta"], "root_pid": root_pid,
                  "rules": [" ".join(shlex.quote(x) for x in r) for r in rules]})
    write_private("observer.json", json.dumps(files, indent=1), dfd)
    print(json.dumps({"out": out} | {k: files[k] for k in ("runid", "exit", "wall_s", "audit_lost", "events")} | {"reads": len(files["reads"]), "writes": len(files["writes"])}))
    return rc


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--build-user", help="run the build as this unprivileged user (required when the observer runs as root)")
    r.add_argument("--pass-env", action="append", default=[], metavar="NAME",
                   help="environment variable to hand the build besides the minimal base set (repeatable); with --build-user nothing else is inherited")
    r.add_argument("command", nargs=argparse.REMAINDER)
    r.set_defaults(fn=cmd_run)
    args = ap.parse_args(argv)
    if args.command and args.command[0] == "--":
        args.command = args.command[1:]
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
