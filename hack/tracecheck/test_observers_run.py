# jade:ring local
import os
import subprocess
import sys
import pathlib
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import observe  # noqa: E402
import observe_run  # noqa: E402


SAFE_CONF = ("disk_full_action = SYSLOG\ndisk_error_action = halt\nspace_left_action = email\n"
             "admin_space_left_action = ignore\nmax_log_file_action = KEEP_LOGS\n")


class TestRunCollection(unittest.TestCase):
    """cmd_run must refuse to publish a witness when audit setup or collection failed."""

    ROOT_EXEC = 'type=SYSCALL msg=audit(1.0:1): arch=c000003e syscall=59 success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=0 ppid=1 pid=4242 ses=1 key="k"\n'

    def _run(self, fail, wait_raises=None, calls=None, raw=None, machine="x86_64", on_killpg=None, marker_after=1, flush_timeout=0.3, io_uring=2, auditd_conf=None, log_free=None, untrusted=None, shared=None, live=None, subreaper=True, intercept=None, euid=None, build_user=None, popen_calls=None, popen_kw=False, order=None, drop_start=False, marker_pid=None, extra_args=()):
        from unittest import mock
        searches, out_dir = [], []
        def fake_run(argv, **kw):
            if calls is not None:
                calls.append(list(argv))
            if order is not None:
                order.append(("run", list(argv)))
            if intercept is not None:
                got = intercept(argv, **kw)
                if got is not None:
                    return got
            rc = 1 if fail(argv) else 0
            out = "enabled 1\nfailure 1\nlost 0\nbacklog_limit 8192\nbacklog_wait_time 60000\n" if argv[:2] == ["auditctl", "-s"] else ""
            if argv[0] == "ausearch" and not rc:
                searches.append(1)
                out = self.ROOT_EXEC if raw is None else (raw(len(searches)) if callable(raw) else raw)
                # the end marker the observer opened reaches the log only on the marker_after-th query (delayed delivery);
                # the start marker, opened before the build launched, is there from the first query (unless dropped)
                run_dirs = [d for d in os.listdir(out_dir[0]) if d.startswith("tc-")]
                for n in os.listdir(os.path.join(out_dir[0], run_dirs[0])) if run_dirs else ():
                    if not n.startswith(".tc-") or (n.endswith(".start") and drop_start) or (n.endswith(".end") and len(searches) < marker_after):
                        continue
                    if n.endswith((".start", ".end")):
                        out += f'type=SYSCALL msg=audit(9.0:{99 if n.endswith(".end") else 98}): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=c1 a2=0 a3=0 items=1 ppid=1 pid={marker_pid or os.getpid()} ses=1 key="k" SYSCALL=openat\ntype=PATH msg=audit(9.0:{99 if n.endswith(".end") else 98}): item=0 name="{n}" nametype=CREATE\n'
            if kw.get("check") and rc:
                raise subprocess.CalledProcessError(rc, argv)
            if hasattr(kw.get("stdout"), "write"):   # run_priv(stdout=file): the helper writes its output there
                kw["stdout"].write(out)
                out = None
            return subprocess.CompletedProcess(argv, rc, stdout=out, stderr="boom" if rc else "")
        proc = mock.Mock(pid=4242)
        proc.wait.return_value = 0
        if wait_raises is not None:
            proc.wait.side_effect = wait_raises
        def fake_popen(argv, **kw):
            if popen_calls is not None:
                popen_calls.append((list(argv), kw) if popen_kw else list(argv))
            return proc
        import subprocess
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        out = os.path.realpath(td.name)
        out_dir.append(out)
        with mock.patch.object(observe_run, "FLUSH_TIMEOUT", flush_timeout), mock.patch.object(observe_run, "STOP_GRACE", 0.05), mock.patch.object(observe_run.os, "kill"),mock.patch.object(observe_run.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(observe_run.subprocess, "Popen", side_effect=fake_popen), mock.patch.object(observe_run.time, "sleep"), \
             mock.patch.object(observe_run.os, "killpg", side_effect=on_killpg or ProcessLookupError), \
             mock.patch.object(observe_run, "descendants", **({"side_effect": live} if live else {"return_value": ([], {})})), mock.patch.object(observe_run, "become_subreaper", return_value=subreaper), \
             mock.patch.object(observe_run.platform, "machine", return_value=machine), mock.patch.object(observe_run, "helper", side_effect=lambda n: n):
            argv = ["run"] + (["--build-user", build_user] if build_user else []) + list(extra_args) + ["--", "true"]
            lock = os.path.join(out, ".lock")
            conf = os.path.join(out, ".auditd.conf")
            open(conf, "w").write(SAFE_CONF if auditd_conf is None else auditd_conf)
            sysctl = os.path.join(out, ".sysctl")
            os.mkdir(sysctl)
            open(os.path.join(sysctl, "io_uring_disabled"), "w").write(str(io_uring))
            open(os.path.join(sysctl, "io_uring_group"), "w").write("-1")
            free = iter(log_free) if isinstance(log_free, (list, tuple)) else None
            import contextlib
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(observe_run, "untrusted_install", return_value=untrusted))
                stack.enter_context(mock.patch.object(observe_run, "shared_with_build", return_value=shared))
                stack.enter_context(mock.patch.object(observe_run, "audit_log_free", side_effect=lambda conf: next(free) if free else (10**12 if log_free is None else log_free)))
                stack.enter_context(mock.patch.object(observe_run, "KERNEL_SYSCTL", sysctl))
                stack.enter_context(mock.patch.object(observe_run, "AUDITD_CONF", conf))
                stack.enter_context(mock.patch.object(observe_run, "LOCK_PATH", lock))
                stack.enter_context(mock.patch.object(observe_run, "OUT_ROOT", out))
                stack.enter_context(mock.patch.dict(os.environ, {"OBSERVE_TEST_OUT_ROOT": out}))
                stack.enter_context(mock.patch.object(observe_run.os, "getgrouplist", return_value=[]))
                stack.enter_context(mock.patch.object(observe_run.os, "geteuid", return_value=1000 if euid is None else euid))
                rc = observe_run.main(argv)
        runs = [d for d in os.listdir(out) if d.startswith("tc-")]
        assert len(runs) <= 1, runs
        self.last_out = os.path.join(out, runs[0]) if runs else out
        return rc, bool(runs) and os.path.exists(os.path.join(self.last_out, "observer.json"))

    def test_success_writes_the_witness(self):
        assert self._run(lambda a: False) == (0, True)

    def test_an_existing_audit_rule_refuses_before_any_change_and_writes_no_witness(self):
        """An exit rule already installed can match a build's read first, under its own key: ausearch -k runid would
        then miss the read while the end marker still arrives, and the witness would omit it with zero loss."""
        from unittest import mock
        calls = []
        real = observe_run.subprocess.run
        rules = "-a always,exit -F arch=b64 -S openat -F path=/etc/passwd -F key=other\n"
        def listing(argv, **kw):
            if argv[:2] == ["auditctl", "-l"]:
                return subprocess.CompletedProcess(argv, 0, stdout=rules, stderr="")
            return None
        rc, wrote = self._run(lambda a: False, calls=calls, intercept=listing)
        assert rc != 0 and not wrote
        assert not [c for c in calls if c[:2] in (["auditctl", "-a"], ["auditctl", "-b"])], calls

    def test_a_watch_rule_also_refuses(self):
        def listing(argv, **kw):
            if argv[:2] == ["auditctl", "-l"]:
                return subprocess.CompletedProcess(argv, 0, stdout="-w /etc/passwd -p r -k other\n", stderr="")
            return None
        rc, wrote = self._run(lambda a: False, intercept=listing)
        assert rc != 0 and not wrote

    def test_an_empty_rule_listing_proceeds(self):
        def listing(argv, **kw):
            if argv[:2] == ["auditctl", "-l"]:
                return subprocess.CompletedProcess(argv, 0, stdout="No rules\n", stderr="")
            return None
        assert self._run(lambda a: False, intercept=listing) == (0, True)

    def test_an_unreadable_rule_listing_refuses(self):
        rc, wrote = self._run(lambda a: a[:2] == ["auditctl", "-l"])
        assert rc != 0 and not wrote

    def test_the_raw_capture_is_readable_only_by_its_owner(self):
        """audit.raw holds every matching process's command line, host-wide, before the build filter."""
        old = os.umask(0o022)
        try:
            assert self._run(lambda a: False) == (0, True)
        finally:
            os.umask(old)
        mode = os.stat(os.path.join(self.last_out, "audit.raw")).st_mode & 0o777
        assert mode == 0o600, oct(mode)

    def test_root_without_a_build_user_refuses_before_any_change(self):
        """As root the build would inherit audit control and could rewrite the rules that witness it."""
        calls = []
        rc, wrote = self._run(lambda a: False, calls=calls, euid=0)
        assert rc != 0 and not wrote
        assert not [c for c in calls if c[0] == "auditctl" and c[1] != "-s"], calls

    def test_root_runs_the_build_as_the_build_user(self):
        popen = []
        assert self._run(lambda a: False, euid=0, build_user="nobody", popen_calls=popen, popen_kw=True) == (0, True)
        argv, kw = popen[0]
        assert kw.get("user") == "nobody" and kw.get("extra_groups") == [], kw

    def test_the_output_directory_is_private_when_run_as_root(self):
        assert self._run(lambda a: False, euid=0, build_user="nobody") == (0, True)
        assert os.stat(self.last_out).st_mode & 0o077 == 0, oct(os.stat(self.last_out).st_mode)

    def _lossy(self, delta):
        n = []
        def intercept(argv, **kw):
            if argv[:2] == ["auditctl", "-s"]:
                n.append(1)
                if len(n) >= 2:
                    return subprocess.CompletedProcess(argv, 0, stdout=f"failure 1\nlost {delta}\nbacklog_limit 8192\nbacklog_wait_time 60000\n", stderr="")
            return None
        return intercept

    def test_any_audit_loss_during_the_run_publishes_no_witness(self):
        """A capture that lost records is not a witness of the build: fail closed rather than publish audit_lost > 0."""
        rc, wrote = self._run(lambda a: False, intercept=self._lossy(1))
        assert rc == 2 and not wrote
        assert not os.path.exists(os.path.join(self.last_out, "audit.lost.json"))

    def test_a_lossless_run_still_publishes(self):
        assert self._run(lambda a: False, intercept=self._lossy(0)) == (0, True)

    def test_a_symlink_planted_at_an_artifact_name_is_never_written_through(self):
        """A build-owned output directory lets the build leave audit.lost.json as a symlink; the observer must not follow it."""
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        target = os.path.join(td.name, "victim")
        open(target, "w").write("keep")
        link = os.path.join(td.name, "observer.json")
        os.symlink(target, link)
        with self.assertRaises(OSError):
            observe_run.write_private(link, "pwned")
        assert open(target).read() == "keep"

    def test_an_output_directory_owned_by_someone_else_refuses_before_any_change(self):
        """Root must not witness into a directory the build user owns: it could swap entries for symlinks."""
        from unittest import mock
        calls = []
        real = os.fstat
        def foreign(fd):
            st = real(fd)
            return os.stat_result((st.st_mode,) + tuple(st)[1:4] + (st.st_uid + 1,) + tuple(st)[5:])
        with mock.patch.object(observe_run.os, "fstat", side_effect=foreign):
            rc, wrote = self._run(lambda a: False, calls=calls)
        assert rc == 2 and not wrote
        assert not [c for c in calls if c[0] == "auditctl" and c[1] != "-s"], calls

    def test_a_run_whose_start_marker_left_the_capture_publishes_no_witness(self):
        """Log rotation or retention can drop the head of a long build without moving the kernel's lost counter; the
        start marker, created before the build launched, shows it (#19343 round 4)."""
        rc, wrote = self._run(lambda a: False, drop_start=True)
        assert rc == 2 and not wrote

    def test_an_end_marker_record_from_another_process_is_not_the_end_marker(self):
        """The build could create a file with the marker's name; only this observer's own creation counts."""
        rc, wrote = self._run(lambda a: False, marker_pid=1)
        assert rc == 2 and not wrote

    def test_marker_names_are_unguessable_and_fresh_per_run(self):
        names = []
        real = observe_run.create_marker
        from unittest import mock
        def spy(dfd, name):
            names.append(name)
            return real(dfd, name)
        with mock.patch.object(observe_run, "create_marker", side_effect=spy):
            assert self._run(lambda a: False) == (0, True)
            assert self._run(lambda a: False) == (0, True)
        assert len(names) == 4 and len(set(names)) == 4 and all(len(n) > 40 for n in names), names

    def test_a_build_user_with_uid_zero_is_refused(self):
        calls = []
        rc, wrote = self._run(lambda a: False, calls=calls, euid=0, build_user="root")
        assert rc == 2 and not wrote
        assert not [c for c in calls if c[0] == "auditctl" and c[1] != "-s"], calls

    def test_the_build_gets_only_an_approved_environment(self):
        """An exported credential (AWS_SECRET_ACCESS_KEY ...) must not reach the untrusted build."""
        from unittest import mock
        popen = []
        with mock.patch.dict(os.environ, {"AWS_SECRET_ACCESS_KEY": "s3cret", "GITHUB_TOKEN": "t", "PATH": "/usr/bin", "KEEP_ME": "1"}):
            assert self._run(lambda a: False, euid=0, build_user="nobody", popen_calls=popen, popen_kw=True)[0] == 0
        argv, kw = popen[0]
        env = kw.get("env")
        assert env is not None and "AWS_SECRET_ACCESS_KEY" not in env and "GITHUB_TOKEN" not in env and "KEEP_ME" not in env, env
        assert env.get("PATH") == "/usr/bin", env

    def test_pass_env_names_are_the_only_extras(self):
        from unittest import mock
        popen = []
        with mock.patch.dict(os.environ, {"AWS_SECRET_ACCESS_KEY": "s3cret", "KEEP_ME": "1"}):
            assert self._run(lambda a: False, euid=0, build_user="nobody", popen_calls=popen, popen_kw=True, extra_args=["--pass-env", "KEEP_ME"])[0] == 0
        env = popen[0][1]["env"]
        assert env.get("KEEP_ME") == "1" and "AWS_SECRET_ACCESS_KEY" not in env, env

    def test_the_build_environment_is_scrubbed_without_a_build_user_too(self):
        from unittest import mock
        popen = []
        with mock.patch.dict(os.environ, {"AWS_SECRET_ACCESS_KEY": "s3cret"}):
            assert self._run(lambda a: False, popen_calls=popen, popen_kw=True)[0] == 0
        assert "AWS_SECRET_ACCESS_KEY" not in popen[0][1]["env"]

    def test_a_child_forked_after_the_proc_listing_is_not_missed(self):
        """descendants() can list /proc just before a daemon forks and exits; the subreaper's own child table says
        whether anything is left."""
        from unittest import mock
        with mock.patch.object(observe_run.os, "waitpid", return_value=(0, 0)):
            rc, wrote = self._run(lambda a: False)
        assert rc == 2 and not wrote

    def test_every_helper_resolves_to_an_absolute_path_on_the_trusted_path(self):
        from unittest import mock
        observe_run._helpers.clear()
        self.addCleanup(observe_run._helpers.clear)
        with mock.patch.dict(os.environ, {"PATH": "/build/writable/bin:/usr/bin"}), mock.patch.object(observe_run.shutil, "which", return_value="/usr/sbin/auditctl") as which:
            os.environ.pop("OBSERVE_TEST_HELPER_PATH", None)
            assert observe_run.helper("auditctl") == "/usr/sbin/auditctl"
        assert which.call_args.kwargs["path"] == observe_run.TRUSTED_PATH

    def test_a_missing_helper_refuses_before_any_change(self):
        """No bare name ever reaches a privileged call: an absent helper stops the run before a rule is installed."""
        from unittest import mock
        calls = []
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        observe_run._helpers.clear()
        self.addCleanup(observe_run._helpers.clear)
        with mock.patch.object(observe_run.shutil, "which", return_value=None), mock.patch.object(observe_run.subprocess, "run", side_effect=lambda a, **k: calls.append(a)):
            with mock.patch.dict(os.environ, {"OBSERVE_TEST_OUT_ROOT": os.path.realpath(td.name)}):
                rc = observe_run.main(["run", "--", "true"])
        assert rc == 2 and not calls

    def test_a_root_observer_ignores_the_environment_for_helpers_and_the_lock(self):
        from unittest import mock
        observe_run._helpers.clear()
        self.addCleanup(observe_run._helpers.clear)
        with mock.patch.dict(os.environ, {"OBSERVE_TEST_HELPER_PATH": "/build/writable"}), \
             mock.patch.object(observe_run.os, "geteuid", return_value=0), \
             mock.patch.object(observe_run.shutil, "which", return_value="/usr/bin/x") as which:
            observe_run.helper("x")
        assert which.call_args.kwargs["path"] == observe_run.TRUSTED_PATH

    def test_a_second_observer_waits_for_the_host_lock_before_snapshotting(self):
        """Two captures on one host would each see an empty rule list, then one's rules would take the other's
        reads. The host-wide lock is held from before the snapshot through restore."""
        import fcntl
        order = []
        from unittest import mock
        real_flock = fcntl.flock
        def flock(fd, op):
            order.append(("flock", op))
            return real_flock(fd, op)
        calls = []
        with mock.patch.object(observe_run.fcntl, "flock", side_effect=flock):
            assert self._run(lambda a: False, calls=calls, order=order) == (0, True)
        kinds = [o[0] if o[0] == "flock" else o[1][:2] for o in order]
        first_lock = next(i for i, o in enumerate(order) if o == ("flock", fcntl.LOCK_EX))
        first_status = next(i for i, o in enumerate(order) if o[0] == "run" and o[1][:2] == ["auditctl", "-s"])
        last_restore = max(i for i, o in enumerate(order) if o[0] == "run" and o[1][:2] == ["auditctl", "-d"])
        unlock = next(i for i, o in enumerate(order) if o == ("flock", fcntl.LOCK_UN))
        assert first_lock < first_status and last_restore < unlock, kinds

    def test_rule_install_failure_is_an_error_and_writes_no_witness(self):
        rc, wrote = self._run(lambda a: a[:2] == ["auditctl", "-a"])
        assert rc != 0 and not wrote

    def test_ausearch_failure_is_an_error_and_writes_no_witness(self):
        rc, wrote = self._run(lambda a: a[0] == "ausearch")
        assert rc != 0 and not wrote

    def test_a_missing_end_marker_is_an_error_and_writes_no_witness(self):
        """The audit tail is only complete once the observer's own end marker is in the log: without it the capture
        may be missing the last records and must not be published as a witness with audit_lost 0."""
        rc, wrote = self._run(lambda a: False, marker_after=10**9)
        assert rc != 0 and not wrote

    def test_a_delayed_end_marker_is_waited_for_and_the_late_records_are_kept(self):
        late = ('type=SYSCALL msg=audit(5.0:7): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=0 a2=0 a3=0 items=1 ppid=4242 pid=4243 ses=1 key="k" SYSCALL=openat\n'
                'type=PATH msg=audit(5.0:7): item=0 name="/late/tail.h" nametype=NORMAL\n')
        # the late record exists only from the query that also carries the end marker
        assert self._run(lambda a: False, raw=lambda n: self.ROOT_EXEC + (late if n >= 3 else ""), marker_after=3, flush_timeout=30) == (0, True)
        import json
        reads = json.load(open(os.path.join(self.last_out, "observer.json")))["reads"]
        assert "/late/tail.h" in reads, reads

    def test_capture_without_the_build_s_records_is_an_error_and_writes_no_witness(self):
        """Records that all lie outside the build's tree (another process, or a format the parser dropped) are not
        an empty build: the observer refuses instead of publishing a witness that says nothing was opened."""
        other = 'type=SYSCALL msg=audit(1.0:1): arch=c000003e syscall=59 success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=0 ppid=1 pid=999 ses=1 key="k"\n'
        rc, wrote = self._run(lambda a: False, raw=other)
        assert rc != 0 and not wrote

    def test_node_prefixed_capture_writes_the_witness(self):
        assert self._run(lambda a: False, raw="node=build-7 " + self.ROOT_EXEC) == (0, True)

    def test_aarch64_native_rule_names_only_syscalls_its_table_has(self):
        """AArch64's native table has no open, creat, fork or vfork; a rule naming them is refused by auditctl and
        the observer would never start. The 32-bit (compat) rule keeps them."""
        calls = []
        assert self._run(lambda a: False, calls=calls, machine="aarch64") == (0, True)
        rules = {c[c.index("-F") + 1]: c[c.index("-S") + 1].split(",") for c in calls if c[:2] == ["auditctl", "-a"]}
        for gone in ("open", "creat", "fork", "vfork"):
            assert gone not in rules["arch=b64"], rules["arch=b64"]
            assert gone in rules["arch=b32"], rules["arch=b32"]
        for kept in ("openat", "openat2", "execve", "execveat", "clone", "clone3"):
            assert kept in rules["arch=b64"], rules["arch=b64"]
        # the rules removed are the rules added
        dropped = {c[c.index("-F") + 1]: c[c.index("-S") + 1].split(",") for c in calls if c[:2] == ["auditctl", "-d"]}
        assert dropped == rules, (dropped, rules)

    def test_x86_64_native_rule_names_the_whole_open_family(self):
        calls = []
        assert self._run(lambda a: False, calls=calls) == (0, True)
        b64 = next(c[c.index("-S") + 1].split(",") for c in calls if c[:2] == ["auditctl", "-a"] and "arch=b64" in c)
        for name in ("open", "creat", "fork", "vfork", "openat", "clone3"):
            assert name in b64, b64

    def _restored(self, calls):
        dropped = [c for c in calls if c[:2] == ["auditctl", "-d"]]
        assert len(dropped) == 2, calls
        # the run changed nothing but its own two rules: no backlog tuning goes in, so none is put back
        assert not [c for c in calls if c[:2] in (["auditctl", "-b"], ["auditctl", "--backlog_wait_time"])], calls

    def test_an_unreadable_audit_snapshot_changes_nothing_and_writes_no_witness(self):
        """No audit setting is touched when the first `auditctl -s` cannot be read: restore() would have nothing
        to put back, leaving the host's backlog settings changed after exit."""
        calls = []
        rc, wrote = self._run(lambda a: a[:2] == ["auditctl", "-s"], calls=calls)
        assert rc == 2 and not wrote
        assert [c for c in calls if c[0] == "auditctl" and c[:2] != ["auditctl", "-s"]] == [], calls

    def _status_run(self, status_text):
        calls = []
        def intercept(argv, **kw):
            if argv[:2] == ["auditctl", "-s"]:
                return subprocess.CompletedProcess(argv, 0, stdout=status_text, stderr="")
        rc, wrote = self._run(lambda a: False, calls=calls, intercept=intercept)
        return rc, wrote, calls

    def test_every_missing_snapshot_key_refuses_before_any_mutation(self):
        """For every key restore() or the safety check needs, a snapshot without it refuses the run before auditctl
        changes anything. Every precondition before the snapshot is controlled by the harness, so the refusal is this one."""
        full = {"failure": "failure 1\n", "lost": "lost 0\n", "backlog_limit": "backlog_limit 8192\n"}
        for key in full:
            status = "".join(v for k, v in full.items() if k != key)
            rc, wrote, calls = self._status_run(status)
            assert rc == 2 and not wrote, key
            assert calls == [["auditctl", "-s"]], (key, calls)

    def test_a_panic_on_audit_failure_host_refuses_before_any_mutation(self):
        """r3 critical: failure 2 panics the kernel when audit cannot keep up; host-wide rules with no backlog wait could do that."""
        for mode in ("2", "garbage"):
            rc, wrote, calls = self._status_run(f"failure {mode}\nlost 0\nbacklog_limit 8192\nbacklog_wait_time 60000\n")
            assert rc == 2 and not wrote and calls == [["auditctl", "-s"]], (mode, calls)
        for mode in ("0", "1"):
            rc, wrote, calls = self._status_run(f"failure {mode}\nlost 0\nbacklog_limit 8192\nbacklog_wait_time 60000\n")
            assert rc == 0 and wrote, mode

    def test_success_drops_rules_and_leaves_the_backlog_settings_alone(self):
        calls = []
        assert self._run(lambda a: False, calls=calls) == (0, True)
        self._restored(calls)

    def test_interrupt_drops_rules_and_leaves_the_backlog_settings_alone(self):
        calls = []
        with self.assertRaises(KeyboardInterrupt):
            self._run(lambda a: False, wait_raises=KeyboardInterrupt, calls=calls)
        self._restored(calls)

    def test_rule_install_failure_leaves_the_backlog_settings_alone(self):
        calls = []
        rc, _ = self._run(lambda a: a[:2] == ["auditctl", "-a"], calls=calls)
        assert rc != 0
        self._restored(calls)


class TestSweeps(TestRunCollection):
    def test_a_descendant_that_survives_sigkill_publishes_no_witness(self):
        """A descendant stuck in uninterruptible I/O outlives SIGKILL's deadline: its final activity may land after
        collection and rule removal, so capture is not complete and nothing is published (Codex, #19343). The rules
        are still removed."""
        calls = []
        rc, wrote = self._run(lambda a: False, calls=calls, live=lambda: ([777], {777: "D"}))
        assert rc == 2 and not wrote, calls
        assert len([c for c in calls if c[:2] == ["auditctl", "-d"]]) == 2, calls

    def test_an_unreadable_proc_publishes_no_witness(self):
        """If /proc cannot be listed, "no descendants left" is unknown, not true."""
        def broken():
            raise OSError("no /proc")
        rc, wrote = self._run(lambda a: False, live=broken)
        assert rc == 2 and not wrote

    def test_a_failed_final_audit_status_publishes_no_witness(self):
        """Capture completeness rests on the final loss counter: when only the second `auditctl -s` fails, the
        witness would carry audit_lost null and read as lossless (Codex, #19343)."""
        n = []

        def second_status_fails(a):
            if a[:2] == ["auditctl", "-s"]:
                n.append(1)
                return len(n) >= 2
            return False
        rc, wrote = self._run(second_status_fails)
        assert rc == 2 and not wrote and len(n) >= 2

    def test_a_final_audit_status_missing_or_malformed_in_any_field_publishes_no_witness(self):
        from unittest import mock
        real = observe_run.audit_status
        for key, bad in (("lost", None), ("lost", "x"), ("backlog_limit", None)):
            seen = []

            def status():
                seen.append(1)
                st = real()
                if len(seen) == 1:
                    return st
                st = dict(st)
                st.pop(key)
                if bad is not None:
                    st[key] = bad
                return st
            with mock.patch.object(observe_run, "audit_status", side_effect=status):
                rc, wrote = self._run(lambda a: False)
            assert rc == 2 and not wrote, (key, bad)

    def test_no_cleanup_command_fails_without_failing_the_run(self):
        """Every command that undoes the run's audit changes (both rule deletes): when it
        fails the host is left changed, so the run is an error and publishes no witness (#16208)."""
        def is_cleanup(a):
            return a[:2] == ["auditctl", "-d"] and "arch=b64" in a or a[:2] == ["auditctl", "-d"] and "arch=b32" in a
        targets = [lambda a: a[:2] == ["auditctl", "-d"] and "arch=b64" in a, lambda a: a[:2] == ["auditctl", "-d"] and "arch=b32" in a]
        assert self._run(lambda a: False)[0] == 0, "control: with every command succeeding the run publishes"
        for fail in targets:
            calls = []
            rc, wrote = self._run(fail, calls=calls)
            assert rc == 2 and not wrote, calls
            assert len([c for c in calls if is_cleanup(c)]) == 2, ("every cleanup step is attempted", calls)

    def test_no_artifact_of_an_earlier_run_survives_a_failed_run_in_the_same_directory(self):
        """Every artifact a run writes (#16208): a retry whose setup fails must not leave the previous run's witness
        where compare would read it as this run's."""
        rc, wrote = self._run(lambda a: a[:2] == ["auditctl", "-a"])
        assert rc == 2 and not wrote
        for n in observe_run.ARTIFACTS:
            assert not os.path.exists(os.path.join(self.last_out, n)), n

    def test_every_audit_status_sample_follows_the_build_stop_and_precedes_the_rule_drop(self):
        """Every `auditctl -s` after the first is taken once the build tree is stopped and while the rules are still
        installed, so a descendant's late opens count toward audit_lost (#16208)."""
        calls = []

        def killpg(pgid, sig):
            calls.append(["killpg", sig])
            raise ProcessLookupError
        assert self._run(lambda a: False, calls=calls, on_killpg=killpg)[0] == 0
        stop = next(i for i, c in enumerate(calls) if c[0] == "killpg")
        drop = next(i for i, c in enumerate(calls) if c[:2] == ["auditctl", "-d"])
        samples = [i for i, c in enumerate(calls) if c[:2] == ["auditctl", "-s"]]
        assert len(samples) >= 2
        for i in samples[1:]:
            assert stop < i < drop, (stop, i, drop)


class TestReviewOf19343(TestRunCollection):
    def test_a_zombie_in_the_build_group_is_reaped_and_does_not_cost_the_witness(self):
        """A stopped `sleep 300 &` child stays a zombie of the observer (its subreaper) until reaped, and killpg(pgid, 0)
        still answers for a zombie. The group is empty once the zombie is reaped; the witness must survive that."""
        from unittest import mock
        state = {"reaped": False, "calls": []}

        def waitpid(pid, opts):
            state["calls"].append(pid)
            if pid == -1:
                raise ChildProcessError   # no child of the observer is left
            if pid == -4242 and not state["reaped"]:
                state["reaped"] = True
                return (4300, 0)
            return (0, 0)

        def killpg(pgid, sig):
            if state["reaped"]:
                raise ProcessLookupError
            return None   # the zombie still answers

        with mock.patch.object(observe_run.os, "waitpid", side_effect=waitpid):
            assert self._run(lambda a: False, on_killpg=killpg) == (0, True)
        assert -4242 in state["calls"]

    def test_a_group_member_that_is_alive_after_sigkill_still_publishes_no_witness(self):
        from unittest import mock
        with mock.patch.object(observe_run.os, "waitpid", return_value=(0, 0)):
            rc, wrote = self._run(lambda a: False, on_killpg=lambda pgid, sig: None)
        assert rc != 0 and not wrote

    def test_a_subreaper_that_cannot_be_set_refuses_before_any_audit_change_and_writes_no_witness(self):
        calls = []
        rc, wrote = self._run(lambda a: False, calls=calls, subreaper=False)
        assert rc != 0 and not wrote
        assert not [c for c in calls if c[:2] == ["auditctl", "-a"] or c[:2] == ["auditctl", "-b"]], calls

    def test_become_subreaper_reports_a_failed_prctl(self):
        import ctypes
        from unittest import mock
        libc = mock.Mock()
        libc.prctl.return_value = -1
        with mock.patch.object(observe_run.sys, "platform", "linux"), mock.patch.object(ctypes, "CDLL", return_value=libc):
            assert observe_run.become_subreaper() is False
        libc.prctl.return_value = 0
        with mock.patch.object(observe_run.sys, "platform", "linux"), mock.patch.object(ctypes, "CDLL", return_value=libc):
            assert observe_run.become_subreaper() is True
        with mock.patch.object(observe_run.sys, "platform", "linux"), mock.patch.object(ctypes, "CDLL", side_effect=OSError("no libc")):
            assert observe_run.become_subreaper() is False


class TestPrivilegedSurface(TestRunCollection):
    """The three invariants of the threat model (observe_run.py docstring): one privileged call site with a fixed
    environment, the build's environment only through Popen(env=), and an output directory the observer makes."""

    SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "observe_run.py")

    def test_only_run_priv_and_launch_build_start_a_process(self):
        """A ninth call site cannot appear without this test failing: any other way to start a program is refused."""
        import re
        src = open(self.SRC).read()
        calls = re.findall(r"^.*\b(?:subprocess\.(?:run|Popen|call|check_call|check_output|getoutput|getstatusoutput)|"
                           r"os\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?)|pty\.spawn)\(.*$", src, re.M)
        assert len(calls) == 2, calls
        assert "subprocess.run(argv, env=dict(PRIV_ENV), stdin=subprocess.DEVNULL, text=True" in calls[0] and "subprocess.Popen(cmd, start_new_session=True, env=env" in calls[1], calls

    def test_every_privileged_helper_gets_the_fixed_environment_whatever_the_observer_inherited(self):
        """r8 critical: root-run auditctl/ausearch inherited LD_LIBRARY_PATH from the observer (and so from the build)."""
        from unittest import mock
        envs = []
        def intercept(argv, **kw):
            envs.append((argv[0], kw.get("env")))
            return None
        poison = {"LD_LIBRARY_PATH": "/checkout/lib", "LD_PRELOAD": "/checkout/evil.so", "PATH": "/checkout/bin", "AWS_SECRET_ACCESS_KEY": "x"}
        with mock.patch.dict(os.environ, poison):
            assert self._run(lambda a: False, intercept=intercept) == (0, True)
        assert envs and {n for n, _ in envs} == {"auditctl", "ausearch"}, envs
        for name, env in envs:
            assert env == {"PATH": observe_run.TRUSTED_PATH, "LC_ALL": "C"}, (name, env)

    def test_the_privileged_environment_is_a_copy_so_a_call_cannot_change_the_next(self):
        from unittest import mock
        seen = []
        def intercept(argv, **kw):
            seen.append(kw["env"])
            kw["env"]["LD_PRELOAD"] = "/evil.so"
        self._run(lambda a: False, intercept=intercept)
        assert seen and all(e is not seen[0] for e in seen[1:]) and observe_run.PRIV_ENV == {"PATH": observe_run.TRUSTED_PATH, "LC_ALL": "C"}

    def test_a_pass_env_value_appears_in_no_argv_a_privileged_call_or_the_build_launch_records(self):
        """r8 critical: --pass-env values landed in strace's argv. Now they ride only in Popen(env=)."""
        from unittest import mock
        calls, popen = [], []
        with mock.patch.dict(os.environ, {"TOKEN_FOR_BUILD": "tok-0123456789"}):  # gitleaks:allow
            assert self._run(lambda a: False, calls=calls, popen_calls=popen, popen_kw=True, euid=0, build_user="nobody",
                             extra_args=["--pass-env", "TOKEN_FOR_BUILD"])[0] == 0
        argv, kw = popen[0]
        assert kw["env"]["TOKEN_FOR_BUILD"] == "tok-0123456789"
        assert not any("tok-0123456789" in a for a in argv + [x for c in calls for x in c]), (argv, calls)

    def test_the_observer_makes_its_own_output_directory_private_and_exclusive(self):
        assert self._run(lambda a: False) == (0, True)
        assert os.path.basename(self.last_out).startswith("tc-")
        assert os.stat(self.last_out).st_mode & 0o7777 == 0o700, oct(os.stat(self.last_out).st_mode)

    def test_the_output_directory_is_printed_for_the_reader(self):
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            assert self._run(lambda a: False) == (0, True)
        import json
        assert json.loads(buf.getvalue().strip().splitlines()[-1])["out"] == self.last_out

    def test_there_is_no_caller_supplied_output_path(self):
        """--out and --strace are gone: argparse refuses them, so there is no path to validate and no tracer to run."""
        for flag in (["--out", "/tmp/x"], ["--strace"]):
            with self.assertRaises(SystemExit):
                observe_run.main(["run"] + flag + ["--", "true"])

    def test_a_privileged_helper_never_reads_the_observer_s_stdin(self):
        """A runner-supplied pipe on stdin must not become ausearch's audit input."""
        from unittest import mock
        seen = []
        def intercept(argv, **kw):
            seen.append((argv[0], kw.get("stdin")))
        assert self._run(lambda a: False, intercept=intercept) == (0, True)
        assert seen and all(stdin == subprocess.DEVNULL for _, stdin in seen), seen

    def test_ausearch_reads_the_audit_log_not_stdin_and_is_bounded_by_the_flush_deadline(self):
        calls = []
        def intercept(argv, **kw):
            if argv[0] == "ausearch":
                calls.append((list(argv), kw.get("timeout")))
        assert self._run(lambda a: False, intercept=intercept) == (0, True)
        assert calls and all("--input-logs" in a and 0 < to <= 0.3 + 0.01 for a, to in calls), calls

    def test_an_ausearch_that_hangs_publishes_no_witness_and_the_rules_still_come_off(self):
        calls = []
        def intercept(argv, **kw):
            if argv[0] == "ausearch":
                raise subprocess.TimeoutExpired(argv, kw.get("timeout"))
        rc, wrote = self._run(lambda a: False, intercept=intercept, calls=calls)
        assert rc == 2 and not wrote
        assert [c for c in calls if c[:2] == ["auditctl", "-d"]], calls

    def test_the_build_is_swept_even_when_the_observer_is_stopped_before_it_holds_the_handle(self):
        from unittest import mock
        sweeps = []
        with mock.patch.object(observe_run, "launch_build", side_effect=SystemExit(143)):
            with self.assertRaises(SystemExit):
                self._run(lambda a: False, live=lambda: (sweeps.append(1), ([], {}))[1])
        assert sweeps

    def test_io_uring_enabled_refuses_before_any_change(self):
        """r2 critical: io_uring opens are audited by a filter the open rules do not install, so a build using it would
        be missing from the witness with every marker present."""
        calls = []
        rc, wrote = self._run(lambda a: False, calls=calls, io_uring=0)
        assert rc == 2 and not wrote and not calls, calls

    def test_io_uring_disabled_for_everyone_or_without_a_group_passes(self):
        assert self._run(lambda a: False, io_uring=2) == (0, True)
        assert self._run(lambda a: False, io_uring=1) == (0, True)   # the harness group knob reads -1

    def _sysctl(self, disabled, group=None):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        if disabled is not None:
            open(os.path.join(td.name, "io_uring_disabled"), "w").write(disabled)
        if group is not None:
            open(os.path.join(td.name, "io_uring_group"), "w").write(group)
        return td.name

    def test_io_uring_that_the_kernel_cannot_show_off_refuses(self):
        from unittest import mock
        for d, g, want in ((None, None, "unreadable"), ("garbage", "-1", "unreadable"), ("1", "1001", "enabled for the build"),
                           ("1", None, "enabled for the build"), ("0", "-1", "enabled for the build")):
            with mock.patch.object(observe_run, "KERNEL_SYSCTL", self._sysctl(d, g)):
                assert want in (observe_run.io_uring_refusal() or ""), (d, g)
        with mock.patch.object(observe_run, "KERNEL_SYSCTL", self._sysctl("2")):
            assert observe_run.io_uring_refusal() is None

    def test_a_root_observer_ignores_the_environment_for_the_sysctl_dir(self):
        from unittest import mock
        with mock.patch.dict(os.environ, {"OBSERVE_TEST_SYSCTL_DIR": "/build/writable"}), mock.patch.object(observe_run.os, "geteuid", return_value=0):
            assert observe_run.sysctl_dir() == observe_run.KERNEL_SYSCTL

    def test_the_build_inherits_none_of_the_observer_s_descriptors(self):
        """r5 critical: stdout=2 handed the build a descriptor of the root observer's (possibly appended) stderr log."""
        popen = []
        assert self._run(lambda a: False, popen_calls=popen, popen_kw=True)[0] == 0
        kw = popen[0][1]
        assert kw["stdin"] == kw["stdout"] == kw["stderr"] == subprocess.DEVNULL and kw["close_fds"] is True, kw

    def test_ausearch_writes_to_a_bounded_file_not_unbounded_memory(self):
        seen = []
        def intercept(argv, **kw):
            if argv[0] == "ausearch":
                seen.append(kw)
        assert self._run(lambda a: False, intercept=intercept) == (0, True)
        assert seen and all(hasattr(k["stdout"], "write") and k["preexec_fn"] is observe_run.limit_file_size for k in seen), seen
        assert observe_run.MAX_CAPTURE_BYTES == 512 * 1024 * 1024

    def test_a_capture_that_reaches_the_cap_is_refused(self):
        from unittest import mock
        with mock.patch.object(observe_run, "MAX_CAPTURE_BYTES", 10):
            rc, wrote = self._run(lambda a: False)
        assert rc == 2 and not wrote

    @unittest.skipUnless(sys.platform.startswith("linux"), "RLIMIT_FSIZE through the real helper is exercised on Linux")
    def test_the_file_size_limit_is_applied_in_a_real_child(self):
        import resource
        from unittest import mock
        with mock.patch.object(observe_run, "MAX_CAPTURE_BYTES", 4096):
            res = observe_run.subprocess.run([sys.executable, "-c", "import resource,sys; sys.exit(0 if resource.getrlimit(resource.RLIMIT_FSIZE)[0] == 4096 else 3)"],
                                             preexec_fn=observe_run.limit_file_size)
        assert res.returncode == 0

    def test_a_cleanup_helper_that_cannot_start_does_not_skip_the_rest_and_is_reported(self):
        calls = []
        def intercept(argv, **kw):
            if argv[:2] == ["auditctl", "-d"] and "arch=b64" in argv:
                raise OSError("exec failed")
        rc, wrote = self._run(lambda a: False, intercept=intercept, calls=calls)
        assert rc == 2 and not wrote
        assert [c for c in calls if c[:2] == ["auditctl", "-d"] and "arch=b32" in c], "the b32 delete is still attempted"

    def test_a_setup_failure_still_reports_a_failed_cleanup(self):
        import io
        from contextlib import redirect_stderr
        def fail_rule_then_restore(argv, **kw):
            if argv[:2] == ["auditctl", "-d"]:
                return subprocess.CompletedProcess(argv, 1, stdout="", stderr="cannot restore")
            if argv[:2] == ["auditctl", "-a"] and "arch=b32" in argv:   # b64 went in, so its delete matters
                return subprocess.CompletedProcess(argv, 1, stdout="", stderr="no rule")
        buf = io.StringIO()
        with redirect_stderr(buf):
            rc, wrote = self._run(lambda a: False, intercept=fail_rule_then_restore)
        assert rc == 2 and not wrote and "cleanup failed" in buf.getvalue(), buf.getvalue()

    def test_a_low_audit_backlog_refuses_before_any_mutation(self):
        rc, wrote, calls = self._status_run("enabled 1\nfailure 1\nlost 0\nbacklog_limit 64\n")
        assert rc == 2 and not wrote and calls == [["auditctl", "-s"]], calls

    def test_locked_audit_refuses_before_any_mutation(self):
        rc, wrote, calls = self._status_run("enabled 2\nfailure 1\nlost 0\nbacklog_limit 8192\n")
        assert rc == 2 and not wrote and calls == [["auditctl", "-s"]], calls

    def test_the_observer_never_sets_the_hosts_backlog_or_wait_time(self):
        """r4 critical: --backlog_wait_time 0 made the kernel drop unrelated host records during a burst."""
        calls = []
        assert self._run(lambda a: False, calls=calls) == (0, True)
        assert not [c for c in calls if len(c) > 1 and c[1] in ("-b", "--backlog_wait_time", "-f", "-e")], calls
        assert [c for c in calls if c[:2] == ["auditctl", "-a"]] and [c for c in calls if c[:2] == ["auditctl", "-d"]]

    def test_an_auditd_that_can_stop_or_suspend_logging_refuses_before_any_mutation(self):
        """r5 critical: max_log_file_action = suspend passed a preflight that only knew four keys."""
        import re
        for key, bad in (("disk_full_action", "HALT"), ("disk_error_action", "syslog"), ("disk_error_action", "ignore"), ("space_left_action", "SUSPEND"),
                         ("admin_space_left_action", "halt"), ("max_log_file_action", "suspend"), ("max_log_file_action", "exec /bin/x")):
            conf = re.sub(rf"^{key} = .*$", f"{key} = {bad}", SAFE_CONF, flags=re.M)
            calls = []
            rc, wrote = self._run(lambda a: False, calls=calls, auditd_conf=conf)
            assert rc == 2 and not wrote and calls == [["auditctl", "-s"]], (key, bad, calls)

    def test_rotate_is_accepted_only_with_retention_sized_to_the_log_filesystem(self):
        """r1 critical: rotate was accepted with no retention check, so a busy build could rotate earlier records away."""
        base = SAFE_CONF.replace("KEEP_LOGS", "ROTATE")
        for extra, ok in (("", False), ("num_logs = 2\nmax_log_file = 8\n", False), ("num_logs = x\nmax_log_file = 8\n", False),
                          ("num_logs = 5\nmax_log_file = 0\n", False), ("num_logs = 5\nmax_log_file = 8\n", True),
                          ("num_logs = 5\nmax_log_file = 1000000\n", False)):
            calls = []
            rc, wrote = self._run(lambda a: False, calls=calls, auditd_conf=base + extra, log_free=10**11)
            assert (rc == 0 and wrote) if ok else (rc == 2 and not wrote and calls == [["auditctl", "-s"]]), (extra, rc, calls)

    def test_a_build_past_its_deadline_is_stopped_the_rules_restored_and_no_witness_published(self):
        """r1 critical: proc.wait() had no deadline, so a hostile build kept the host-wide rules and the lock forever."""
        calls = []
        from unittest import mock
        with self.assertRaises(SystemExit):
            self._run(lambda a: False, wait_raises=subprocess.TimeoutExpired("build", 1), calls=calls)
        assert [c for c in calls if c[:2] == ["auditctl", "-d"]], calls

    def test_keep_logs_needs_no_retention_settings(self):
        assert self._run(lambda a: False) == (0, True)

    def test_root_bootstrap_requires_isolated_mode_and_the_installed_path(self):
        """r1 critical: PYTHONPATH reached the standard library imports. Root runs only as python3 -I /opt/tracecheck/observe_run.py."""
        import subprocess
        src = open(self.SRC).read()
        head = src[:src.index("_refuse_untrusted_directory()\n\nimport argparse")]
        assert "sys.flags.isolated" in head and 'INSTALL_PATH = "/opt/tracecheck/observe_run.py"' in head
        ns = {}
        code = head.replace("posix.geteuid() != 0", "False") + "\n_refuse_untrusted_directory()\n"   # pretend root
        for argv0, iso in (("/tmp/x.py", True), ("/opt/tracecheck/observe_run.py", False)):
            flags = type("F", (), {"isolated": iso})()
            fake = type(sys)("sys"); fake.flags = flags; fake.argv = [argv0]; fake.stderr = type("E", (), {"write": lambda self, m: None})()
            fake.path = []
            with self.assertRaises(SystemExit) as cm:
                exec(code.replace("import sys\n", ""), {"sys": fake, "__name__": "x"})
            assert cm.exception.code == 2, (argv0, iso)

    def test_an_auditd_conf_that_leaves_an_action_to_its_default_refuses(self):
        """auditd's own defaults for disk_full_action and disk_error_action are suspend."""
        for key in ("disk_full_action", "disk_error_action", "space_left_action", "admin_space_left_action", "max_log_file_action"):
            conf = "".join(l + "\n" for l in SAFE_CONF.splitlines() if not l.startswith(key))
            rc, wrote = self._run(lambda a: False, auditd_conf=conf)
            assert rc == 2 and not wrote, key

    def test_an_unreadable_auditd_conf_refuses(self):
        from unittest import mock
        with mock.patch.object(observe_run, "AUDITD_CONF", "/nonexistent/auditd.conf"):
            assert "unreadable" in observe_run.host_preflight({"backlog_limit": "8192"}, None)

    def test_a_build_user_in_a_powerful_group_is_refused(self):
        from unittest import mock
        import grp
        conf = tempfile.NamedTemporaryFile("w", delete=False)
        conf.write(SAFE_CONF); conf.close()
        self.addCleanup(os.unlink, conf.name)
        for name in ("docker", "sudo", "wheel", "adm", "disk"):
            fake = mock.Mock(gr_name=name)
            with mock.patch.object(observe_run, "AUDITD_CONF", conf.name), mock.patch.object(observe_run.os, "getgrouplist", return_value=[4242]), \
                 mock.patch.object(observe_run, "audit_log_free", return_value=10**12), \
                 mock.patch.object(observe_run, "shared_with_build", return_value=None), \
                 mock.patch.object(grp, "getgrgid", return_value=fake):
                why = observe_run.host_preflight({"backlog_limit": "8192"}, "nobody")
            assert why and name in why, (name, why)

    def test_the_build_child_sets_no_new_privs_before_exec(self):
        popen = []
        assert self._run(lambda a: False, popen_calls=popen, popen_kw=True)[0] == 0
        assert popen[0][1].get("preexec_fn") is observe_run.no_new_privs, popen[0][1]

    @unittest.skipUnless(sys.platform.startswith("linux"), "PR_SET_NO_NEW_PRIVS is Linux")
    def test_a_real_child_runs_with_no_new_privs(self):
        """From a real child process: the kernel reports NoNewPrivs 1, so a setuid binary or sudo cannot regain root."""
        proc = observe_run.launch_build([sys.executable, "-c", "import sys; sys.exit(0 if [l for l in open('/proc/self/status') if l.startswith('NoNewPrivs')][0].split()[1] == '1' else 3)"],
                                        dict(os.environ), None)
        assert proc.wait(timeout=30) == 0

    def test_no_module_is_imported_after_the_build_can_exist(self):
        """r6 critical: a lazy `import resource` in the root ausearch child ran after the build could have planted a module
        beside the script. Every import is at the top of the file, before any build exists."""
        import ast
        tree = ast.parse(open(self.SRC).read())
        nested = [n.lineno for f in ast.walk(tree) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))
                  for n in ast.walk(f) if isinstance(n, (ast.Import, ast.ImportFrom))]
        assert not nested, nested

    def test_a_root_observer_installed_where_others_can_write_refuses_before_any_change(self):
        from unittest import mock
        real = os.lstat
        def lstat_as(uid, mode):
            def fake(path, *a, **kw):
                st = real(path, *a, **kw)
                return os.stat_result((mode,) + tuple(st)[1:4] + (uid,) + tuple(st)[5:])
            return fake
        with mock.patch.object(observe_run.os, "geteuid", return_value=0):
            with mock.patch.object(observe_run.os, "lstat", side_effect=lstat_as(1000, 0o40755)):
                assert "owned by uid 1000" in observe_run.untrusted_install()
            with mock.patch.object(observe_run.os, "lstat", side_effect=lstat_as(0, 0o40775)):
                assert "mode" in observe_run.untrusted_install()
            with mock.patch.object(observe_run.os, "lstat", side_effect=lstat_as(0, 0o40755)):
                assert observe_run.untrusted_install() is None
        assert observe_run.untrusted_install() is None   # a non-root observer (tests) is not asked

    def test_root_run_refuses_an_untrusted_install_before_any_change(self):
        calls = []
        rc, wrote = self._run(lambda a: False, calls=calls, euid=0, build_user="nobody", untrusted="/checkout is build-writable")
        assert rc == 2 and not wrote and not calls

    def test_a_nearly_full_audit_log_filesystem_refuses_before_any_mutation(self):
        calls = []
        rc, wrote = self._run(lambda a: False, calls=calls, log_free=1024)
        assert rc == 2 and not wrote and calls == [["auditctl", "-s"]], calls

    def test_an_audit_log_filesystem_that_filled_during_the_run_publishes_no_witness(self):
        """A build can fill the filesystem; auditd then drops records without moving the kernel's lost counter."""
        rc, wrote = self._run(lambda a: False, log_free=[10**12, 1024])
        assert rc == 2 and not wrote

    def test_the_audit_log_free_space_follows_auditd_conf_log_file(self):
        from unittest import mock
        with mock.patch.object(observe_run.os, "statvfs", return_value=mock.Mock(f_bavail=10, f_frsize=4096)) as sv, \
             mock.patch.object(observe_run.os, "geteuid", return_value=0):
            assert observe_run.audit_log_free("log_file = /srv/audit/audit.log\n") == 40960
        assert sv.call_args.args[0] == "/srv/audit"

    def test_a_build_writable_directory_on_the_audit_log_filesystem_refuses_before_any_mutation(self):
        """r7 critical: a build that shares the log filesystem can fill it, drop records unseen, and free it again."""
        calls = []
        rc, wrote = self._run(lambda a: False, calls=calls, shared="/tmp")
        assert rc == 2 and not wrote and calls == [["auditctl", "-s"]], calls

    def test_shared_with_build_compares_filesystems_not_paths(self):
        from unittest import mock
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        with mock.patch.dict(os.environ, {"OBSERVE_TEST_AUDIT_LOG_DIR": td.name, "TMPDIR": td.name}):
            assert observe_run.shared_with_build("", None) is not None   # the temp dir and the log dir are one filesystem
        with mock.patch.dict(os.environ, {"OBSERVE_TEST_AUDIT_LOG_DIR": "/nonexistent-log-dir"}):
            assert observe_run.shared_with_build("", None) == "/nonexistent-log-dir"   # unreadable is refused, not passed
        log = os.path.join(td.name, "log")
        os.mkdir(log)
        real = os.stat
        def other_dev(path, *a, **kw):
            st = real(path, *a, **kw)
            if path == log:
                return os.stat_result(tuple(st)[:2] + (st.st_dev + 1,) + tuple(st)[3:])
            return st
        with mock.patch.dict(os.environ, {"OBSERVE_TEST_AUDIT_LOG_DIR": log, "TMPDIR": "/"}), mock.patch.object(observe_run.os, "stat", side_effect=other_dev):
            assert observe_run.shared_with_build("", None) is None

    def test_the_bootstrap_refuses_before_importing_anything_when_root_runs_from_a_writable_directory(self):
        """r7 critical: the checkout's own modules must not run as root before the trust check. The check sits above every
        import except the built-in sys and posix."""
        src = open(self.SRC).read()
        head = src[:src.index("_refuse_untrusted_directory()\n\nimport argparse")]
        assert "import posix" in head and "import sys" in head and head.count("\nimport ") == 2, head
        assert "raise SystemExit(2)" in head and "posix.geteuid() != 0" in head

    def test_an_output_root_writable_by_others_refuses_before_any_change(self):
        from unittest import mock
        calls = []
        real = os.fstat
        def open_root(fd):
            st = real(fd)
            return os.stat_result(((st.st_mode | 0o022),) + tuple(st)[1:])
        with mock.patch.object(observe_run.os, "fstat", side_effect=open_root):
            rc, wrote = self._run(lambda a: False, calls=calls)
        assert rc == 2 and not wrote
        assert not [c for c in calls if c[0] == "auditctl" and c[1] != "-s"], calls

    def test_an_output_root_that_is_a_symlink_refuses(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        real = os.path.join(td.name, "real"); os.mkdir(real, 0o700)
        link = os.path.join(td.name, "link"); os.symlink(real, link)
        from unittest import mock
        with mock.patch.dict(os.environ, {"OBSERVE_TEST_OUT_ROOT": link}), mock.patch.object(observe_run, "helper", side_effect=lambda n: n), \
             mock.patch.object(observe_run.subprocess, "run") as run:
            assert observe_run.main(["run", "--", "true"]) == 2
        run.assert_not_called()

    def test_a_planted_run_directory_name_is_never_reused(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        from unittest import mock
        os.mkdir(os.path.join(td.name, "tc-1-2"), 0o700)
        with mock.patch.dict(os.environ, {"OBSERVE_TEST_OUT_ROOT": td.name}), mock.patch.object(observe_run, "OUT_ROOT", td.name):
            fd, why = observe_run.create_out_dir("tc-1-2")
        assert fd is None and "cannot create" in why

    def test_a_root_observer_ignores_the_environment_for_the_output_root(self):
        from unittest import mock
        with mock.patch.dict(os.environ, {"OBSERVE_TEST_OUT_ROOT": "/build/writable"}), mock.patch.object(observe_run.os, "geteuid", return_value=0):
            assert observe_run.out_root() == observe_run.OUT_ROOT


@unittest.skipIf(os.geteuid() == 0, "a root observer needs --build-user; these runs are the unprivileged stub path")
class TestTermination(unittest.TestCase):
    """SIGTERM or Ctrl-C to the observer stops the build it started and leaves the host's audit config as found.
    The build runs in its own session, so neither signal reaches it unless the observer passes it on."""

    OBSERVE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "observe_run.py")

    def _stubs(self, d):
        b = d / "bin"
        b.mkdir()
        (d / "auditd.conf").write_text(SAFE_CONF)
        (d / "sysctl").mkdir()
        (d / "sysctl" / "io_uring_disabled").write_text("2")
        log = d / "auditctl.log"
        for name, body in (("auditctl", f'echo "$*" >> "{log}"\n'
                                        'case "$1" in -s) printf "failure 1\\nlost 0\\nbacklog_limit 8192\\nbacklog_wait_time 60000\\n";; esac\n'),
                           ("ausearch", "exit 1\n")):
            (b / name).write_text("#!/bin/sh\n" + body)
            (b / name).chmod(0o755)
        return b

    def _observe_then_signal(self, sig, script='echo $$ > "{pidfile}"; exec sleep 300'):
        import subprocess
        import time
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        d = pathlib.Path(os.path.realpath(td.name))
        b = self._stubs(d)
        log = d / "auditctl.log"
        pidfile = d / "build.pid"
        env = dict(os.environ, OBSERVE_TEST_OUT_ROOT=str(d / "out"), OBSERVE_TEST_SYSCTL_DIR=str(d / "sysctl"), OBSERVE_TEST_AUDITD_CONF=str(d / "auditd.conf"), OBSERVE_TEST_AUDIT_LOG_DIR=str(d), OBSERVE_TEST_ALLOW_SHARED_LOG_FS="1", PATH=f"{b}:{os.environ['PATH']}", OBSERVE_TEST_HELPER_PATH=f"{b}:{os.environ['PATH']}", OBSERVE_FLUSH_TIMEOUT="1")
        obs = subprocess.Popen([sys.executable, "-B", self.OBSERVE,
                                "run", "--", "sh", "-c", script.format(pidfile=pidfile)],
                               env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: obs.poll() is None and obs.kill())
        deadline = time.time() + 20
        while not (pidfile.exists() and pidfile.read_text().strip()) and time.time() < deadline:
            time.sleep(0.05)
        build = int(pidfile.read_text())
        self.addCleanup(lambda: _kill_quietly(build))
        obs.send_signal(sig)
        obs.wait(timeout=30)
        deadline = time.time() + 10
        while _alive(build) and time.time() < deadline:
            time.sleep(0.05)
        assert not _alive(build), "the build outlived the observer"
        calls = log.read_text().splitlines()
        assert sum(1 for c in calls if c.startswith("-d always,exit")) == 2, calls
        assert not [c for c in calls if c.startswith(("-b", "--backlog"))], calls
        assert not list((d / "out").glob("*/observer.json"))

    def test_a_background_descendant_does_not_outlive_a_finished_build(self):
        """The build's leader exits and leaves `sleep` running in the background: it is still the build's, and the
        observer stops it before it removes auditing, not only when the leader is alive."""
        import subprocess
        import time
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        d = pathlib.Path(os.path.realpath(td.name))
        b = self._stubs(d)
        pidfile = d / "bg.pid"
        env = dict(os.environ, OBSERVE_TEST_OUT_ROOT=str(d / "out"), OBSERVE_TEST_SYSCTL_DIR=str(d / "sysctl"), OBSERVE_TEST_AUDITD_CONF=str(d / "auditd.conf"), OBSERVE_TEST_AUDIT_LOG_DIR=str(d), OBSERVE_TEST_ALLOW_SHARED_LOG_FS="1", PATH=f"{b}:{os.environ['PATH']}", OBSERVE_TEST_HELPER_PATH=f"{b}:{os.environ['PATH']}", OBSERVE_FLUSH_TIMEOUT="1")
        subprocess.run([sys.executable, "-B", self.OBSERVE, "run", "--",
                        "sh", "-c", f'sleep 300 & echo $! > "{pidfile}"'],
                       env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        bg = int(pidfile.read_text())
        self.addCleanup(lambda: _kill_quietly(bg))
        deadline = time.time() + 10
        while _alive(bg) and time.time() < deadline:
            time.sleep(0.05)
        assert not _alive(bg), "a background process of the build outlived the observer"

    @unittest.skipUnless(sys.platform.startswith("linux"), "descendants are found through /proc and the subreaper is Linux's")
    def test_no_descendant_of_the_build_outlives_the_observer_whatever_group_or_session_it_is_in(self):
        """Every way a descendant can leave the build's process group (setsid, setpgid, a double fork that
        orphans it) still ends with it stopped before auditing is removed."""
        import subprocess
        import time
        leavers = {
            "setsid": 'setsid sh -c \'echo $$ > "{p}"; exec sleep 300\' &',
            "setpgid": 'python3 -c \'import os; os.setpgid(0, 0); open("{p}", "w").write(str(os.getpid())); os.execvp("sleep", ["sleep", "300"])\' &',
            "orphaned double fork": '(setsid sh -c \'echo $$ > "{p}"; exec sleep 300\' &) ;',
        }
        for name, spawn in leavers.items():
            td = tempfile.TemporaryDirectory()
            self.addCleanup(td.cleanup)
            d = pathlib.Path(os.path.realpath(td.name))
            b = self._stubs(d)
            pidfile = d / "leaver.pid"
            env = dict(os.environ, OBSERVE_TEST_OUT_ROOT=str(d / "out"), OBSERVE_TEST_SYSCTL_DIR=str(d / "sysctl"), OBSERVE_TEST_AUDITD_CONF=str(d / "auditd.conf"), OBSERVE_TEST_AUDIT_LOG_DIR=str(d), OBSERVE_TEST_ALLOW_SHARED_LOG_FS="1", PATH=f"{b}:{os.environ['PATH']}", OBSERVE_TEST_HELPER_PATH=f"{b}:{os.environ['PATH']}", OBSERVE_FLUSH_TIMEOUT="1")
            script = spawn.format(p=pidfile) + f' i=0; while [ ! -s "{pidfile}" ] && [ $i -lt 200 ]; do i=$((i+1)); sleep 0.05; done'
            subprocess.run([sys.executable, "-B", self.OBSERVE, "run", "--", "sh", "-c", script],
                           env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=90)
            leaver = int(pidfile.read_text())
            self.addCleanup(lambda p=leaver: _kill_quietly(p))
            deadline = time.time() + 10
            while _alive(leaver) and time.time() < deadline:
                time.sleep(0.05)
            assert not _alive(leaver), f"a {name} descendant outlived the observer"

    def test_sigterm_reaches_a_descendant_that_ignores_it(self):
        """On a signal the leader may exit at once while a descendant ignores SIGTERM: the group is killed anyway."""
        import signal
        self._observe_then_signal(signal.SIGTERM, script='(trap "" TERM; exec sleep 300) & echo $! > "{pidfile}"; wait')

    def test_sigterm_stops_the_build_and_restores_audit(self):
        import signal
        self._observe_then_signal(signal.SIGTERM)

    def test_ctrl_c_stops_the_build_and_restores_audit(self):
        import signal
        self._observe_then_signal(signal.SIGINT)


def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # a zombie answers kill(0) until it is reaped; it is not running
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return True


def _kill_quietly(pid):
    try:
        os.kill(pid, 9)
    except OSError:
        pass


if __name__ == "__main__":
    unittest.main()
