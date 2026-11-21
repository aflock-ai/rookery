# tracecheck observer: deployment contract

`observe_run.py` installs host-wide audit rules and runs a build whose code is hostile. It is safe only on a host that
meets this contract. The observer checks what it can (and refuses with exit 2, changing nothing, when a check fails);
the rest is on whoever builds the worker.

## 1. Dedicated, disposable worker
- One worker per observed build, rebuilt or re-imaged after the run. It holds no other tenant's work and no secrets.
- Its audit log starts empty: `/var/log/audit` is on its own filesystem (not shared with `/`, `/tmp`, `/var/tmp`, the
  build user's home or working directory) with at least 1 GiB free.
- The observer reads the exported records only; pre-existing history on this host is not worth protecting, so nothing
  on it should be.

## 2. auditd retention
In `/etc/audit/auditd.conf`:
- `max_log_file_action = keep_logs` (preferred): auditd never deletes history; a full log triggers `disk_full_action`.
- `rotate` is accepted only with `num_logs >= 5` and `num_logs * max_log_file` MiB not above the free space on the log
  filesystem. A build that writes enough audit data can still rotate earlier records of the set away, which is why
  the worker must be disposable and why keep_logs is preferred.
- `disk_error_action = halt` (or `single`): a log write error can drop one build record with the kernel's lost counter at
  0, so the worker must stop rather than carry on; the observer refuses any other value.
- `disk_full_action`, `space_left_action`, `admin_space_left_action` set explicitly, each one of
  ignore, syslog, email, rotate, keep_logs (never suspend, halt, single, exec).
- `auditctl -b 8192` or higher; audit not locked (`-e 2`); `kernel.io_uring_disabled=2`.

## 3. Root-owned install, isolated launch
- Copy `observe.py` and `observe_run.py` to `/opt/tracecheck/` (`install -o root -g root -m 0755`). `/opt` and
  `/opt/tracecheck` are root-owned and writable by no one else.
- Launch exactly: `/usr/bin/python3 -I /opt/tracecheck/observe_run.py run --build-user <unprivileged> -- <build>`.
  `-I` removes `PYTHONPATH` and user-site imports. As root the observer refuses to start unless `sys.flags.isolated` is
  set, `argv[0]` is that exact path, and the path and every ancestor are root-owned and not group/other writable.
- The build user is in none of root, wheel, sudo, admin, adm, docker, disk, audit, shadow, lxd, kvm, libvirt.

## 4. Running it
`tracecheck-observer.service` (this directory) is the unit. `systemctl start tracecheck-observer`, collect
`/run/tracecheck/<runid>/observer.json`, then discard the worker.
