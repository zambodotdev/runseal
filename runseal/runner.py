"""Sandbox runner MVP.

Isolation in this MVP, applied for real and recorded in every receipt:

- The guest runs in its own PID, mount and network namespaces
  (unshare), and the bootstrap then builds it a new filesystem
  root and pivot_root's into it: the system directories (/usr,
  /lib, /lib64, /bin, /sbin) are bind-mounted read-only, /etc is a
  minimal copy (passwd, group, hosts, nsswitch, ld.so.cache), a
  fresh /proc is mounted for the PID namespace, /dev carries only
  the basic device files (null, zero, full, random, urandom) plus
  a private tmpfs /dev/shm, /tmp is a private tmpfs, and the run's
  workdir is bound at /work, the only writable directory besides
  /tmp. Nothing else from the host filesystem exists in the
  guest's root at all: not $HOME, not the caller's venv or
  site-packages, not the signer directory (RUNSEAL_HOME: key file,
  signer socket, auth token), not other runs' files. The one
  exception is the interpreter itself: when it does not live under
  the system directories (a copied venv or pyenv binary), its file
  (and, for Python, its standard library directory) is
  bind-mounted read-only so it can run. The guest cannot see host
  processes, their environments, or the signer daemon at all.
- The guest environment is built from an allowlist and nothing
  else (PATH, LANG, TZ, HOME=/work, RUNSEAL_RUN_ID,
  RUNSEAL_SANDBOX): the bootstrap exec's the payload through
  env -i, so no host variable (proxy settings included) and no
  bootstrap helper variable can reach the guest.
- The network namespace has no external interfaces and loopback is
  down: egress is deny-all by construction, not by proxy variables
  (the dead proxy variables are also set, for libraries that honor
  them, as a second layer).
- Where the OS allows (root), the guest is dropped to uid 65534
  (nobody) before it runs.
- CPU, address space and open file limits via rlimit, a hard wall
  clock timeout, a fresh temporary working directory wiped after the
  run, and a minimal environment with no inherited secrets.
- Disk limits (0.5.1): RLIMIT_FSIZE caps any single file the guest
  writes (workdir, tmpfs, and its redirected stdout/stderr capture
  files) at 512 MiB, and the guest's tmpfs filesystems (/tmp,
  /dev/shm, /dev, the root skeleton) are mounted with explicit size
  caps instead of the kernel's half-of-RAM default. Many small files
  in the workdir remain bounded only by the host's free disk and the
  run timeout; a hard workdir quota needs cgroups or the production
  microVM and is not claimed here.
- The process count cap (RLIMIT_NPROC) is applied to the guest
  payload only, inside the namespaces after unshare has forked,
  never on the unshare wrapper itself: RLIMIT_NPROC counts tasks
  per real UID across the whole host, so a cap on the wrapper
  starves unshare's fork on any host where that UID already runs
  more tasks than the cap, and the run dies before the guest
  starts (regression covered in the test suite).

If namespaces are unavailable on the host, the runner falls back to a
plain subprocess and the receipt's isolation record says exactly
that, including that direct network connections are then NOT blocked.
The receipt never claims a mechanism that was not applied.

Every run record also carries an explicit outcome and policy:

- outcome: "completed" for a run that actually executed (whatever
  its exit code), or "no_verdict" when the sandbox itself failed
  before or around the run (namespace setup failure, spawn failure,
  grader failure). A no-verdict run is never a score of 0 and never
  a pass: the receipt states the infrastructure failure, and the
  verifier states NO VERDICT alongside its authenticity result.
- policy: the run's profile and egress policy, stated in the run
  record and hashed into the receipt (policy_sha256), so the policy
  a run executed under is itself verifiable, not just described.

The "sealed-eval" profile is the eval harness shape: namespaces are
mandatory (no fallback; a host without them produces a no-verdict
run), egress is deny-all by construction, and an optional grader
program runs host-side after the guest has finished, so the thing
being graded can never reach the thing grading it.

This is NOT Firecracker. Production isolation is Firecracker
microVMs, see ARCHITECTURE.md. Never describe this MVP as a microVM.
"""
import base64
import codecs
import hashlib
import json
import os
import platform
import resource
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

from ._version import __version__
from . import license as _license
from .canonical import sha256_hex
from .receipt import build_receipt, new_run_id
from .signer import key_dir

MAX_OUTPUT = 65536          # chars of stdout/stderr sealed into the receipt
OUTPUT_FILE_CAP = 262144    # per output file: bytes of content returned
OUTPUT_TOTAL_CAP = 1048576  # across all output files: bytes of content

NOBODY_UID = 65534
NPROC_CAP = 256

# Disk caps (0.5.1, security swarm finding): before these, a guest
# could write without any Runseal-imposed limit: its private tmpfs
# mounts were sized only by the kernel default (half of host RAM),
# RLIMIT_FSIZE was unlimited, and a single output file or a stdout
# flood could grow to the host's free disk. FSIZE_CAP bounds any
# single file the guest writes anywhere (workdir, tmpfs, and the
# host-side capture files its stdout/stderr are redirected to);
# the tmpfs size options bound the guest's /tmp, /dev/shm, /dev
# and its root skeleton as filesystems.
FSIZE_CAP = 536870912        # 512 MiB: largest single file a guest may write
TMPFS_CAP = 536870912        # 512 MiB: guest /tmp and /dev/shm filesystems
ROOTFS_CAP = 67108864        # 64 MiB: the guest root skeleton tmpfs
DEVFS_CAP = 16777216         # 16 MiB: the guest /dev tmpfs

# Name of the guest-started marker inside the workdir (guest path
# /work/<name>). The namespace bootstrap touches it after the new
# root is in place and immediately before exec'ing the payload; the
# host treats its absence as "the guest never started".
GUEST_MARKER_NAME = ".runseal-guest-started"

PROFILES = ("standard", "sealed-eval")


class InfraFailure(Exception):
    """The sandbox's own infrastructure failed, so the run has
    NO VERDICT. Raised when not even a sealed no-verdict receipt can
    be produced (for example when the signer itself is unavailable:
    an unsealed claim would be worthless, so the honest output is
    this typed failure, never a receipt and never a score)."""

    def __init__(self, kind, detail):
        super().__init__("NO VERDICT: infrastructure failure (%s): %s" % (kind, detail))
        self.kind = kind
        self.detail = detail


def _limits(cpu_seconds, memory_gib, nproc=True):
    """preexec limits for the process Popen is about to exec.

    nproc must be False when that process is the unshare wrapper:
    RLIMIT_NPROC counts tasks per real UID host-wide, and unshare
    still has to fork after exec. The cap is then applied inside
    the guest bootstrap instead (see _guest_command), so it binds
    the guest payload only. In fallback mode the exec'd process IS
    the guest payload (Popen already forked), so the cap is safe
    and stays here.
    """

    def apply():
        os.setsid()
        try:
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 1))
        except Exception:
            pass
        try:
            n = int(memory_gib * 1024 * 1024 * 1024)
            resource.setrlimit(resource.RLIMIT_AS, (n, n))
        except Exception:
            pass
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
        except Exception:
            pass
        try:
            resource.setrlimit(resource.RLIMIT_FSIZE, (FSIZE_CAP, FSIZE_CAP))
        except Exception:
            pass
        if nproc:
            try:
                resource.setrlimit(resource.RLIMIT_NPROC, (NPROC_CAP, NPROC_CAP))
            except Exception:
                pass

    return apply


_NS_CACHE = None


def _namespaces_available():
    """Probe once: can this host create user/pid/mount/net namespaces?"""
    global _NS_CACHE
    if _NS_CACHE is not None:
        return _NS_CACHE
    flags = ["unshare"]
    if os.geteuid() != 0:
        flags += ["--user", "--map-root-user"]
    flags += ["--pid", "--fork", "--mount", "--mount-proc", "--net", "true"]
    try:
        r = subprocess.run(flags, capture_output=True, timeout=10)
        _NS_CACHE = r.returncode == 0
    except Exception:
        _NS_CACHE = False
    return _NS_CACHE


def _guest_command(cmd, hide_dir, marker_path=None, bind_dirs=()):
    """Wrap cmd in namespaces and a fresh guest root. Returns
    (argv, isolation dict, wrapper env).

    bind_dirs[0] is the run's workdir; marker_path is the host path
    of the guest-started marker, which lives inside the workdir so
    the bootstrap can touch it after the new root is in place (its
    guest path is /work/<name>). The marker is the line between
    "the sandbox itself failed" and "the guest ran": if unshare or
    any setup step fails, the bootstrap exits before the touch and
    no marker exists.

    The bootstrap builds a new filesystem root on a private tmpfs
    and pivot_root's into it (see the module docstring): read-only
    system binds, a minimal /etc copy, fresh /proc, a minimal /dev,
    the workdir bound at /work, a private tmpfs /tmp. Every setup
    step is fail-closed (exit 97, which the caller classifies as
    namespace setup failure / NO VERDICT): a sandbox that cannot
    build its root never runs the guest on the host root instead.
    The payload is exec'd through env -i with exactly the allowlist
    environment, so no host variable and no bootstrap helper
    variable can reach the guest.
    """
    iso = {
        "mode": "fallback-subprocess",
        "pid_namespace": False,
        "mount_namespace": False,
        "network_namespace": False,
        "key_dir_hidden": False,
        "tmp_private": False,
        "guest_root": "host-root",
        "uid_dropped": False,
        "signer_process": True,
    }
    if not _namespaces_available():
        return cmd, iso, {}
    root = os.geteuid() == 0
    workdir = bind_dirs[0] if bind_dirs else None

    # Resolve the guest payload to the interpreter the new root
    # will actually run. For Python this is the BASE interpreter
    # (a venv's sys.executable is a symlink or shim into it), so
    # the guest needs no part of the caller's venv; for node it is
    # the resolved node binary. When the resolved interpreter does
    # not live under the system directories bound into the root
    # (a copied venv binary, a pyenv install), the bootstrap binds
    # the interpreter file read-only at its own path, and, for
    # Python, its standard library directory read-only as well:
    # the interpreter is the one thing mounted from outside the
    # system tree, and it is mounted read-only.
    payload0 = cmd[0]
    resolved = payload0
    if payload0 == "node":
        resolved = shutil.which("node") or payload0
    elif os.path.sep not in payload0:
        resolved = shutil.which(payload0) or payload0
    if os.path.isabs(resolved):
        resolved = os.path.realpath(resolved)
    system_prefixes = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/")
    interp_bind = None
    interp_lib_bind = None
    if os.path.isabs(resolved) and not resolved.startswith(system_prefixes):
        interp_bind = resolved
        stdlib_dir = os.path.dirname(os.__file__)
        if not stdlib_dir.startswith(system_prefixes):
            interp_lib_bind = stdlib_dir
    guest_cmd = [resolved] + list(cmd[1:])

    # The new root lives on a private tmpfs staged under /dev/shm.
    # Its name must be unique on the HOST, not just inside the
    # guest: the bootstrap shell runs in a fresh PID namespace, so
    # its $$ is the same small number for every concurrent run. A
    # host generated nonce makes every root private to its run
    # (the 0.3.1 staging collision class, see git history).
    stage_id = secrets.token_hex(8)
    root_dir = "/dev/shm/.runseal-root-" + stage_id
    wrapper_env = {
        "RUNSEAL_ROOT_DIR": root_dir,
        "RUNSEAL_STAGE_ID": stage_id,
    }
    if workdir:
        wrapper_env["RUNSEAL_WORK_DIR"] = workdir
    if marker_path:
        wrapper_env["RUNSEAL_STARTED_MARKER"] = "/work/" + os.path.basename(marker_path)
    if interp_bind:
        wrapper_env["RUNSEAL_INTERP_BIND"] = interp_bind
    if interp_lib_bind:
        wrapper_env["RUNSEAL_INTERP_LIB_BIND"] = interp_lib_bind
    # If the signer directory itself sits under one of the bound
    # system directories (unusual: RUNSEAL_HOME pointed into /usr),
    # it would ride into the guest root with the bind; cover it
    # with an empty tmpfs inside the new root. In the normal layout
    # ($HOME or a temp dir) it is simply absent from the root.
    if hide_dir and (hide_dir + "/").startswith(system_prefixes):
        wrapper_env["RUNSEAL_HIDE_DIR"] = hide_dir

    seg = []
    # The bootstrap needs the full system PATH for its own tools
    # (pivot_root lives in /usr/sbin, which the guest allowlist
    # PATH does not carry); this PATH is the bootstrap's only, the
    # guest still gets exactly the allowlist through env -i below.
    seg.append('PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; export PATH; ')
    seg.append('mount --make-rprivate / 2>/dev/null; ')
    seg.append('NR="$RUNSEAL_ROOT_DIR"; ')
    seg.append('mkdir -p "$NR" || exit 97; ')
    seg.append('mount -t tmpfs -o mode=755,size=%d tmpfs "$NR" || exit 97; ' % ROOTFS_CAP)
    # System directories: recreate host symlinks as symlinks (on
    # usrmerge hosts /bin, /lib, /lib64, /sbin point into /usr),
    # bind real directories read-only.
    seg.append(
        'for d in usr lib lib64 bin sbin; do '
        'if [ -L "/$d" ]; then ln -s "$(readlink "/$d")" "$NR/$d" || exit 97; '
        'elif [ -d "/$d" ]; then mkdir "$NR/$d" || exit 97; '
        'mount --bind "/$d" "$NR/$d" || exit 97; '
        'mount -o remount,ro,bind "$NR/$d" || exit 97; fi; done; '
    )
    # Minimal /etc: only what the interpreter and resolver need.
    # Notably NOT the host's full /etc: no other service's config,
    # no machine secrets, ride into the guest.
    seg.append('mkdir "$NR/etc" || exit 97; ')
    seg.append('chmod 755 "$NR/etc" 2>/dev/null; ')
    seg.append(
        'for f in passwd group hosts nsswitch.conf ld.so.cache; do '
        'if [ -f "/etc/$f" ]; then cp "/etc/$f" "$NR/etc/$f" 2>/dev/null; '
        'chmod 644 "$NR/etc/$f" 2>/dev/null; fi; done; '
    )
    # The minimal /etc is a plain directory on the new root, so
    # without this the guest could write into it (it caught exactly
    # that in CI, where the tests run as a non-root user whose uid
    # owns the directory). Bind it onto itself and remount read-only,
    # the same pattern as the system directories above. Nothing
    # after this segment writes into /etc.
    seg.append('mount --bind "$NR/etc" "$NR/etc" || exit 97; ')
    seg.append('mount -o remount,ro,bind "$NR/etc" || exit 97; ')
    seg.append('mkdir "$NR/proc" || exit 97; ')
    seg.append('mount -t proc proc "$NR/proc" || exit 97; ')
    seg.append('mkdir "$NR/dev" || exit 97; ')
    seg.append('mount -t tmpfs -o mode=755,size=%d tmpfs "$NR/dev" || exit 97; ' % DEVFS_CAP)
    seg.append(
        'for f in null zero full random urandom; do '
        'touch "$NR/dev/$f" 2>/dev/null; '
        'mount --bind "/dev/$f" "$NR/dev/$f" 2>/dev/null; done; '
    )
    seg.append('mkdir "$NR/dev/shm" 2>/dev/null; ')
    seg.append('mount -t tmpfs -o mode=1777,size=%d tmpfs "$NR/dev/shm" 2>/dev/null; ' % TMPFS_CAP)
    seg.append('mkdir "$NR/dev/pts" 2>/dev/null; ')
    seg.append(
        'ln -s /proc/self/fd "$NR/dev/fd" 2>/dev/null; '
        'ln -s /proc/self/fd/0 "$NR/dev/stdin" 2>/dev/null; '
        'ln -s /proc/self/fd/1 "$NR/dev/stdout" 2>/dev/null; '
        'ln -s /proc/self/fd/2 "$NR/dev/stderr" 2>/dev/null; '
    )
    # The workdir at /work: the guest's only writable directory
    # besides the private tmpfs mounts.
    seg.append('mkdir "$NR/work" || exit 97; ')
    seg.append('mount --bind "$RUNSEAL_WORK_DIR" "$NR/work" || exit 97; ')
    seg.append('mkdir "$NR/tmp" || exit 97; ')
    seg.append('mount -t tmpfs -o mode=1777,size=%d tmpfs "$NR/tmp" || exit 97; ' % TMPFS_CAP)
    # Interpreter exception binds (read-only), see above.
    seg.append(
        'if [ -n "$RUNSEAL_INTERP_BIND" ]; then '
        'mkdir -p "$NR${RUNSEAL_INTERP_BIND%/*}" || exit 97; '
        'touch "$NR$RUNSEAL_INTERP_BIND" || exit 97; '
        'mount --bind "$RUNSEAL_INTERP_BIND" "$NR$RUNSEAL_INTERP_BIND" || exit 97; '
        'mount -o remount,ro,bind "$NR$RUNSEAL_INTERP_BIND" || exit 97; fi; '
    )
    seg.append(
        'if [ -n "$RUNSEAL_INTERP_LIB_BIND" ]; then '
        'mkdir -p "$NR$RUNSEAL_INTERP_LIB_BIND" || exit 97; '
        'mount --bind "$RUNSEAL_INTERP_LIB_BIND" "$NR$RUNSEAL_INTERP_LIB_BIND" || exit 97; '
        'mount -o remount,ro,bind "$NR$RUNSEAL_INTERP_LIB_BIND" || exit 97; fi; '
    )
    # Signer directory cover, only when it rides in with a system
    # bind (decided host-side above).
    seg.append(
        'if [ -n "$RUNSEAL_HIDE_DIR" ]; then '
        'mkdir -p "$NR$RUNSEAL_HIDE_DIR" 2>/dev/null; '
        'mount -t tmpfs -o mode=700 tmpfs "$NR$RUNSEAL_HIDE_DIR" 2>/dev/null; fi; '
    )
    # Enter the new root and detach the old one, then mark the
    # guest as started. A guest that sabotages its own marker (it
    # owns /work) only downgrades its own run to NO VERDICT, the
    # fail-closed direction.
    seg.append('cd "$NR" || exit 97; ')
    seg.append('mkdir .oldroot || exit 97; ')
    seg.append('pivot_root . .oldroot || exit 97; ')
    seg.append('cd / || exit 97; ')
    seg.append('umount -l /.oldroot 2>/dev/null; rmdir /.oldroot 2>/dev/null; ')
    if marker_path:
        seg.append('touch "$RUNSEAL_STARTED_MARKER" || exit 97; ')
    # The process cap lands LAST, after every fork the bootstrap
    # itself needs and immediately before the exec, so it binds the
    # guest payload only and can never starve the sandbox's own
    # setup on a busy host: RLIMIT_NPROC counts tasks per real UID
    # host-wide, so a cap applied any earlier would make the
    # bootstrap's own forks fail once the host UID is past the cap
    # (the busy-host regression test keeps exactly that host
    # state). Two routes, because the bootstrap runs under a bare
    # "sh": ulimit -u is not POSIX and dash (Debian/Ubuntu's sh)
    # rejects it outright ("ulimit: Illegal option -u"), which
    # silently left the cap unapplied on every dash-as-sh host
    # (proven by the GAUNTLET-2 dynamic cells: the guest read
    # RLIMIT_NPROC 27881, not 256). prlimit is util-linux, the same
    # package unshare and setpriv already come from, and it sets
    # the limit on the bootstrap shell itself, which the guest then
    # inherits across the exec.
    seg.append("ulimit -u %d 2>/dev/null; " % NPROC_CAP)
    seg.append("prlimit --nproc=%d:%d -p $$ 2>/dev/null; " % (NPROC_CAP, NPROC_CAP))
    # Nothing external may be added after the nproc prlimit above:
    # once it lands, the shell cannot fork again on a host whose
    # real-uid process count already exceeds the cap (observed on a
    # busy host: dash "Cannot fork", every run dead). RLIMIT_FSIZE
    # therefore rides only the preexec limits, which the whole exec
    # chain inherits; it needs no bootstrap line.
    seg.append('cd /work || exit 97; ')
    # env -i with exactly the allowlist: this is the guest
    # environment, by construction. Nothing from the host, nothing
    # from the bootstrap, can leak through it.
    env_i = (
        "env -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 TZ=UTC "
        "HOME=/work RUNSEAL_RUN_ID=\"$RUNSEAL_RUN_ID\" RUNSEAL_SANDBOX=1 "
    )
    if root:
        seg.append(
            'exec setpriv --reuid=%d --regid=%d --clear-groups %s"$@"'
            % (NOBODY_UID, NOBODY_UID, env_i)
        )
        iso["uid_dropped"] = True
    else:
        seg.append('exec %s"$@"' % env_i)
    script = "".join(seg)

    flags = ["unshare"]
    if not root:
        flags += ["--user", "--map-root-user"]
    flags += ["--pid", "--fork", "--mount", "--mount-proc", "--net"]
    argv = flags + ["sh", "-c", script, "sh"] + guest_cmd
    iso.update(
        mode="namespaces",
        pid_namespace=True,
        mount_namespace=True,
        network_namespace=True,
        key_dir_hidden=True,
        tmp_private=True,
        guest_root="read-only-system",
    )
    return argv, iso, wrapper_env


def environment_fingerprint(language, isolation):
    if isolation["mode"] == "namespaces":
        desc = (
            "local process with namespaces (not a microVM): subprocess "
            "in pid+mount+network namespaces with a read-only system "
            "root and a writable /work, signer in a separate process"
        )
    elif isolation["mode"] == "not-started":
        desc = (
            "local process (not a microVM): the run never started, an "
            "infrastructure failure before the guest could execute, so "
            "no isolation was ever established"
        )
    else:
        desc = (
            "local process with NO namespace isolation (not a "
            "microVM): namespaces unavailable on this host, so the "
            "guest ran as a plain subprocess with rlimits and a temp "
            "dir; host filesystem paths were not hidden and direct "
            "network connections were not blocked"
        )
    env = {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python_version": sys.version.split()[0],
        "runner": "runseal-mvp-subprocess/" + __version__,
        "isolation": desc,
    }
    if language == "javascript":
        try:
            out = subprocess.run(
                ["node", "--version"], capture_output=True, text=True, timeout=5
            )
            env["node_version"] = out.stdout.strip()
        except Exception:
            env["node_version"] = "unavailable"
    return env


def _egress_record(isolation):
    if isolation["network_namespace"]:
        return {
            "policy": "deny-all",
            "enforcement": (
                "network namespace: the guest has no external network "
                "interfaces and loopback is down, so connections have "
                "nowhere to go; the guest environment is built from an "
                "allowlist and carries no proxy variables"
            ),
            "attempts_observed": [],
            "observation": (
                "attempts are not observable from the host in the MVP; "
                "enforcement is structural, so an attempt cannot succeed "
                "while the namespace holds"
            ),
        }
    return {
        "policy": "deny-all (intent only in fallback mode)",
        "enforcement": (
            "no proxy variables are set (the guest environment is an "
            "allowlist); direct socket connections are NOT blocked in "
            "this fallback"
        ),
        "attempts_observed": [],
        "observation": (
            "attempts are not observable in the MVP, and in fallback "
            "mode egress denial must not be relied on"
        ),
    }


def _not_started_isolation():
    return {
        "mode": "not-started",
        "pid_namespace": False,
        "mount_namespace": False,
        "network_namespace": False,
        "key_dir_hidden": False,
        "tmp_private": False,
        "guest_root": "none",
        "uid_dropped": False,
        "signer_process": True,
    }


def _policy_for(profile, isolation, has_grader):
    """The policy a run executed under, stated plainly. This object
    is hashed into the receipt (policy_sha256), so the policy is
    verifiable from the receipt itself."""
    if isolation["mode"] == "namespaces":
        enforcement = "network-namespace"
    elif isolation["mode"] == "fallback-subprocess":
        enforcement = "proxy-variables-only-direct-connections-not-blocked"
    else:
        enforcement = "not-established-run-never-started"
    return {
        "profile": profile,
        "egress": "deny-all",
        "egress_enforcement": enforcement,
        "fallback_allowed": profile != "sealed-eval",
        "grader_location": "host-side" if has_grader else "none",
        "signer": "separate-process",
    }


def _run_grader(grader_code, language, workdir, guest_fname, guest, timeout):
    """Run the eval author's grader HOST-SIDE, after the guest has
    finished and its process is gone.

    Separation is the point: the grader does not exist anywhere the
    guest could reach while the guest runs (it is written to disk
    only after the guest exits), and it executes as ordinary trusted
    host code, never inside the guest's namespaces. It receives the
    guest's output files under outputs/, plus guest_stdout.txt,
    guest_stderr.txt and guest_result.json in its working directory.

    Returns (record, infra): infra is a (kind, detail) tuple when
    the verdict-producing step itself failed (the grader could not
    start, or timed out), which makes the run NO VERDICT; a grader
    that runs and exits nonzero is a verdict, not an infra failure.
    """
    gdir = tempfile.mkdtemp(prefix="runseal-grader-")
    started = time.monotonic()
    record = {
        "present": True,
        "language": language,
        "code": grader_code,
        "code_sha256": sha256_hex(grader_code),
        "started": False,
        "exit_code": None,
        "timed_out": False,
        "stdout": "",
        "stdout_sha256": sha256_hex(""),
        "duration_ms": 0,
        "guest_outputs_supplied": [],
    }
    try:
        if language == "python":
            gname, gcmd = "grade.py", [sys.executable, "grade.py"]
        elif language == "javascript":
            gname, gcmd = "grade.js", ["node", "grade.js"]
        else:
            return record, (
                "grader_failed_to_start",
                "grader language must be python or javascript, got %r" % language,
            )
        with open(os.path.join(gdir, gname), "w") as f:
            f.write(grader_code)
        outdir = os.path.join(gdir, "outputs")
        os.makedirs(outdir)
        copied = []
        omitted = 0
        budget = OUTPUT_TOTAL_CAP
        # Security contract, the same one _collect_outputs states
        # (gauntlet finding G2-1): this copy runs host-side over
        # entries the guest planted, so every entry is lstat checked
        # and only plain regular files with a single hard link are
        # ever opened, with O_NOFOLLOW set. A symlink the guest left
        # pointing at a host file is skipped outright: its target is
        # never copied into the grader's outputs, so host file
        # contents cannot reach the grader or the receipt through
        # this path. Symlinked directories are never descended, and
        # FIFOs, sockets and devices are skipped, so a planted FIFO
        # can never block the copy on open.
        import stat

        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        for dirpath, dirnames, filenames in os.walk(workdir):
            dirnames.sort()
            # Never descend through a symlinked directory.
            dirnames[:] = [
                d
                for d in dirnames
                if not os.path.islink(os.path.join(dirpath, d))
            ]
            for fn in sorted(filenames):
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, workdir).replace(os.sep, "/")
                if rel in (guest_fname, "inputs.json", GUEST_MARKER_NAME):
                    continue
                try:
                    st = os.lstat(full)
                except OSError:
                    # A regular output the host could not even
                    # stat (a path past PATH_MAX, a file that
                    # vanished mid-copy): it exists but cannot be
                    # supplied, and that omission is counted, not
                    # silent (swarm finding A-F4).
                    omitted += 1
                    continue
                if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
                    continue
                if len(copied) >= MAX_OUTPUT_ENTRIES:
                    # The same entry-count cap _collect_outputs
                    # states (swarm finding C4): past it, further
                    # outputs are omitted and counted, never
                    # copied, so a guest planting a hundred
                    # thousand tiny files cannot make the host
                    # create them all in the grader's folder.
                    omitted += 1
                    continue
                try:
                    fd = os.open(full, flags)
                    fst = os.fstat(fd)
                except OSError:
                    omitted += 1
                    continue
                if not stat.S_ISREG(fst.st_mode) or fst.st_nlink > 1:
                    os.close(fd)
                    continue
                size = fst.st_size
                if size > budget:
                    os.close(fd)
                    omitted += 1
                    continue
                dest = os.path.join(outdir, rel)
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                remaining = size
                with os.fdopen(fd, "rb") as src, open(dest, "wb") as dst:
                    while remaining > 0:
                        chunk = src.read(min(65536, remaining))
                        if not chunk:
                            break
                        dst.write(chunk)
                        remaining -= len(chunk)
                budget -= size
                copied.append(rel)
        record["guest_outputs_supplied"] = copied
        if omitted:
            # Present only when something was actually omitted,
            # so an ordinary run's record is unchanged.
            record["guest_outputs_omitted"] = omitted
        with open(os.path.join(gdir, "guest_stdout.txt"), "w") as f:
            f.write(guest["stdout"])
        with open(os.path.join(gdir, "guest_stderr.txt"), "w") as f:
            f.write(guest["stderr"])
        with open(os.path.join(gdir, "guest_result.json"), "w") as f:
            json.dump(
                {
                    "exit_code": guest["exit_code"],
                    "timed_out": guest["timed_out"],
                    "stdout": guest["stdout"],
                    "stderr": guest["stderr"],
                },
                f,
                sort_keys=True,
            )
        gout = os.path.join(gdir, "grader-stdout.bin")
        gerr = os.path.join(gdir, "grader-stderr.bin")
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "LANG": "C.UTF-8",
            "TZ": "UTC",
            "RUNSEAL_GRADER": "1",
        }
        timed_out = False
        try:
            with open(gout, "wb") as out_f, open(gerr, "wb") as err_f:
                proc = subprocess.Popen(gcmd, cwd=gdir, env=env, stdout=out_f, stderr=err_f)
                record["started"] = True
                try:
                    record["exit_code"] = proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    record["timed_out"] = True
                    record["exit_code"] = None
                    try:
                        os.killpg(proc.pid, 9)
                    except Exception:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                    proc.wait()
        except OSError as e:
            return record, (
                "grader_failed_to_start",
                "the grader process could not start (%s: %s)" % (type(e).__name__, e),
            )
        text, raw, _n, _t = _read_stream(gout)
        record["stdout"] = text
        record["stdout_sha256"] = sha256_hex(text)
        record["duration_ms"] = int(round((time.monotonic() - started) * 1000))
        if timed_out:
            return record, (
                "grader_timeout",
                "the grader did not finish within %s seconds, so it produced no verdict" % timeout,
            )
        return record, None
    finally:
        shutil.rmtree(gdir, ignore_errors=True)


def _read_stream(path):
    """Stream a capture file: full sha256 over the raw bytes, total
    byte count, and a bounded UTF-8 (replacement) decode for the
    receipt. Memory stays bounded no matter how much the guest wrote.
    """
    h = hashlib.sha256()
    total = 0
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    parts = []
    stored = 0
    decoded_total = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
            text = decoder.decode(chunk)
            # The decoded length is counted even past the
            # retained cap (the retained text stays bounded), so
            # the truncation flag below is exact: the old flag
            # compared only the retained count and could report
            # False when the decoded text landed exactly at the
            # cap with more of the stream behind it (swarm
            # finding C10).
            decoded_total += len(text)
            if stored <= MAX_OUTPUT:
                parts.append(text)
                stored += len(text)
    tail = decoder.decode(b"", final=True)
    if tail:
        decoded_total += len(tail)
        if stored <= MAX_OUTPUT:
            parts.append(tail)
            stored += len(tail)
    text = "".join(parts)
    truncated = decoded_total > MAX_OUTPUT
    if truncated:
        text = text[:MAX_OUTPUT]
    return text, h.hexdigest(), total, truncated


OUTPUT_HASH_CAP = 16777216  # per output: bytes fed to the hash at most
MAX_OUTPUT_ENTRIES = 1024  # per run: output entries sealed at most


def _collect_outputs(workdir, skip_names):
    """Walk the workdir recursively and collect the guest's outputs.

    Every file is hashed; contents are returned (bounded per file and
    in total) before the wipe, so an eval loop can actually read what
    the run produced.

    Security contract (gauntlet finding G2-1): collection runs
    host-side as the invoking user over entries the guest planted, so
    every entry is lstat checked and only plain regular files with a
    single hard link are ever opened, with O_NOFOLLOW set. A symlink
    to a host file (the signer keys, the signer token, anything the
    invoking user can read) is skipped outright: neither its content
    nor its hash is sealed into the receipt. FIFOs, sockets and
    devices are skipped, so a planted FIFO can never block the
    collector and a device can never feed it an endless stream.
    Hashing stops at OUTPUT_HASH_CAP bytes per file (the entry is
    marked hash_truncated), contents obey the per-file and total
    caps, and the number of entries is capped, so one run cannot
    bloat a receipt without bound.
    """
    import stat

    outputs = []
    budget = OUTPUT_TOTAL_CAP
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    for dirpath, dirnames, filenames in os.walk(workdir):
        dirnames.sort()
        # Never descend through a symlinked directory.
        dirnames[:] = [
            d
            for d in dirnames
            if not os.path.islink(os.path.join(dirpath, d))
        ]
        for fn in sorted(filenames):
            if len(outputs) >= MAX_OUTPUT_ENTRIES:
                outputs.sort(key=lambda o: o["name"])
                return outputs
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, workdir).replace(os.sep, "/")
            if rel in skip_names:
                continue
            try:
                st = os.lstat(full)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
                continue
            try:
                fd = os.open(full, flags)
                fst = os.fstat(fd)
            except OSError:
                continue
            if not stat.S_ISREG(fst.st_mode) or fst.st_nlink > 1:
                os.close(fd)
                continue
            size = fst.st_size
            want = min(size, OUTPUT_HASH_CAP)
            keep = size <= OUTPUT_FILE_CAP and size <= budget
            h = hashlib.sha256()
            data = bytearray()
            got = 0
            with os.fdopen(fd, "rb") as f:
                while got < want:
                    chunk = f.read(min(65536, want - got))
                    if not chunk:
                        break
                    h.update(chunk)
                    got += len(chunk)
                    if keep:
                        data += chunk
            entry = {"name": rel, "sha256": h.hexdigest(), "size_bytes": size}
            if got < size:
                entry["hash_truncated"] = True
            if keep and got >= size:
                budget -= size
                try:
                    entry["content"] = bytes(data).decode("utf-8")
                    entry["content_encoding"] = "utf-8"
                except UnicodeDecodeError:
                    entry["content"] = base64.b64encode(bytes(data)).decode()
                    entry["content_encoding"] = "base64"
                entry["content_truncated"] = False
            else:
                entry["content"] = None
                entry["content_encoding"] = None
                entry["content_truncated"] = True
            outputs.append(entry)
    outputs.sort(key=lambda o: o["name"])
    return outputs


def execute(
    code,
    language="python",
    inputs=None,
    timeout=60,
    vcpu=2,
    memory_gib=4,
    profile="standard",
    grader_code=None,
    grader_language=None,
    manifest_id=None,
    task_id=None,
    agent=None,
):
    """Execute guest code and return the run record (unsealed).

    Outcome contract: the returned record's "outcome" is
    {"kind": "completed", ...} when the guest actually ran (any exit
    code, including a timeout kill), and {"kind": "no_verdict", ...}
    when the sandbox itself failed: namespaces unavailable in
    sealed-eval mode, the guest process could not be spawned, the
    namespace setup failed before the guest started, or the grader
    step failed. A no-verdict record still seals into a receipt: the
    failure is evidence, but it is never a score and never a pass.
    """
    if profile not in PROFILES:
        raise ValueError("profile must be one of %r" % (PROFILES,))
    if inputs is not None and not isinstance(inputs, dict):
        raise ValueError(
            "inputs must be a JSON object, got %s" % type(inputs).__name__
        )
    inputs = inputs or {}
    run_id = new_run_id()
    workdir = tempfile.mkdtemp(prefix="runseal-work-")
    capdir = tempfile.mkdtemp(prefix="runseal-cap-")
    # The marker lives in the workdir: it is the one host path the
    # bootstrap can still reach after pivot_root (bound at /work).
    marker_path = os.path.join(workdir, GUEST_MARKER_NAME)
    started_wall = int(time.time() * 1000)
    started = time.monotonic()
    timed_out = False
    exit_code = None
    duration_ms = None
    infra = None  # (kind, detail) when the sandbox itself failed
    guest_started = False
    grader_record = None
    isolation = _not_started_isolation()
    stdout = stderr = ""
    stdout_raw = stderr_raw = sha256_hex(b"")
    stdout_bytes = stderr_bytes = 0
    stdout_trunc = stderr_trunc = False
    outputs = []
    if profile == "sealed-eval" and not _namespaces_available():
        # Sealed eval never falls back: a weaker run that merely
        # looks sealed is exactly the failure this profile exists to
        # prevent. The run is NO VERDICT instead.
        infra = (
            "namespaces_unavailable",
            "sealed-eval requires pid, mount and network namespaces, "
            "which this host cannot create; the run was not attempted "
            "in a weaker mode",
        )
    try:
        if infra is None:
            # inputs.json is always written, even for an empty inputs
            # object: candidate code reads it as the stable inputs
            # channel, and a missing file on an empty-inputs run
            # crashed input-driven candidates with FileNotFoundError
            # for a run that was never given inputs to read.
            with open(os.path.join(workdir, "inputs.json"), "w") as f:
                json.dump(inputs or {}, f, sort_keys=True)
            if language == "python":
                fname, cmd = "main.py", [sys.executable, "main.py"]
            elif language == "javascript":
                fname, cmd = "main.js", ["node", "main.js"]
            else:
                raise ValueError("language must be python or javascript")
            with open(os.path.join(workdir, fname), "w") as f:
                f.write(code)
            try:
                hide_dir = key_dir()
            except OSError as e:
                raise InfraFailure(
                    "signer_unavailable",
                    "the signer home is unusable (%s: %s), so no run "
                    "can be sealed" % (type(e).__name__, e),
                )
            argv, isolation, bind_env = _guest_command(
                cmd, hide_dir, marker_path=marker_path, bind_dirs=[workdir]
            )
            if isolation.get("uid_dropped"):
                for root_, dirs_, files_ in os.walk(workdir):
                    os.chown(root_, NOBODY_UID, NOBODY_UID)
                    for name in files_:
                        os.chown(os.path.join(root_, name), NOBODY_UID, NOBODY_UID)
                os.chmod(workdir, 0o700)
            # The guest environment is an allowlist, in every
            # mode: exactly these keys, nothing inherited from the
            # host (the 0.3.1 build also set dead proxy variables;
            # they are gone, the network namespace is the
            # enforcement in namespace mode and the fallback egress
            # record says plainly that nothing blocks direct
            # connections there). In namespace mode the bootstrap
            # re-execs the payload through env -i with the same
            # allowlist (HOME=/work); this dict is then the
            # wrapper's environment, which additionally carries the
            # bootstrap helper variables from bind_env, none of
            # which survive env -i into the guest.
            env = {
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "LANG": "C.UTF-8",
                "TZ": "UTC",
                "HOME": "/work" if isolation["mode"] == "namespaces" else workdir,
                "RUNSEAL_SANDBOX": "1",
                "RUNSEAL_RUN_ID": run_id,
            }
            if argv is not cmd:
                env.update(bind_env)
            out_path = os.path.join(capdir, "stdout.bin")
            err_path = os.path.join(capdir, "stderr.bin")
            with open(out_path, "wb") as out_f, open(err_path, "wb") as err_f:
                try:
                    proc = subprocess.Popen(
                        argv,
                        cwd=workdir,
                        env=env,
                        stdout=out_f,
                        stderr=err_f,
                        preexec_fn=_limits(
                            max(1, int(timeout)),
                            memory_gib,
                            nproc=isolation["mode"] == "fallback-subprocess",
                        ),
                    )
                except OSError as e:
                    proc = None
                    infra = (
                        "spawn_failed",
                        "the guest process could not be started (%s: %s)"
                        % (type(e).__name__, e),
                    )
                if proc is not None:
                    try:
                        exit_code = proc.wait(timeout=timeout)
                    except subprocess.TimeoutExpired:
                        timed_out = True
                        exit_code = -9
                        try:
                            os.killpg(proc.pid, 9)
                        except Exception:
                            try:
                                proc.kill()
                            except Exception:
                                pass
                        proc.wait()
            if infra is None:
                if isolation["mode"] == "namespaces":
                    guest_started = os.path.exists(marker_path)
                    if not guest_started:
                        infra = (
                            "namespace_setup_failed",
                            "the guest never started: the namespace "
                            "setup failed before the payload could "
                            "exec, so nothing ran and there is no "
                            "result to score",
                        )
                else:
                    guest_started = True
            if infra is None:
                stdout, stdout_raw, stdout_bytes, stdout_trunc = _read_stream(out_path)
                stderr, stderr_raw, stderr_bytes, stderr_trunc = _read_stream(err_path)
                if timed_out:
                    # The note is host added text, appended after capture; the
                    # raw byte hash and byte count keep describing the capture
                    # file exactly, the text hash covers the note too.
                    note = "runseal: stopped at the %d s limit, process killed" % int(timeout)
                    stderr = (stderr + "\n" + note) if stderr else note
                outputs = _collect_outputs(
                    workdir, {fname, "inputs.json", GUEST_MARKER_NAME}
                )
                if grader_code is not None:
                    grader_record, grader_infra = _run_grader(
                        grader_code,
                        grader_language or language,
                        workdir,
                        fname,
                        {
                            "stdout": stdout,
                            "stderr": stderr,
                            "exit_code": exit_code,
                            "timed_out": timed_out,
                        },
                        timeout,
                    )
                    if grader_infra is not None:
                        infra = grader_infra
    finally:
        if duration_ms is None:
            duration_ms = int(round((time.monotonic() - started) * 1000))
        # The guest root's staging directory on /dev/shm is an
        # empty mountpoint once the namespace is gone; remove it.
        try:
            root_dir = bind_env.get("RUNSEAL_ROOT_DIR")
        except Exception:
            root_dir = None
        if root_dir:
            try:
                os.rmdir(root_dir)
            except OSError:
                pass
        shutil.rmtree(workdir, ignore_errors=True)
        shutil.rmtree(capdir, ignore_errors=True)
    if infra is not None and not guest_started:
        # Nothing ran. The captures (if any) hold wrapper error text,
        # not guest output, and no isolation was ever established.
        isolation = _not_started_isolation()
        stdout = stderr = ""
        stdout_raw = stderr_raw = sha256_hex(b"")
        stdout_bytes = stderr_bytes = 0
        stdout_trunc = stderr_trunc = False
        outputs = []
        exit_code = None
        timed_out = False
        egress = {
            "policy": "deny-all",
            "enforcement": (
                "run never started: the guest never executed, so no "
                "connection was possible"
            ),
            "attempts_observed": [],
            "observation": (
                "no guest ran, so there was nothing to observe; the "
                "failure is recorded in the outcome field"
            ),
        }
    else:
        egress = _egress_record(isolation)
    if infra is not None:
        outcome = {
            "kind": "no_verdict",
            "reason": "infrastructure_failure",
            "failure_kind": infra[0],
            "detail": infra[1],
        }
    else:
        outcome = {"kind": "completed", "exit_code": exit_code, "timed_out": timed_out}
    run = {
        "run_id": run_id,
        "language": language,
        "code": code,
        "inputs": inputs,
        "environment": environment_fingerprint(language, isolation),
        "isolation": isolation,
        "started_at_unix_ms": started_wall,
        "duration_ms": duration_ms,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "stdout": stdout,
        "stderr": stderr,
        "stdout_sha256": sha256_hex(stdout),
        "stderr_sha256": sha256_hex(stderr),
        "stdout_raw_sha256": stdout_raw,
        "stderr_raw_sha256": stderr_raw,
        "stdout_bytes": stdout_bytes,
        "stderr_bytes": stderr_bytes,
        "stdout_truncated": stdout_trunc,
        "stderr_truncated": stderr_trunc,
        "outputs": outputs,
        "egress": egress,
        "browser_events": [],
        "vcpu": vcpu,
        "memory_gib": memory_gib,
        "policy": _policy_for(profile, isolation, grader_code is not None),
        "outcome": outcome,
        "grader": grader_record,
        "manifest": (
            {"manifest_id": manifest_id, "task_id": task_id}
            if manifest_id is not None
            else None
        ),
        "agent": agent,
    }
    return run


class OutputFile:
    """One output file from a run, with its contents (when the run
    returned them under the size caps)."""

    def __init__(self, entry):
        self.name = entry["name"]
        self.sha256 = entry["sha256"]
        self.size_bytes = entry["size_bytes"]
        self.truncated = bool(entry.get("content_truncated"))
        self._content = entry.get("content")
        self._encoding = entry.get("content_encoding")

    @property
    def bytes(self):
        if self._content is None:
            return None
        if self._encoding == "base64":
            return base64.b64decode(self._content)
        return self._content.encode("utf-8")

    @property
    def text(self):
        data = self.bytes
        if data is None:
            return None
        return data.decode("utf-8", errors="replace")

    def __repr__(self):
        return "<OutputFile %s %d bytes sha256=%s...>" % (self.name, self.size_bytes, self.sha256[:12])


class Execution:
    """E2B shaped execution result, plus the receipt and the outputs."""

    def __init__(self, run, receipt):
        self.run = run
        self.receipt = receipt
        # Set by Sandbox.run_code when the license gate ignored a
        # license file (invalid or expired) and taste or license
        # rules proceeded anyway; None when there is nothing to
        # tell the caller.
        self.license_note = None
        self.text = run["stdout"]
        self.stdout = run["stdout"]
        self.stderr = run["stderr"]
        self.exit_code = run["exit_code"]
        self.outcome = run.get("outcome") or {"kind": "completed"}
        self.grader = run.get("grader")
        if self.outcome.get("kind") == "no_verdict":
            self.error = "NO VERDICT: infrastructure failure (%s): %s" % (
                self.outcome.get("failure_kind", "unknown"),
                self.outcome.get("detail", ""),
            )
        else:
            self.error = None if run["exit_code"] == 0 else (run["stderr"] or "non-zero exit")
        self.outputs = {o["name"]: OutputFile(o) for o in run["outputs"]}

    def receipt_json(self):
        return json.dumps(self.receipt, indent=2, sort_keys=True)


class Sandbox:
    """Runseal sandbox. Same shape as the E2B SDK on purpose."""

    def __init__(self, timeout=60, vcpu=2, memory_gib=4, profile="standard"):
        self.timeout = timeout
        self.vcpu = vcpu
        self.memory_gib = memory_gib
        self.profile = profile
        self.killed = False

    @classmethod
    def create(cls, template=None, timeout=60, **kwargs):
        return cls(timeout=timeout, **kwargs)

    def run_code(
        self,
        code,
        language="python",
        inputs=None,
        timeout=None,
        profile=None,
        grader_code=None,
        grader_language=None,
        manifest_id=None,
        task_id=None,
        agent=None,
        _metered=True,
    ):
        if self.killed:
            raise RuntimeError("sandbox has been killed")
        # Free taste metering (0.6.0 on the CLI and MCP paths;
        # 0.6.3 here, in the sealing path itself): sealing is the
        # one metered action, and every entry point that seals,
        # the library, the CLI, the MCP server and the framework
        # adapters, comes through this method, so the gate and
        # the counter live here and nowhere else. A refusal
        # raises license.Refusal before anything executes, and a
        # run counts only once it has produced a sealed receipt.
        # _metered=False is the explicit internal exemption for
        # the house-corpus paths (the init cheat-check demo and
        # redteam), which seal scaffolded and house code, not the
        # user's own work.
        license_warning = None
        if _metered:
            try:
                license_warning = _license.gate_or_raise(reserve=True)
            except _license.Refusal:
                raise
            except OSError as e:
                # The gate readies the same home the signer seals
                # from. A home that cannot be readied here cannot
                # seal either, so the run takes the NO VERDICT
                # surface execute() gives the same failure, never
                # a metering crash.
                raise InfraFailure(
                    "signer_unavailable",
                    "the signer home is unusable (%s: %s), so no run "
                    "can be sealed" % (type(e).__name__, e),
                )
        try:
            run = execute(
                code,
                language=language,
                inputs=inputs,
                timeout=timeout or self.timeout,
                vcpu=self.vcpu,
                memory_gib=self.memory_gib,
                profile=profile or self.profile,
                grader_code=grader_code,
                grader_language=grader_language,
                manifest_id=manifest_id,
                task_id=task_id,
                agent=agent,
            )
        except Exception:
            # No run, no receipt: the reserved slot goes back.
            if _metered:
                _license.release_reservation()
            raise
        try:
            receipt = build_receipt(run)
        except InfraFailure:
            if _metered:
                _license.release_reservation()
            raise
        except Exception as e:
            # Sealing is part of the sandbox's own infrastructure.
            # If it fails, no honest receipt can exist, so the run
            # has NO VERDICT and the failure is stated, never hidden
            # behind a score or an unsealed claim.
            if _metered:
                _license.release_reservation()
            raise InfraFailure(
                "sealing_failed",
                "the signer could not seal this run (%s: %s); no "
                "receipt was produced" % (type(e).__name__, e),
            )
        # A sealed receipt now exists, so the run counts against
        # the taste or the license month: the reservation taken
        # at the gate is the count. The failure paths above
        # produced no receipt and released the reservation, so
        # they count nothing.
        execution = Execution(run, receipt)
        execution.license_note = license_warning
        return execution

    def run_eval(
        self,
        code,
        grader_code,
        language="python",
        grader_language=None,
        inputs=None,
        timeout=None,
        manifest_id=None,
        task_id=None,
        agent=None,
        _metered=True,
    ):
        """Sealed eval: run the candidate under the sealed-eval
        profile (namespaces mandatory, egress deny-all, policy
        hashed into the receipt), then run the grader host-side,
        after the guest has finished and cannot reach it. The
        receipt binds the guest run, the policy and the grader's
        own code and output. manifest_id and task_id stamp the
        receipt with the pre-registered run manifest it belongs to
        (see runseal/manifest.py); agent stamps the receipt with
        the swarm agent label that ran it."""
        return self.run_code(
            code,
            language=language,
            inputs=inputs,
            timeout=timeout,
            profile="sealed-eval",
            grader_code=grader_code,
            grader_language=grader_language,
            manifest_id=manifest_id,
            task_id=task_id,
            agent=agent,
            _metered=_metered,
        )

    # E2B style alias
    runCode = run_code

    def kill(self):
        self.killed = True

    close = kill
