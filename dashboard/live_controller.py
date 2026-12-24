"""Linux shadow-runner control. The helper entry point uses only the stdlib."""

import fcntl
import hashlib
import ipaddress
import json
import os
import pwd
import re
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


HERE = Path(__file__).resolve().parent
REPO = HERE.parent
RUNTIME = HERE / ".runtime"
HELPER = HERE / "live_scan_helper.sh"
INSTALLED = Path("/usr/local/sbin/container-ids-live")
RUNNER = REPO / "scripts/run_shadow_ids.py"
MODEL = REPO / "ml/docker_ids/models/docker_lof.joblib"
PYTHON = REPO / ".venv/bin/python"
FALCO = Path("/var/log/falco/events.jsonl")
WAZUH = REPO / "integrations/wazuh/runtime/alerts/alerts.json"
FEED = REPO / "integrations/wazuh/feed"
NETWORK = "vulnlab_labnet"
CIDR = "172.18.0.0/16"
ID_PATTERN = r"live_\d{8}T\d{12}Z"
_child = None


def sudo_setup():
    user = pwd.getpwuid(os.getuid()).pw_name
    return (f"sudo install -o root -g root -m 0755 {HELPER} {INSTALLED} && "
            f"echo '{user} ALL=(root) NOPASSWD: {INSTALLED}' | "
            "sudo tee /etc/sudoers.d/container-ids-live >/dev/null && "
            "sudo chmod 0440 /etc/sudoers.d/container-ids-live && sudo visudo -cf /etc/sudoers.d/container-ids-live")


def validate(network, cidr):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", network):
        raise ValueError("Invalid Docker network name")
    if str(ipaddress.IPv4Network(cidr)) != cidr:
        raise ValueError("Use a canonical IPv4 network, e.g. 172.18.0.0/16")


def paths(run_id):
    if not isinstance(run_id, str) or not re.fullmatch(ID_PATTERN, run_id):
        raise ValueError("Invalid live run ID")
    folder = RUNTIME / "runs" / run_id
    files = (folder / "capture", folder / "runner.pid", folder / "runner.log")
    if any(p.resolve() != p or p.is_symlink() for p in files):
        raise ValueError("Live paths must stay inside dashboard/.runtime/runs without symlinks")
    return files


def _read(path):
    try:
        obj = json.loads(path.read_bytes())
    except FileNotFoundError:
        return {}
    if not isinstance(obj, dict):
        raise ValueError(f"Invalid {path.name}")
    return obj


def _save(path, data):
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as stream:
        json.dump(data, stream)
    Path(stream.name).replace(path)


@contextmanager
def _lock(name):
    RUNTIME.mkdir(mode=0o700, exist_ok=True)
    if RUNTIME.resolve() != RUNTIME:
        raise ValueError("Refusing symlinked runtime")
    with (RUNTIME / name).open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield lock


def _ticks(pid):
    # Linux /proc/stat field 22 distinguishes reused PIDs, including after a crash.
    return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]


def _argv(pid):
    return Path(f"/proc/{pid}/cmdline").read_bytes().decode(errors="replace").split("\0")


def _external():
    for path in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            args = _argv(path.parent.name)
            if (args and "python" in Path(args[0]).name and
                    any(Path(arg).name == RUNNER.name for arg in args[1:])):
                return int(path.parent.name)
        except OSError:
            continue
    return None


def _matches(state):
    try:
        pid = int(state["pid"])
        run, _, _ = paths(state["run_id"])
        args = _argv(pid)
        return (pid > 1 and args[1:3] == ["-B", str(RUNNER)] and
                args[3:7] == ["--run-dir", str(run), "--run-id", state["run_id"]] and
                _ticks(pid) == state["ticks"])
    except (OSError, KeyError, ValueError, TypeError):
        return False


def _launch(run_dir, network, cidr, run_id):
    validate(network, cidr)
    run, pidfile, _ = paths(run_id)
    if run_dir != str(run) or run.exists() or pidfile.exists():
        raise ValueError("Expected a fresh live capture path matching the run ID")
    with _lock("scanner.lock") as lock:
        if _external():
            raise RuntimeError("A shadow runner already exists")
        run.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        state = dict(pid=os.getpid(), ticks=_ticks(os.getpid()), run_id=run_id,
                     started=time.time(), network=network, cidr=cidr)
        _save(pidfile, state)
        _save(RUNTIME / "state.json", state)
        os.chdir(REPO)
        os.set_inheritable(lock.fileno(), True)  # flock survives exec until runner exits
        os.environ.update(OPENBLAS_NUM_THREADS="1", OMP_NUM_THREADS="1",
                          MKL_NUM_THREADS="1", PYTHONUNBUFFERED="1")
        os.execv(PYTHON, [str(PYTHON), "-B", str(RUNNER), "--run-dir", str(run),
                          "--run-id", run_id, "--docker-network", network,
                          "--include-cidr", cidr, "--model", str(MODEL)])


def _interrupt(filename):
    state = _read(RUNTIME / "state.json")
    _, pidfile, _ = paths(state.get("run_id"))
    if str(pidfile) != filename or _read(pidfile) != state:
        raise ValueError("Unrecognized PID file")
    fd = os.pidfd_open(int(state["pid"]))
    try:
        if not _matches(state):
            raise ValueError("Refusing stale or unrelated PID")
        signal.pidfd_send_signal(fd, signal.SIGINT)
    finally:
        os.close(fd)


def _probe(cmd):
    try:
        return subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=2).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _direct():
    if os.geteuid() == 0:
        return True
    # Only ambient capabilities survive exec of an ordinary Python binary.
    caps = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    return all(int(caps.get(name, "0"), 16) & (1 << 13) for name in ("CapEff", "CapAmb"))


def _readable(path):
    return path.is_file() and os.access(path, os.R_OK)


def manager_ready():
    """A readable alerts file can outlive both Wazuh daemons."""
    try:
        result = subprocess.run(
            ["docker", "compose", "-f", str(REPO / "integrations/wazuh/docker-compose.yml"),
             "top", "wazuh-manager"], stdin=subprocess.DEVNULL, capture_output=True,
            text=True, timeout=3)
    except (OSError, subprocess.TimeoutExpired):
        return False
    commands = result.stdout.split()
    return result.returncode == 0 and all(f"/var/ossec/bin/wazuh-{name}" in commands
                                          for name in ("analysisd", "logcollector"))


def sync_tick(state, falco, enabled):
    """Don't advance cursors while the future-events-only collector is offline."""
    ready = manager_ready()
    return ready, forward(state, falco) if ready and enabled else None


def capturing(state, manifest):
    if not state.get("running") or manifest.get("capture_end"):
        return False
    if "Capturing on " in state.get("log", ""):
        return True
    # The confirmation may have scrolled out of the 20-line status tail.
    try:
        with paths(state["run_id"])[2].open("rb") as stream:
            return b"Capturing on " in stream.read(32768)
    except OSError:
        return False


def preflight(network=NETWORK, cidr=CIDR, falco=FALCO, wazuh=WAZUH):
    validate(network, cidr)
    direct = _direct()
    privilege = direct or (INSTALLED.is_file() and _probe(["sudo", "-n", "-l", "--", str(INSTALLED)]))
    docker = _probe(["docker", "network", "inspect", network])
    files = all(_readable(p) for p in (MODEL, RUNNER, PYTHON, HELPER))
    return dict(network=docker, privilege=privilege, files=files, ready=privilege and docker and files,
                falco=_readable(falco), wazuh=_readable(wazuh))


def tail(path):
    try:
        with path.open("rb") as stream:
            stream.seek(max(0, os.fstat(stream.fileno()).st_size - 16384))
            return "\n".join(stream.read(16384).decode(errors="replace").splitlines()[-20:])
    except OSError:
        return ""


def status():
    global _child
    if _child is not None and _child.poll() is not None:
        _child = None
    state = _read(RUNTIME / "state.json")
    if state:
        run, pidfile, log = paths(state["run_id"])
        running = _matches(state)
        state.update(run_dir=run, log=tail(log), running=running,
                     elapsed=max(0, int(time.time() - state["started"])))
        if running:
            return state
    try:
        with _lock("scanner.lock"):
            if state:
                pidfile.unlink(missing_ok=True)
            other = _external()
    except BlockingIOError:
        other = True
    return dict(state, running=False, pid=None, busy=other)


def _command(*args):
    return ([str(HELPER)] if _direct() else ["sudo", "-n", "--", str(INSTALLED)]) + list(args)


def start(network=NETWORK, cidr=CIDR):
    global _child
    validate(network, cidr)
    with _lock("control.lock"):
        current = status()
        if current["running"] or current.get("busy"):
            raise RuntimeError("A shadow runner is already active")
        checks = preflight(network, cidr)
        if not checks["privilege"]:
            raise RuntimeError("Capture privilege unavailable. Install the scoped helper with the command below.")
        if not checks["ready"]:
            raise RuntimeError("Check Docker network access, the model, runner and virtual environment.")
        run_id = datetime.now(timezone.utc).strftime("live_%Y%m%dT%H%M%S%fZ")
        run, _, log = paths(run_id)
        log.parent.mkdir(mode=0o700, parents=True)
        cmd = _command("start", str(run), network, cidr, run_id)
        with log.open("xb") as out:
            proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=out,
                                    stderr=subprocess.STDOUT, start_new_session=True)
            _child = proc
        for _ in range(60):
            if proc.poll() is not None:
                raise RuntimeError(tail(log) or "Scanner exited during startup")
            state = _read(RUNTIME / "state.json")
            if state.get("run_id") == run_id and _matches(state):
                return status()
            time.sleep(.05)
        raise RuntimeError(f"Startup pending. Refresh to check {log}")


def stop(timeout=4, expected_id=None):
    with _lock("control.lock"):
        state = status()
        if not state["running"]:
            return state
        if expected_id and expected_id != state["run_id"]:
            raise RuntimeError("Active scan changed. Refresh before stopping.")
        _, pidfile, _ = paths(state["run_id"])
        # sudo launches the scanner as the operator, so stopping needs no sudo.
        result = subprocess.run([str(HELPER), "stop", str(pidfile)], capture_output=True,
                                text=True, stdin=subprocess.DEVNULL, timeout=3)
        if result.returncode and _matches(state):
            raise RuntimeError(result.stderr or "Stop failed")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and _matches(state):
            time.sleep(.1)
        return status()


def _anchor(stream, offset):
    start = max(0, offset - 128)
    stream.seek(start)
    return hashlib.sha256(stream.read(offset - start)).hexdigest()


def _forward_file(source, target, offsets, ledger, since):
    if __package__:
        from .reader import AUDIT, epoch
    else:
        from reader import AUDIT, epoch

    key = str(source)
    previous = offsets.get(key, {})
    if "pending" in previous:
        # Recover if a refresh stopped between appending and saving the cursor.
        pending = previous["pending"]
        with target.open("rb") as dest:
            dest.seek(pending["position"])
            written = dest.read(pending["size"])
        if written:
            if hashlib.sha256(written).hexdigest() != pending["digest"]:
                raise RuntimeError(f"Interrupted append to {target.name}; check feed before retrying")
            previous = offsets[key] = pending["cursor"]
            _save(ledger, offsets)
    if not source.is_file():
        return 0
    with source.open("rb") as stream:
        stat = os.fstat(stream.fileno())
        identity = [stat.st_dev, stat.st_ino]
        pos = previous.get("offset", 0)
        if (previous.get("file") != identity or pos > stat.st_size or
                _anchor(stream, pos) != previous.get("anchor")):
            pos = 0
        stream.seek(pos)
        if pos == stat.st_size:
            return 0
        batch = bytearray()
        count = 0
        while stream.tell() < min(stat.st_size, pos + 1024 * 1024):
            raw = stream.readline(stat.st_size - stream.tell())
            if not raw.endswith(b"\n"):
                stream.seek(-len(raw), 1)
                break
            try:
                item = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(item, dict) or not item:
                continue
            if target.name == "falco_events.jsonl":
                if (not item.get("rule") or item["rule"] in AUDIT or not item.get("priority")
                        or epoch(item.get("time")) < since):
                    continue
            batch.extend(raw)
            count += 1
        end = stream.tell()
        cursor = dict(file=identity, offset=end, anchor=_anchor(stream, end))
    if end == pos:
        return 0
    if batch:
        if target.is_symlink() or (target.exists() and (not target.is_file() or target.stat().st_nlink != 1)):
            raise ValueError(f"Unsafe feed path: {target}")
        with target.open("ab") as out:
            if os.path.samefile(source, target):
                raise ValueError("Source and feed must differ")
            pending = dict(position=out.tell(), size=len(batch),
                           digest=hashlib.sha256(batch).hexdigest(), cursor=cursor)
            offsets[key] = dict(previous, pending=pending)
            _save(ledger, offsets)
            out.write(batch)
            out.flush()
            os.fsync(out.fileno())
    offsets[key] = cursor
    _save(ledger, offsets)
    return count


def forward(state, falco=FALCO):
    """One bounded, serialized tick, including a final tick after graceful stop."""
    run, _, _ = paths(state["run_id"])
    ledger = RUNTIME / "forwarder_offsets.json"
    with _lock("forwarder.lock"):
        if FEED.resolve() != FEED:
            raise ValueError("Refusing symlinked feed")
        FEED.mkdir(mode=0o700, exist_ok=True)
        offsets = _read(ledger)
        sources = {"incidents.jsonl": run / "incidents.jsonl", "alerts.jsonl": run / "alerts.jsonl",
                   "falco_events.jsonl": falco}
        total = 0
        for name, source in sources.items():
            if source.is_symlink():
                raise ValueError(f"Refusing symlinked input: {source}")
            total += _forward_file(source, FEED / name, offsets, ledger, state["started"])
        return total


if __name__ == "__main__":
    try:
        os.umask(0o077)
        if sys.argv[1:2] == ["start"] and len(sys.argv) == 6:
            _launch(*sys.argv[2:])
        elif sys.argv[1:2] == ["stop"] and len(sys.argv) == 3:
            _interrupt(sys.argv[2])
        else:
            raise ValueError("Invalid live helper arguments")
    except (OSError, RuntimeError, ValueError) as exc:
        sys.exit(str(exc))
