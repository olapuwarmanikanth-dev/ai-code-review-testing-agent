"""Run allowlisted tools against a repository.

DockerSandbox: no network, read-only source and root filesystem, dropped capabilities, non-root
user, memory/CPU/pids limits, hard timeout. LocalSandbox: a copy of the discovered files in a temp
directory, scrubbed environment, timeout that kills the process tree, POSIX rlimits. LocalSandbox
is NOT isolation (no network block); running repository code through it must be allowed
explicitly by the caller.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from revagent.redact import redact

TAIL_BYTES = 4096
# Variables a tool needs; everything else (tokens, cloud credentials, proxies) is dropped.
_ENV_KEEP = {
    "PATH",
    "SYSTEMROOT",
    "SystemRoot",
    "WINDIR",
    "TEMP",
    "TMP",
    "COMSPEC",
    "PATHEXT",
    "LANG",
    "LC_ALL",
    "TZ",
}


@dataclass
class RunResult:
    argv: list[str]
    exit_code: int | None
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool
    sandbox: str

    @property
    def stdout_tail(self) -> str:
        return redact(self.stdout[-TAIL_BYTES:])

    @property
    def stderr_tail(self) -> str:
        return redact(self.stderr[-TAIL_BYTES:])


class SandboxError(RuntimeError):
    pass


@dataclass(frozen=True)
class Resources:
    timeout_s: float = 120.0
    memory_mb: int = 1024
    cpus: float = 1.0
    pids: int = 256


def scrubbed_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in _ENV_KEEP}
    env.update(
        {
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONHASHSEED": "0",
            "PIP_NO_INDEX": "1",
            "NO_COLOR": "1",
        }
    )
    if extra:
        env.update(extra)
    return env


class LocalSandbox:
    name = "local"
    isolated = False

    def __init__(self, python: str | None = None, resources: Resources | None = None) -> None:
        self.python = python or sys.executable
        self.resources = resources or Resources()

    def prepare(self, root: Path, files: Iterable[str]) -> Path:
        """Copy only the discovered files (no secrets, binaries or vendor folders)."""
        work = Path(tempfile.mkdtemp(prefix="revagent-src-"))
        for rel in files:
            src = root / rel
            dst = work / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
        return work

    def run(
        self, argv: Sequence[str], workdir: Path, out_dir: Path, env: dict[str, str] | None = None
    ) -> RunResult:
        start = time.monotonic()
        kwargs: dict[str, object] = {}
        if sys.platform != "win32":
            kwargs["start_new_session"] = True
            kwargs["preexec_fn"] = _posix_limits(self.resources)
        else:
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        proc = subprocess.Popen(  # noqa: S603 - argv comes from the fixed tool registry
            list(argv),
            cwd=workdir,
            env=scrubbed_env({**(env or {}), "HOME": str(out_dir), "TMPDIR": str(out_dir)}),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            **kwargs,  # type: ignore[call-overload]
        )
        timed_out = False
        try:
            out, err = proc.communicate(timeout=self.resources.timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_tree(proc)
            out, err = proc.communicate()
        return RunResult(
            argv=list(argv),
            exit_code=None if timed_out else proc.returncode,
            stdout=out or "",
            stderr=err or "",
            duration_ms=int((time.monotonic() - start) * 1000),
            timed_out=timed_out,
            sandbox=self.name,
        )


def _posix_limits(res: Resources) -> Callable[[], None]:
    def apply() -> None:  # runs in the child before exec (POSIX only)
        if sys.platform != "win32":
            import resource

            mem = res.memory_mb * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
            cpu = int(res.timeout_s) + 1
            resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
            resource.setrlimit(resource.RLIMIT_NPROC, (res.pids, res.pids))

    return apply


def _kill_tree(proc: subprocess.Popen[str]) -> None:
    if sys.platform != "win32":
        with contextlib.suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
    else:
        subprocess.run(  # noqa: S603 - fixed argv
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],  # noqa: S607
            capture_output=True,
            check=False,
        )
    proc.kill()


class DockerSandbox:
    name = "docker"
    isolated = True

    def __init__(
        self, image: str, resources: Resources | None = None, docker: str = "docker"
    ) -> None:
        self.image = image
        self.resources = resources or Resources()
        self.docker = docker
        self.python = "python"

    @staticmethod
    def available(docker: str = "docker") -> bool:
        if shutil.which(docker) is None:
            return False
        try:
            r = subprocess.run(  # noqa: S603 - fixed argv
                [docker, "info", "--format", "{{.ServerVersion}}"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        return r.returncode == 0

    def prepare(self, root: Path, files: Iterable[str]) -> Path:
        """Copy as for the local sandbox, then make the copy readable by the container user
        (mkdtemp creates it 0700 for the host user; the mount itself is read-only)."""
        work = LocalSandbox().prepare(root, files)
        for p in [work, *work.rglob("*")]:
            p.chmod(0o755 if p.is_dir() else 0o644)
        return work

    def command(
        self,
        argv: Sequence[str],
        workdir: Path,
        out_dir: Path,
        name: str,
        env: dict[str, str] | None = None,
    ) -> list[str]:
        r = self.resources
        cmd = [
            self.docker,
            "run",
            "--rm",
            "--name",
            name,
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            str(r.pids),
            "--memory",
            f"{r.memory_mb}m",
            "--memory-swap",
            f"{r.memory_mb}m",
            "--cpus",
            str(r.cpus),
            "--user",
            "10001:10001",
            "--tmpfs",
            "/tmp:rw,size=256m",  # noqa: S108 - container-private tmpfs
            "-v",
            f"{workdir.resolve()}:/src:ro",
            "-v",
            f"{out_dir.resolve()}:/out:rw",
            "-w",
            "/src",
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            "-e",
            "HOME=/tmp",
            "-e",
            "PYTHONHASHSEED=0",
        ]
        for k, v in (env or {}).items():
            cmd += ["-e", f"{k}={v}"]
        return [*cmd, self.image, *argv]

    def run(
        self, argv: Sequence[str], workdir: Path, out_dir: Path, env: dict[str, str] | None = None
    ) -> RunResult:
        name = f"revagent-{uuid.uuid4().hex[:12]}"
        out_dir.chmod(0o777)  # the container user (10001) writes reports here
        cmd = self.command(argv, workdir, out_dir, name, env)
        start = time.monotonic()
        timed_out = False
        try:
            proc = subprocess.run(  # noqa: S603 - argv from the fixed registry
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.resources.timeout_s,
                check=False,
            )
            code: int | None = proc.returncode
            out, err = proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            subprocess.run([self.docker, "kill", name], capture_output=True, check=False)  # noqa: S603
            code = None
            out = (
                (exc.stdout or b"").decode()
                if isinstance(exc.stdout, bytes)
                else (exc.stdout or "")
            )
            err = (
                (exc.stderr or b"").decode()
                if isinstance(exc.stderr, bytes)
                else (exc.stderr or "")
            )
        return RunResult(
            argv=list(argv),
            exit_code=code,
            stdout=out,
            stderr=err,
            duration_ms=int((time.monotonic() - start) * 1000),
            timed_out=timed_out,
            sandbox=self.name,
        )


Sandbox = LocalSandbox | DockerSandbox


def make_sandbox(kind: str, image: str, resources: Resources) -> Sandbox:
    if kind == "docker" or (kind == "auto" and DockerSandbox.available()):
        if kind == "docker" and not DockerSandbox.available():
            raise SandboxError("Docker sandbox requested but Docker is not available")
        return DockerSandbox(image, resources)
    return LocalSandbox(resources=resources)
