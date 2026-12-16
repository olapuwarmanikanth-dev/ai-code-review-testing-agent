from __future__ import annotations

import sys
from pathlib import Path

import pytest
from conftest import docker_available

from revagent.sandbox import DockerSandbox, LocalSandbox, Resources
from revagent.tools import REGISTRY, UnknownTool, render, resolve


def _script(tmp_path: Path, code: str) -> Path:
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    (work / "t.py").write_text(code, encoding="utf-8")
    return work


def test_local_timeout_kills_the_process(tmp_path: Path) -> None:
    work = _script(tmp_path, "import time\ntime.sleep(30)\n")
    sb = LocalSandbox(resources=Resources(timeout_s=1.5))
    r = sb.run([sys.executable, "t.py"], work, tmp_path)
    assert r.timed_out and r.exit_code is None and r.duration_ms < 15_000


def test_local_environment_is_scrubbed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_should_not_leak_123456789012345678")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "abc")
    work = _script(tmp_path, "import os\nprint(sorted(os.environ))\n")
    r = LocalSandbox().run([sys.executable, "t.py"], work, tmp_path)
    assert r.exit_code == 0
    assert "GITHUB_TOKEN" not in r.stdout and "AWS_SECRET_ACCESS_KEY" not in r.stdout


def test_output_tails_are_redacted(tmp_path: Path) -> None:
    work = _script(tmp_path, "print('token ghp_' + 'x' * 36)\n")
    r = LocalSandbox().run([sys.executable, "t.py"], work, tmp_path)
    assert "x" * 36 in r.stdout and "x" * 36 not in r.stdout_tail


def test_prepare_copies_only_discovered_files(tmp_path: Path) -> None:
    src = tmp_path / "src"
    (src / "pkg").mkdir(parents=True)
    (src / "pkg" / "a.py").write_text("a = 1\n")
    (src / ".env").write_text("SECRET=1\n")
    work = LocalSandbox().prepare(src, ["pkg/a.py"])
    assert (work / "pkg" / "a.py").exists() and not (work / ".env").exists()


def test_registry_rejects_unknown_tools_and_has_no_shell() -> None:
    with pytest.raises(UnknownTool):
        resolve(["ruff", "rm -rf /"])
    for spec in REGISTRY.values():
        for step in spec.steps:
            argv = render(step.argv, "python", "/out")
            assert argv[0] == "python"
            assert not any(a in ("sh", "bash", "-c", "cmd", "/c") for a in argv)


def test_docker_command_has_the_isolation_flags(tmp_path: Path) -> None:
    sb = DockerSandbox("img:1", Resources(timeout_s=5, memory_mb=256, cpus=0.5, pids=64))
    cmd = sb.command(["python", "-V"], tmp_path, tmp_path, "n1")
    joined = " ".join(cmd)
    for flag in (
        "--network none",
        "--read-only",
        "--cap-drop ALL",
        "no-new-privileges",
        "--pids-limit 64",
        "--memory 256m",
        "--cpus 0.5",
        "--user 10001:10001",
    ):
        assert flag in joined, flag
    assert f"{tmp_path.resolve()}:/src:ro" in joined


docker = pytest.mark.skipif(not docker_available(), reason="Docker is not available")
RUNNER = "revagent-runner:latest"


def _docker(tmp_path: Path, code: str, **res: float) -> tuple[DockerSandbox, Path, Path]:
    work = _script(tmp_path, code)
    out = tmp_path / "out"
    out.mkdir()
    return DockerSandbox(RUNNER, Resources(**res)), work, out  # type: ignore[arg-type]


@pytest.mark.docker
@docker
def test_docker_has_no_network(tmp_path: Path) -> None:
    sb, work, out = _docker(
        tmp_path,
        "import socket\ntry:\n    socket.create_connection(('1.1.1.1', 53), timeout=3)\n"
        "    print('NETWORK')\nexcept OSError as e:\n    print('blocked', type(e).__name__)\n",
    )
    r = sb.run(["python", "t.py"], work, out)
    assert "blocked" in r.stdout and "NETWORK" not in r.stdout


@pytest.mark.docker
@docker
def test_docker_source_is_read_only(tmp_path: Path) -> None:
    sb, work, out = _docker(
        tmp_path,
        "try:\n    open('/src/new.txt', 'w').write('x')\n    print('WROTE')\n"
        "except OSError:\n    print('read-only')\n",
    )
    r = sb.run(["python", "t.py"], work, out)
    assert "read-only" in r.stdout and not (work / "new.txt").exists()


@pytest.mark.docker
@docker
def test_docker_memory_limit(tmp_path: Path) -> None:
    sb, work, out = _docker(
        tmp_path,
        "x = bytearray(600 * 1024 * 1024)\nprint('ALLOCATED')\n",
        memory_mb=128,
        timeout_s=60,
    )
    r = sb.run(["python", "t.py"], work, out)
    assert "ALLOCATED" not in r.stdout and r.exit_code != 0


@pytest.mark.docker
@docker
def test_docker_timeout(tmp_path: Path) -> None:
    sb, work, out = _docker(tmp_path, "import time\ntime.sleep(60)\n", timeout_s=3)
    r = sb.run(["python", "t.py"], work, out)
    assert r.timed_out
