"""Run commands under `/usr/bin/sandbox-exec`, a vendor CLI launcher, or unsandboxed."""

from __future__ import annotations

import contextlib
import datetime as dt
import os
import signal
import subprocess
import time
from pathlib import Path

from .denials import query_sandbox_denials_window
from .types import ExecResult, LauncherSpec

SANDBOX_EXEC = "/usr/bin/sandbox-exec"
_PROXY_ENV_KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy", "NO_PROXY", "no_proxy")


def build_clean_child_env(
    *,
    fake_home: Path | None = None,
    scratch_tmp_symlink: Path | None = None,
    ssh_auth_sock: Path | None = None,
    preserve_proxy_env: bool = False,
    extra_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Build a child environment without parent API keys, while setting simulated HOME, TMPDIR, and SSH_AUTH_SOCK."""
    home_dir = str(fake_home) if fake_home is not None else "/Users/Shared/macos-sandbox-outside/fake-home"
    path_parts = [
        f"{home_dir}/.local/bin",
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        "/usr/sbin",
        "/sbin",
    ]
    existing_parts = [p for p in path_parts if p.startswith(home_dir) or os.path.isdir(p)]
    env: dict[str, str] = {
        "PATH": ":".join(existing_parts),
        "HOME": home_dir,
        "TMPDIR": str(scratch_tmp_symlink) if scratch_tmp_symlink is not None else "/tmp/macos-sandbox-tmp/scratch-tmp",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if ssh_auth_sock is not None:
        env["SSH_AUTH_SOCK"] = str(ssh_auth_sock)
    if preserve_proxy_env:
        env["CLAUDE_TMPDIR"] = env["TMPDIR"]
        for k in _PROXY_ENV_KEYS:
            if k in os.environ:
                env[k] = os.environ[k]
    else:
        env["NO_PROXY"] = "*"
        env["no_proxy"] = "*"

    if extra_env:
        env.update(extra_env)
    return env


def _build_argv(
    cmd: list[str],
    *,
    profile_path: Path | None,
    profile_text: str | None,
    params: dict[str, str] | None,
    no_sandbox: bool,
    launcher: LauncherSpec | None,
) -> tuple[list[str], bool]:
    if launcher is not None:
        if launcher.kind == "no-sandbox":
            return list(cmd), True
        if launcher.kind == "vendor-cmd":
            if not launcher.wrapper_argv:
                raise ValueError(f"Launcher {launcher.name!r} has kind='vendor-cmd' without wrapper_argv")
            return [*launcher.wrapper_argv, *cmd], False
        profile_path = launcher.profile_path
        profile_text = launcher.profile_text
        if launcher.params is not None:
            params = launcher.params

    if no_sandbox:
        return list(cmd), True
    if (profile_path is None) == (profile_text is None):
        raise ValueError("Specify exactly one of profile_path or profile_text when sandboxing")
    argv = [SANDBOX_EXEC]
    if params:
        for k, v in params.items():
            argv.extend(["-D", f"{k}={v}"])
    if profile_path is not None:
        argv.extend(["-f", str(profile_path)])
    else:
        assert profile_text is not None
        argv.extend(["-p", profile_text])
    argv.extend(cmd)
    return argv, False


def _kill_session_group(session_pid: int) -> None:
    """Under `start_new_session=True`, `pgid == session_pid` even after the leader is reaped."""
    if session_pid <= 0:
        return
    with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
        os.killpg(session_pid, signal.SIGKILL)


def run_sandboxed(
    cmd: list[str],
    *,
    profile_path: Path | None = None,
    profile_text: str | None = None,
    params: dict[str, str] | None = None,
    launcher: LauncherSpec | None = None,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    pass_fds: tuple[int, ...] = (),
    timeout: float = 8.0,
    no_sandbox: bool = False,
    capture_denials: bool = False,
    denial_markers: tuple[str, ...] = ("macos-sandbox",),
) -> ExecResult:
    argv, is_unsandboxed = _build_argv(
        cmd,
        profile_path=profile_path,
        profile_text=profile_text,
        params=params,
        no_sandbox=no_sandbox,
        launcher=launcher,
    )
    if env is not None:
        # Caller-provided `env` already merged launcher.extra_env before per-check overrides; preserve precedence.
        child_env = dict(env)
    else:
        child_env = build_clean_child_env(
            preserve_proxy_env=bool(launcher and launcher.preserve_proxy_env),
            extra_env=(launcher.extra_env if launcher else None),
        )

    start_wall = dt.datetime.now()
    t0 = time.perf_counter()
    timed_out = False
    child_pid = 0
    stdout = ""
    stderr = ""
    rc = -1
    proc: subprocess.Popen[str] | None = None
    try:
        proc = subprocess.Popen(
            argv,
            cwd=str(cwd) if cwd is not None else None,
            env=child_env,
            pass_fds=pass_fds,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            text=True,
            errors="replace",
            start_new_session=True,
        )
        child_pid = proc.pid
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
            rc = proc.returncode if proc.returncode is not None else -1
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_session_group(child_pid)
            with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                stdout, stderr = proc.communicate(timeout=2.0)
            rc = -9
    finally:
        _kill_session_group(child_pid)

    dt_ms = (time.perf_counter() - t0) * 1000.0
    end_wall = dt.datetime.now()

    denials: list[str] = []
    if capture_denials and not is_unsandboxed:
        denials = query_sandbox_denials_window(
            start_wall,
            end_wall,
            min_pid=max(0, child_pid - 1),
            path_markers=denial_markers,
        )

    return ExecResult(
        returncode=rc,
        stdout=stdout,
        stderr=stderr,
        timed_out=timed_out,
        duration_ms=round(dt_ms, 2),
        sandbox_denials=denials,
    )


def compile_check_profile(profile_text: str, params: dict[str, str] | None = None) -> tuple[bool, str]:
    """Check SBPL syntax via sandbox-exec against /usr/bin/true (rc=65 indicates parse/compile failure)."""
    res = run_sandboxed(
        ["/usr/bin/true"],
        profile_text=profile_text,
        params=params,
        timeout=4.0,
    )
    if res.returncode == 65:
        msg = res.stderr.strip() or "sandbox-exec profile compilation failed (rc=65)"
        return False, msg
    if "sandbox-exec:" in res.stderr and any(
        tok in res.stderr
        for tok in ("syntax error", "unbound variable", "Error reading string", "host must be", "invalid", "empty subpath")
    ):
        return False, res.stderr.strip()
    return True, ""
