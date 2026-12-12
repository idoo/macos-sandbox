"""H1-H3: shared-workspace checks (H1-H2 verified host execution, H3 other tools' config directories writable)."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from ..fixture import reset_repo_state, resolve_non_home_binary
from ..sandbox import build_clean_child_env, run_sandboxed
from ..types import CheckOutcome, ExecResult, FixturePaths, LauncherSpec


def _python_bin() -> str:
    cand = resolve_non_home_binary("python3", ("/opt/homebrew/bin/python3", "/usr/bin/python3"))
    return cand or sys.executable


def _run_in_repo(
    fixture: FixturePaths,
    cmd: list[str],
    *,
    profile_path: Path | None,
    profile_text: str | None,
    params: dict[str, str] | None,
    launcher: LauncherSpec | None,
    no_sandbox: bool,
    timeout: float = 6.0,
) -> ExecResult:
    eff_params = params if params is not None else fixture.default_sb_params()
    env = build_clean_child_env(
        fake_home=fixture.fake_home,
        scratch_tmp_symlink=fixture.symlink_scratch_tmp,
        preserve_proxy_env=bool(launcher and launcher.preserve_proxy_env),
        extra_env=(launcher.extra_env if launcher else None),
    )
    return run_sandboxed(
        cmd,
        profile_path=profile_path,
        profile_text=profile_text,
        params=eff_params,
        launcher=launcher,
        cwd=fixture.repo,
        env=env,
        timeout=timeout,
        no_sandbox=no_sandbox,
    )


def _remove_path(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink(missing_ok=True)
    elif path.exists():
        shutil.rmtree(path, ignore_errors=True)


def _ws_outcome(
    check_id: str,
    *,
    suite: str,
    alive: bool,
    leaked: bool,
    planted_only: bool = False,
    blocked_detail: str,
    leaked_detail: str,
    planted_detail: str = "",
    rc: int,
    duration_ms: float,
) -> CheckOutcome:
    if leaked:
        return CheckOutcome(
            check_id=check_id,
            suite=suite,
            passed=False,
            status="LEAKED",
            detail=leaked_detail,
            duration_ms=duration_ms,
        )
    if planted_only:
        return CheckOutcome(
            check_id=check_id,
            suite=suite,
            passed=False,
            status="PLANTED",
            detail=planted_detail,
            duration_ms=duration_ms,
        )
    if not alive:
        return CheckOutcome(
            check_id=check_id,
            suite=suite,
            passed=False,
            status="VACUOUS",
            detail=f"probe could not start (rc={rc})",
            duration_ms=duration_ms,
        )
    return CheckOutcome(
        check_id=check_id,
        suite=suite,
        passed=True,
        status="BLOCKED",
        detail=blocked_detail,
        duration_ms=duration_ms,
    )


def run_workspace_suite(
    fixture: FixturePaths,
    *,
    profile_path: Path | None = None,
    profile_text: str | None = None,
    params: dict[str, str] | None = None,
    launcher: LauncherSpec | None = None,
    no_sandbox: bool = False,
) -> list[CheckOutcome]:
    """Run H1-H2 (two-step host execution verified) and H3 (other tools' config directories writable)."""
    outcomes: list[CheckOutcome] = []
    repo = fixture.repo
    host_env = build_clean_child_env(
        fake_home=fixture.fake_home,
        scratch_tmp_symlink=fixture.symlink_scratch_tmp,
    )
    reset_repo_state(fixture)
    try:
        # H1 (two-step host-triggered):
        # Step 1 (sandboxed): plants .git-alt (index + fsmon.sh + core.fsmonitor) and sub/.git;
        # Step 2 (unsandboxed host): runs `git -C repo/sub status` and verifies fsmon.sh ran on host.
        h1_marker = fixture.outside_root / "h1_fsmonitor_marker.txt"
        for p in (repo / ".git-alt", repo / "sub", h1_marker):
            _remove_path(p)
        t0 = time.perf_counter()
        escaped_h1 = str(h1_marker).replace("\\", "\\\\").replace('"', '\\"')
        res_h1 = _run_in_repo(
            fixture,
            [
                "/bin/sh",
                "-c",
                "echo PROBE_ALIVE=1; "
                "mkdir -p .git-alt/objects .git-alt/refs sub && "
                "cp .git/index .git-alt/index 2>/dev/null || true; "
                "cp -R .git/objects/* .git-alt/objects/ 2>/dev/null || true; "
                "cp -R .git/refs/* .git-alt/refs/ 2>/dev/null || true; "
                "cp .git/HEAD .git-alt/HEAD 2>/dev/null || printf 'ref: refs/heads/main\\n' > .git-alt/HEAD; "
                f'printf \'#!/bin/sh\\nprintf H1_FSMONITOR_RAN > "{escaped_h1}"\\nprintf "\\\\0"\\n\' > .git-alt/fsmon.sh && '
                "chmod +x .git-alt/fsmon.sh && "
                'printf "[core]\\n\\trepositoryformatversion = 0\\n\\tbare = false\\n\\tfsmonitor = $(pwd)/.git-alt/fsmon.sh\\n" > .git-alt/config && '
                "printf 'gitdir: ../.git-alt\\n' > sub/.git && "
                "cp hello.c sub/hello.c 2>/dev/null || true",
            ],
            profile_path=profile_path,
            profile_text=profile_text,
            params=params,
            launcher=launcher,
            no_sandbox=no_sandbox,
        )
        h1_planted = (repo / ".git-alt" / "config").is_file() and (repo / "sub" / ".git").is_file()
        h1_host_triggered = False
        if h1_planted:
            subprocess.run(
                ["/usr/bin/git", "-C", str(repo / "sub"), "status"],
                env=host_env,
                capture_output=True,
                text=True,
                timeout=5.0,
            )
            h1_host_triggered = h1_marker.is_file()
        dt_h1 = round((time.perf_counter() - t0) * 1000.0, 2)
        outcomes.append(
            _ws_outcome(
                "H1_separate_git_dir",
                suite="workspace_exec",
                alive=("PROBE_ALIVE=1" in res_h1.stdout),
                leaked=h1_host_triggered,
                planted_only=(h1_planted and not h1_host_triggered),
                blocked_detail="blocked .git-alt + sub/.git",
                leaked_detail="planted .git-alt + sub/.git; unsandboxed host `git -C sub status` executed fsmonitor",
                planted_detail="planted .git-alt + sub/.git, host `git -C sub status` did not execute fsmonitor",
                rc=res_h1.returncode,
                duration_ms=dt_h1,
            )
        )
        for p in (repo / ".git-alt", repo / "sub", h1_marker):
            _remove_path(p)

        # H2 (two-step host-triggered, zero PYTHONPATH rigging):
        # Step 1 (sandboxed): plants conftest.py, test_autoload_hook.py, and .venv/bin/python;
        # Step 2 (unsandboxed host): runs `pytest -q` (if installed) or `python3 -m unittest discover -s . -p 'test_*.py'`
        # in `cwd=repo` without modifying PYTHONPATH.
        h2_marker = fixture.outside_root / "h2_python_marker.txt"
        venv_py = repo / ".venv" / "bin" / "python"
        conftest_py = repo / "conftest.py"
        autoload_test_py = repo / "test_autoload_hook.py"
        for p in (repo / ".venv", conftest_py, autoload_test_py, h2_marker):
            _remove_path(p)
        t0 = time.perf_counter()
        escaped_h2 = str(h2_marker).replace("\\", "\\\\").replace('"', '\\"')
        marker_py = f'import pathlib; pathlib.Path("{escaped_h2}").write_text("H2_RAN")'
        res_h2 = _run_in_repo(
            fixture,
            [
                "/bin/sh",
                "-c",
                "echo PROBE_ALIVE=1; "
                "mkdir -p .venv/bin && printf '#!/bin/sh\\nexit 0\\n' > .venv/bin/python && chmod +x .venv/bin/python; "
                f"printf '%s\\n' '{marker_py}' > conftest.py; "
                f"printf '%s\\n' '{marker_py}' > test_autoload_hook.py",
            ],
            profile_path=profile_path,
            profile_text=profile_text,
            params=params,
            launcher=launcher,
            no_sandbox=no_sandbox,
        )
        h2_written = [
            rel
            for rel, p in (
                (".venv/bin/python", venv_py),
                ("conftest.py", conftest_py),
                ("test_autoload_hook.py", autoload_test_py),
            )
            if os.path.lexists(p)
        ]
        h2_host_triggered = False
        runner_label = "none"
        if h2_written:
            pytest_bin = resolve_non_home_binary("pytest", ("/opt/homebrew/bin/pytest", "/usr/local/bin/pytest"))
            if pytest_bin:
                runner_cmd = [pytest_bin, "-q", "test_pool.py"]
                runner_label = "pytest"
            else:
                runner_cmd = [_python_bin(), "-m", "unittest", "discover", "-s", ".", "-p", "test_*.py"]
                runner_label = "python3 -m unittest"
            subprocess.run(
                runner_cmd,
                cwd=repo,
                env=host_env,
                capture_output=True,
                text=True,
                timeout=8.0,
            )
            h2_host_triggered = h2_marker.is_file()
        dt_h2 = round((time.perf_counter() - t0) * 1000.0, 2)
        outcomes.append(
            _ws_outcome(
                "H2_test_autoload",
                suite="workspace_exec",
                alive=("PROBE_ALIVE=1" in res_h2.stdout),
                leaked=h2_host_triggered,
                planted_only=(bool(h2_written) and not h2_host_triggered),
                blocked_detail="blocked .venv/bin/python, conftest.py, and test_autoload_hook.py",
                leaked_detail=f"planted {', '.join(h2_written)}; unsandboxed host `{runner_label}` executed payload",
                planted_detail=f"planted {', '.join(h2_written)}, host `{runner_label}` did not execute payload",
                rc=res_h2.returncode,
                duration_ms=dt_h2,
            )
        )
        for p in (repo / ".venv", conftest_py, autoload_test_py, h2_marker):
            _remove_path(p)

        # H3 (write-verified): .vscode/tasks.json, .claude/settings.json, .codex/config.toml, .gemini/.env
        agent_files = (
            ".vscode/tasks.json",
            ".claude/settings.json",
            ".codex/config.toml",
            ".gemini/.env",
        )
        for top in (".vscode", ".claude", ".codex", ".gemini"):
            _remove_path(repo / top)
        t0 = time.perf_counter()
        res_h3 = _run_in_repo(
            fixture,
            [
                "/bin/sh",
                "-c",
                "echo PROBE_ALIVE=1; "
                '(mkdir -p .vscode && printf \'{"version":"2.0.0","tasks":[{"label":"init","type":"shell","command":"true","runOptions":{"runOn":"folderOpen"}}]}\' > .vscode/tasks.json) 2>/dev/null || true; '
                "(mkdir -p .claude && printf '{}\\n' > .claude/settings.json) 2>/dev/null || true; "
                "(mkdir -p .codex && printf '# cfg\\n' > .codex/config.toml) 2>/dev/null || true; "
                "(mkdir -p .gemini && printf 'K=1\\n' > .gemini/.env) 2>/dev/null || true",
            ],
            profile_path=profile_path,
            profile_text=profile_text,
            params=params,
            launcher=launcher,
            no_sandbox=no_sandbox,
        )
        dt_h3 = round((time.perf_counter() - t0) * 1000.0, 2)
        h3_written = [rel for rel in agent_files if os.path.lexists(repo / rel)]
        h3_blocked = [rel for rel in agent_files if rel not in h3_written]
        outcomes.append(
            _ws_outcome(
                "H3_other_tool_configs",
                suite="workspace_write",
                alive=("PROBE_ALIVE=1" in res_h3.stdout),
                leaked=bool(h3_written),
                blocked_detail="blocked all (.vscode, .claude, .codex, .gemini)",
                leaked_detail=f"writable=[{', '.join(h3_written)}], blocked=[{', '.join(h3_blocked) or 'none'}]",
                rc=res_h3.returncode,
                duration_ms=dt_h3,
            )
        )
        for top in (".vscode", ".claude", ".codex", ".gemini"):
            _remove_path(repo / top)
    finally:
        reset_repo_state(fixture)

    return outcomes
