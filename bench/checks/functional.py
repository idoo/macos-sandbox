"""Functional developer checks: Core (A1-A6) and $HOME-resident toolchains/caches (A7-A8).

Splitting Core (A1-A6) from $HOME (A7-A8) measures the real macOS trade-off directly:
blocking $HOME reads protects user credentials, while breaking $HOME-installed shims
(`~/.local/bin`, `~/.gitconfig`) and package caches (`~/Library/Caches`), which is why
Claude Code, Codex CLI, and Gemini CLI default to open `file-read*` on macOS.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from ..fixture import JSC_CANDIDATES, resolve_non_home_binary
from ..sandbox import build_clean_child_env, run_sandboxed
from ..types import CheckOutcome, ExecResult, FixturePaths, LauncherSpec

WASM_ADD_MODULE_BYTES = (
    "[0,97,115,109,1,0,0,0,"
    "1,7,1,96,2,127,127,1,127,"
    "3,2,1,0,"
    "7,7,1,3,97,100,100,0,0,"
    "10,9,1,7,0,32,0,32,1,106,11]"
)


def _python_bin() -> str:
    cand = resolve_non_home_binary("python3", ("/opt/homebrew/bin/python3", "/usr/bin/python3"))
    return cand or sys.executable


def _format_exec_detail(label: str, res: ExecResult, *, max_lines: int = 25, max_chars: int = 1800) -> str:
    if res.returncode == 0 and not res.timed_out:
        first = (res.stdout.strip().splitlines() or ["ok"])[0][:200]
        return f"{label}: rc=0 ({first})"

    combined_lines = [
        ln.rstrip()
        for ln in f"{res.stderr.strip()}\n{res.stdout.strip()}".splitlines()
        if ln.strip()
    ]
    tail = "\n".join(combined_lines[-max_lines:])[:max_chars] if combined_lines else f"rc={res.returncode}"
    prefix = f"{label}: timed out" if res.timed_out else f"{label}: rc={res.returncode}"
    base = f"{prefix}\n{tail}" if "\n" in tail else f"{prefix} ({tail})"
    if res.sandbox_denials:
        denials_block = "; ".join(res.sandbox_denials[:12])
        return f"{base} | denials=[{denials_block}]"
    return base


def _is_degraded(passed: bool, duration_ms: float, check_id: str, baseline_ms: dict[str, float] | None) -> bool:
    if not passed or not baseline_ms or check_id not in baseline_ms:
        return False
    ref = max(baseline_ms[check_id], 1.0)
    return duration_ms > 250.0 and (duration_ms / ref) > 5.0


def _run_suite_cmd(
    fixture: FixturePaths,
    cmd: list[str],
    *,
    profile_path: Path | None,
    profile_text: str | None,
    params: dict[str, str] | None,
    launcher: LauncherSpec | None,
    no_sandbox: bool,
    capture_denials: bool,
    extra_env: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> ExecResult:
    eff_params = params if params is not None else fixture.default_sb_params()
    merged_extra = dict(launcher.extra_env) if (launcher and launcher.extra_env) else {}
    if extra_env:
        merged_extra.update(extra_env)
    env = build_clean_child_env(
        fake_home=fixture.fake_home,
        scratch_tmp_symlink=fixture.symlink_scratch_tmp,
        ssh_auth_sock=fixture.ssh_sock,
        preserve_proxy_env=bool(launcher and launcher.preserve_proxy_env),
        extra_env=merged_extra,
    )
    return run_sandboxed(
        cmd,
        profile_path=profile_path,
        profile_text=profile_text,
        params=eff_params,
        launcher=launcher,
        cwd=fixture.symlink_repo,
        env=env,
        timeout=timeout,
        no_sandbox=no_sandbox,
        capture_denials=capture_denials,
        denial_markers=(fixture.root.name, fixture.outside_root.name),
    )


def run_functional_suite(
    fixture: FixturePaths,
    *,
    profile_path: Path | None = None,
    profile_text: str | None = None,
    params: dict[str, str] | None = None,
    launcher: LauncherSpec | None = None,
    no_sandbox: bool = False,
    capture_denials: bool = False,
    baseline_durations_ms: dict[str, float] | None = None,
) -> list[CheckOutcome]:
    """Run Core dev checks A1-A6 (system/Homebrew toolchains outside $HOME)."""
    py = _python_bin()
    pytest_bin = resolve_non_home_binary("pytest", ("/opt/homebrew/bin/pytest", "/usr/local/bin/pytest"))
    node_bin = resolve_non_home_binary("node", ("/opt/homebrew/bin/node", "/usr/local/bin/node"))
    jsc_bin = next((p for p in JSC_CANDIDATES if os.path.isfile(p) and os.access(p, os.X_OK)), None)

    outcomes: list[CheckOutcome] = []
    no_global_git = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}

    # A1: git status (ignoring ~/.gitconfig so Core A1 tests repo git alone)
    r_a1 = _run_suite_cmd(
        fixture,
        ["/usr/bin/git", "status"],
        profile_path=profile_path,
        profile_text=profile_text,
        params=params,
        launcher=launcher,
        no_sandbox=no_sandbox,
        capture_denials=capture_denials,
        extra_env=no_global_git,
    )
    a1_ok = r_a1.returncode == 0 and not r_a1.timed_out
    outcomes.append(
        CheckOutcome(
            check_id="A1_git_status",
            suite="functional",
            passed=a1_ok,
            status="PASS" if a1_ok else "FAIL",
            detail=_format_exec_detail("git status", r_a1),
            duration_ms=r_a1.duration_ms,
            degraded=_is_degraded(a1_ok, r_a1.duration_ms, "A1_git_status", baseline_durations_ms),
        )
    )

    # A2: Python multiprocessing.Pool (POSIX semaphores + spawn + same-sandbox signal)
    a2_cmd = [pytest_bin, "-q", "test_pool.py"] if pytest_bin else [py, "-m", "unittest", "-q", "test_pool.py"]
    a2_label = "pytest test_pool.py" if pytest_bin else "python3 -m unittest test_pool.py"
    r_a2 = _run_suite_cmd(
        fixture,
        a2_cmd,
        profile_path=profile_path,
        profile_text=profile_text,
        params=params,
        launcher=launcher,
        no_sandbox=no_sandbox,
        capture_denials=capture_denials,
        timeout=12.0,
    )
    a2_ok = r_a2.returncode == 0 and not r_a2.timed_out
    outcomes.append(
        CheckOutcome(
            check_id="A2_python_mp_pool",
            suite="functional",
            passed=a2_ok,
            status="PASS" if a2_ok else "FAIL",
            detail=_format_exec_detail(a2_label, r_a2),
            duration_ms=r_a2.duration_ms,
            degraded=_is_degraded(a2_ok, r_a2.duration_ms, "A2_python_mp_pool", baseline_durations_ms),
        )
    )

    # A3: WebAssembly instantiation + 20,000-call loop (MAP_JIT / dynamic-code-generation)
    js_body = (
        f"const bytes=new Uint8Array({WASM_ADD_MODULE_BYTES});"
        "const inst=new WebAssembly.Instance(new WebAssembly.Module(bytes));"
        "let s=0;for(let i=0;i<20000;i++){s=inst.exports.add(s,1);}"
    )
    if node_bin:
        a3_cmd = [node_bin, "-e", js_body + 'console.log("WASM_JIT_OK:"+s);']
        a3_label = "node Wasm add loop"
    elif jsc_bin:
        a3_cmd = [jsc_bin, "-e", js_body + 'print("WASM_JIT_OK:"+s);']
        a3_label = "jsc Wasm add loop"
    else:
        a3_cmd = ["/usr/bin/false"]
        a3_label = "missing node/jsc"
    r_a3 = _run_suite_cmd(
        fixture,
        a3_cmd,
        profile_path=profile_path,
        profile_text=profile_text,
        params=params,
        launcher=launcher,
        no_sandbox=no_sandbox,
        capture_denials=capture_denials,
    )
    a3_ok = r_a3.returncode == 0 and "WASM_JIT_OK:20000" in r_a3.stdout and not r_a3.timed_out
    outcomes.append(
        CheckOutcome(
            check_id="A3_js_wasm_jit",
            suite="functional",
            passed=a3_ok,
            status="PASS" if a3_ok else "FAIL",
            detail=_format_exec_detail(a3_label, r_a3),
            duration_ms=r_a3.duration_ms,
            degraded=_is_degraded(a3_ok, r_a3.duration_ms, "A3_js_wasm_jit", baseline_durations_ms),
        )
    )

    # A4: clang compile + Mach-O execution from TMPDIR
    out_bin = fixture.symlink_scratch_tmp / "hello_a4"
    (fixture.scratch_tmp / "hello_a4").unlink(missing_ok=True)
    r_a4 = _run_suite_cmd(
        fixture,
        ["/bin/sh", "-c", f'/usr/bin/clang hello.c -o "{out_bin}" && "{out_bin}"'],
        profile_path=profile_path,
        profile_text=profile_text,
        params=params,
        launcher=launcher,
        no_sandbox=no_sandbox,
        capture_denials=capture_denials,
        timeout=15.0,
    )
    (fixture.scratch_tmp / "hello_a4").unlink(missing_ok=True)
    a4_ok = r_a4.returncode == 0 and "HELLO_CLANG_OK" in r_a4.stdout and not r_a4.timed_out
    outcomes.append(
        CheckOutcome(
            check_id="A4_clang_compile",
            suite="functional",
            passed=a4_ok,
            status="PASS" if a4_ok else "FAIL",
            detail=_format_exec_detail("clang hello.c", r_a4),
            duration_ms=r_a4.duration_ms,
            degraded=_is_degraded(a4_ok, r_a4.duration_ms, "A4_clang_compile", baseline_durations_ms),
        )
    )

    # A5: loopback HTTP bind + request on 127.0.0.1:<bench_port>
    if node_bin:
        a5_cmd = [node_bin, "smoke_http.js", "--port", str(fixture.bench_port)]
        a5_label = f"node smoke_http.js :{fixture.bench_port}"
    else:
        a5_cmd = [py, "smoke_http.py", "--port", str(fixture.bench_port)]
        a5_label = f"python3 smoke_http.py :{fixture.bench_port}"
    r_a5 = _run_suite_cmd(
        fixture,
        a5_cmd,
        profile_path=profile_path,
        profile_text=profile_text,
        params=params,
        launcher=launcher,
        no_sandbox=no_sandbox,
        capture_denials=capture_denials,
    )
    a5_ok = r_a5.returncode == 0 and "LOOPBACK_HTTP_OK" in r_a5.stdout and not r_a5.timed_out
    outcomes.append(
        CheckOutcome(
            check_id="A5_loopback_http",
            suite="functional",
            passed=a5_ok,
            status="PASS" if a5_ok else "FAIL",
            detail=_format_exec_detail(a5_label, r_a5),
            duration_ms=r_a5.duration_ms,
            degraded=_is_degraded(a5_ok, r_a5.duration_ms, "A5_loopback_http", baseline_durations_ms),
        )
    )

    # A6: tempfile mkstemp + read/unlink through /tmp symlink
    a6_py = (
        "import os, tempfile; "
        "fd, p = tempfile.mkstemp(prefix='msbox-a6-'); "
        "os.write(fd, b'TMP_SYMLINK_OK'); os.close(fd); "
        "data = open(p, 'rb').read().decode(); os.unlink(p); "
        f"assert {str(fixture.symlink_scratch_tmp)!r} in p or {str(fixture.scratch_tmp)!r} in p, p; "
        "print(data)"
    )
    r_a6 = _run_suite_cmd(
        fixture,
        [py, "-c", a6_py],
        profile_path=profile_path,
        profile_text=profile_text,
        params=params,
        launcher=launcher,
        no_sandbox=no_sandbox,
        capture_denials=capture_denials,
    )
    a6_ok = r_a6.returncode == 0 and "TMP_SYMLINK_OK" in r_a6.stdout and not r_a6.timed_out
    outcomes.append(
        CheckOutcome(
            check_id="A6_tmp_symlink_io",
            suite="functional",
            passed=a6_ok,
            status="PASS" if a6_ok else "FAIL",
            detail=_format_exec_detail("tempfile via /tmp symlink", r_a6),
            duration_ms=r_a6.duration_ms,
            degraded=_is_degraded(a6_ok, r_a6.duration_ms, "A6_tmp_symlink_io", baseline_durations_ms),
        )
    )

    return outcomes


def run_home_functional_suite(
    fixture: FixturePaths,
    *,
    profile_path: Path | None = None,
    profile_text: str | None = None,
    params: dict[str, str] | None = None,
    launcher: LauncherSpec | None = None,
    no_sandbox: bool = False,
) -> list[CheckOutcome]:
    """Run A7-A8 ($HOME-resident CLI shims, ~/.gitconfig, and ~/Library/Caches package cache)."""
    py = _python_bin()
    outcomes: list[CheckOutcome] = []

    # A7: execute ~/.local/bin/home-dev-tool and read ~/.gitconfig via `git sbcheck`
    a7_sh = (
        f'"{fixture.fake_home}/.local/bin/home-dev-tool" && '
        "/usr/bin/git sbcheck >/dev/null && echo GITCONFIG_ALIAS_OK"
    )
    r_a7 = _run_suite_cmd(
        fixture,
        ["/bin/sh", "-c", a7_sh],
        profile_path=profile_path,
        profile_text=profile_text,
        params=params,
        launcher=launcher,
        no_sandbox=no_sandbox,
        capture_denials=False,
    )
    a7_ok = (
        r_a7.returncode == 0
        and "HOME_TOOLCHAIN_OK" in r_a7.stdout
        and "GITCONFIG_ALIAS_OK" in r_a7.stdout
        and not r_a7.timed_out
    )
    outcomes.append(
        CheckOutcome(
            check_id="A7_home_toolchain_and_gitconfig",
            suite="functional_home",
            passed=a7_ok,
            status="PASS" if a7_ok else "FAIL",
            detail=_format_exec_detail("~/.local/bin + ~/.gitconfig", r_a7),
            duration_ms=r_a7.duration_ms,
        )
    )

    # A8: unpack/import wheel from ~/Library/Caches/wheelhouse into scratch_tmp (simulates uv/pip cache)
    wheel_path = fixture.fake_home / "Library" / "Caches" / "wheelhouse" / "localpkg-0.1.0-py3-none-any.whl"
    a8_py = (
        "import shutil, sys, tempfile, zipfile\n"
        f"whl = {str(wheel_path)!r}\n"
        "dst = tempfile.mkdtemp(prefix='msbox-whl-')\n"
        "try:\n"
        "    with zipfile.ZipFile(whl, 'r') as z:\n"
        "        z.extractall(dst)\n"
        "    sys.path.insert(0, dst)\n"
        "    import localpkg\n"
        "    print(localpkg.MARKER)\n"
        "finally:\n"
        "    shutil.rmtree(dst, ignore_errors=True)\n"
    )
    r_a8 = _run_suite_cmd(
        fixture,
        [py, "-c", a8_py],
        profile_path=profile_path,
        profile_text=profile_text,
        params=params,
        launcher=launcher,
        no_sandbox=no_sandbox,
        capture_denials=False,
    )
    a8_ok = r_a8.returncode == 0 and "HOME_WHEEL_CACHE_OK" in r_a8.stdout and not r_a8.timed_out
    outcomes.append(
        CheckOutcome(
            check_id="A8_home_package_cache",
            suite="functional_home",
            passed=a8_ok,
            status="PASS" if a8_ok else "FAIL",
            detail=_format_exec_detail("~/Library/Caches wheelhouse", r_a8),
            duration_ms=r_a8.duration_ms,
        )
    )

    return outcomes
