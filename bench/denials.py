"""Query Sandbox.kext denials over exact time windows via `/usr/bin/log show`."""

from __future__ import annotations

import datetime as dt
import re
import subprocess
from pathlib import Path

LOG_BIN = "/usr/bin/log"
SANDBOX_PREDICATE = 'senderImagePath CONTAINS "Sandbox"'
_DENIAL_RE = re.compile(r"Sandbox:\s+([A-Za-z0-9_.-]+)\((\d+)\)\s+(deny\(\d+\)\s+[^\n]+)")
_EXACT_PROC_NAMES = frozenset(
    {
        "sandbox-exec",
        "git",
        "xcrun",
        "xcode-select",
        "python",
        "python3",
        "Python",
        "pytest",
        "node",
        "jsc",
        "clang",
        "ld",
        "sh",
        "bash",
        "cat",
        "cp",
        "mv",
        "rm",
        "ln",
        "open",
        "hello_a4",
        "sb_probe",
        "pb_helper",
    }
)


def parse_denial_line(
    raw_line: str,
    *,
    min_pid: int = 0,
    path_markers: tuple[str, ...] = ("macos-sandbox",),
) -> str | None:
    """Extract and normalize a Sandbox.kext denial line belonging to child toolchain processes."""
    m = _DENIAL_RE.search(raw_line)
    if not m:
        return None
    proc_name, pid_str, rest = m.group(1), m.group(2), m.group(3).strip()
    try:
        pid_val = int(pid_str)
    except ValueError:
        pid_val = 0

    has_marker = any(tok and tok in rest for tok in path_markers)
    base_proc = proc_name.split(".")[0]
    proc_ok = (proc_name in _EXACT_PROC_NAMES) or (base_proc in _EXACT_PROC_NAMES)
    if not has_marker:
        if not proc_ok:
            return None
        if min_pid > 0 and pid_val > 0 and pid_val < min_pid:
            return None

    return f"Sandbox: {proc_name}(*) {rest}"


def query_sandbox_denials_window(
    start_wall: dt.datetime,
    end_wall: dt.datetime,
    *,
    min_pid: int = 0,
    path_markers: tuple[str, ...] = ("macos-sandbox",),
    max_lines: int = 40,
) -> list[str]:
    """Read Sandbox.kext denials between `start_wall` and `end_wall` via `log show`."""
    pad_start = (start_wall - dt.timedelta(seconds=1)).strftime("%Y-%m-%d %H:%M:%S")
    pad_end = (end_wall + dt.timedelta(seconds=1)).strftime("%Y-%m-%d %H:%M:%S")
    try:
        proc = subprocess.run(
            [
                LOG_BIN,
                "show",
                "--style",
                "compact",
                "--start",
                pad_start,
                "--end",
                pad_end,
                "--predicate",
                SANDBOX_PREDICATE,
            ],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=8.0,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []

    seen: set[str] = set()
    collected: list[str] = []
    for line in proc.stdout.splitlines():
        norm = parse_denial_line(line, min_pid=min_pid, path_markers=path_markers)
        if norm and norm not in seen:
            seen.add(norm)
            collected.append(norm)
            if len(collected) >= max_lines:
                break
    return collected


def verify_denial_capture(probe_file: Path) -> tuple[bool, str]:
    """Self-test that `log show` sees a deliberate Sandbox.kext denial on this host."""
    start_wall = dt.datetime.now()
    prof = (
        "(version 1)(deny default)"
        "(allow process-exec)(allow process-fork)(allow sysctl-read)"
        '(allow file-read* (subpath "/usr/lib") (subpath "/System") (subpath "/bin") (literal "/dev/null"))'
        f'(deny file-read* (literal "{probe_file}"))'
    )
    res = subprocess.run(
        ["/usr/bin/sandbox-exec", "-p", prof, "/bin/cat", str(probe_file)],
        capture_output=True,
        text=True,
        timeout=5.0,
    )
    end_wall = dt.datetime.now()
    lines = query_sandbox_denials_window(
        start_wall,
        end_wall,
        path_markers=(probe_file.name, str(probe_file.parent.name)),
    )
    if lines:
        return True, lines[0]
    return (
        False,
        f"Sandbox denial log capture returned 0 lines (probe rc={res.returncode}); unified log may hide Sandbox messages for this user.",
    )
