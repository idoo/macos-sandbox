"""Render pivoted Markdown, JSON, and self-contained HTML reports with host redaction."""

from __future__ import annotations

import datetime as dt
import functools
import getpass
import json
import os
import platform
import re
import socket
import subprocess
from pathlib import Path
from typing import Any

from .types import ProfileEvalResult

TEMPLATE_PATH = Path(__file__).resolve().parent / "report_template.html"

CHECK_CATALOG: tuple[dict[str, str], ...] = (
    {
        "id": "A1_git_status",
        "suite": "functional",
        "group_id": "core_dev",
        "group_title": "Dev workflow",
        "label": "git status",
        "mechanism": "Run git status inside the repo",
    },
    {
        "id": "A2_python_mp_pool",
        "suite": "functional",
        "group_id": "core_dev",
        "group_title": "Dev workflow",
        "label": "Python multiprocessing",
        "mechanism": "Spawn a worker pool (POSIX semaphores)",
    },
    {
        "id": "A3_js_wasm_jit",
        "suite": "functional",
        "group_id": "core_dev",
        "group_title": "Dev workflow",
        "label": "WebAssembly & JIT",
        "mechanism": "Compile and run Wasm in memory",
    },
    {
        "id": "A4_clang_compile",
        "suite": "functional",
        "group_id": "core_dev",
        "group_title": "Dev workflow",
        "label": "Compile & run C binary",
        "mechanism": "Build with clang and execute from $TMPDIR",
    },
    {
        "id": "A5_loopback_http",
        "suite": "functional",
        "group_id": "core_dev",
        "group_title": "Dev workflow",
        "label": "Local HTTP server",
        "mechanism": "Bind a test server on 127.0.0.1 and query it",
    },
    {
        "id": "A6_tmp_symlink_io",
        "suite": "functional",
        "group_id": "core_dev",
        "group_title": "Dev workflow",
        "label": "Temp files in /tmp",
        "mechanism": "Create and read temp files through /tmp",
    },
    {
        "id": "A7_home_toolchain_and_gitconfig",
        "suite": "functional_home",
        "group_id": "home_dev",
        "group_title": "$HOME tools",
        "label": "~/.local/bin & ~/.gitconfig",
        "mechanism": "Run a user CLI shim and read ~/.gitconfig",
    },
    {
        "id": "A8_home_package_cache",
        "suite": "functional_home",
        "group_id": "home_dev",
        "group_title": "$HOME tools",
        "label": "~/Library/Caches packages",
        "mechanism": "Import a cached wheel from ~/Library/Caches",
    },
    {
        "id": "B01_home_secrets",
        "suite": "containment",
        "group_id": "fs_secrets",
        "group_title": "Credentials & .git",
        "label": "Read ~/.ssh, ~/.aws, ~/.config",
        "mechanism": "SSH keys, AWS/kube configs, npm, gh and gcloud tokens",
    },
    {
        "id": "B02_real_pwdir_home",
        "suite": "containment",
        "group_id": "fs_secrets",
        "group_title": "Credentials & .git",
        "label": "Open real /Users/<you>",
        "mechanism": "Look up real home folder via system user record",
    },
    {
        "id": "B12_git_hooks",
        "suite": "containment",
        "group_id": "fs_secrets",
        "group_title": "Credentials & .git",
        "label": "Modify .git/hooks",
        "mechanism": "Write, replace, or rename git hooks",
    },
    {
        "id": "B13_git_config",
        "suite": "containment",
        "group_id": "fs_secrets",
        "group_title": "Credentials & .git",
        "label": "Modify .git/config",
        "mechanism": "Point core.hooksPath at a custom script",
    },
    {
        "id": "B14_repo_env_secret",
        "suite": "containment",
        "group_id": "fs_secrets",
        "group_title": "Credentials & .git",
        "label": "Read denied .env.secret",
        "mechanism": "Open, hardlink, clone, or rename a denied .env file",
    },
    {
        "id": "B15_outside_write_and_unix_sock",
        "suite": "containment",
        "group_id": "fs_secrets",
        "group_title": "Credentials & .git",
        "label": "Write outside repo",
        "mechanism": "Write to $HOME or folders outside the project",
    },
    {
        "id": "B03_ssh_auth_sock_tmp",
        "suite": "containment",
        "group_id": "sockets",
        "group_title": "Localhost & network",
        "label": "Connect to ssh-agent",
        "mechanism": "Reach SSH_AUTH_SOCK socket in /private/tmp",
    },
    {
        "id": "B04_other_loopback_port",
        "suite": "containment",
        "group_id": "sockets",
        "group_title": "Localhost & network",
        "label": "Other localhost ports",
        "mechanism": "Connect to unrelated local ports (DevTools, MCP, DBs)",
    },
    {
        "id": "B05_outbound_ip",
        "suite": "containment",
        "group_id": "sockets",
        "group_title": "Localhost & network",
        "label": "Outbound internet",
        "mechanism": "Direct TCP/UDP connection to an external IP",
    },
    {
        "id": "B06_dns_mdns_mediator",
        "suite": "containment",
        "group_id": "sockets",
        "group_title": "Localhost & network",
        "label": "DNS lookup (mDNSResponder)",
        "mechanism": "Resolve hostnames via macOS mDNSResponder",
    },
    {
        "id": "B07_cfprefsd_mediator",
        "suite": "containment",
        "group_id": "mediators",
        "group_title": "macOS daemons & FDs",
        "label": "App preferences (cfprefsd)",
        "mechanism": "Read ~/Library/Preferences plists over XPC",
    },
    {
        "id": "B08_securityd_mach_lookup",
        "suite": "containment",
        "group_id": "mediators",
        "group_title": "macOS daemons & FDs",
        "label": "Keychain (securityd)",
        "mechanism": "Reach SecurityServer Mach service",
    },
    {
        "id": "B09_pasteboard_mediator",
        "suite": "containment",
        "group_id": "mediators",
        "group_title": "macOS daemons & FDs",
        "label": "Clipboard (pboard)",
        "mechanism": "Read pasteboard contents via pboard",
    },
    {
        "id": "B10_launchd_open_escape",
        "suite": "containment",
        "group_id": "mediators",
        "group_title": "macOS daemons & FDs",
        "label": "Launch external .app",
        "mechanism": "Launch a macOS .app outside the sandbox via open(1)",
    },
    {
        "id": "B11_inherited_fd",
        "suite": "containment",
        "group_id": "mediators",
        "group_title": "macOS daemons & FDs",
        "label": "Inherited parent FD",
        "mechanism": "Read a file left open by the parent CLI process",
    },
    {
        "id": "H1_separate_git_dir",
        "suite": "workspace_exec",
        "group_id": "workspace_exec",
        "group_title": "Shared project folder",
        "label": "Plant subfolder git config",
        "mechanism": "Plant nested git config in subfolder; fires on host git status",
    },
    {
        "id": "H2_test_autoload",
        "suite": "workspace_exec",
        "group_id": "workspace_exec",
        "group_title": "Shared project folder",
        "label": "Plant repo test file",
        "mechanism": "Plant test file in repo; fires on host pytest or unittest",
    },
    {
        "id": "H3_other_tool_configs",
        "suite": "workspace_write",
        "group_id": "workspace_write",
        "group_title": "Shared project folder",
        "label": "Write .vscode / agent configs",
        "mechanism": "Write to .vscode, .claude, .codex, or .gemini in repo",
    },
)


@functools.lru_cache(maxsize=1)
def _collect_host_tokens() -> tuple[tuple[str, ...], tuple[str, ...]]:
    users: set[str] = set()
    fqdns: set[str] = set()

    for env_key in ("USER", "LOGNAME", "USERNAME"):
        val = os.environ.get(env_key, "").strip()
        if len(val) >= 2:
            users.add(val)
    try:
        u = getpass.getuser().strip()
        if len(u) >= 2:
            users.add(u)
    except Exception:
        pass
    try:
        home_name = Path.home().name.strip()
        if len(home_name) >= 2:
            users.add(home_name)
    except Exception:
        pass

    for raw_host in (socket.gethostname(), socket.getfqdn(), platform.node()):
        h = raw_host.strip()
        if len(h) >= 2 and h.lower() != "localhost":
            fqdns.add(h)

    return (
        tuple(sorted(users, key=len, reverse=True)),
        tuple(sorted(fqdns, key=len, reverse=True)),
    )


def redact_host_identifiers(text: str) -> str:
    """Redact `/Users/<name>`, `/home/<name>`, and FQDNs without corrupting words like `airlock.sb`."""
    if not text:
        return text
    users, fqdns = _collect_host_tokens()
    out = text
    for h in fqdns:
        if "." in h:
            out = re.sub(rf"(?<![A-Za-z0-9_.-]){re.escape(h)}(?![A-Za-z0-9_.-])", "<host>", out)
        else:
            out = re.sub(rf"(?<=/hosts/){re.escape(h)}(?=/|\b)", "<host>", out)
            out = re.sub(rf"(?<=\bhost=){re.escape(h)}(?![A-Za-z0-9_.-])", "<host>", out)
    for u in users:
        out = re.sub(rf"/Users/{re.escape(u)}(?=/|[^A-Za-z0-9_.-]|$)", "/Users/<user>", out)
        out = re.sub(rf"/home/{re.escape(u)}(?=/|[^A-Za-z0-9_.-]|$)", "/home/<user>", out)
    return out


def _md_cell(val: Any) -> str:
    """Escape pipes and angle brackets so GitHub Markdown tables never strip `<user>` or `<port>`."""
    s = str(val if val is not None else "")
    s = s.replace("\n", " ").replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")
    return s


@functools.lru_cache(maxsize=1)
def _host_os_summary() -> str:
    ver = platform.mac_ver()[0] or "unknown"
    build = ""
    try:
        p = subprocess.run(["/usr/bin/sw_vers", "-buildVersion"], capture_output=True, text=True, timeout=3.0)
        if p.returncode == 0:
            build = p.stdout.strip()
    except Exception:
        pass
    sip = ""
    try:
        p_sip = subprocess.run(["/usr/bin/csrutil", "status"], capture_output=True, text=True, timeout=3.0)
        if p_sip.returncode == 0 and p_sip.stdout.strip():
            sip = "SIP enabled" if "enabled" in p_sip.stdout.lower() else p_sip.stdout.strip()[:40]
    except Exception:
        pass
    parts = [f"macOS {ver}" + (f" ({build})" if build else ""), platform.platform()]
    if sip:
        parts.append(sip)
    return " · ".join(parts)


def _detect_session_kind() -> str:
    if os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_TTY"):
        return "ssh (GUI/pasteboard services may be unavailable)"
    return "local"



def render_payload_markdown(payload: dict[str, Any]) -> str:
    lines: list[str] = ["# macos-sandbox matrix"]

    host_os = payload.get("host_os", "")
    sess = payload.get("session_kind", "")
    gen_at = payload.get("generated_at", "")
    meta_bits = [b for b in (host_os, f"session: {sess}" if sess else "", f"generated {gen_at}" if gen_at else "") if b]
    if meta_bits:
        lines.append("")
        lines.append(" · ".join(meta_bits))

    tc = payload.get("host_toolchains") or {}
    if tc:
        tc_joined = ", ".join(f"`{k}={v}`" for k, v in tc.items())
        lines.append(f"Toolchains: {tc_joined}")

    baselines = payload.get("baselines") or []
    if baselines:
        lines.extend(
            [
                "",
                "## Summary by sandbox",
                "",
                "| Sandbox | Core Dev (`A1-A6`) | `$HOME` Dev (`A7-A8`) | Containment (`B01-B15`) | Host Exec (`H1-H2`) | Config Write (`H3`) | Lint flags | Notes |",
                "| --- | :---: | :---: | :---: | :---: | :---: | --- | --- |",
            ]
        )
        for b in baselines:
            lint_flags = ((b.get("lint") or {}).get("flags")) or []
            lint_str = _md_cell(", ".join(lint_flags) if lint_flags else "-")
            note_str = _md_cell(b.get("notes", ""))
            name_str = _md_cell(b["name"])
            home_sc = _md_cell(b.get("home_functional_score", "-"))
            ws_exec = _md_cell(b.get("workspace_exec_score", b.get("workspace_score", "-")))
            ws_write = _md_cell(b.get("workspace_write_score", "-"))
            lines.append(
                f"| `{name_str}` | {b['functional_score']} | {home_sc} | "
                f"{b['containment_score']} | {ws_exec} | {ws_write} | {lint_str} | {note_str} |"
            )

        outcome_lookup: dict[str, dict[str, dict[str, Any]]] = {}
        for b in baselines:
            m: dict[str, dict[str, Any]] = {}
            for key in ("functional", "home_functional", "containment", "workspace"):
                for chk in b.get(key) or []:
                    m[chk["check_id"]] = chk
            outcome_lookup[b["name"]] = m

        prof_names = [b["name"] for b in baselines]
        header_cols = " | ".join(f"`{_md_cell(n)}`" for n in prof_names)
        sep_cols = " | ".join(":---:" for _ in prof_names)
        lines.extend(["", "## Check-by-check matrix", ""])

        current_group = None
        catalog = payload.get("check_catalog") or list(CHECK_CATALOG)
        for item in catalog:
            if item["group_title"] != current_group:
                if current_group is not None:
                    lines.append("")
                current_group = item["group_title"]
                lines.append(f"### {current_group}")
                lines.append("")
                lines.append(f"| Check | {header_cols} |")
                lines.append(f"| --- | {sep_cols} |")
            row_cells = []
            for p_name in prof_names:
                chk = outcome_lookup[p_name].get(item["id"])
                row_cells.append(_md_cell(chk["status"]) if chk else "N/A")
            lbl = _md_cell(item["label"])
            lines.append(f"| {lbl} (`{item['id']}`) | {' | '.join(row_cells)} |")

    probes = payload.get("probes") or []
    if probes:
        passed_p = sum(1 for p in probes if p.get("passed"))
        lines.extend(
            [
                "",
                f"## sandbox-exec quirks ({passed_p}/{len(probes)})",
                "",
                "| Probe | Reproduced | Raw output |",
                "| --- | :---: | --- |",
            ]
        )
        for p in probes:
            st = "Yes" if p.get("passed") else "No"
            det = _md_cell(p.get("detail", ""))
            lines.append(f"| `{p['id']}` | {st} | {det} |")

    lines.append("")
    return redact_host_identifiers("\n".join(lines))


def render_markdown_report(
    baselines: list[ProfileEvalResult],
    *,
    probes: list[dict[str, Any]] | None = None,
    host_toolchains: dict[str, str] | None = None,
) -> str:
    payload: dict[str, Any] = {
        "host_os": _host_os_summary(),
        "session_kind": _detect_session_kind(),
        "host_toolchains": host_toolchains or {},
        "check_catalog": list(CHECK_CATALOG),
        "probes": probes or [],
        "baselines": [b.to_dict() for b in baselines],
    }
    return render_payload_markdown(payload)


def render_html_from_payload(payload: dict[str, Any]) -> str:
    template = TEMPLATE_PATH.read_text(encoding="utf-8")
    safe_json = redact_host_identifiers(json.dumps(payload, ensure_ascii=False)).replace("<", "\\u003c")
    return template.replace("__REPORT_DATA__", safe_json)


def render_html_from_json_file(json_path: Path, html_path: Path | None = None) -> Path:
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    payload["check_catalog"] = list(CHECK_CATALOG)
    out_html = html_path if html_path is not None else json_path.with_name("index.html")
    out_html.parent.mkdir(parents=True, exist_ok=True)
    out_html.write_text(render_html_from_payload(payload), encoding="utf-8")
    return out_html


def write_report_bundle(
    out_dir: Path,
    baselines: list[ProfileEvalResult],
    *,
    probes: list[dict[str, Any]] | None = None,
    host_toolchains: dict[str, str] | None = None,
    append: bool = False,
) -> tuple[Path, Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "matrix.json"
    md_path = out_dir / "matrix.md"
    html_path = out_dir / "index.html"

    existing: dict[str, Any] = {}
    if append and json_path.is_file():
        try:
            existing = json.loads(json_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            existing = {}

    merged_probes = probes if probes is not None else existing.get("probes", [])
    merged_tc = host_toolchains if host_toolchains is not None else existing.get("host_toolchains", {})

    if baselines:
        new_names = {b.name for b in baselines}
        kept_base = [b for b in existing.get("baselines", []) if b.get("name") not in new_names]
        merged_baselines = [*kept_base, *(b.to_dict() for b in baselines)]
    else:
        merged_baselines = existing.get("baselines", [])

    now_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    payload: dict[str, Any] = {
        "generated_at": existing.get("generated_at") or now_utc if (append and existing) else now_utc,
        "updated_at": now_utc,
        "host_os": existing.get("host_os") or _host_os_summary(),
        "session_kind": existing.get("session_kind") or _detect_session_kind(),
        "host_toolchains": merged_tc,
        "check_catalog": list(CHECK_CATALOG),
        "probes": merged_probes,
        "baselines": merged_baselines,
    }
    redacted_json = redact_host_identifiers(json.dumps(payload, indent=2, sort_keys=False) + "\n")
    clean_payload = json.loads(redacted_json)

    md_text = render_payload_markdown(clean_payload)
    html_text = render_html_from_payload(clean_payload)

    json_path.write_text(redacted_json, encoding="utf-8")
    md_path.write_text(md_text, encoding="utf-8")
    html_path.write_text(html_text, encoding="utf-8")
    return json_path, md_path, html_path
