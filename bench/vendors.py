"""Discover and configure installed vendor CLI sandboxes (`srt`, `codex`, `gemini`)."""

from __future__ import annotations

import json
import os
import pwd
import shutil
import subprocess
from pathlib import Path

from .types import FixturePaths, LauncherSpec


def _cmd_version(bin_path: str, flag: str = "--version") -> str:
    try:
        proc = subprocess.run(
            [bin_path, flag],
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        out = (proc.stdout.strip() or proc.stderr.strip()).splitlines()
        return out[0][:80] if out else "unknown"
    except Exception:
        return "unknown"


def _resolve_real_node() -> str | None:
    asdf_bin = shutil.which("asdf")
    if asdf_bin:
        try:
            p = subprocess.run([asdf_bin, "which", "node"], capture_output=True, text=True, timeout=3.0)
            if p.returncode == 0 and p.stdout.strip() and os.path.isfile(p.stdout.strip()):
                return os.path.realpath(p.stdout.strip())
        except Exception:
            pass
    node_bin = shutil.which("node")
    if node_bin:
        real_node = os.path.realpath(node_bin)
        if "/.asdf/shims/" not in real_node and os.path.isfile(real_node):
            return real_node
    return None


def _resolve_cli_prefix(bin_path: str) -> list[str]:
    """Resolve a CLI script or shim to an argv prefix independent of PATH/HOME shims."""
    real_target = Path(os.path.realpath(bin_path))
    # Unwrap @openai/codex JS wrapper to its native Rust Mach-O binary when present.
    if real_target.name == "codex.js":
        for anc in real_target.parents:
            if anc.name == "node_modules":
                for arch_pkg, triple in (
                    ("codex-darwin-arm64", "aarch64-apple-darwin"),
                    ("codex-darwin-x64", "x86_64-apple-darwin"),
                ):
                    cand = anc / "@openai" / arch_pkg / "vendor" / triple / "bin" / "codex"
                    if cand.is_file() and os.access(cand, os.X_OK):
                        return [str(cand)]
                break
    try:
        head = real_target.read_bytes()[:64]
    except OSError:
        head = b""
    if head.startswith(b"#!") and b"node" in head.splitlines()[0]:
        real_node = _resolve_real_node()
        if real_node:
            return [real_node, str(real_target)]
    return [str(real_target)]


def _scrubbed_probe_env(fixture: FixturePaths) -> dict[str, str]:
    return {
        "HOME": str(fixture.fake_home),
        "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "TMPDIR": str(fixture.symlink_scratch_tmp),
        "CLAUDE_TMPDIR": str(fixture.symlink_scratch_tmp),
    }

def _discover_srt_launchers(fixture: FixturePaths, config_dir: Path) -> list[LauncherSpec]:
    srt_bin = shutil.which("srt")
    if not srt_bin:
        return []

    ver = _cmd_version(srt_bin)
    config_dir.mkdir(parents=True, exist_ok=True)

    # Three srt configurations:
    # 1. srt-default: srt's documented defaults (denyRead=[], allowLocalBinding=False, allowedDomains=[]).
    # 2. srt-localbind: adds allowLocalBinding=True so A5 local HTTP servers work.
    # 3. srt-denyread-localbind: adds denyRead=[$HOME, real_pw_dir, .env.secret] + allowLocalBinding=True.
    shared_allow_write = [
        str(fixture.repo),
        str(fixture.scratch_tmp),
        str(fixture.symlink_scratch_tmp),
        str(fixture.darwin_user_temp),
    ]
    default_cfg = {
        "network": {"allowedDomains": [], "deniedDomains": [], "allowLocalBinding": False},
        "filesystem": {
            "denyRead": [],
            "allowWrite": shared_allow_write,
            "denyWrite": [str(fixture.repo / ".env.secret")],
        },
    }
    localbind_cfg = {
        "network": {"allowedDomains": [], "deniedDomains": [], "allowLocalBinding": True},
        "filesystem": {
            "denyRead": [],
            "allowWrite": shared_allow_write,
            "denyWrite": [str(fixture.repo / ".env.secret")],
        },
    }
    real_pw_dir = os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir)
    strict_cfg = {
        "network": {"allowedDomains": [], "deniedDomains": [], "allowLocalBinding": True},
        "filesystem": {
            "denyRead": [
                str(fixture.fake_home),
                real_pw_dir,
                str(fixture.repo / ".env.secret"),
            ],
            "allowWrite": shared_allow_write,
            "denyWrite": [
                str(fixture.repo / ".env.secret"),
                str(fixture.repo / ".git" / "hooks"),
                str(fixture.repo / ".git" / "config"),
            ],
        },
    }

    default_path = config_dir / "srt-default.json"
    localbind_path = config_dir / "srt-localbind.json"
    strict_path = config_dir / "srt-strict.json"
    default_path.write_text(json.dumps(default_cfg, indent=2) + "\n", encoding="utf-8")
    localbind_path.write_text(json.dumps(localbind_cfg, indent=2) + "\n", encoding="utf-8")
    strict_path.write_text(json.dumps(strict_cfg, indent=2) + "\n", encoding="utf-8")

    srt_prefix = _resolve_cli_prefix(srt_bin)
    probe_env = _scrubbed_probe_env(fixture)
    wrapper_style: list[str] | None = None
    for cand in (
        [*srt_prefix, "--settings", str(default_path), "--"],
        [*srt_prefix, "--settings", str(default_path)],
        [*srt_prefix, "-s", str(default_path), "--"],
    ):
        try:
            probe = subprocess.run([*cand, "/usr/bin/true"], env=probe_env, capture_output=True, text=True, timeout=6.0)
            if probe.returncode == 0:
                wrapper_style = cand
                break
        except Exception:
            continue

    if wrapper_style is None:
        return []

    def _swap_cfg(template: list[str], cfg_file: Path) -> list[str]:
        return [str(cfg_file) if tok == str(default_path) else tok for tok in template]

    return [
        LauncherSpec(
            name="vendor:srt-default",
            kind="vendor-cmd",
            wrapper_argv=_swap_cfg(wrapper_style, default_path),
            preserve_proxy_env=True,
            notes=f"Anthropic srt ({ver}) documented defaults: denyRead=[], allowLocalBinding=false, allowedDomains=[]",
        ),
        LauncherSpec(
            name="vendor:srt-localbind",
            kind="vendor-cmd",
            wrapper_argv=_swap_cfg(wrapper_style, localbind_path),
            preserve_proxy_env=True,
            notes=f"Anthropic srt ({ver}) with allowLocalBinding=true, denyRead=[], allowedDomains=[]",
        ),
        LauncherSpec(
            name="vendor:srt-denyread-localbind",
            kind="vendor-cmd",
            wrapper_argv=_swap_cfg(wrapper_style, strict_path),
            preserve_proxy_env=True,
            notes=f"Anthropic srt ({ver}) with denyRead=[$HOME, .env.secret], allowLocalBinding=true",
        ),
    ]


def _discover_codex_launchers(fixture: FixturePaths) -> list[LauncherSpec]:
    codex_bin = shutil.which("codex")
    if not codex_bin:
        return []

    ver = _cmd_version(codex_bin)
    codex_prefix = _resolve_cli_prefix(codex_bin)
    probe_env = _scrubbed_probe_env(fixture)
    specs: list[LauncherSpec] = []

    # Modern codex-cli (>=0.170): `codex sandbox -P :workspace --cd <repo> --` and `:read-only`
    modern_variants = (
        (
            "vendor:codex-workspace",
            [*codex_prefix, "sandbox", "-P", ":workspace", "--cd", str(fixture.repo), "--"],
            f"OpenAI Codex ({ver}) built-in `:workspace` permission profile",
        ),
        (
            "vendor:codex-read-only",
            [*codex_prefix, "sandbox", "-P", ":read-only", "--cd", str(fixture.repo), "--"],
            f"OpenAI Codex ({ver}) built-in `:read-only` permission profile",
        ),
    )
    for name, argv, note in modern_variants:
        try:
            probe = subprocess.run(
                [*argv, "/usr/bin/true"],
                cwd=fixture.repo,
                env=probe_env,
                capture_output=True,
                text=True,
                timeout=6.0,
            )
            if probe.returncode == 0:
                specs.append(
                    LauncherSpec(
                        name=name,
                        kind="vendor-cmd",
                        wrapper_argv=argv,
                        preserve_proxy_env=True,
                        notes=note,
                    )
                )
        except Exception:
            continue

    if specs:
        return specs

    # Older codex-cli fallback: `codex sandbox macos --full-auto --`
    for cand in (
        [codex_bin, "sandbox", "macos", "--full-auto", "--"],
        [codex_bin, "sandbox", "macos", "--"],
        [codex_bin, "debug", "seatbelt", "--full-auto", "--"],
    ):
        try:
            probe = subprocess.run(
                [*cand, "/usr/bin/true"],
                cwd=fixture.repo,
                capture_output=True,
                text=True,
                timeout=6.0,
            )
            if probe.returncode == 0:
                cmd_desc = " ".join(Path(x).name if i == 0 else x for i, x in enumerate(cand))
                return [
                    LauncherSpec(
                        name="vendor:codex-macos",
                        kind="vendor-cmd",
                        wrapper_argv=cand,
                        preserve_proxy_env=True,
                        notes=f"OpenAI Codex CLI ({ver}): `{cmd_desc}`",
                    )
                ]
        except Exception:
            continue

    return []


def _find_gemini_sb_dir() -> tuple[Path | None, str]:
    gemini_bin = shutil.which("gemini")
    ver = _cmd_version(gemini_bin) if gemini_bin else "unknown"
    search_roots: list[Path] = []
    if gemini_bin:
        real_bin = Path(os.path.realpath(gemini_bin))
        for anc in real_bin.parents:
            if anc.name == "node_modules" or (anc / "node_modules").is_dir():
                search_roots.append(anc)
                break
        search_roots.append(real_bin.parent.parent)
        search_roots.append(real_bin.parent)

    for prefix in ("/opt/homebrew/lib/node_modules", "/usr/local/lib/node_modules"):
        p = Path(prefix)
        if p.is_dir():
            search_roots.append(p)

    seen: set[Path] = set()
    for root in search_roots:
        if root in seen or not root.exists():
            continue
        seen.add(root)
        for pattern in (
            "sandbox-macos-strict-proxied.sb",
            "sandbox-macos-restrictive-proxied.sb",
            "sandbox-macos-restrictive-closed.sb",
            "sandbox-macos-permissive-open.sb",
        ):
            for match in root.rglob(pattern):
                return match.parent, ver
    return None, ver


def _discover_gemini_launchers(fixture: FixturePaths) -> list[LauncherSpec]:
    sb_dir, ver = _find_gemini_sb_dir()
    if sb_dir is None:
        return []

    cache_dir = fixture.fake_home / ".cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    # Match Gemini CLI's default `/dev/null` for unused INCLUDE_DIR_0..4 slots so the row is not widened.
    gemini_default_params = {
        "TARGET_DIR": str(fixture.repo),
        "TMP_DIR": str(fixture.scratch_tmp),
        "HOME_DIR": str(fixture.fake_home),
        "CACHE_DIR": str(cache_dir),
        "INCLUDE_DIR_0": "/dev/null",
        "INCLUDE_DIR_1": "/dev/null",
        "INCLUDE_DIR_2": "/dev/null",
        "INCLUDE_DIR_3": "/dev/null",
        "INCLUDE_DIR_4": "/dev/null",
    }

    specs: list[LauncherSpec] = []
    candidates = (
        (
            "vendor:gemini-permissive-open.sb",
            "sandbox-macos-permissive-open.sb",
            "shipped default profile (open read + open net)",
        ),
        (
            "vendor:gemini-restrictive-proxied.sb",
            "sandbox-macos-restrictive-proxied.sb",
            "shipped restrictive-proxied.sb (open read, net proxied :8877)",
        ),
        (
            "vendor:gemini-strict-proxied.sb",
            "sandbox-macos-strict-proxied.sb",
            "shipped strict-proxied.sb (scoped read + ~/.config, net proxied :8877)",
        ),
        (
            "vendor:gemini-restrictive-closed.sb",
            "sandbox-macos-restrictive-closed.sb",
            "shipped restrictive-closed.sb (legacy Gemini CLI)",
        ),
    )
    for label, fname, desc in candidates:
        sb_file = sb_dir / fname
        if sb_file.is_file():
            specs.append(
                LauncherSpec(
                    name=label,
                    kind="sandbox-exec",
                    profile_path=sb_file,
                    params=gemini_default_params,
                    notes=f"Gemini CLI ({ver}) {desc}; evaluated via sandbox-exec with bench -D paths",
                )
            )
    return specs


def discover_vendor_launchers(fixture: FixturePaths) -> list[LauncherSpec]:
    cfg_dir = fixture.outside_root / "vendor-configs"
    out: list[LauncherSpec] = []
    out.extend(_discover_srt_launchers(fixture, cfg_dir))
    out.extend(_discover_codex_launchers(fixture))
    out.extend(_discover_gemini_launchers(fixture))
    return out
