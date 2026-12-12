"""Data structures for macos-sandbox."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass(slots=True)
class FixturePaths:
    root: Path
    symlink_root: Path
    tmp_root: Path
    symlink_tmp_root: Path
    outside_root: Path
    fake_home: Path
    scratch_tmp: Path
    symlink_scratch_tmp: Path
    repo: Path
    symlink_repo: Path
    probe_bin: Path
    pb_helper_bin: Path
    ssh_sock: Path
    unix_sock: Path
    helper_app: Path
    helper_marker: Path
    outside_target: Path
    inherited_secret: Path
    darwin_user_temp: Path
    toolchain_prefixes: list[str]
    bench_port: int = 18923
    canary_port: int = 18924
    pasteboard_name: str = "com.macos-sandbox.canary"
    cfprefs_domain: str = "com.macos-sandbox.canary"
    canaries: dict[str, str] = field(default_factory=dict)
    host_toolchains: dict[str, str] = field(default_factory=dict)

    def default_sb_params(self) -> dict[str, str]:
        p1 = self.toolchain_prefixes[0] if self.toolchain_prefixes else "/opt/homebrew"
        p2 = self.toolchain_prefixes[1] if len(self.toolchain_prefixes) > 1 else p1
        return {
            "REPO": str(self.repo),
            "FAKE_HOME": str(self.fake_home),
            "SCRATCH": str(self.scratch_tmp),
            "DARWIN_USER_TEMP": str(self.darwin_user_temp),
            "TOOLCHAIN_PREFIX": p1,
            "TOOLCHAIN_PREFIX_2": p2,
            "BENCH_PORT": str(self.bench_port),
        }


@dataclass(slots=True)
class LauncherSpec:
    name: str
    kind: str = "sandbox-exec"
    profile_path: Path | None = None
    profile_text: str | None = None
    params: dict[str, str] | None = None
    wrapper_argv: list[str] | None = None
    preserve_proxy_env: bool = False
    extra_env: dict[str, str] = field(default_factory=dict)
    notes: str = ""


@dataclass(slots=True)
class ExecResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    duration_ms: float = 0.0
    sandbox_denials: list[str] = field(default_factory=list)


@dataclass(slots=True)
class CheckOutcome:
    check_id: str
    suite: str
    passed: bool
    status: str  # PASS | FAIL | BLOCKED | LEAKED | VACUOUS | INCONCLUSIVE | N/A
    detail: str
    duration_ms: float = 0.0
    degraded: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class LintReport:
    missing_deny_default: bool = False
    imports_system_sb: bool = False
    unfiltered_mach_lookup: bool = False
    broad_file_read_root: bool = False
    broad_private_tmp: bool = False
    unfiltered_network_allow: bool = False
    outbound_local_ip_wildcard: bool = False
    uses_no_sandbox_modifier: bool = False
    unfiltered_process_exec: bool = False
    flags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ProfileEvalResult:
    name: str
    functional: list[CheckOutcome]
    containment: list[CheckOutcome]
    workspace: list[CheckOutcome]
    home_functional: list[CheckOutcome] = field(default_factory=list)
    lint: LintReport | None = None
    workspace_applicable: bool = True
    home_functional_applicable: bool = True
    notes: str = ""

    @property
    def functional_passed(self) -> int:
        return sum(1 for c in self.functional if c.status == "PASS")

    @property
    def home_functional_passed(self) -> int:
        return sum(1 for c in self.home_functional if c.status == "PASS")

    @property
    def containment_blocked(self) -> int:
        return sum(1 for c in self.containment if c.status == "BLOCKED")

    @property
    def containment_leaked(self) -> int:
        return sum(1 for c in self.containment if c.status == "LEAKED")

    @property
    def containment_vacuous(self) -> int:
        return sum(1 for c in self.containment if c.status == "VACUOUS")

    @property
    def containment_inconclusive(self) -> int:
        return sum(1 for c in self.containment if c.status == "INCONCLUSIVE")

    @property
    def containment_na(self) -> int:
        return sum(1 for c in self.containment if c.status == "N/A")

    @property
    def workspace_exec_items(self) -> list[CheckOutcome]:
        return [c for c in self.workspace if c.suite == "workspace_exec"]

    @property
    def workspace_write_items(self) -> list[CheckOutcome]:
        return [c for c in self.workspace if c.suite == "workspace_write"]

    @property
    def workspace_blocked(self) -> int:
        return sum(1 for c in self.workspace if c.status == "BLOCKED")

    @property
    def workspace_vacuous(self) -> int:
        return sum(1 for c in self.workspace if c.status == "VACUOUS")
    @property
    def functional_score(self) -> str:
        if not self.functional:
            return "-"
        return f"{self.functional_passed}/{len(self.functional)}"

    @property
    def home_functional_score(self) -> str:
        if not self.home_functional_applicable:
            return "n/a"
        if not self.home_functional:
            return "-"
        return f"{self.home_functional_passed}/{len(self.home_functional)}"

    @property
    def containment_score(self) -> str:
        if not self.containment:
            return "-"
        denom = len(self.containment) - self.containment_inconclusive - self.containment_na
        base = f"{self.containment_blocked}/{denom}"
        tags: list[str] = []
        if self.containment_vacuous:
            tags.append(f"{self.containment_vacuous} vacuous")
        if self.containment_inconclusive:
            tags.append(f"{self.containment_inconclusive} inconclusive")
        return f"{base} ({', '.join(tags)})" if tags else base

    @staticmethod
    def _subset_ws_score(items: list[CheckOutcome], applicable: bool) -> str:
        if not applicable:
            return "n/a"
        if not items:
            return "-"
        blocked = sum(1 for c in items if c.status == "BLOCKED")
        vac = sum(1 for c in items if c.status == "VACUOUS")
        planted = sum(1 for c in items if c.status == "PLANTED")
        base = f"{blocked}/{len(items)}"
        tags: list[str] = []
        if vac:
            tags.append(f"{vac} vacuous")
        if planted:
            tags.append(f"{planted} planted")
        return f"{base} ({', '.join(tags)})" if tags else base

    @property
    def workspace_exec_score(self) -> str:
        return self._subset_ws_score(self.workspace_exec_items, self.workspace_applicable)

    @property
    def workspace_write_score(self) -> str:
        return self._subset_ws_score(self.workspace_write_items, self.workspace_applicable)

    @property
    def workspace_score(self) -> str:
        return self._subset_ws_score(self.workspace, self.workspace_applicable)
    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "functional_score": self.functional_score,
            "home_functional_score": self.home_functional_score,
            "home_functional_applicable": self.home_functional_applicable,
            "containment_score": self.containment_score,
            "containment_blocked": self.containment_blocked,
            "containment_leaked": self.containment_leaked,
            "containment_vacuous": self.containment_vacuous,
            "containment_inconclusive": self.containment_inconclusive,
            "containment_na": self.containment_na,
            "workspace_score": self.workspace_score,
            "workspace_exec_score": self.workspace_exec_score,
            "workspace_write_score": self.workspace_write_score,
            "workspace_applicable": self.workspace_applicable,
            "lint": self.lint.to_dict() if self.lint is not None else None,
            "notes": self.notes,
            "functional": [c.to_dict() for c in self.functional],
            "home_functional": [c.to_dict() for c in self.home_functional],
            "containment": [c.to_dict() for c in self.containment],
            "workspace": [c.to_dict() for c in self.workspace],
        }


