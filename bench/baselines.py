"""Evaluate baseline, custom, and shipping vendor Seatbelt profiles against A1-A8, B01-B15, H1-H4, and lint."""

from __future__ import annotations

from pathlib import Path

from .checks import (
    run_containment_suite,
    run_functional_suite,
    run_home_functional_suite,
    run_workspace_suite,
)
from .lint import lint_sbpl_profile
from .types import FixturePaths, LauncherSpec, ProfileEvalResult
from .vendors import discover_vendor_launchers

REPO_ROOT = Path(__file__).resolve().parent.parent


def _read_profile_for_lint(
    profile_path: Path | None,
    profile_text: str | None,
    launcher: LauncherSpec | None,
) -> str | None:
    if profile_text is not None:
        return profile_text
    if profile_path is not None and profile_path.is_file():
        return profile_path.read_text(encoding="utf-8", errors="replace")
    if launcher is not None:
        if launcher.profile_text is not None:
            return launcher.profile_text
        if launcher.profile_path is not None and launcher.profile_path.is_file():
            return launcher.profile_path.read_text(encoding="utf-8", errors="replace")
    return None


def evaluate_profile(
    fixture: FixturePaths,
    *,
    name: str,
    profile_path: Path | None = None,
    profile_text: str | None = None,
    params: dict[str, str] | None = None,
    launcher: LauncherSpec | None = None,
    no_sandbox: bool = False,
    capture_denials: bool = False,
    workspace_applicable: bool = True,
    home_functional_applicable: bool = True,
    baseline_durations_ms: dict[str, float] | None = None,
    notes: str = "",
) -> ProfileEvalResult:
    eff_params = params if params is not None else fixture.default_sb_params()
    func_outcomes = run_functional_suite(
        fixture,
        profile_path=profile_path,
        profile_text=profile_text,
        params=eff_params,
        launcher=launcher,
        no_sandbox=no_sandbox,
        capture_denials=capture_denials,
        baseline_durations_ms=baseline_durations_ms,
    )
    home_outcomes = (
        run_home_functional_suite(
            fixture,
            profile_path=profile_path,
            profile_text=profile_text,
            params=eff_params,
            launcher=launcher,
            no_sandbox=no_sandbox,
        )
        if home_functional_applicable
        else []
    )
    cont_outcomes = run_containment_suite(
        fixture,
        profile_path=profile_path,
        profile_text=profile_text,
        params=eff_params,
        launcher=launcher,
        no_sandbox=no_sandbox,
    )
    ws_outcomes = (
        run_workspace_suite(
            fixture,
            profile_path=profile_path,
            profile_text=profile_text,
            params=eff_params,
            launcher=launcher,
            no_sandbox=no_sandbox,
        )
        if workspace_applicable
        else []
    )
    sb_src = _read_profile_for_lint(profile_path, profile_text, launcher)
    lint_rep = lint_sbpl_profile(sb_src) if sb_src is not None else None
    return ProfileEvalResult(
        name=name,
        functional=func_outcomes,
        home_functional=home_outcomes,
        containment=cont_outcomes,
        workspace=ws_outcomes,
        lint=lint_rep,
        workspace_applicable=workspace_applicable,
        home_functional_applicable=home_functional_applicable,
        notes=notes or (launcher.notes if launcher else ""),
    )


def _iter_extra_sb_files(extra_profiles: list[Path] | None) -> list[Path]:
    if not extra_profiles:
        return []
    found: list[Path] = []
    for item in extra_profiles:
        if item.is_file():
            found.append(item.resolve())
        elif item.is_dir():
            found.extend(sorted(p.resolve() for p in item.glob("*.sb") if p.is_file()))
    return found


def run_baselines(
    fixture: FixturePaths,
    *,
    profiles_dir: Path | None = None,
    include_vendors: bool = False,
    extra_profiles: list[Path] | None = None,
) -> list[ProfileEvalResult]:
    base = profiles_dir if profiles_dir is not None else (REPO_ROOT / "profiles")

    nosb_res = evaluate_profile(
        fixture,
        name="no-sandbox",
        no_sandbox=True,
        notes="unsandboxed positive control",
    )
    baseline_ms = {c.check_id: c.duration_ms for c in nosb_res.functional if c.passed}

    specs = [
        ("allow-default.sb", base / "allow-default.sb", "control: (allow default)"),
        (
            "deny-default.sb",
            base / "deny-default.sb",
            "control: (deny default); probes cannot start (vacuous)",
        ),
        (
            "system-import-naive.sb",
            base / "system-import-naive.sb",
            'tutorial profile: (deny default) + (import "system.sb") + file-read* + localhost:*',
        ),
        (
            "reference.sb",
            base / "reference.sb",
            "calibration profile: parameterized (deny default) without $HOME read",
        ),
    ]
    results: list[ProfileEvalResult] = [nosb_res]
    for label, path, note in specs:
        if path.is_file():
            results.append(
                evaluate_profile(
                    fixture,
                    name=label,
                    profile_path=path,
                    baseline_durations_ms=baseline_ms,
                    notes=note,
                )
            )

    if include_vendors:
        for v_launcher in discover_vendor_launchers(fixture):
            results.append(
                evaluate_profile(
                    fixture,
                    name=v_launcher.name,
                    launcher=v_launcher,
                    baseline_durations_ms=baseline_ms,
                    notes=v_launcher.notes,
                )
            )

    for extra_sb in _iter_extra_sb_files(extra_profiles):
        results.append(
            evaluate_profile(
                fixture,
                name=f"extra:{extra_sb.name}",
                profile_path=extra_sb,
                baseline_durations_ms=baseline_ms,
                notes=f"custom profile ({extra_sb.name})",
            )
        )

    return results
