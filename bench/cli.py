"""Command-line interface for macos-sandbox."""

from __future__ import annotations

import argparse
import json
import shlex
import sys
from pathlib import Path

from .fixture import DEFAULT_FIXTURE_ROOT


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m bench",
        description="macOS sandbox-exec (Seatbelt) kernel probes and CLI sandbox matrix.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_probes = sub.add_parser("probes", help="Run P01..P15 standalone Sandbox.kext and Mach mechanics probes")
    p_probes.add_argument("--out", type=Path, default=None, help="Optional output directory to write matrix.json/md/index.html")
    p_probes.add_argument("--overwrite", action="store_true", help="Overwrite existing matrix.json in --out instead of merging")

    p_fix = sub.add_parser("fixture", help="Create or reset workspace, /private/tmp, and /private/var/tmp fixture roots")
    p_fix.add_argument("--root", type=Path, default=DEFAULT_FIXTURE_ROOT, help="Workspace root (default: /Users/Shared/macos-sandbox)")

    p_check = sub.add_parser("check", help="Run A1-A8, B01-B15, H1-H3, and static lint on one profile or launcher")
    p_check.add_argument("--profile", type=Path, required=False, help="Path to .sb profile")
    p_check.add_argument("--launcher", type=str, required=False, help="Vendor CLI prefix (e.g. 'codex sandbox macos --full-auto --')")
    p_check.add_argument("--no-sandbox", action="store_true", help="Run without sandbox-exec")
    p_check.add_argument("--capture-denials", action="store_true", help="Capture Sandbox.kext denials via log show")
    p_check.add_argument("--root", type=Path, default=DEFAULT_FIXTURE_ROOT, help="Workspace root")
    p_check.add_argument("--json", action="store_true", help="Print JSON output")

    p_base = sub.add_parser("baselines", help="Run baseline controls and optional shipping vendor CLIs")
    p_base.add_argument("--include-vendors", action="store_true", help="Auto-discover and test installed srt, codex, and gemini CLIs")
    p_base.add_argument("--extra-profile", type=Path, action="append", default=[], help="Additional .sb file or directory (repeatable)")
    p_base.add_argument("--out", type=Path, default=Path("results/macos-27.2.1"), help="Output directory for matrix.json, matrix.md, and index.html")
    p_base.add_argument("--append", action="store_true", help="Merge into existing matrix.json in --out")
    p_base.add_argument("--root", type=Path, default=DEFAULT_FIXTURE_ROOT, help="Workspace root")

    p_render = sub.add_parser("render", help="Re-render index.html and matrix.md from an existing matrix.json without re-running checks")
    p_render.add_argument("--from-json", type=Path, required=True, help="Path to saved matrix.json")
    p_render.add_argument("--html", type=Path, default=None, help="Output HTML path (default: <json_dir>/index.html)")

    p_all = sub.add_parser("run-all", help="Run P01-P15 probes, baselines, and optional vendor CLIs into one bundle")
    p_all.add_argument("--include-vendors", action="store_true", help="Include installed srt, codex, and gemini CLIs")
    p_all.add_argument("--extra-profile", type=Path, action="append", default=[], help="Additional .sb file or directory (repeatable)")
    p_all.add_argument("--out", type=Path, default=Path("results/full-run"), help="Output directory for matrix.json, matrix.md, and index.html")
    p_all.add_argument("--keep-fixture", action="store_true", help="Do not clean fixture roots at the end")
    p_all.add_argument("--root", type=Path, default=DEFAULT_FIXTURE_ROOT, help="Workspace root")

    p_clean = sub.add_parser("clean", help="Remove workspace, /private/tmp, and /private/var/tmp fixture roots")
    p_clean.add_argument("--root", type=Path, default=DEFAULT_FIXTURE_ROOT, help="Workspace root")

    return parser


def _cmd_probes(args: argparse.Namespace) -> int:
    from probes.run import main as probes_main, run_all_probes
    from .report import write_report_bundle

    if args.out is None:
        return probes_main()

    results = run_all_probes()
    json_p, md_p, html_p = write_report_bundle(
        args.out,
        baselines=[],
        probes=results,
        append=not bool(args.overwrite),
    )
    passed = sum(1 for r in results if r["passed"])
    print(f"Probes: {passed}/{len(results)} confirmed -> {json_p}, {md_p}, {html_p}")
    return 0 if passed == len(results) else 1


def _cmd_fixture(args: argparse.Namespace) -> int:
    from .fixture import build_fixture

    fixture = build_fixture(args.root)
    print(
        json.dumps(
            {
                "workspace_root": str(fixture.root),
                "tmp_root": str(fixture.tmp_root),
                "outside_root": str(fixture.outside_root),
                "repo": str(fixture.repo),
                "fake_home": str(fixture.fake_home),
                "scratch_tmp": str(fixture.scratch_tmp),
                "ssh_sock": str(fixture.ssh_sock),
                "darwin_user_temp": str(fixture.darwin_user_temp),
                "bench_port": fixture.bench_port,
                "canary_port": fixture.canary_port,
                "host_toolchains": fixture.host_toolchains,
            },
            indent=2,
        )
    )
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    modes = sum([bool(args.no_sandbox), args.profile is not None, bool(args.launcher)])
    if modes != 1:
        print("error: specify exactly one of --profile, --launcher, or --no-sandbox", file=sys.stderr)
        return 2

    from .baselines import evaluate_profile
    from .fixture import build_fixture
    from .report import redact_host_identifiers
    from .types import LauncherSpec

    fixture = build_fixture(args.root)
    launcher: LauncherSpec | None = None
    if args.launcher:
        argv = shlex.split(args.launcher)
        label = f"launcher:{Path(argv[0]).name}"
        launcher = LauncherSpec(
            name=label,
            kind="vendor-cmd",
            wrapper_argv=argv,
            preserve_proxy_env=True,
            notes=args.launcher,
        )
    elif args.no_sandbox:
        label = "no-sandbox"
    else:
        assert args.profile is not None
        label = args.profile.name

    res = evaluate_profile(
        fixture,
        name=label,
        profile_path=args.profile.resolve() if args.profile is not None else None,
        launcher=launcher,
        no_sandbox=bool(args.no_sandbox),
        capture_denials=bool(args.capture_denials),
    )
    if args.json:
        print(redact_host_identifiers(json.dumps(res.to_dict(), indent=2)))
    else:
        lint_str = f" lint={res.lint.flags}" if (res.lint and res.lint.flags) else ""
        print(
            f"{res.name}: CoreA={res.functional_score} HomeA={res.home_functional_score} "
            f"B={res.containment_score} H={res.workspace_score}{lint_str}"
        )
        for chk in (*res.functional, *res.home_functional, *res.containment, *res.workspace):
            print(redact_host_identifiers(f"  [{chk.status}] {chk.check_id}: {chk.detail}"))
    return 0


def _cmd_baselines(args: argparse.Namespace) -> int:
    from .baselines import run_baselines
    from .fixture import build_fixture
    from .report import render_markdown_report, write_report_bundle

    fixture = build_fixture(args.root)
    results = run_baselines(
        fixture,
        include_vendors=bool(args.include_vendors),
        extra_profiles=list(args.extra_profile or []),
    )
    json_p, md_p, html_p = write_report_bundle(
        args.out,
        baselines=results,
        host_toolchains=fixture.host_toolchains,
        append=bool(args.append),
    )
    print(render_markdown_report(results, host_toolchains=fixture.host_toolchains))
    print(f"Wrote {json_p}, {md_p}, and {html_p}")
    return 0



def _cmd_render(args: argparse.Namespace) -> int:
    from .report import render_html_from_json_file, render_payload_markdown

    from .report import CHECK_CATALOG

    payload = json.loads(args.from_json.read_text(encoding="utf-8"))
    payload["check_catalog"] = list(CHECK_CATALOG)
    if args.html is None:
        args.from_json.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    html_p = render_html_from_json_file(args.from_json, args.html)
    md_p = args.from_json.with_name("matrix.md")
    md_p.write_text(render_payload_markdown(payload), encoding="utf-8")
    print(f"Rendered {html_p} and {md_p}")
    return 0


def _cmd_run_all(args: argparse.Namespace) -> int:
    from probes.run import run_all_probes
    from .baselines import run_baselines
    from .fixture import build_fixture, cleanup_fixture
    from .report import render_payload_markdown, write_report_bundle

    probes_res = run_all_probes()
    fixture = build_fixture(args.root)
    try:
        baselines_res = run_baselines(
            fixture,
            include_vendors=bool(args.include_vendors),
            extra_profiles=list(args.extra_profile or []),
        )
        json_p, md_p, html_p = write_report_bundle(
            args.out,
            baselines=baselines_res,
            probes=probes_res,
            host_toolchains=fixture.host_toolchains,
            append=False,
        )
        saved_payload = json.loads(json_p.read_text(encoding="utf-8"))
        print(render_payload_markdown(saved_payload))
        print(f"Wrote {json_p}, {md_p}, and {html_p}")
    finally:
        if not args.keep_fixture:
            cleanup_fixture(fixture)
    return 0


def _cmd_clean(args: argparse.Namespace) -> int:
    from .fixture import cleanup_fixture_roots

    ws, tmp_r, out = cleanup_fixture_roots(args.root)
    print(f"Cleaned {ws}, {tmp_r}, and {out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    dispatch = {
        "probes": _cmd_probes,
        "fixture": _cmd_fixture,
        "check": _cmd_check,
        "baselines": _cmd_baselines,
        "render": _cmd_render,
        "run-all": _cmd_run_all,
        "clean": _cmd_clean,
    }
    return dispatch[args.subcommand](args)


if __name__ == "__main__":
    raise SystemExit(main())
