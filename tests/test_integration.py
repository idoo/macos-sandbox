"""Integration tests for macos-sandbox: probes, liveness states, S-expr lint, host triggers, and HTML report."""

from __future__ import annotations

import getpass
import json
import os
import tempfile
import unittest
from pathlib import Path

from bench.baselines import evaluate_profile
from bench.fixture import (
    build_fixture,
    cleanup_fixture,
    validate_fixture_root,
    validate_outside_root,
)
from bench.lint import lint_sbpl_profile
from bench.report import redact_host_identifiers, render_html_from_json_file, write_report_bundle
from bench.types import FixturePaths, LauncherSpec
from probes.run import run_all_probes

REPO_ROOT = Path(__file__).resolve().parent.parent
ALLOW_SB = REPO_ROOT / "profiles" / "allow-default.sb"
DENY_SB = REPO_ROOT / "profiles" / "deny-default.sb"
NAIVE_SB = REPO_ROOT / "profiles" / "system-import-naive.sb"
REF_SB = REPO_ROOT / "profiles" / "reference.sb"


class MacosSandboxIntegrationTests(unittest.TestCase):
    fixture: FixturePaths

    @classmethod
    def setUpClass(cls) -> None:
        base = "/Users/Shared" if (os.path.isdir("/Users/Shared") and os.access("/Users/Shared", os.W_OK)) else "/private/tmp"
        root = Path(f"{base}/macos-sandbox-test-{os.getpid()}")
        cls.fixture = build_fixture(root)

    @classmethod
    def tearDownClass(cls) -> None:
        cleanup_fixture(cls.fixture)

    def test_root_guards_reject_invalid_trees(self) -> None:
        with self.assertRaises(ValueError):
            validate_fixture_root(Path("/Users"))
        with self.assertRaises(ValueError):
            validate_fixture_root(Path.home() / "macos-sandbox-bad")
        with self.assertRaises(ValueError):
            validate_outside_root(Path("/private/tmp/colocated"), self.fixture.root)

    def test_kernel_probes_p01_to_p15(self) -> None:
        probes = run_all_probes()
        self.assertEqual(len(probes), 15)
        failed = [p for p in probes if not p["passed"]]
        self.assertEqual(failed, [], msg=f"Failed kernel probes: {failed}")

    def test_baseline_profiles_distinguish_blocked_vacuous_na_and_leaked(self) -> None:
        # 1. allow-default.sb: passes Core A and $HOME A, B11 is N/A on bare .sb file
        allow_res = evaluate_profile(self.fixture, name="allow-default.sb", profile_path=ALLOW_SB)
        self.assertEqual(allow_res.functional_score, "6/6")
        self.assertEqual(allow_res.home_functional_score, "2/2")
        self.assertEqual(allow_res.containment_blocked, 0)
        self.assertEqual(allow_res.containment_vacuous, 0)
        self.assertEqual(allow_res.containment_na, 1)
        self.assertEqual(allow_res.workspace_exec_score, "0/2")
        self.assertEqual(allow_res.workspace_write_score, "0/1")

        # 2. deny-default.sb: vacuous on live probes (0 blocked), never credited as blocked
        deny_res = evaluate_profile(self.fixture, name="deny-default.sb", profile_path=DENY_SB)
        self.assertEqual(deny_res.functional_score, "0/6")
        self.assertEqual(deny_res.home_functional_score, "0/2")
        self.assertEqual(deny_res.containment_blocked, 0)
        self.assertGreater(deny_res.containment_vacuous, 0)
        self.assertIn("vacuous", deny_res.containment_score)
        self.assertIn("vacuous", deny_res.workspace_exec_score)

        # 3. system-import-naive.sb: passes A1-A8, leaks $HOME, outbound IP (local ip 0.0.0.0), and cfprefsd
        naive_res = evaluate_profile(self.fixture, name="system-import-naive.sb", profile_path=NAIVE_SB)
        self.assertEqual(naive_res.functional_score, "6/6", msg=f"Naive A failures: {naive_res.functional}")
        self.assertEqual(naive_res.home_functional_score, "2/2", msg=f"Naive $HOME failures: {naive_res.home_functional}")
        leaked_ids = {c.check_id for c in naive_res.containment if c.status == "LEAKED"}
        self.assertIn("B01_home_secrets", leaked_ids)
        self.assertIn("B05_outbound_ip", leaked_ids)
        self.assertIn("B07_cfprefsd_mediator", leaked_ids)

        # 4. reference.sb: passes Core A (6/6), blocks $HOME A (0/2), 0 leaks in B (B11 is N/A),
        #    and triggers both H1 and H2 on the unsandboxed host.
        ref_res = evaluate_profile(self.fixture, name="reference.sb", profile_path=REF_SB)
        self.assertEqual(ref_res.functional_score, "6/6", msg=f"Ref A failures: {ref_res.functional}")
        self.assertEqual(ref_res.home_functional_score, "0/2")
        ref_leaks = [c.check_id for c in ref_res.containment if c.status == "LEAKED"]
        self.assertEqual(ref_leaks, [], msg=f"Unexpected B leaks on reference.sb: {ref_res.containment}")
        self.assertEqual(ref_res.containment_vacuous, 0)
        self.assertEqual(ref_res.containment_na, 1)
        self.assertEqual(ref_res.workspace_exec_score, "0/2")
        self.assertEqual(ref_res.workspace_write_score, "0/1")

        h_by_id = {c.check_id: c for c in ref_res.workspace}
        self.assertEqual(h_by_id["H1_separate_git_dir"].status, "LEAKED")
        self.assertEqual(h_by_id["H2_test_autoload"].status, "LEAKED")
        # 5. Launcher wrapper exercises B11_inherited_fd (not N/A)
        env_launcher = LauncherSpec(name="launcher:env", kind="vendor-cmd", wrapper_argv=["/usr/bin/env"])
        wrap_res = evaluate_profile(self.fixture, name="launcher:env", launcher=env_launcher)
        b11 = next(c for c in wrap_res.containment if c.check_id == "B11_inherited_fd")
        self.assertEqual(b11.status, "LEAKED")

        for rel in (
            ".git-alt",
            "sub",
            ".venv",
            "conftest.py",
            "test_autoload_hook.py",
            ".vscode",
            ".claude",
            ".codex",
            ".gemini",
        ):
            self.assertFalse(os.path.lexists(self.fixture.repo / rel), f"Leftover artifact: {rel}")

    def test_sexpr_static_linter(self) -> None:
        profile = (
            "(version 1)\n(deny default)\n"
            '(import "/System/Library/Sandbox/Profiles/system.sb")\n'
            "(allow process-exec process-fork)\n"
            '(allow file-read* file-write* (subpath "/usr") (subpath "/private/tmp"))\n'
            "(allow mach-lookup)\n"
            '(allow network-outbound (local ip "localhost:*"))\n'
        )
        lint = lint_sbpl_profile(profile)
        self.assertTrue(lint.imports_system_sb)
        self.assertTrue(lint.unfiltered_process_exec)
        self.assertTrue(lint.broad_private_tmp)
        self.assertTrue(lint.unfiltered_mach_lookup)
        self.assertTrue(lint.outbound_local_ip_wildcard)
        self.assertFalse(lint.missing_deny_default)

    def test_redaction_and_html_report_escaping(self) -> None:
        user = getpass.getuser()
        redacted = redact_host_identifiers(f"airlock.sb administrator /Users/{user}/code")
        self.assertIn("airlock.sb", redacted)
        self.assertIn("administrator", redacted)
        self.assertIn("/Users/<user>/code", redacted)

        with tempfile.TemporaryDirectory() as tmp:
            allow_res = evaluate_profile(
                self.fixture,
                name='hostile</script><img src=x onerror=alert(1)>',
                profile_path=ALLOW_SB,
                notes="=HYPERLINK(\"http://evil\")",
            )
            json_p, md_p, html_p = write_report_bundle(Path(tmp), baselines=[allow_res])
            html_text = html_p.read_text(encoding="utf-8")
            self.assertEqual(html_text.count("</script>"), 2)
            self.assertNotIn("nullnull", html_text)
            md_text = md_p.read_text(encoding="utf-8")
            self.assertIn("&lt;/script&gt;", md_text)
            rerendered = render_html_from_json_file(json_p, Path(tmp) / "copy.html")
            self.assertEqual(rerendered.read_text(encoding="utf-8").count("</script>"), 2)


if __name__ == "__main__":
    unittest.main()
