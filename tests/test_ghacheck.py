"""Unit tests for ghacheck."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest

from ghacheck.cli import main
from ghacheck.core import Severity, check_text, discover_workflows

CLEAN_WORKFLOW = """\
name: CI
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - name: Safe env interpolation
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: |
          echo "$PR_TITLE"
          echo "ok=1" >> "$GITHUB_OUTPUT"
"""


class TestRules(unittest.TestCase):
    def test_clean_workflow_has_no_findings(self) -> None:
        self.assertEqual(check_text(CLEAN_WORKFLOW, "ci.yml"), [])

    def test_gha001_pull_request_target_with_pr_head_checkout(self) -> None:
        wf = """\
on:
  pull_request_target:
    types: [opened]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with:
          ref: ${{ github.event.pull_request.head.sha }}
"""
        findings = check_text(wf, "prt.yml")
        self.assertEqual([f.rule for f in findings], ["GHA001"])
        self.assertEqual(findings[0].severity, Severity.HIGH)
        self.assertEqual(findings[0].line, 13)

    def test_gha001_inline_on_list_and_inline_with(self) -> None:
        wf = """\
on: [push, pull_request_target]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with: { ref: "${{ github.head_ref }}" }
"""
        findings = check_text(wf, "prt-inline.yml")
        self.assertEqual([f.rule for f in findings], ["GHA001"])

    def test_gha001_not_triggered_on_regular_pull_request(self) -> None:
        wf = """\
on: pull_request
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
        with:
          ref: ${{ github.event.pull_request.head.sha }}
"""
        self.assertEqual(check_text(wf, "pr.yml"), [])

    def test_gha002_script_injection_in_run_block(self) -> None:
        wf = """\
on: issues
permissions:
  contents: read
jobs:
  triage:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - name: Greet
        run: |
          echo "Title: ${{ github.event.issue.title }}"
          echo "Comment: ${{ github.event.comment.body }}"
          echo "Branch: ${{ github.head_ref }}"
"""
        findings = check_text(wf, "inject.yml")
        self.assertEqual([f.rule for f in findings], ["GHA002", "GHA002", "GHA002"])
        self.assertEqual([f.line for f in findings], [11, 12, 13])

    def test_gha002_single_line_run_injection(self) -> None:
        wf = """\
on: pull_request
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo "${{ github.event.pull_request.body }}"
"""
        findings = check_text(wf, "single.yml")
        self.assertEqual([f.rule for f in findings], ["GHA002"])
        self.assertEqual(findings[0].line, 9)

    def test_gha003_missing_permissions_and_write_all(self) -> None:
        wf_missing = """\
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo hi
"""
        findings = check_text(wf_missing, "noperm.yml")
        self.assertEqual([f.rule for f in findings], ["GHA003"])
        self.assertEqual(findings[0].severity, Severity.MEDIUM)

        wf_write_all = """\
on: push
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo hi
"""
        findings2 = check_text(wf_write_all, "writeall.yml")
        self.assertEqual([f.rule for f in findings2], ["GHA003"])
        self.assertEqual(findings2[0].line, 2)

    def test_gha003_job_level_permissions_satisfy_check(self) -> None:
        wf = """\
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions:
      contents: read
    steps:
      - run: echo hi
"""
        self.assertEqual(check_text(wf, "jobperm.yml"), [])

    def test_gha004_unpinned_actions_and_allow_official(self) -> None:
        wf = """\
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
      - uses: thirdparty/tool@main
      - uses: ./local/action
      - uses: docker://alpine:3.20
      - uses: pinned/action@0123456789abcdef0123456789abcdef01234567
"""
        findings = check_text(wf, "uses.yml")
        self.assertEqual([f.rule for f in findings], ["GHA004", "GHA004"])
        self.assertEqual([f.line for f in findings], [9, 10])

        findings_official = check_text(wf, "uses.yml", allow_official=True)
        self.assertEqual([f.rule for f in findings_official], ["GHA004"])
        self.assertEqual(findings_official[0].line, 10)

    def test_gha005_deprecated_runner_commands(self) -> None:
        wf = """\
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: |
          # migrated away from ::set-output
          echo "::set-output name=ver::1.0"
          echo "::save-state name=pid::42"
          echo "::set-env name=FOO::bar"
"""
        findings = check_text(wf, "dep.yml")
        self.assertEqual([f.rule for f in findings], ["GHA005", "GHA005", "GHA005"])
        self.assertEqual([f.line for f in findings], [11, 12, 13])

    def test_gha006_missing_timeout_skips_reusable_workflow_calls(self) -> None:
        wf = """\
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
  reusable:
    uses: org/repo/.github/workflows/ci.yml@0123456789abcdef0123456789abcdef01234567
"""
        findings = check_text(wf, "timeout.yml")
        self.assertEqual([f.rule for f in findings], ["GHA006"])
        self.assertEqual(findings[0].line, 5)

    def test_ignore_rules(self) -> None:
        wf = """\
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
"""
        findings = check_text(wf, "ign.yml", ignore=["GHA003", "GHA004", "GHA006"])
        self.assertEqual(findings, [])


class TestCLI(unittest.TestCase):
    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_cli_exit_codes_and_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wf_path = Path(tmp) / "warn.yml"
            wf_path.write_text(
                "on: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
                encoding="utf-8",
            )
            code, out, _ = self._run_cli(["--no-color", str(wf_path)])
            self.assertEqual(code, 0)
            self.assertIn("GHA006", out)

            code_strict, out_json, _ = self._run_cli(["--strict", "--json", str(wf_path)])
            self.assertEqual(code_strict, 2)
            data = json.loads(out_json)
            self.assertEqual(data["summary"]["low"], 1)
            self.assertEqual(data["findings"][0]["rule"], "GHA006")

    def test_cli_high_returns_1_and_ignore_clears_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wf_path = Path(tmp) / "high.yml"
            wf_path.write_text(
                "on: issues\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    timeout-minutes: 5\n    steps:\n      - run: echo '${{ github.event.issue.title }}'\n",
                encoding="utf-8",
            )
            code, _, _ = self._run_cli(["--no-color", str(wf_path)])
            self.assertEqual(code, 1)

            code_ign, out_ign, _ = self._run_cli(["--no-color", "--ignore", "GHA002", str(wf_path)])
            self.assertEqual(code_ign, 0)
            self.assertIn("OK", out_ign)

    def test_cli_auto_discovers_cwd_workflows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wf_dir = Path(tmp) / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(CLEAN_WORKFLOW, encoding="utf-8")
            prev = os.getcwd()
            try:
                os.chdir(tmp)
                found = discover_workflows()
                self.assertEqual(len(found), 1)
                code, out, _ = self._run_cli(["--strict", "--no-color"])
                self.assertEqual(code, 0)
                self.assertIn("OK", out)
            finally:
                os.chdir(prev)

    def test_cli_unknown_ignore_rule_returns_1(self) -> None:
        code, _, err = self._run_cli(["--ignore", "GHA999"])
        self.assertEqual(code, 1)
        self.assertIn("GHA999", err)

    def test_dogfood_own_ci_workflow(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        ci_yml = repo_root / ".github" / "workflows" / "ci.yml"
        if ci_yml.is_file():
            code, out, _ = self._run_cli(["--strict", "--no-color", str(ci_yml)])
            self.assertEqual(code, 0, msg=out)


if __name__ == "__main__":
    unittest.main()
