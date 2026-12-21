# Copyright (c) 2026 Hygon Information Technology Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Exercise the actual Bash that generates the required check summary."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

from hygon_pr_gate.actions_report import GROUPS, group_report, write_group_output


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/pr-quality-gate.yml").read_text(encoding="utf-8"))
MATRIX = WORKFLOW["jobs"]["incremental_check"]
RESULT = WORKFLOW["jobs"]["hygon-pr-gate-result-check"]["steps"][-1]


def group(name, *findings, **kwargs):
    return dict(display_name="Code " + name, findings=findings, statuses=[], **kwargs)


class ActionsReportTests(unittest.TestCase):
    def aggregate(self, result, groups):
        env = dict(os.environ, CHECKS_RESULT=result, QUALITY_GATE_VERSION="v-test",
                   QUALITY_GATE_SHA="a" * 40, GITHUB_STEP_SUMMARY="summary.md",
                   COMPLIANCE="", QUALITY="", SECURITY="")
        with tempfile.TemporaryDirectory() as tmp:
            for i, data in enumerate(groups):
                path = Path(tmp) / str(i)
                write_group_output(data, path)
                header, *lines, end = path.read_text(encoding="utf-8").splitlines()
                key, delimiter = header.split("<<")
                self.assertEqual(end, delimiter)
                self.assertNotIn(delimiter, lines)
                self.assertEqual(env[key.upper()], "")
                env[key.upper()] = "\n".join(lines)
            run = subprocess.run([shutil.which("bash"), "-s"], input=RESULT["run"].encode(),
                                 env=env, cwd=tmp, capture_output=True)
            self.assertEqual(run.returncode, 0 if result == "success" else 1, run.stderr or run.stdout)
            self.assertEqual(run.stderr, b"")
            return (Path(tmp) / "summary.md").read_text(encoding="utf-8")

    def test_matrix_output_wiring_and_only_one_report(self):
        items = MATRIX["strategy"]["matrix"]["include"]
        self.assertEqual([m["display_name"] for m in items], list(GROUPS))
        scan = next(s for s in MATRIX["steps"] if s.get("id") == "scan")
        self.assertIn('--group-output "$GITHUB_OUTPUT"', scan["run"])
        self.assertNotIn("GITHUB_STEP_SUMMARY", scan["run"])
        for key, _, _ in GROUPS.values():
            self.assertEqual(MATRIX["outputs"][key], "${{ steps.scan.outputs." + key + " }}")
            self.assertEqual(RESULT["env"][key.upper()], "${{ needs.incremental_check.outputs." + key + " }}")
        self.assertEqual(RESULT["env"]["CHECKS_RESULT"], "${{ needs.incremental_check.result }}")

    def test_results_arrive_out_of_order_and_fixes_are_collapsed(self):
        bad = dict(level="blocker", rule_id="SENSITIVE_DIFF.LEGACY_DCU_CONTENT",
                   path="docs/demo.md", line=18)
        warning = dict(level="advisory", title="复核文件头", path="new.py")
        report = self.aggregate("failure", [
            group("security", dict(level="blocker", title="硬编码凭证", commit="b" * 40)),
            group("quality", dict(level="advisory", rule_id="WORKFLOW.MUTABLE_USES")),
            group("compliance", warning, bad, dict(bad, line=20)),
        ])
        self.assertIn("3 项阻断，2 项仅提示", report)
        self.assertIn("| **代码质量** | ✅ 通过 | 0 | 1 |", report)
        self.assertLess(report.index("**代码安全**"), report.index("### 🟦"))
        self.assertLess(report.index("### 🟦"), report.index("### 🟪"))
        self.assertLess(report.index("### 🟪"), report.index("### 🟩"))
        self.assertIn("b" * 12, report)
        visible = report.split("<details")[0]
        self.assertLess(visible.index("docs/demo.md:18"), visible.index("new.py"))
        self.assertIn("docs/demo.md:20", visible)
        self.assertEqual(report.count("~~~diff"), 1)
        self.assertEqual(report.count("<details open>"), 1)
        self.assertEqual(report.count("</details>"), 3)
        self.assertIn("a" * 40, report)

    def test_clean_and_advisory_only_keep_passing(self):
        clean = [group(key) for key in ("quality", "security", "compliance")]
        report = self.aggregate("success", clean)
        self.assertIn("0 项阻断，0 项仅提示", report)
        self.assertNotIn("<details", report)
        self.assertIn("是否可合并以仓库保护规则为准", report)
        report = self.aggregate("success", clean[1:] + [
            group("quality", dict(level="advisory", title="检查引用"))])
        self.assertIn("0 项阻断，1 项仅提示", report)
        self.assertIn("质量门禁通过", report)

    def test_invalid_and_missing_do_not_imply_a_clean_job(self):
        report = self.aggregate("failure", [
            group("security", dict(level="blocker", title="风险"), operational_error="sensitive stderr"),
            group("compliance")])
        self.assertIn("扫描无效", report)
        self.assertNotIn("sensitive stderr", report)
        self.assertIn("摘要缺失 | — | —", report)
        self.assertIn("缺少 1 组摘要", report)
        self.assertIn("1 项阻断", report)
        for result in ("failure", "cancelled", "skipped", ""):
            report = self.aggregate(result, [])
            self.assertIn("质量门禁未通过", report)
            self.assertNotIn("0 项阻断", report)
        self.assertIn("暂无可用摘要", self.aggregate("success", []))

    def test_sensitive_and_untrusted_values_are_not_interpreted(self):
        marker = "ghp_" + "X" * 36
        path = marker + "|demo\nsecurity=fake\r</details>$(printf sample)"
        item = dict(path=path, title="[text](url)", level="blocker", evidence="private evidence",
                    remediation="verify <b>bold</b>")
        report = self.aggregate("failure", [group("security", item)])
        self.assertNotIn(marker, report)
        self.assertNotIn("private evidence", report)
        self.assertNotIn("[text](url)", report)
        self.assertNotIn("\nsecurity=fake", report)
        self.assertIn("&#124;", report)
        self.assertIn("$(printf sample)", report)
        self.assertEqual(report.count("</details>"), 1)

    def test_large_output_keeps_total_and_prioritizes_blockers(self):
        warning = dict(path="示例" * 80, level="advisory", title="复核")
        items = [warning] * 2000 + [dict(level="blocker", path="broken.py", title="错误")]
        report = group_report(group("quality", *items))
        self.assertIn("1 2000\n", report)
        self.assertIn("broken.py", report)
        self.assertIn("完整清单", report)
        self.assertLess(len(report.encode()), 48 * 1024)
        self.assertTrue(report.endswith("</details>"))

    def test_preflight_and_incomplete_coverage_are_distinct_from_pass(self):
        data = group("quality", partial=True)
        self.assertIn("仅预检", group_report(data))
        data = group("quality")
        data["statuses"] = [{"state": "partial"}]
        self.assertIn("覆盖不完整", group_report(data))
        self.assertNotIn("✅ 通过", group_report(data))
