# Copyright (c) 2026 Hygon Information Technology Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Render concise GitHub Job Summary output for the PR gate."""

from pathlib import Path
from typing import Any, Dict, List


SCANNER_DISPLAY_NAMES = {
    'gitleaks': 'Gitleaks (advisory)',
    "sensitive-diff": "Sensitive Diff Text",
    "identity": "身份检查",
    "native-git": "文件完整性",
    "native-syntax": "语法与 Workflow 检查",
    "compliance": "许可证与版权检查",
    "semgrep": "Semgrep",
    "ruff": "Ruff",
    "quality-tools": "Quality Tools / 质量工具",
    "external-scanners": "External Scanners / 外部扫描器",
    "pr-gate-orchestrator": "Gate Orchestrator / 门禁调度器",
}


def utf8_display_text(value: Any) -> str:
    """Keep undecodable Git filename bytes visible in UTF-8 output."""
    return str(value).encode("utf-8", errors="backslashreplace").decode("utf-8")


def _escape(value: Any) -> str:
    return (
        utf8_display_text(value)
        .replace('<', '&lt;')
        .replace('>', '&gt;')
        .replace("|", "\\|")
        .replace("\r", " ")
        .replace("\n", " ")
    )


def render_summary(data: Dict[str, Any], output: Path) -> None:
    findings = data.get("findings", [])
    blockers = [item for item in findings if item.get("level") == "blocker"]
    advisories = [item for item in findings if item.get("level") != "blocker"]
    coverage_partial = any(item.get('state') == 'partial' for item in data.get('statuses', []))
    status_icon = {
        "passed": "Passed / 通过",
        "findings": "Findings / 有发现",
        "failed": "Failed / 执行失败",
        "disabled": "Skipped / 未执行",
        "not-applicable": "无需检查",
        "partial": "Partial / 覆盖不完整（兼容性提示）",
    }
    display_name = _escape(data.get("display_name") or "Unknown Check")
    display_name_zh = _escape(data.get("display_name_zh") or "未知检查")
    lines: List[str] = [
        "# {}".format(display_name),
        "",
        "**{}**".format(
            "❌ 存在阻断问题；⚠️ 扫描无效" if data.get('operational_error') and blockers
            else "⚠️ Invalid Scan / 扫描无效" if data.get('operational_error')
            else "❌ Blocked / 本检查阻断" if blockers
            else "内置预检通过，完整门禁未执行" if data.get('partial')
            else "⚠️ 本检查无阻断项；扫描覆盖不完整（已知兼容性提示）" if coverage_partial
            else "✅ Passed / 本检查通过"),
        "",
        "- Blockers / 阻断问题：{}".format(len(blockers)),
        "- Advisories / 提示问题：{}".format(len(advisories)),
        "- 门禁版本：`{}` · 执行 SHA：`{}`".format(
            _escape(data.get('gate_version') or '未标记'),
            _escape(data.get('gate_sha') or '未知')),
        "",
        "<details><summary>扫描范围与工具详情</summary>",
        "",
        "- Repository / 仓库：`{}`".format(_escape(data["repository"])),
        "- Check / 检查项：`{}`（{}）".format(display_name, display_name_zh),
        "- Comparison / 比较范围：`{}..{}`".format(
            data["scope"]["merge_base"][:12], data["scope"]["head"][:12]
        ),
        "- Changed Files / 变更文件：{}".format(len(data["scope"]["changes"])),
        "- Commits / 引入提交：{}".format(len(data["scope"]["commits"])),
        "- Python / 扫描解释器：{}".format(_escape(data.get('python_version', '未记录'))),
        "",
        "## Results / 检查结果",
        "",
        "| Scanner / 扫描器 | Status / 状态 | Findings / 发现数 | Details / 说明 |",
        "| --- | --- | ---: | --- |",
    ]
    for item in data.get("statuses", []):
        scanner = str(item.get("scanner") or "")
        lines.append(
            "| {} | {} | {} | {} |".format(
                _escape(SCANNER_DISPLAY_NAMES.get(scanner, "Scanner / 扫描器")),
                status_icon.get(item.get("state"), _escape(item.get("state"))),
                int(item.get("finding_count") or 0),
                _escape(item.get("detail") or ""),
            )
        )
    lines.extend(['', '</details>'])
    if coverage_partial:
        lines.extend(['', '⚠️ 已知解析兼容性限制：部分内容未获安全验证；其他检查和发现仍有效。'])
    if blockers:
        lines.extend(["", "## Required Changes / 必须修改", ""])
        locations = {}
        for item in blockers:
            locations.setdefault((item.get('path') or '', item.get('line')), []).append(item)
        for (path, line), items in locations.items():
            location = "`{}`".format(_escape(path))
            if line:
                location += " 第 {} 行".format(line)
            lines.append("### {}".format(location))
            lines.append("")
            for item in items:
                lines.append("- **{}**：{}".format(_escape(item['title']), _escape(item.get('evidence') or '')))
            remedies = dict.fromkeys(item.get('remediation') or '' for item in items)
            for remedy in remedies:
                if remedy:
                    lines.append('- 修复：{}'.format(_escape(remedy)))
            lines.append("")
    if advisories:
        if data.get('operational_error'):
            lines.extend(['', '注意：以下提示不是失败原因；本次检查因扫描执行异常失败，原因见“扫描无效”。'])
        lines.extend(["", "## Advisories / 提示项（不阻断）", ""])
        lines.extend(['<details><summary>展开提示详情（不阻断合并）</summary>', ''])
        for item in advisories:
            lines.append(
                "- `{}` 第 {} 行：{}；{}；{}".format(
                    _escape(item.get("path") or ""),
                    item.get('line') or '-',
                    _escape(item.get("title") or ""),
                    _escape(item.get('evidence') or ''),
                    _escape(item.get("remediation") or ""),
                )
            )
        lines.extend(['', '</details>'])
    if data.get("operational_error"):
        lines.extend(
            [
                "",
                "## Invalid Scan / 扫描无效",
                "",
                "- {}".format(_escape(data["operational_error"])),
                "- 扫描器执行失败不得解释为通过。",
            ]
        )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines), encoding="utf-8")
