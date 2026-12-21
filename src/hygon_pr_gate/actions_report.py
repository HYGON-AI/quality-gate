# Copyright (c) 2026 Hygon Information Technology Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Bounded, redacted Markdown for the reusable workflow's single job summary."""

import html
import re
import uuid
from pathlib import Path

from hygon_quality_security.credential_formats import redact_credentials


GROUPS = {
    "Code compliance": ("compliance", "🟦", "代码合规"),
    "Code quality": ("quality", "🟪", "代码质量"),
    "Code security": ("security", "🟩", "代码安全"),
}

# Stay well below the per-variable limit when the runner passes a job output
# to Bash. The scanner log still contains the full, redacted per-job report.
MAX_DETAIL_BYTES = 40 * 1024
_LEGACY_CONTENT = "SENSITIVE_DIFF.LEGACY_DCU_CONTENT"
_LABELS = {
    _LEGACY_CONTENT: "新增内容使用了 DCU",
    "SENSITIVE_DIFF.LEGACY_DCU_PATH": "新增路径包含 DCU",
    "WORKFLOW.MUTABLE_USES": "Action 或复用工作流未固定到完整提交 SHA",
}
_MARKDOWN = str.maketrans({char: "&#{};".format(ord(char)) for char in "\\|`*_[]~!@#:"})


def _cell(value, limit=140):
    """Never allow a PR-controlled value to create markup or a new output."""
    text = " ".join(redact_credentials(str(value or "")).split())
    text = re.sub(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]", "", text)
    if len(text) > limit:
        text = text[:limit] + "…"
    return html.escape(text, quote=False).translate(_MARKDOWN)


def _title(item):
    rule = item.get("rule_id")
    return _cell(_LABELS.get(rule) or item.get("title") or rule or "检查发现问题")


def _location(item):
    path = _cell(item.get("path") or "Git history", 220)
    line = item.get("line")
    if isinstance(line, int) and line > 0:
        path += ":{}".format(line)
    commit = str(item.get("commit") or "")
    if re.fullmatch("[0-9a-fA-F]{7,64}", commit) and commit[:12] not in path:
        path += " @ " + commit[:12]
    return "<code>{}</code>".format(path)


def _advice(item):
    if item.get("rule_id") == _LEGACY_CONTENT:
        return (
            "项目表述和自研标识符请使用 HCU；必须保留的上游接口请申请精确豁免。示例：\n\n"
            "~~~diff\n- 使用 DCU 运行推理。\n+ 使用 HCU 运行推理。\n~~~"
        )
    return _cell(item.get("remediation") or "查看对应检查日志并复核。", 360)


def _details(findings, *, expanded):
    rows, fixes = [], {}
    remaining = MAX_DETAIL_BYTES
    for item in findings:
        level = "🔴 阻断" if item.get("level") == "blocker" else "🟡 提示"
        title = _title(item)
        row = "| {} | {} | {} |".format(level, _location(item), title)
        fix = "**{}**：{}".format(title, _advice(item))
        remaining -= len(row.encode()) + 1
        if fix not in fixes:
            remaining -= len(fix.encode()) + 2
        if remaining < 0:
            break
        rows.append(row)
        fixes[fix] = None

    lines = ["| 级别 | 文件与行号 | 问题描述 |", "| --- | --- | --- |", *rows, ""]
    if len(rows) < len(findings):
        lines.extend(["仅展示前 {} / {} 项（阻断优先），完整清单见对应 Job 日志。".format(
            len(rows), len(findings)), ""])
    tag = "<details open>" if expanded else "<details>"
    lines.extend([
        tag + "<summary><strong>整改建议（{} 项）</strong></summary>".format(len(fixes)),
        "", "\n\n".join(fixes), "", "</details>",
    ])
    return "\n".join(lines)


def write_group_output(data, output: Path):
    """Only the trusted, fixed matrix group names can become output keys."""
    key = GROUPS[data["display_name"]][0]
    report = group_report(data)
    delimiter = "gate_" + uuid.uuid4().hex
    with output.open("a", encoding="utf-8", newline="\n") as stream:
        stream.write("{}<<{}\n{}\n{}\n".format(key, delimiter, report, delimiter))


def group_report(data):
    """First line: totals. Second: overview row. Remaining lines: optional section."""
    name = data["display_name"]
    _, marker, label = GROUPS[name]
    findings = sorted(data["findings"], key=lambda f: f.get("level") != "blocker")
    blocks = sum(f.get("level") == "blocker" for f in findings)
    notes = len(findings) - blocks
    states = {s["state"] for s in data["statuses"]}
    invalid = data.get("operational_error") or "failed" in states
    if invalid:
        state = "⚠️ 扫描无效"
    elif data.get("partial"):
        state = "⚠️ 仅预检"
    elif blocks:
        state = "❌ 未通过"
    elif "partial" in states:
        state = "⚠️ 覆盖不完整"
    else:
        state = "✅ 通过"

    highlights = []
    for item in findings[:10]:
        title = _title(item)
        if title not in highlights:
            highlights.append(title)
        if len(highlights) == 2:
            break
    if invalid:
        highlights.insert(0, "检查执行异常，见本组日志")
    lines = [
        "{} {}".format(blocks, notes),
        "| **{}** | {} | {} | {} | {} |".format(
            label, state, blocks, notes, "；".join(highlights) or "—"),
    ]
    if findings or invalid or "partial" in states or data.get("partial"):
        lines.extend(["", "### {} {} · {}".format(marker, label, name), ""])
        if invalid:
            lines.extend(["⚠️ **扫描无效**：以下仅为已发现的问题。请查看本组失败步骤，排查运行环境后重试。", ""])
        if "partial" in states or data.get("partial"):
            lines.extend(["⚠️ 检查覆盖不完整，详见该 Job 的扫描器日志。", ""])
        if findings:
            lines.append(_details(findings, expanded=name == "Code compliance" and blocks > 0))
    return "\n".join(lines)
