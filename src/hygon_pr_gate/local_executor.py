# Copyright (c) 2026 Hygon Information Technology Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Run pinned scanners locally on the self-hosted quality runner."""

import os
import json
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path, PurePosixPath
from typing import Any, Dict, Iterable, List, Sequence, Tuple

from hygon_quality_security.models import scanner_status
from hygon_quality_security.scanner_parsers import (
    parse_gitleaks,
    parse_quality_tools,
    parse_ruff,
    parse_semgrep,
)

from .git_scope import git, mode


class LocalExecutionError(RuntimeError):
    pass


SOURCE_EXTENSIONS = {".py", ".pyi", ".js", ".jsx", ".ts", ".tsx"}


def _safe_cause(completed):
    """Classify diagnostics without publishing arbitrary scanner/secret output."""
    data = b'\n'.join(v for v in (completed.stdout, completed.stderr) if isinstance(v, bytes)).lower()
    for pattern, label in (
        (b'no space left', 'ENOSPC: No space left on device (check Docker data-root, /tmp, reports and inodes)'),
        (b'permission denied', 'EACCES: permission denied'),
        (b'no such image', 'pinned image missing; ask operations to restore exact digest'),
        (b'cannot connect to the docker daemon', 'Docker daemon unavailable'),
        (b'out of memory', 'out of memory'),
        (b'connection refused', 'connection refused'),
    ):
        if pattern in data:
            return label
    return 'unclassified tool failure; raw stdout/stderr withheld to protect source and secrets'


def _require_report(report, completed):
    try:
        with report.open(encoding='utf-8') as stream:
            json.load(stream)
    except (OSError, ValueError) as error:
        state = 'missing' if isinstance(error, FileNotFoundError) else 'unreadable or malformed'
        raise ValueError('{} report {}; exit={}; {}'.format(
            report.name, state, completed.returncode, _safe_cause(completed))) from None


def _run(command: Sequence[str], *, allowed: Tuple[int, ...] = (0,), timeout: int = 1800) -> subprocess.CompletedProcess:
    try:
        completed = subprocess.run(
            list(command), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            check=False, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise LocalExecutionError('{} timed out after {}s; scan invalid'.format(command[0], timeout)) from None
    if completed.returncode not in allowed:
        raise LocalExecutionError(
            "{} failed ({}): {}".format(
                command[0],
                completed.returncode,
                _safe_cause(completed),
            )
        )
    return completed


def _write_paths(path: Path, values: Iterable[str]) -> None:
    path.write_text("\n".join(sorted(set(values))) + "\n", encoding="utf-8")


def _filter_changed_lines(
    findings: List[Dict[str, Any]], changed_lines: Dict[str, set]
) -> List[Dict[str, Any]]:
    filtered = []
    for item in findings:
        path = str(item.get("path") or "").replace("\\", "/")
        if path not in changed_lines:
            continue
        line = item.get("line")
        if isinstance(line, int) and line not in changed_lines[path]:
            continue
        filtered.append(item)
    return filtered


class LocalDockerExecutor:
    def __init__(self, policy: Dict[str, Any], policy_root: Path):
        self.policy = policy
        self.policy_root = policy_root
        self.quality = policy["quality_security"]
        self.images = self.quality["images"]
        scanner_policy = policy["external_scanners"]
        self.timeout = int(scanner_policy.get("timeout_seconds", 1800))
        self.docker_cpus = str(scanner_policy.get("docker_cpus", 16))
        self.docker_memory = str(scanner_policy.get("docker_memory", "32g"))
        self.uid = os.getuid()
        self.gid = os.getgid()

    def _verify_image(self, name: str) -> None:
        image = str(self.images[name])
        try:
            _run(["docker", "image", "inspect", image], timeout=60)
        except LocalExecutionError as error:
            raise LocalExecutionError('image preflight {} ({}): {}'.format(name, image, error)) from None

    def _docker(
        self,
        image_name: str,
        repo: Path,
        reports: Path,
        arguments: Sequence[str],
        *,
        mounts: Sequence[Tuple[Path, str, str]] = (),
        environment: Sequence[Tuple[str, str]] = (),
        allowed: Tuple[int, ...] = (0,),
    ) -> subprocess.CompletedProcess:
        self._verify_image(image_name)
        if shutil.disk_usage(reports).free < 256 * 1024 * 1024:
            raise LocalExecutionError('reports filesystem has less than 256 MiB available; scan not started')
        cidfile = reports / (image_name + '.cid')
        command = [
            "docker", "run", "--rm", "--pull=never", "--network=none",
            "--cidfile", str(cidfile),
            "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--cpus", self.docker_cpus, "--memory", self.docker_memory,
            "--user", "{}:{}".format(self.uid, self.gid),
            "-e", "HOME=/tmp",
            "-v", "{}:/repo:ro".format(repo.resolve()),
            "-v", "{}:/reports:rw".format(reports.resolve()),
            "-w", "/repo",
        ]
        for host, container, access in mounts:
            command.extend(["-v", "{}:{}:{}".format(host.resolve(), container, access)])
        for key, value in environment:
            command.extend(["-e", "{}={}".format(key, value)])
        command.extend([str(self.images[image_name]), *map(str, arguments)])
        started = time.monotonic()
        print('[gate] scanner={} started (timeout={}s, memory={})'.format(image_name, self.timeout, self.docker_memory), flush=True)
        try:
            return _run(command, allowed=allowed, timeout=self.timeout)
        finally:
            # A timed-out Docker client does not necessarily stop its container.
            # Only remove the exact container created by this invocation.
            if cidfile.is_file():
                cid = cidfile.read_text().strip()
                if re.fullmatch(r'[0-9a-f]{64}', cid):
                    try:
                        _run(['docker', 'rm', '-f', cid], allowed=(0, 1), timeout=30)
                    except LocalExecutionError:
                        print('[gate] container cleanup failed; operations should check {}'.format(cid), flush=True)
                cidfile.unlink(missing_ok=True)
            print('[gate] scanner={} finished elapsed={:.2f}s'.format(image_name, time.monotonic() - started), flush=True)

    @staticmethod
    def _status(name: str, findings: List[Dict[str, Any]], image: str, detail: str = "") -> Dict[str, Any]:
        return scanner_status(
            name,
            "findings" if findings else "passed",
            image=image,
            detail=detail,
            finding_count=len(findings),
        )

    def _gitleaks(self, repo, scope, reports):
        report = reports / 'gitleaks.json'
        rules = self.policy_root / 'quality-security' / 'gitleaks.toml'
        if not rules.is_file():
            raise LocalExecutionError('missing central Gitleaks rules')
        completed = self._docker('gitleaks', repo, reports, [
            'detect', '--source', '/repo', '--redact', '--report-format', 'json',
            '--config', '/gate/gitleaks.toml', '--ignore-gitleaks-allow',
            '--gitleaks-ignore-path', '/gate',
            '--report-path', '/reports/gitleaks.json', '--log-opts',
            '{}..{}'.format(scope['base'], scope['head']),
        ], mounts=[(rules, '/gate/gitleaks.toml', 'ro')], allowed=(0, 1))
        _require_report(report, completed)
        # A missing report is a scanner failure, never a clean scan.
        findings, summary = parse_gitleaks(
            report, source_repo=repo, target_commit=scope['head'],
            placeholder_config=self.quality['scanners']['gitleaks'].get('placeholder_filter', {}))
        return findings, self._status('gitleaks', findings, str(self.images['gitleaks']),
            '专用凭证与私钥阻断；通用疑似密钥仅提示。已脱敏；忽略占位符 {} 个'.format(summary['ignored_placeholders']))

    def _semgrep(
        self, repo: Path, scope: Dict[str, Any], reports: Path, paths: List[str]
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        targets = [path for path in paths if PurePosixPath(path).suffix.lower() in SOURCE_EXTENSIONS]
        if not targets:
            return [], scanner_status("semgrep", "not-applicable", detail="无适用的 Python/JS/TS 变更；C/C++ 不在 PR 安全扫描范围")
        report = reports / "semgrep.json"
        rules = self.policy_root / "semgrep"
        completed = self._docker(
            "semgrep",
            repo,
            reports,
            [
                "semgrep", "scan", "--disable-version-check", "--config", "/rules/hygon-security-v1.yml",
                "--metrics", "off", "--json", "--output", "/reports/semgrep.json",
                "--error", *["/repo/{}".format(path) for path in targets],
            ],
            mounts=[(rules, "/rules", "ro")],
            environment=[("SEMGREP_SEND_METRICS", "off")],
            allowed=(0, 1),
        )
        _require_report(report, completed)
        findings, coverage = parse_semgrep(
            report, self.quality["scanners"]["semgrep"]
        )
        compatibility = [item for item in findings
                         if item['rule_id'] == 'SAST.SEMGREP.CPP_PARSER_COMPATIBILITY']
        findings = compatibility + _filter_changed_lines(
            [item for item in findings if item not in compatibility], scope['changed_lines'])
        advisory_rules = {
            str(value).upper()
            for value in self.policy.get("advisory", {}).get("semgrep_rule_ids", [])
        }
        for item in findings:
            normalized_rule = str(item.get("rule_id") or "").replace("SAST.SEMGREP.", "")
            if normalized_rule.upper() in advisory_rules:
                item["level"] = "advisory"
        if coverage:
            return findings, scanner_status(
                "semgrep", "failed", finding_count=len(findings),
                detail="Semgrep 未完成扫描：" + "; ".join(coverage[:3]),
            )
        if compatibility:
            return findings, scanner_status(
                'semgrep', 'partial', finding_count=len(findings),
                detail='扫描覆盖不完整：{} 项已确认的 C++ 解析兼容性提示；未跳过文件，其他发现仍保留。'.format(len(compatibility)),
                image=str(self.images['semgrep']),
            )
        return findings, self._status(
            "semgrep", findings, str(self.images["semgrep"]),
            "仅 Python/JS/TS，本地规则、无网络；C/C++ 不在 PR 安全扫描范围；覆盖异常 {} 个".format(len(coverage)),
        )

    def _ruff(
        self, repo: Path, scope: Dict[str, Any], reports: Path, paths: List[str]
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        targets = [path for path in paths if PurePosixPath(path).suffix.lower() in {".py", ".pyi"}]
        if not targets:
            return [], scanner_status("ruff", "not-applicable", detail="无 Python 变更")
        report = reports / "ruff.json"
        completed = self._docker(
            "ruff",
            repo,
            reports,
            [
                "check", "--isolated", "--ignore-noqa", "--select", "E9,F63,F7,F82", "--output-format", "json",
                "--output-file", "/reports/ruff.json", *["/repo/{}".format(path) for path in targets],
            ],
            environment=[("RUFF_CACHE_DIR", "/reports/ruff-cache")],
            allowed=(0, 1),
        )
        _require_report(report, completed)
        findings = _filter_changed_lines(
            parse_ruff(report, self.quality["scanners"]["ruff"]),
            scope["changed_lines"],
        )
        return findings, self._status("ruff", findings, str(self.images["ruff"]), "仅 E9,F63,F7,F82")

    def _quality_tools(
        self, repo: Path, scope: Dict[str, Any], reports: Path, paths: List[str]
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        if not paths:
            return [], scanner_status("quality-tools", "passed", detail="PR 没有变更文件")
        report = reports / "quality-tools.json"
        path_file = reports / "changed-paths.txt"
        _write_paths(path_file, paths)
        driver = Path(__file__).resolve().parents[1] / "hygon_quality_security" / "quality_driver.py"
        completed = self._docker(
            "quality_tools",
            repo,
            reports,
            [
                "python3", "/driver/quality_driver.py", "--repo", "/repo",
                "--output", "/reports/quality-tools.json", "--paths-file", "/reports/changed-paths.txt",
            ],
            mounts=[(driver, "/driver/quality_driver.py", "ro")],
            allowed=(0, 1),
        )
        _require_report(report, completed)
        errors: List[str] = []
        findings = parse_quality_tools(
            report, changed_lines=scope["changed_lines"], operational_errors=errors,
        )
        for item in findings:
            if item["level"] == "review":
                item["level"] = "advisory"
        if errors:
            return findings, scanner_status(
                "quality-tools", "failed", finding_count=len(findings),
                detail="质量工具未完成扫描：" + "; ".join(errors),
            )
        return findings, self._status("quality-tools", findings, str(self.images["quality_tools"]), "ShellCheck/actionlint/yamllint；不检查复杂度和纯排版")

    def scan(
        self,
        repo: Path,
        scope: Dict[str, Any],
        scanner_names: Sequence[str] = ("gitleaks", "ruff", "quality-tools"),
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        current_head = git(repo, "rev-parse", "HEAD").stdout.decode().strip()
        if current_head != scope["head"]:
            raise LocalExecutionError("当前检出版本与指定 head 不一致，请先检出要扫描的提交")
        if git(repo, "status", "--porcelain", "--untracked-files=all").stdout.strip():
            raise LocalExecutionError("工作区存在未提交或未跟踪文件，请提交、暂存到 stash 或清理后重扫")
        paths = [item["path"] for item in scope["changes"] if item["kind"] != "D"
                 and mode(repo, scope['head'], item['path']) != '160000']
        findings: List[Dict[str, Any]] = []
        statuses: List[Dict[str, Any]] = []
        with tempfile.TemporaryDirectory(prefix="hygon-pr-gate-") as directory:
            reports = Path(directory)
            scanners = {
                'gitleaks': lambda: self._gitleaks(repo, scope, reports),
                "ruff": lambda: self._ruff(repo, scope, reports, paths),
                "quality-tools": lambda: self._quality_tools(repo, scope, reports, paths),
            }
            unknown = sorted(set(scanner_names) - set(scanners))
            if unknown:
                raise LocalExecutionError(
                    "unknown external scanner(s): {}".format(", ".join(unknown))
                )
            for name in scanner_names:
                scanner = scanners[name]
                try:
                    current, status = scanner()
                except Exception as error:
                    statuses.append(scanner_status(name, "failed", detail="{}：{}".format(name, error)))
                    continue
                findings.extend(current)
                statuses.append(status)
        return findings, statuses
