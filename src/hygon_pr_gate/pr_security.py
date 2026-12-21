# Copyright (c) 2026 Hygon Information Technology Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Static PR guard. Read Git blobs only; never invoke target scripts or read host files."""

import re
from pathlib import PurePosixPath

from hygon_quality_security.credential_formats import credential_kinds, private_key_spans, redact_credentials
from hygon_quality_security.models import finding, scanner_status
from .artifacts import compiled_format, review_artifact_format
from .git_scope import mode, read_blob, read_blob_prefix


_MINING = re.compile(
    r"\b(?:(?:xm|wild)rig(?:-proxy|-multi)?|"
    r"(?:srb|krig-|teamred|lol|t-rex-|cpu|nano|bz)miner(?:-multi)?|"
    r"stratum(?:\+(?:tcp|ssl|tls|udp))?://|mining\.(?:subscribe|authorize|submit))",
    re.I,
)
_STORE = re.compile(
    r"(?:/etc/(?:g?shadow|security/opasswd)|/proc/(?:self|[0-9]+)/environ|"
    r"\.ssh/(?:id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?|identity)(?!\.pub\b)|"
    r"\.config/gh/hosts\.yml|\.git-credentials|\.netrc|\.npmrc|\.pypirc|"
    r"\.docker/config\.json|\.aws/credentials|\.azure/accessTokens\.json|"
    r"\.kube/config|\$\{?KUBECONFIG\b|/etc/kubernetes/admin\.conf|serviceaccount/token|"
    r"\.config/gcloud/application_default_credentials\.json|"
    r"\.credentials(?:_rsaparams)?|Login Data|logins\.json)(?![\w-])", re.I,
)
_READ = re.compile(
    r"\b(?:cat|tac|head|tail|more|less|strings|grep|awk|sed|cut|base64|xxd|"
    r"cp|scp|rsync|tar|zip|curl|wget|get-content|type|source|read|open|"
    r"read_text|read_bytes|readfile(?:sync)?|copyfile|fopen|ifstream|load_file)\b|<", re.I,
)
_EXTRACT = re.compile(
    r"\b(?:gh\s+auth\s+(?:token\b|status\b[^\n]*--show-token)|"
    r"git\s+credential(?:-[\w-]+)?\s+(?:fill|get)\b|"
    r"kubectl\s+(?:get\s+secrets?\b.*(?:-o\s*|--output=)(?:json|yaml|go-template)"
    r"|config\s+view\b.*--raw)|keyring\.get_password\s*\(|"
    r"security\s+find-(?:generic|internet)-password\b.*\s-w\b)", re.I,
)
_SECRET = re.compile(
    r"(?:\$\{\{\s*(?:secrets(?:[.\[]|\s*\}\})|github\.token\b)|"
    r"(?:\$\{?(?:\{\s*env\.)?|(?:os\.)?(?:getenv|environ(?:\.get)?)\s*[(\[]\s*['\"]|"
    r"process\.env\.|\$env:)(?:[a-z0-9]+_)*(?:token|secret|password|passwd|"
    r"api_key|private_key|access_key|secret_access_key|credentials?)\b)", re.I,
)
_DUMP = re.compile(
    r"\btojson\s*\(\s*(?:secrets|github)\s*\)|"
    r"(?:^|[;|&(]|run:\s*|^\s*-\s+)\s*(?:(?:print)?env|export\s+-p)(?:\s*(?:$|[|;>&)]))|"
    r"\bprintenv\s+(?:[a-z0-9]+_)*(?:token|secret|password|api_key|private_key)\b", re.I,
)
_OUTPUT = re.compile(
    r"\b(?:echo|printf|print|write-host|write-output|console\.log|"
    r"(?:logger|logging)\.(?:debug|info|warning|error))\b", re.I,
)
_SEND = re.compile(
    r"\b(?:curl|wget)\b.*(?:--(?:data[\w-]*|form|upload-file|post-data)|\s-[dFT]\b)|"
    r"\b(?:requests|httpx|axios|session|http)\.(?:post|put|patch)\s*\(|"
    r"\b(?:sendall|sendBeacon|fetch)\s*\(", re.I,
)
_ENV = re.compile(r"\b(?:os\.environ|process\.env)\b(?!\s*(?:\[|\.(?:get\b|[A-Z_])))(?:\.items\(\))?")
_AUTH = re.compile(
    r"""(?:-H\s*|--header[ =]+)(?:"authorization:[^"]*"|'authorization:[^']*')"""
    r"""|\bheaders\s*=\s*\{\s*["']Authorization["']\s*:\s*(?:f?"[^"]*"|f?'[^']*'|\w+)\s*\}""",
    re.I,
)
_SAFE_LOG = re.compile(
    r"""^(?:run:\s*)?(?:echo|printf)\s+(?:["']?::add-mask::[^;&|><]+"""
    r"""|[^;&|><]+\|\s*(?:docker|podman)\s+login\b[^;&|><]*--password-stdin[^;&|><]*)$""",
    re.I,
)
_ASSIGN = re.compile(r"^\s*(?:(?:export|local|const|let|var)\s+)?([A-Za-z_]\w*)\s*=(?!=)")
_REFERENCE = re.compile(r"\b[A-Za-z_]\w*\b")
_DOCS = {".md", ".mdx", ".rst", ".adoc", ".txt"}

_TITLES = {
    'MINING': '发现矿工程序或矿池通信特征',
    'CREDENTIAL_READ': '检测到敏感凭证读取或提取操作',
    'CREDENTIAL_DISCLOSURE': '检测到凭证或完整环境输出、外传操作',
    'GITHUB_TOKEN': '检测到 GitHub 格式的硬编码令牌',
    'MODEL_KEY': '检测到 DeepSeek 等模型服务格式的硬编码密钥',
    'PRIVATE_KEY': '检测到私钥正文',
}


def _statements(lines):
    """Group explicit continuations without joining unrelated commands."""
    parts = []
    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        if not parts:
            start = number
        if line.startswith(('#', '//', '/*')):
            continue
        parts.append(line.rstrip('\\'))
        if line.endswith(('\\', '(', ',')) and len(parts) < 32:
            continue
        yield start, number, ' '.join(parts)
        parts.clear()
    if parts:
        yield start, number, ' '.join(parts)


def _behaviors(lines, changed):
    # Keep simple single-file aliases. Do not infer abuse from a normal
    # credential reference, an auth header or a login via stdin alone.
    aliases = {}
    for start, end, line in _statements(lines):
        if not line:
            continue
        touched = next((n for n in range(start, end + 1) if n in changed), None)
        if touched:
            if _MINING.search(line):
                yield 'MINING', touched
            if _EXTRACT.search(line) or (_STORE.search(line) and _READ.search(line)):
                yield 'CREDENTIAL_READ', touched
            if _DUMP.search(line):
                yield 'CREDENTIAL_DISCLOSURE', touched
        if _SEND.search(line):
            line = _AUTH.sub('', line)
        assignment = _ASSIGN.match(line)
        value = line[assignment.end():] if assignment else line
        source = _SECRET.search(value) or _ENV.search(value)
        if not source and aliases:
            source = next((ref for ref in _REFERENCE.findall(value) if ref in aliases), None)
        origin = touched or (aliases.get(source) if isinstance(source, str) else None)
        if source and origin:
            # Do not classify ordinary bearer authentication as data export.
            data = _SEND.search(line)
            log = _OUTPUT.search(line)
            if (log and not _SAFE_LOG.fullmatch(line)) or data:
                yield 'CREDENTIAL_DISCLOSURE', origin
        if assignment:
            name = assignment.group(1)
            if source:
                aliases[name] = origin
            else:
                aliases.pop(name, None)


def _scan_text(path, text, changed, executable):
    lines = text.split('\n')
    for n in changed:
        if 0 < n <= len(lines):
            for kind in credential_kinds(lines[n - 1]):
                yield kind, n
    offset, first = 0, 1
    for start, end in private_key_spans(text):
        first += text.count('\n', offset, start)
        last = first + text.count('\n', start, end)
        hit = next((n for n in range(first, last + 1) if n in changed), None)
        if hit:
            yield 'PRIVATE_KEY', hit
        offset = start
    if executable or text.startswith('#!') or PurePosixPath(path).suffix.lower() not in _DOCS:
        yield from _behaviors(lines, changed)


def scan_pr_security(repo, scope, policy):
    """Use the trusted merge-base diff. No PR-defined excludes or suppressions."""
    maximum = int(policy['git']['max_text_scan_bytes'])
    findings = []
    errors = 0
    seen = set()

    def add(kind, path, line):
        key = (kind, path)
        if key in seen:
            return
        seen.add(key)
        literal = kind in {'PRIVATE_KEY', 'GITHUB_TOKEN', 'MODEL_KEY'}
        findings.append(finding(
            'PR_SECURITY.' + kind, 'pr-security', redact_credentials(path),
            _TITLES[kind], '规则 {}；仅显示首个位置，不输出内容'.format(kind),
            '移除硬编码凭证，吊销轮换并清理 PR 历史。' if literal else
            '停止相关任务，移除危险操作，核查运行记录及凭证暴露范围。',
            level='blocker', confidence='high', line=line,
        ))

    for commit in scope.get('commits', []):
        for field in ('subject', 'body'):
            for kind in credential_kinds(commit.get(field, '')):
                add(kind, 'Git commit ' + commit['commit'][:12], None)

    for change in scope['changes']:
        if change['kind'] == 'D':
            continue
        path = change['path']
        if change['kind'] in {'A', 'C', 'R'}:
            for kind in credential_kinds(path):
                add(kind, path, 1)
        try:
            file_mode = mode(repo, scope['head'], path)
            if file_mode == '160000':
                continue
            data = read_blob(repo, scope['head'], path, maximum)
            prefix = data[:512] if data is not None else read_blob_prefix(
                repo, scope['head'], path, limit=512)
            if compiled_format(prefix) or review_artifact_format(path, prefix):
                continue
            if data is None:
                raise ValueError('oversized or missing blob')
            if b'\0' in data:
                continue  # Unknown binaries already fail the compliance group.
            text = data.decode('utf-8', errors='replace')
            changed = scope['changed_lines'].get(path, set())
            if change['kind'] in {'A', 'C', 'R'}:
                changed = range(1, text.count('\n') + 2)
            for kind, line in _scan_text(path, text, changed, file_mode == '100755'):
                add(kind, path, line)
        except (ValueError, OSError, RuntimeError):
            errors += 1
    return findings, scanner_status(
        'pr-security', 'failed' if errors else 'findings' if findings else 'passed',
        finding_count=len(findings),
        detail=('高危行为检查未完成：{} 个文件读取或分析失败'.format(errors) if errors
                else '检查新增高危行为、专用凭证和私钥；不执行 PR 代码，不验证令牌有效性。'),
    )
