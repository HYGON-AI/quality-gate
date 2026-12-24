# Copyright (c) 2026 Hygon Information Technology Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Static PR guard. Read Git blobs only; never invoke target scripts or read host files."""

import ast
import json
import re
import shlex
from pathlib import PurePosixPath

from hygon_quality_security.credential_formats import credential_kinds, private_key_spans, redact_credentials
from hygon_quality_security.models import finding, scanner_status
from .artifacts import approved_binary_sample, compiled_format, review_artifact_format
from .git_scope import blob_size, mode, read_blob, read_blob_prefix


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
    # Shell command boundaries, not f(env), std::move(env) or a C++ &env parameter.
    r"(?:^|[;|]|&&|&(?!\s*env\s*\))|(?<![\w.)])\(|run:|^\s*-\s+)"
    r"\s*(?:(?:print)?env|export\s+-p)\s*(?:$|[|;>&)])|"
    r"\bprintenv\s+(?:[a-z0-9]+_)*(?:token|secret|password|api_key|private_key)\b", re.I,
)
_OUTPUT = re.compile(
    r"\b(?:(?:echo|printf)(?=\s|\()|print|write-host|write-output|console\.log|"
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
_PROCESS = re.compile(r"\s*subprocess\.(?:Popen|run)\s*\(")
_PROCESS_METADATA = re.compile(r"\.(?:pid|returncode)\b")
_ENV_COPY = re.compile(r"\s*os\.environ\.copy\(\s*\)\s*$")
_DEVICE_IDS = re.compile(r"""\[\s*(['"])(?:CUDA|HIP|ROCR|HCU)_VISIBLE_DEVICES\1\s*\]""")
_CURL_CAPTURE = re.compile(r'^\s*"?\$\(\s*curl\s+([^;|&<>()\x60]+)\)"?\s*$')
_JSON_SCRIPT = re.compile(
    r"""<script\s+(?:id=(?:"[\w.-]+"|'[\w.-]+')\s+)?"""
    r"""type=(?:"application/json"|'application/json')"""
    r"""(?:\s+id=(?:"[\w.-]+"|'[\w.-]+'))?\s*>(.*)</script\s*>""", re.I,
)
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


def _status_capture(value):
    """Only a single curl transfer with discarded body and numeric write-out."""
    match = _CURL_CAPTURE.fullmatch(value) if len(value) <= 16384 else None
    if not match:
        return False
    try:
        args = iter(shlex.split(match.group(1)))
    except ValueError:
        return False
    output, write_out, urls = [], [], 0
    for arg in args:
        if arg in ('-o', '--output'):
            output.append(next(args, None))
        elif arg in ('-w', '--write-out'):
            write_out.append(next(args, None))
        elif arg in ('-X', '--request', '-H', '--header', '--retry', '--max-time', '--connect-timeout'):
            if not next(args, None):
                return False
        elif arg in ('--silent', '--show-error', '--fail', '--location') or re.fullmatch('-[sSfL]+', arg):
            continue
        elif arg.startswith('-'):
            return False
        else:
            urls += 1
    return urls == 1 and output == ['/dev/null'] and write_out in (['%{http_code}'], ['%{response_code}'])


def _json_data(line):
    """A complete, standalone JSON data block, never adjacent executable code."""
    match = _JSON_SCRIPT.fullmatch(line)
    if not match or re.search(r'</script', match.group(1), re.I):
        return False
    try:
        json.loads(match.group(1))
    except (ValueError, RecursionError):
        return False
    return True


def _alias_source(value, aliases):
    for ref in _REFERENCE.finditer(value):
        name = ref.group()
        if name not in aliases:
            continue
        _, metadata = aliases[name]
        if metadata and metadata.match(value, ref.end()):
            continue  # Only this projection, not other arguments in the same log.
        return name
    return None


def _metadata_probe(value):
    """Prove that the child prints a literal or module metadata, not its env."""
    if len(value) > 4096 or '-c' not in value or _SECRET.search(value):
        return False
    try:
        call = ast.parse(value.strip(), mode='eval').body
        if not isinstance(call, ast.Call) or not call.args:
            return False
        name = ast.unparse(call.func)
        wrapper = name in {'_run', 'run', 'run_command'}
        if not wrapper and name not in {
            'subprocess.run', 'subprocess.Popen', 'subprocess.check_output',
            'subprocess.check_call', 'subprocess.call',
        }:
            return False
        # Local wrappers may take (argv, env); subprocess itself uses a keyword.
        env_args = list(call.args[1:]) if wrapper else []
        if not wrapper and len(call.args) != 1:
            return False
        for kw in call.keywords:
            if kw.arg == 'env':
                env_args.append(kw.value)
            elif kw.arg not in {'check', 'text', 'timeout', 'capture_output'} or not isinstance(kw.value, ast.Constant):
                return False
        if len(env_args) != 1 or not (isinstance(env_args[0], ast.Name) or
                                      ast.unparse(env_args[0]) in {'os.environ', 'os.environ.copy()'}):
            return False
        argv = call.args[0]
        if not isinstance(argv, (ast.List, ast.Tuple)) or len(argv.elts) != 3:
            return False
        exe, flag, script = argv.elts
        if ast.unparse(exe) not in {'sys.executable', "'python'", "'python3'"}:
            return False
        if not isinstance(flag, ast.Constant) or flag.value != '-c':
            return False
        if not isinstance(script, ast.Constant) or not isinstance(script.value, str):
            return False
        statements = ast.parse(script.value).body
        if not statements or not isinstance(statements[-1], ast.Expr):
            return False
        output = statements[-1].value
        if not (isinstance(output, ast.Call) and isinstance(output.func, ast.Name)
                and output.func.id == 'print' and len(output.args) == 1 and not output.keywords):
            return False
        arg = output.args[0]
        if len(statements) == 1:
            return isinstance(arg, ast.Constant)
        return (len(statements) == 2 and isinstance(statements[0], ast.Import)
                and len(statements[0].names) == 1 and not statements[0].names[0].asname
                and isinstance(arg, ast.Attribute) and arg.attr in {'__file__', '__version__', 'version'}
                and ast.unparse(arg.value) == statements[0].names[0].name)
    except (SyntaxError, ValueError, RecursionError):
        return False


def _behaviors(lines, changed, html=False, python=False):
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
        if html and _json_data(line):
            continue  # Literal credentials, mining and store reads are still checked.
        if touched and _DUMP.search(line):
            yield 'CREDENTIAL_DISCLOSURE', touched
        assignment = _ASSIGN.match(line)
        if _SEND.search(line) or (assignment and _status_capture(line[assignment.end():])):
            line = _AUTH.sub('', line)
        value = line[assignment.end():] if assignment else line
        source = _SECRET.search(value) or _ENV.search(value)
        if not source and aliases:
            source = _alias_source(value, aliases)
        origin = touched or (aliases[source][0] if isinstance(source, str) else None)
        if source and origin:
            # Do not classify ordinary bearer authentication as data export.
            data = _SEND.search(line)
            log = _OUTPUT.search(line)
            # Keep the alias on the result: a later output of stdout still matters.
            if data or (log and not _SAFE_LOG.fullmatch(line)
                        and not (python and _metadata_probe(value))):
                yield 'CREDENTIAL_DISCLOSURE', origin
        if assignment:
            name = assignment.group(1)
            if source:
                metadata = None
                if _PROCESS.match(value):
                    metadata = _PROCESS_METADATA
                elif _ENV_COPY.fullmatch(value):
                    metadata = _DEVICE_IDS
                aliases[name] = origin, metadata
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
    suffix = PurePosixPath(path).suffix.lower()
    script = executable or text.startswith('#!')
    if script or suffix not in _DOCS:
        yield from _behaviors(lines, changed, html=not script and suffix in {'.html', '.htm'},
                              python=suffix in {'.py', '.pyw'})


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
            size = len(data) if data is not None else blob_size(repo, scope['head'], path)
            if compiled_format(prefix) or review_artifact_format(path, prefix, size):
                continue
            if data is None:
                if approved_binary_sample(repo, scope['head'], path, file_mode, data, policy):
                    continue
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
