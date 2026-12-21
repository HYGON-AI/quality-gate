# Copyright (c) 2026 Hygon Information Technology Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Parse external scanner output without exposing secret material."""

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .models import finding
from .secret_placeholders import deterministic_placeholder_reason


# Explicit credential rules from the centrally pinned scanner. Not all rules
# identify secret material: public IDs, generic JWTs, filenames, curl flags,
# generic-api-key and unknown/new rules are advisory until reviewed.
PROVIDER_SECRET_RULES = frozenset("""
private-key private-key-pem age-secret-key model-service-key github-installation-stateless
github-pat github-fine-grained-pat github-oauth github-app-token github-refresh-token
1password-secret-key 1password-service-account-token adafruit-api-key adobe-client-secret
airtable-api-key airtable-personnal-access-token airtable-personal-access-token algolia-api-key
alibaba-secret-key anthropic-admin-api-key anthropic-api-key artifactory-api-key
artifactory-reference-token asana-client-secret atlassian-api-token authress-service-client-access-key
aws-amazon-bedrock-api-key-long-lived aws-amazon-bedrock-api-key-short-lived aws-secret-access-key
azure-ad-client-secret beamer-api-token bitbucket-client-secret bittrex-secret-key
cisco-meraki-api-key clickhouse-cloud-api-secret-key clojars-api-token cloudflare-api-key
cloudflare-global-api-key cloudflare-origin-ca-key codecov-access-token cohere-api-token
coinbase-access-token confluent-access-token confluent-secret-key contentful-delivery-api-token
databricks-api-token datadog-access-token deepseek-api-key defined-networking-api-token
digitalocean-access-token digitalocean-pat digitalocean-refresh-token discord-api-token
discord-client-secret doppler-api-token droneci-access-token dropbox-api-token
dropbox-long-lived-api-token dropbox-short-lived-api-token duffel-api-token dynatrace-api-token
easypost-api-token easypost-test-api-token etsy-access-token facebook-access-token
facebook-page-access-token facebook-secret fastly-api-token finicity-api-token
finicity-client-secret finnhub-access-token flickr-access-token flutterwave-encryption-key
flutterwave-secret-key flyio-access-token frameio-api-token freemius-secret-key
freshbooks-access-token gcp-api-key gitlab-cicd-job-token gitlab-deploy-token
gitlab-feature-flag-client-token gitlab-feed-token gitlab-incoming-mail-token
gitlab-kubernetes-agent-token gitlab-oauth-app-secret gitlab-pat gitlab-pat-routable
gitlab-ptt gitlab-rrt gitlab-runner-authentication-token gitlab-runner-authentication-token-routable
gitlab-scim-token gitlab-session-cookie gitter-access-token gocardless-api-token
grafana-api-key grafana-cloud-api-token grafana-service-account-token harness-api-key
hashicorp-tf-api-token hashicorp-tf-password heroku-api-key heroku-api-key-v2 hubspot-api-key
huggingface-access-token huggingface-organization-api-token infracost-api-token intercom-api-key
intra42-client-secret jfrog-api-key jfrog-identity-token kraken-access-token
kucoin-access-token kucoin-secret-key launchdarkly-access-token linear-api-key
linear-client-secret linkedin-client-secret lob-api-key looker-client-secret
mailchimp-api-key mailgun-private-api-token mailgun-signing-key mapbox-api-token
mattermost-access-token maxmind-license-key messagebird-api-token microsoft-teams-webhook
netlify-access-token new-relic-browser-api-token new-relic-insert-key new-relic-user-api-key
notion-api-token npm-access-token nuget-config-password nytimes-access-token
octopus-deploy-api-key okta-access-token openai-api-key openshift-user-token
perplexity-api-key plaid-api-token plaid-secret-key planetscale-api-token
planetscale-oauth-token planetscale-password postman-api-token prefect-api-token
privateai-api-token pulumi-api-token pypi-upload-token rapidapi-access-token readme-api-token
rubygems-api-token scalingo-api-token sendbird-access-token sendgrid-api-token
sendinblue-api-token sentry-access-token sentry-org-token sentry-user-token
settlemint-application-access-token settlemint-personal-access-token settlemint-service-access-token
shippo-api-token shopify-access-token shopify-custom-access-token shopify-private-app-access-token
shopify-shared-secret sidekiq-secret sidekiq-sensitive-url slack-app-token slack-bot-token
slack-config-access-token slack-config-refresh-token slack-legacy-bot-token slack-legacy-token
slack-legacy-workspace-token slack-user-token slack-webhook-url snyk-api-token sonar-api-token
sourcegraph-access-token square-access-token squarespace-access-token stripe-access-token
sumologic-access-token telegram-bot-api-token travisci-access-token twilio-api-key
twitch-api-token twitter-access-secret twitter-access-token twitter-api-key twitter-api-secret
twitter-bearer-token typeform-api-token vault-batch-token vault-service-token yandex-access-token
yandex-api-key yandex-aws-access-token zendesk-secret-key
""".split())


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ValueError("invalid scanner JSON {}: {}".format(path.name, error))


def _relative(path: str) -> str:
    value = str(path).replace("\\", "/")
    for prefix in ("/repo/", "/src/"):
        if value.startswith(prefix):
            return value[len(prefix) :]
    while value.startswith("./"):
        value = value[2:]
    return value.lstrip("/")


def parse_gitleaks(
    path: Path,
    *,
    source_repo: Optional[Path] = None,
    target_commit: str = "",
    placeholder_config: Optional[Dict[str, Any]] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    document = _load_json(path)
    if not isinstance(document, list):
        raise ValueError("gitleaks report root must be a list")
    findings = []
    summary = {
        "raw_findings": 0,
        "ignored_placeholders": 0,
        "ignored_safe_markers": 0,
        "reported_findings": 0,
    }
    for item in document:
        if not isinstance(item, dict):
            continue
        summary["raw_findings"] += 1
        # A template elsewhere on the same line must not suppress a provider
        # token. Generic patterns are not evidence of a specific provider.
        dedicated = item.get("RuleID") in PROVIDER_SECRET_RULES
        if source_repo is not None and not dedicated:
            ignored_reason = deterministic_placeholder_reason(
                item,
                source_repo=source_repo,
                target_commit=target_commit,
                config=placeholder_config or {},
            )
            if ignored_reason:
                if ignored_reason == "safe-marker":
                    summary["ignored_safe_markers"] += 1
                else:
                    summary["ignored_placeholders"] += 1
                continue
        rule = str(item.get("RuleID") or item.get("Description") or "unknown")
        file_path = _relative(str(item.get("File") or "Git history"))
        commit = str(item.get("Commit") or "") or None
        line = item.get("StartLine")
        fingerprint = str(item.get("Fingerprint") or "") or None
        evidence = "规则 {} 命中；密钥内容已脱敏".format(rule)
        if commit:
            evidence += "；Commit {}".format(commit[:12])
        findings.append(
            finding(
                "SECRET.GITLEAKS.{}".format(rule.upper().replace("_", "-")),
                "gitleaks",
                file_path,
                "检测到服务商专用凭证或私钥" if dedicated else "Git 当前树或历史中疑似包含密钥",
                evidence,
                "立即吊销并轮换凭据，清理待发布 Git 历史；不得只删除当前文件。",
                level="blocker" if dedicated else "advisory",
                line=int(line) if isinstance(line, int) else None,
                commit=commit,
                fingerprint=fingerprint,
                confidence="high" if dedicated else "medium",
                reachability="not-applicable",
            )
        )
    summary["reported_findings"] = len(findings)
    return findings, summary


def _known_cpp_simple_var_warning(error: Dict[str, Any]) -> Optional[int]:
    """Match only the production-reproduced C++ warning, never generic parse errors."""
    path = error.get('path')
    if (not isinstance(path, str) or Path(path).suffix.lower() not in
            {'.cpp', '.cc', '.cxx', '.hpp', '.hh', '.hxx'} or
            type(error.get('code')) is not int or error['code'] != 2 or
            error.get('level') != 'warn' or error.get('type') != 'Other syntax error'):
        return None
    match = re.fullmatch(
        r'Other syntax error at line ' + re.escape(path) +
        r':([1-9][0-9]*):\s+single name expected for simple var\s*',
        str(error.get('message') or ''),
    )
    return int(match.group(1)) if match else None


def parse_semgrep(
    path: Path, policy: Optional[Dict[str, Any]] = None
) -> Tuple[List[Dict[str, Any]], List[str]]:
    document = _load_json(path)
    if not isinstance(document, dict) or not isinstance(document.get("results"), list):
        raise ValueError("semgrep report has no results list")
    policy = policy or {}
    block_rule_ids = {
        str(value) for value in policy.get("block_rule_ids", [])
    }
    advisory_rule_ids = {
        str(value) for value in policy.get("advisory_rule_ids", [])
    }
    block_severities = {
        str(value).upper() for value in policy.get("block_severities", ["ERROR"])
    }
    review_severities = {
        str(value).upper()
        for value in policy.get("review_severities", ["WARNING"])
    }
    findings = []
    coverage_errors = []
    errors = document.get('errors', [])
    if not isinstance(errors, list):
        raise ValueError('semgrep errors must be a list')
    for error in errors:
        if not isinstance(error, dict):
            raise ValueError('semgrep error must be an object')
        message = str(error.get("message") or error.get("type") or "Semgrep error")
        path_value = _relative(str(error.get("path") or ""))
        known_line = (_known_cpp_simple_var_warning(error)
                      if policy.get('cpp_simple_var_compatibility_advisory') is True else None)
        if known_line is not None:
            findings.append(finding(
                'SAST.SEMGREP.CPP_PARSER_COMPATIBILITY', 'semgrep', path_value,
                'Semgrep C++ 解析兼容性提示：扫描覆盖不完整', message,
                '此提示不阻断；未解析部分未获安全验证，须保留项目编译和测试。其他安全发现仍有效。',
                level='advisory', line=known_line,
            ))
            continue
        if path_value:
            coverage_errors.append("{}: {}".format(path_value, message))
            findings.append(
                finding(
                    "SAST.SEMGREP.COVERAGE",
                    "semgrep",
                    path_value,
                    "Semgrep 无法完整解析该文件",
                    message,
                    "确认语言版本或生成语法；必要时补充兼容规则，不能将未解析视为通过。",
                    level="review",
                )
            )
        else:
            coverage_errors.append(message)
    for item in document["results"]:
        extra = item.get("extra") or {}
        severity = str(extra.get("severity") or "WARNING").upper()
        rule = str(item.get("check_id") or "unknown")
        metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        confidence = str(metadata.get("confidence") or "unknown").lower()
        reachability = str(metadata.get("reachability") or "unknown").lower()
        if rule in block_rule_ids:
            level = "blocker"
        elif rule in advisory_rule_ids:
            level = "advisory"
        elif severity in block_severities:
            level = "blocker"
        elif severity in review_severities:
            level = "review"
        else:
            level = "advisory"
        file_path = _relative(str(item.get("path") or "Unknown file"))
        start = item.get("start") or {}
        line = start.get("line")
        message = str(extra.get("message") or "命中本地 SAST 规则")
        findings.append(
            finding(
                "SAST.SEMGREP.{}".format(rule.upper()),
                "semgrep",
                file_path,
                "静态分析发现潜在安全问题",
                "{}：{}".format(rule, message),
                "按规则说明消除危险数据流；如无法确认可利用性，提交安全核对结论。",
                level=level,
                line=int(line) if isinstance(line, int) else None,
                fingerprint=str(extra.get("fingerprint") or "") or None,
                confidence=confidence,
                reachability=reachability,
                metadata={"severity": severity, "rule_id": rule},
            )
        )
    return findings, coverage_errors


def parse_ruff(
    path: Path, policy: Optional[Dict[str, Any]] = None
) -> List[Dict[str, Any]]:
    document = _load_json(path)
    if not isinstance(document, list):
        raise ValueError("ruff report root must be a list")
    policy = policy or {}
    blocker_patterns = [
        re.compile(str(value), re.IGNORECASE)
        for value in policy.get("block_code_patterns", [r"^E9", r"^F63", r"^F7", r"^F82"])
    ]
    review_patterns = [
        re.compile(str(value), re.IGNORECASE)
        for value in policy.get("review_code_patterns", [])
    ]
    default_level = str(policy.get("default_level", "review"))
    findings = []
    for item in document:
        code = str(item.get("code") or "unknown")
        location = item.get("location") or {}
        file_path = _relative(str(item.get("filename") or "Unknown file"))
        if any(expression.search(code) for expression in blocker_patterns):
            level = "blocker"
        elif any(expression.search(code) for expression in review_patterns):
            level = "review"
        else:
            level = default_level
        findings.append(
            finding(
                "QUALITY.RUFF.{}".format(code.upper()),
                "ruff",
                file_path,
                "Python 高置信正确性问题",
                "{}：{}".format(code, str(item.get("message") or "Ruff finding")),
                "修复语法、未定义名称或无效控制流问题；本基线不因格式风格阻断。",
                level=level,
                line=int(location.get("row")) if isinstance(location.get("row"), int) else None,
                confidence="high" if level == "blocker" else "medium",
                reachability="unknown",
                metadata={"code": code},
            )
        )
    return findings


def parse_quality_tools(
    path: Path, *, changed_lines: Optional[Dict[str, set]] = None,
    operational_errors: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    document = _load_json(path)
    if not isinstance(document, dict) or not isinstance(document.get("findings", []), list):
        raise ValueError("quality-tools report has no findings list")
    errors = document.get("operational_errors") or []
    if errors:
        if operational_errors is None:
            raise ValueError("quality-tools coverage failed: {}".format("; ".join(map(str, errors))))
        operational_errors.extend(map(str, errors))
    normalized = []
    grouped = {}
    for item in document["findings"]:
        if changed_lines is not None:
            item_path = _relative(str(item.get("path") or ""))
            if item_path not in changed_lines:
                continue
            if isinstance(item.get("line"), int) and item["line"] not in changed_lines[item_path]:
                continue
        tool = str(item.get("tool") or "quality-tools")
        if tool not in {"yamllint", "lizard", "actionlint", "shellcheck"}:
            normalized.append(item)
            continue
        item = dict(item)
        original_code = str(item.get("code") or "FINDING")
        if tool == "actionlint":
            if original_code.lower() == "runner-label":
                item["severity"] = "warning"
        key = (
            tool,
            str(item.get("path") or "Unknown file"),
            str(item.get("code") or "FINDING"),
            str(item.get("severity") or "warning").lower(),
        )
        bucket = grouped.setdefault(
            key,
            {
                "item": dict(item),
                "count": 0,
                "lines": [],
                "messages": [],
            },
        )
        bucket["count"] += 1
        if isinstance(item.get("line"), int):
            bucket["lines"].append(item["line"])
        message = str(item.get("message") or "").strip()
        if message and message not in bucket["messages"]:
            bucket["messages"].append(message)
    for bucket in grouped.values():
        item = bucket["item"]
        details = ["同文件同规则共 {} 处".format(bucket["count"])]
        lines = sorted(set(bucket["lines"]))[:8]
        messages = sorted(set(bucket["messages"]))[:3]
        if lines:
            details.append("示例行 {}".format("、".join(map(str, lines))))
        if messages:
            details.append("；".join(messages))
        item["message"] = "；".join(details)
        normalized.append(item)

    findings = []
    for item in normalized:
        tool = str(item.get("tool") or "quality-tools")
        severity = str(item.get("severity") or "warning").lower()
        level = "blocker" if severity == "error" else "review" if severity == "warning" else "advisory"
        if tool == "lizard":
            level = "advisory"
        findings.append(
            finding(
                "QUALITY.{}.{}".format(
                    tool.upper().replace("-", "_"),
                    str(item.get("code") or "FINDING").upper().replace("-", "_"),
                ),
                tool,
                _relative(str(item.get("path") or "Unknown file")),
                str(item.get("title") or "质量检查发现问题"),
                str(item.get("message") or ""),
                str(item.get("remediation") or "按工具提示修改并重新扫描。"),
                level=level,
                line=int(item["line"]) if isinstance(item.get("line"), int) else None,
            )
        )
    return findings
