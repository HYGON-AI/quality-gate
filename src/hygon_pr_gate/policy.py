# Copyright (c) 2026 Hygon Information Technology Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Load the centrally reviewed incremental PR policy for the caller."""

import re
from copy import deepcopy
from pathlib import Path
from typing import Any, Dict

import yaml


DEFAULT_POLICY_ID = "hygon-pr-gate-v1.2"
REPOSITORY_RE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
SUPPORTED_LICENSES = {"MIT", "BSD-3-Clause", "Apache-2.0", "OpenMDW-1.1"}
SENSITIVE_LIST_FIELDS = {
    "legacy_dcu": {
        "terms",
        "allowed_content_patterns",
    },
    "hcu_runtime": {
        "terms",
        "hcu_markers",
        "non_hcu_markers",
        "hcu_owned_paths",
        "excluded_paths",
        "allowed_output_patterns",
    },
}
SENSITIVE_REGEX_FIELDS = {
    ("legacy_dcu", "allowed_content_patterns"),
    ("hcu_runtime", "allowed_output_patterns"),
}


def load_yaml(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        raise ValueError("required policy file does not exist: {}".format(path))
    value = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("policy root must be a mapping: {}".format(path))
    return value


def _mapping(value: Any, label: str) -> Dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("{} must be a mapping".format(label))
    return value


def _string_list(
    mapping: Dict[str, Any],
    field: str,
    label: str,
    *,
    required: bool = False,
) -> list:
    value = mapping.get(field)
    if value is None and not required:
        return []
    if not isinstance(value, list) or any(
        not isinstance(item, str) or not item.strip() for item in value
    ):
        raise ValueError("{} must be a list of non-empty strings".format(label))
    if required and not value:
        raise ValueError("{} must not be empty".format(label))
    return value


def _validate_sensitive_diff(pr_policy: Dict[str, Any]) -> None:
    config = _mapping(pr_policy.get("sensitive_diff"), "PR policy sensitive_diff")
    if config.get("enabled") is not True:
        raise ValueError("universal sensitive-diff policy must be enabled")

    patterns = {}
    for section, fields in SENSITIVE_LIST_FIELDS.items():
        values = _mapping(
            config.get(section),
            "PR policy sensitive_diff.{}".format(section),
        )
        for field in sorted(fields):
            required = (section, field) in {
                ("legacy_dcu", "terms"),
                ("hcu_runtime", "terms"),
                ("hcu_runtime", "hcu_markers"),
            }
            entries = _string_list(
                values,
                field,
                "PR policy sensitive_diff.{}.{}".format(section, field),
                required=required,
            )
            if (section, field) in SENSITIVE_REGEX_FIELDS:
                patterns[(section, field)] = entries

    for (section, field), entries in patterns.items():
        for pattern in entries:
            try:
                re.compile(pattern)
            except re.error as error:
                raise ValueError(
                    "sensitive_diff.{}.{} contains invalid regex {!r}: {}".format(
                        section,
                        field,
                        pattern,
                        error,
                    )
                )


def _upstream_exceptions(legacy: Dict[str, Any], repository: str) -> Dict[str, Any]:
    """Index reviewed exceptions for this caller. Never trust PR metadata."""
    if set(legacy) - (SENSITIVE_LIST_FIELDS["legacy_dcu"] | {"upstream_exceptions"}):
        raise ValueError("unsupported legacy_dcu field; use reviewed upstream_exceptions")
    if "dcu" not in {t.lower() for t in legacy["terms"]}:
        raise ValueError("legacy_dcu.terms must include dcu")
    entries = legacy.get("upstream_exceptions", [])
    if not isinstance(entries, list):
        raise ValueError("legacy_dcu.upstream_exceptions must be a list")
    selected = {}
    seen = set()
    required = {"repository", "path", "upstream", "commit"}
    for entry in entries:
        item = _mapping(entry, "legacy_dcu upstream exception")
        if set(item) not in (required | {"sha256"}, required | {"identifiers"}):
            raise ValueError("upstream exception needs repository, path, upstream, commit and either sha256 or identifiers")
        if not all(isinstance(item[k], str) and item[k] for k in required):
            raise ValueError("upstream exception metadata must be non-empty strings")
        path = item["path"]
        if (not REPOSITORY_RE.fullmatch(item["repository"])
                or not REPOSITORY_RE.fullmatch(item["upstream"])
                or not re.fullmatch(r"[0-9a-f]{40}", item["commit"])
                or any(c in path for c in "*?[]\\")
                or any(part in {"", ".", ".."} for part in path.split("/"))):
            raise ValueError("upstream exception requires exact repositories, path and pinned commit")
        if "sha256" in item:
            if not isinstance(item["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"]):
                raise ValueError("upstream exception requires a full SHA-256 digest")
        else:
            names = _string_list(item, "identifiers", "upstream identifiers", required=True)
            if any(not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) or name.lower() == "dcu"
                   for name in names):
                raise ValueError("upstream identifiers must be exact names, not bare DCU")
        key = (item["repository"].lower(), path)
        if key in seen:
            raise ValueError("duplicate upstream exception for {}".format(key))
        seen.add(key)
        if key[0] == repository.lower():
            selected[path] = item
    return selected


def _reviewed_binary_samples(entries: Any, repository: str) -> Dict[str, str]:
    """Validate all entries, then expose only this target's exact Git paths."""
    if not isinstance(entries, list):
        raise ValueError("reviewed_binary_samples must be a list")
    selected = {}
    seen = set()
    for entry in entries:
        item = _mapping(entry, "reviewed binary sample")
        if set(item) != {"repository", "path", "sha256"} or not all(
            isinstance(value, str) and value.strip() for value in item.values()
        ):
            raise ValueError("reviewed binary sample requires repository, path and sha256")
        target, path = item["repository"].lower(), item["path"]
        if (not REPOSITORY_RE.fullmatch(target)
                or any(part in {".", ".."} for part in target.split("/"))
                or any(part in {"", ".", ".."} for part in path.split("/"))
                or any(c in path for c in "*?[]\\:") or not path.isprintable()
                or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"])):
            raise ValueError("binary sample requires an exact target, relative Git path and full SHA-256")
        if (target, path) in seen:
            raise ValueError("duplicate reviewed binary sample")
        seen.add((target, path))
        if target == repository.lower():
            selected[path] = item["sha256"]
    return selected


def _validate_central_policy(
    pr_policy: Dict[str, Any],
    open_source: Dict[str, Any],
) -> None:
    if pr_policy.get("policy_id") != DEFAULT_POLICY_ID:
        raise ValueError("PR policy ID does not match the universal policy")
    if pr_policy.get("scope", {}).get("block_new_findings_only") is not True:
        raise ValueError("PR policy must block newly introduced findings only")
    if set(open_source.get("allowed_licenses", [])) != SUPPORTED_LICENSES:
        raise ValueError("open-source policy allowed-license set is invalid")
    admission = open_source.get("license_admission")
    if admission is not None:
        if not isinstance(admission, dict):
            raise ValueError("open-source license_admission must be a mapping")
        if set(admission.get("approved", [])) != SUPPORTED_LICENSES:
            raise ValueError(
                "open-source license_admission approved set is invalid"
            )
        if admission.get("legal_review") != ["*"]:
            raise ValueError(
                "open-source license_admission must route other licenses to legal review"
            )
    _validate_sensitive_diff(pr_policy)


def load_policy(policy_root: Path, repository: str) -> Dict[str, Any]:
    """Return one centrally reviewed policy for every valid caller repository.

    Repository-specific provenance, license ownership, and whole-tree
    classification are intentionally left to periodic full-repository audits.
    The PR gate only enforces high-confidence incremental invariants.
    """

    if not REPOSITORY_RE.fullmatch(repository):
        raise ValueError("repository must use OWNER/REPOSITORY format")

    pr_policy = load_yaml(
        policy_root / "pr" / "{}.yaml".format(DEFAULT_POLICY_ID)
    )
    quality_id = str(pr_policy.get("quality_security_policy") or "")
    quality = load_yaml(
        policy_root / "quality-security" / "{}.yaml".format(quality_id)
    )
    open_source_id = str(pr_policy.get("open_source_policy") or "")
    open_source = load_yaml(
        policy_root / "base" / "{}.yaml".format(open_source_id)
    )
    brand_id = str(
        open_source.get("brand_identity", {}).get("ruleset") or ""
    )
    brand = load_yaml(policy_root / "brand" / "{}.yaml".format(brand_id))
    _validate_central_policy(pr_policy, open_source)

    result = deepcopy(pr_policy)
    repositories = _string_list(
        result, "require_noreply_repositories", "require_noreply_repositories", required=True
    )
    if any(not REPOSITORY_RE.fullmatch(item) for item in repositories):
        raise ValueError("require_noreply_repositories must use OWNER/REPOSITORY format")
    result["require_noreply_email"] = repository.lower() in {item.lower() for item in repositories}
    legacy = result["sensitive_diff"]["legacy_dcu"]
    result["dcu_exceptions"] = _upstream_exceptions(legacy, repository)
    result["binary_sample_digests"] = _reviewed_binary_samples(
        pr_policy.get("reviewed_binary_samples", []), repository
    )
    result["policy_mode"] = "universal"
    result["quality_security"] = quality
    result["open_source"] = open_source
    result["brand_identity"] = brand
    return result
