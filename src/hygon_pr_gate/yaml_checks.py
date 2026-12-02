# Copyright (c) 2026 Hygon Information Technology Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Inspect YAML syntax and source locations without constructing objects."""
import re
from pathlib import PurePosixPath

import yaml


def is_workflow_path(path):
    target = PurePosixPath(path)
    return (target.parent == PurePosixPath('.github/workflows')
            and target.suffix.lower() in {'.yml', '.yaml'})


def is_template(path, text):
    # Do not exempt Actions expressions (${{ ... }}) or ordinary YAML merely
    # because it contains braces. Only recognize template source locations.
    return (not is_workflow_path(path)
            and 'templates' in PurePosixPath(path).parts
            and bool(re.search(r'{{-?\s*(?:\.|if\b|range\b|include\b|with\b|end\b)', text)))


def validate_yaml(text, workflow=False):
    documents = list(yaml.compose_all(text, Loader=yaml.SafeLoader))
    if workflow and (len(documents) != 1 or not isinstance(documents[0], yaml.MappingNode)):
        raise yaml.YAMLError('GitHub Actions Workflow must contain one mapping document')
    seen_nodes = set()

    def visit(node):
        if node is None or id(node) in seen_nodes:
            return
        seen_nodes.add(id(node))
        if workflow and not node.tag.startswith('tag:yaml.org,2002:'):
            raise yaml.constructor.ConstructorError(None, None, 'custom tags are not supported in Actions', node.start_mark)
        if isinstance(node, yaml.MappingNode):
            keys = set()
            for key, value in node.value:
                if isinstance(key, yaml.ScalarNode):
                    # Distinguish numeric/null keys from quoted strings; preserve
                    # spelling rather than collapsing YAML 1.1 on/yes/true.
                    identity = (key.tag, key.value)
                    if identity in keys:
                        raise yaml.constructor.ConstructorError(None, None, 'duplicate mapping key', key.start_mark)
                    keys.add(identity)
                visit(key)
                visit(value)
        elif isinstance(node, yaml.SequenceNode):
            for child in node.value:
                visit(child)

    for document in documents:
        visit(document)
    return documents


def _mapping_value(mapping, name):
    if isinstance(mapping, yaml.MappingNode):
        for key, value in mapping.value:
            if (
                isinstance(key, yaml.ScalarNode)
                and key.value == name
                and value.start_mark.index >= key.end_mark.index
            ):
                return value
    return None


def approved_runner_label_spans(text, approved_labels):
    """Return one-based lines and column ranges for approved literal labels."""
    if not any(label in text for label in approved_labels):
        return {}
    try:
        document, = validate_yaml(text, workflow=True)
    except (yaml.YAMLError, RecursionError):
        return {}

    jobs = _mapping_value(document, 'jobs')
    if not isinstance(jobs, yaml.MappingNode):
        return {}

    spans = {}
    for key, job in jobs.value:
        # Composed YAML resolves aliases to their original source marks.
        if job.start_mark.index < key.end_mark.index:
            continue
        labels = _mapping_value(job, 'runs-on')
        if isinstance(labels, yaml.MappingNode):
            labels = _mapping_value(labels, 'labels')
        if labels is None:
            continue
        candidates = labels.value if isinstance(labels, yaml.SequenceNode) else [labels]
        for candidate in candidates:
            if (
                not isinstance(candidate, yaml.ScalarNode)
                or candidate.value not in approved_labels
            ):
                continue
            start, end = candidate.start_mark, candidate.end_mark
            if start.index < labels.start_mark.index or start.line != end.line:
                continue
            literal = text[start.index:end.index]
            value = candidate.value
            if literal in (value, "'" + value + "'", '"' + value + '"'):
                spans.setdefault(start.line + 1, []).append((start.column, end.column))
    return spans


def comment_only_change(before, after):
    # Conservative: only suppress existing debt when every non-comment line
    # (including whitespace/indentation and blank lines) is unchanged.
    def significant(text):
        return [line for line in text.splitlines() if not line.lstrip().startswith('#')]
    return significant(before) == significant(after)
