# Copyright (c) 2026 Hygon Information Technology Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Syntax-only YAML stream validation; never construct application objects."""
import re
from bisect import bisect_left
from copy import copy
from pathlib import PurePosixPath

import yaml


class _WorkflowLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        alias = self.peek_event() if self.check_event(yaml.AliasEvent) else None
        node = super().compose_node(parent, index)
        if alias is not None:
            # Keep both the declaration and the occurrence of the reference.
            node = copy(node)
            node.alias_mark = alias.start_mark
        return node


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
    loader = _WorkflowLoader if workflow else yaml.SafeLoader
    documents = list(yaml.compose_all(text, Loader=loader))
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


def _mapping_field(mapping, name):
    if isinstance(mapping, yaml.MappingNode):
        for key, value in mapping.value:
            if isinstance(key, yaml.ScalarNode) and key.value == name:
                return key, value
    return None, None


def workflow_references(document, text):
    """Yield actual job and step references with their Git source lines."""
    _, jobs = _mapping_field(document, 'jobs')
    if not isinstance(jobs, yaml.MappingNode):
        return
    newlines = [match.start() for match in re.finditer('\n', text)]

    def git_line(index):
        return bisect_left(newlines, index) + 1

    def reference(mapping, parents):
        key, value = _mapping_field(mapping, 'uses')
        if not isinstance(value, yaml.ScalarNode) or value.tag != 'tag:yaml.org,2002:str':
            return
        key_line = git_line(key.start_mark.index)
        first = git_line(value.start_mark.index)
        last = git_line(max(value.start_mark.index, value.end_mark.index - 1))
        lines = {key_line, *range(first, last + 1)}
        for node in (*parents, mapping, key, value):
            mark = getattr(node, 'alias_mark', None)
            if mark:
                lines.add(git_line(mark.index))
        yield value.value.strip(), key_line, lines

    for _, job in jobs.value:
        yield from reference(job, (jobs,))
        _, steps = _mapping_field(job, 'steps')
        if isinstance(steps, yaml.SequenceNode):
            for step in steps.value:
                yield from reference(step, (jobs, job, steps))


def comment_only_change(before, after):
    # Conservative: only suppress existing debt when every non-comment line
    # (including whitespace/indentation and blank lines) is unchanged.
    def significant(text):
        return [line for line in text.splitlines() if not line.lstrip().startswith('#')]
    return significant(before) == significant(after)
