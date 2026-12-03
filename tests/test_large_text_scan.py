# Copyright (c) 2026 Hygon Information Technology Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Read real Git blobs and ensure medium-sized indexes remain fully scanned."""
import base64
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hygon_pr_gate.git_scope import changed_lines, git, read_blob
from hygon_pr_gate.native_checks import scan_identity
from hygon_pr_gate.policy import load_policy
from hygon_pr_gate.sensitive_diff_check import scan_sensitive_diff

ROOT = Path(__file__).resolve().parents[1]


class LargeTextScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name)
        self.git('init', '-q')
        self.policy = load_policy(ROOT / 'policies', 'test/repo')
        self.path = 'assets/index.jsonl'

    def git(self, *args, data=None):
        return subprocess.check_output(['git', '-C', str(self.repo), *args], input=data).strip()

    def commit_blob(self, content):
        blob = self.git('hash-object', '-w', '--stdin', data=content)
        # Keep a flat filename in the temporary Git tree; the content is JSONL.
        self.path = 'index.jsonl'
        return self.git('mktree', data=b'100644 blob ' + blob + b'\tindex.jsonl\n').decode()

    def scan(self, tree, policy=None):
        scope = {'head': tree, 'changes': [{'kind': 'A', 'path': self.path}], 'changed_lines': {}}
        return scan_sensitive_diff(self.repo, scope, policy or self.policy)

    def test_lightop_sized_index_scanned_to_end(self):
        self.assertEqual(self.policy['git']['max_text_scan_bytes'], 16 * 1024 * 1024)
        # Put the finding after the old limit; no partial-prefix scan can pass.
        tail = b'\n{"label":"dcu"}\n'
        content = b' ' * (8803433 - len(tail)) + tail
        tree = self.commit_blob(content)
        self.policy['git']['max_text_scan_bytes'] = 4194304
        _, status = self.scan(tree)
        self.assertEqual(status['state'], 'failed')
        self.policy['git']['max_text_scan_bytes'] = 16777216
        findings, status = self.scan(tree)
        self.assertNotEqual(status['state'], 'failed')
        self.assertTrue(any('dcu' in str(f).lower() for f in findings))

    def test_exact_boundary_read_and_oversized_rejection(self):
        maximum = self.policy['git']['max_text_scan_bytes']
        content = b' ' * maximum
        tree = self.commit_blob(content)
        self.assertEqual(len(read_blob(self.repo, tree, self.path, maximum)), maximum)
        tree = self.commit_blob(content + b' ')
        self.assertIsNone(read_blob(self.repo, tree, self.path, maximum))
        _, status = self.scan(tree)
        self.assertEqual(status['state'], 'failed')
        self.assertIn(str(maximum + 1), status['detail'])

    def test_identity_distinguishes_oversized_text_from_compiled_artifacts(self):
        self.policy['git']['max_text_scan_bytes'] = 32
        scope = {'changes': [{'kind': 'A', 'path': 'index.jsonl'}], 'commits': []}

        scope['head'] = self.commit_blob(b' ' * 32)
        self.assertEqual(scan_identity(self.repo, scope, self.policy)[1]['state'], 'passed')

        scope['head'] = self.commit_blob(b' ' * 33)
        _, status = scan_identity(self.repo, scope, self.policy)
        self.assertEqual(status['state'], 'failed')
        self.assertIn('index.jsonl', status['detail'])
        self.assertIn('33 字节', status['detail'])

        scope['head'] = self.commit_blob(b'\x7fELF' + b'\0' * 60)
        self.assertEqual(scan_identity(self.repo, scope, self.policy)[1]['state'], 'passed')

    def test_identity_reports_unreadable_file(self):
        scope = {
            'head': self.commit_blob(b'ordinary text\n'),
            'changes': [{'kind': 'A', 'path': 'missing.txt'}],
            'commits': [],
        }
        _, status = scan_identity(self.repo, scope, self.policy)
        self.assertEqual(status['state'], 'failed')
        self.assertIn('missing.txt', status['detail'])

    def test_git_line_scope_skips_oversized_raster_without_skipping_text(self):
        base_tree = self.git('mktree', data=b'').decode()
        gif = base64.b64decode('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7')
        head_tree = self.commit_blob(gif)
        with patch('hygon_pr_gate.git_scope.git', wraps=git) as command:
            lines = changed_lines(self.repo, base_tree, head_tree, [self.path], max_text_scan_bytes=32)
        self.assertEqual(lines, {self.path: set()})
        self.assertFalse(any(call.args[1] == 'diff' for call in command.call_args_list))

        head_tree = self.commit_blob(b'line ' + b'0123456789' * 3 + b'\n')
        lines = changed_lines(self.repo, base_tree, head_tree, [self.path], max_text_scan_bytes=32)
        self.assertEqual(lines, {self.path: {1}})

        with patch('hygon_pr_gate.git_scope.git', wraps=git) as command:
            lines = changed_lines(
                self.repo, base_tree, head_tree, [self.path], max_text_scan_bytes=32,
                skip_oversized_text_diffs=True,
            )
        self.assertEqual(lines, {self.path: set()})
        self.assertFalse(any(call.args[1] == 'diff' for call in command.call_args_list))
