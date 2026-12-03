# Copyright (c) 2026 Hygon Information Technology Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Independent governance cases using real, unpublished Git commits."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from hygon_pr_gate.git_scope import collect_scope
from hygon_pr_gate.native_checks import (
    scan_compliance, scan_git_and_encoding, scan_identity, scan_syntax_and_workflows,
)
from hygon_pr_gate.policy import load_policy
from hygon_pr_gate.render_summary import render_summary
from hygon_pr_gate.sensitive_diff_check import scan_sensitive_diff
from hygon_pr_gate.sensitive_diff_check import _term_matches

ROOT = Path(__file__).resolve().parents[1]
HEADER = '# Copyright (c) 2026 Hygon Information Technology Co., Ltd.\n'
SPDX = '# SPDX-License-Identifier: Apache-2.0\n'
UPSTREAM = '# Copyright (c) Original Upstream Author\n'
FORBIDDEN = 'su' + 'gon'


class CoreGovernanceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='core-gate-')
        self.addCleanup(self.temporary.cleanup)
        self.repo = Path(self.temporary.name)
        self.git('init', '-q')
        self.git('config', 'user.name', 'Synthetic Fixture')
        self.git('config', 'user.email', 'fixture@example.invalid')
        self.git('config', 'commit.gpgsign', 'false')
        self.git('config', 'core.autocrlf', 'false')
        self.write('base.py', UPSTREAM + SPDX + 'VALUE = 1\n')
        self.base = self.commit()
        self.policy = load_policy(ROOT / 'policies', 'HYGON-AI/sglang-das')

    def git(self, *args, env=None):
        return subprocess.check_output(['git', '-C', str(self.repo), *args],
                                       env=env, stderr=subprocess.PIPE).decode().strip()

    def write(self, path, text):
        target = self.repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding='utf-8')

    def commit(self, **fields):
        env = os.environ.copy()
        for role in ('AUTHOR', 'COMMITTER'):
            env['GIT_' + role + '_NAME'] = fields.get(role.lower() + '_name', 'Synthetic Fixture')
            env['GIT_' + role + '_EMAIL'] = fields.get(role.lower() + '_email', 'fixture@example.invalid')
        self.git('add', '.', env=env)
        self.git('commit', '-q', '--allow-empty', '-m', fields.get('subject', 'test: synthetic case'),
                 '-m', fields.get('body', 'Synthetic regression only.'), env=env)
        return self.git('rev-parse', 'HEAD')

    def check(self, scanner, expected, head=None, line=None, path=None, title=None):
        head = head or self.commit()
        scope = collect_scope(self.repo, self.base, head)
        findings, status = scanner(self.repo, scope, self.policy)
        self.assertEqual([(f['rule_id'], f['level']) for f in findings], expected)
        for item in findings:
            if line is not None:
                self.assertEqual(item.get('line'), line)
            if path is not None:
                self.assertEqual(item['path'], path)
        output = self.repo / 'case-summary.md'
        render_summary(dict(repository='synthetic/unpublished', scope=scope,
                            display_name=self._testMethodName, findings=findings,
                            statuses=[status]), output)
        summary = output.read_text(encoding='utf-8')
        self.assertIn('Blockers / 阻断问题：{}'.format(sum(f['level'] == 'blocker' for f in findings)), summary)
        self.assertIn('Advisories / 提示问题：{}'.format(sum(f['level'] == 'advisory' for f in findings)), summary)
        if path:
            self.assertIn(path, summary)
        if line:
            self.assertIn('`{}` 第 {} 行'.format(path, line), summary)
        if title:
            self.assertIn(title, summary)
        report = os.environ.get('GITHUB_STEP_SUMMARY')
        if report and os.environ.get('CORE_GOVERNANCE_SUMMARIES') == '1':
            with open(report, 'a', encoding='utf-8') as stream:
                stream.write('\n<details><summary>PASS: {} — synthetic expected-result test</summary>\n\n{}\n\n</details>\n'.format(self._testMethodName, summary))
        return findings, summary

    def test_header_valid_hygon(self):
        self.write('good.py', HEADER + SPDX + 'VALUE = 1\n')
        self.check(scan_compliance, [])

    def test_header_valid_upstream(self):
        self.write('good.py', UPSTREAM + SPDX + 'VALUE = 1\n')
        self.check(scan_compliance, [])

    def test_header_missing_spdx_blocks(self):
        self.write('bad.py', HEADER + 'VALUE = 1\n')
        self.check(scan_compliance, [('COPYRIGHT.NEW_HYGON_SOURCE_SPDX_MISSING', 'blocker')], path='bad.py')

    def test_header_unclassified_is_advisory(self):
        self.write('unknown.py', 'VALUE = 1\n')
        self.check(scan_compliance, [('COPYRIGHT.NEW_SOURCE_HEADER_REVIEW', 'advisory')], path='unknown.py')

    def test_header_unapproved_license_blocks(self):
        self.write('bad.py', HEADER + '# SPDX-License-Identifier: GPL-3.0-only\nVALUE = 1\n')
        self.check(scan_compliance, [('LICENSE.UNSUPPORTED_PR_FILE', 'blocker')], path='bad.py', line=2)

    def test_license_admission_uses_git_line_boundaries(self):
        path = 'source.py'
        prefix = '# Existing\u2028# inline note\n'
        self.write(path, prefix + '# old metadata\nVALUE = 1\n')
        self.base = self.commit()
        self.write(path, prefix + '# SPDX-License-Identifier: GPL-3.0-only\nVALUE = 1\n')
        self.check(scan_compliance, [('LICENSE.UNSUPPORTED_PR_FILE', 'blocker')], path=path, line=2)

    def test_header_preserved_with_addition(self):
        self.write('base.py', UPSTREAM + HEADER + SPDX + 'VALUE = 2\n')
        self.check(scan_compliance, [])

    def test_header_replaced_blocks(self):
        self.write('base.py', HEADER + SPDX + 'VALUE = 2\n')
        self.check(scan_compliance, [('COPYRIGHT.ORIGINAL_HEADER_REMOVED', 'blocker')], path='base.py')

    def test_identity_earlier_bad_commit_still_detected(self):
        bad = self.commit(subject='test: ' + FORBIDDEN)
        head = self.commit()
        findings, summary = self.check(scan_identity, [('IDENTITY.FORBIDDEN_COMMIT_SUBJECT', 'blocker')], head=head)
        self.assertEqual(findings[0]['commit'], bad)
        self.assertIn(bad[:12], summary)

    def test_identity_preserves_commit_body_containing_control_separators(self):
        head = self.commit(body='Context\x1e\x1f\n\nNode: runner_bw1101')
        findings, _ = self.check(
            scan_identity, [('IDENTITY.FORBIDDEN_COMMIT_BODY', 'blocker')],
            head=head,
        )
        self.assertIn('bw1101', findings[0]['evidence'])

    def test_wording_amd_output_is_advisory(self):
        self.write('src/hcu/runtime.py', 'print("AMD GPU with XGMI")\n')
        self.check(scan_sensitive_diff, [('SENSITIVE_DIFF.HCU_RUNTIME_WORDING', 'advisory')] * 2, path='src/hcu/runtime.py', line=1)

    def test_wording_mixed_case_is_advisory(self):
        self.write('src/hcu/runtime.py', 'print("AmD GPU with XgMi")\n')
        self.check(scan_sensitive_diff, [('SENSITIVE_DIFF.HCU_RUNTIME_WORDING', 'advisory')] * 2, path='src/hcu/runtime.py', line=1)

    def test_identity_added_content_blocks_at_exact_line(self):
        self.write('src/identity.py', HEADER + SPDX + 'VALUE = "' + FORBIDDEN + '"\n')
        self.check(scan_identity, [('IDENTITY.FORBIDDEN_CONTENT', 'blocker')], path='src/identity.py', line=3)

    def test_identity_unchanged_historical_content_allowed(self):
        self.write('src/identity.py', 'VALUE = "' + FORBIDDEN + '"\nOTHER = 1\n')
        self.base = self.commit()
        self.write('src/identity.py', 'VALUE = "' + FORBIDDEN + '"\nOTHER = 2\n')
        self.check(scan_identity, [])

    def test_identity_diff_uses_literal_filenames(self):
        bracketed = 'docs/model[1].txt'
        neighbor = 'docs/model1.txt'
        self.write(bracketed, 'historical bw1100\nshared second\noriginal third\n')
        self.write(neighbor, 'original first\nshared second\n')
        self.base = self.commit()
        self.write(bracketed, 'historical bw1100\nshared second\nchanged third\n')
        self.write(neighbor, 'new node nmz4\nshared second\n')
        self.check(
            scan_identity, [('IDENTITY.FORBIDDEN_CONTENT', 'blocker')],
            path=neighbor, line=1,
        )

    def test_identity_diff_ignores_color_and_interhunk_context(self):
        path = 'nodes.txt'
        self.write(path, 'original first\nhistorical bw1100\noriginal third\n')
        self.base = self.commit()
        self.write(path, 'changed first\nhistorical bw1100\nnew node nmz4\n')
        head = self.commit()
        for color in ('never', 'always'):
            with self.subTest(color=color):
                self.git('config', 'color.diff', color)
                self.git('config', 'diff.interHunkContext', '1')
                self.check(
                    scan_identity, [('IDENTITY.FORBIDDEN_CONTENT', 'blocker')],
                    head=head, path=path, line=3,
                )

    def test_identity_diff_and_file_scan_share_git_line_boundaries(self):
        path = 'docs/lines.txt'
        self.write(path, 'unchanged\u2028inline text\noriginal second\n')
        self.base = self.commit()
        self.write(path, 'unchanged\u2028inline text\nnew node bw1000\n')
        self.check(
            scan_identity, [('IDENTITY.FORBIDDEN_CONTENT', 'blocker')],
            path=path, line=2,
        )

    def test_replacement_character_scan_uses_git_line_boundaries(self):
        path = 'new.txt'
        historical = 'historical.txt'
        self.write(path, 'Existing\u2028inline note\nOld status\n')
        self.write(historical, 'Existing\u2028draft \ufffd\nOld status\n')
        self.base = self.commit()
        self.write(path, 'Existing\u2028inline note\nNew \ufffd\n')
        self.write(historical, 'Existing\u2028draft \ufffd\nNew status\n')
        self.check(scan_git_and_encoding, [('ENCODING.REPLACEMENT_CHARACTER', 'blocker')], path=path, line=2)

    def test_workflow_uses_checks_real_fields_and_git_lines(self):
        path = '.github/workflows/ci.yml'
        baseline = (
            '# Existing\u2028# inline note\n'
            'name: Example\non: push\njobs:\n  test:\n'
            '    runs-on: ubuntu-latest\n    steps:\n'
            '      - &setup {uses: actions/setup-python@v5}\n'
        )
        self.write(path, baseline)
        self.base = self.commit()
        self.write(
            path,
            baseline + '      - run: |\n          cat <<EOF\n'
            '          uses: actions/example@v1\n          EOF\n'
            '      - {"uses": actions/checkout@v4}\n      - *setup\n',
        )
        findings, _ = self.check(
            scan_syntax_and_workflows, [('WORKFLOW.MUTABLE_USES', 'advisory')] * 2, path=path,
        )
        self.assertEqual(
            [(item['line'], item['evidence']) for item in findings],
            [(13, 'actions/checkout@v4'), (14, 'actions/setup-python@v5')],
        )

    def test_identity_existing_and_deleted_paths_are_not_new_findings(self):
        self.write('docs/archive-bw1100.txt', 'Original notes.\n')
        self.write('docs/old-nmz4.txt', 'Retired notes.\n')
        self.base = self.commit()
        self.write('docs/archive-bw1100.txt', 'Updated notes.\n')
        (self.repo / 'docs/old-nmz4.txt').unlink()
        self.check(scan_identity, [])

    def test_identity_exact_rename_checks_new_path_and_preserves_old_text(self):
        self.write('legacy.txt', 'node=bw1100\n')
        self.write('reference.txt', 'owner=shaobo\n')
        self.base = self.commit()
        self.git('mv', 'legacy.txt', 'archive.txt')
        self.git('mv', 'reference.txt', 'runner_bw1100.txt')
        self.check(
            scan_identity, [('IDENTITY.FORBIDDEN_PATH', 'blocker')],
            path='runner_bw1100.txt',
        )

    def test_identity_rename_out_of_workflow_checks_newly_applicable_rules(self):
        workflow = '.github/workflows/ci.yml'
        self.write(workflow, 'name: ' + FORBIDDEN + '\nruns-on: node_nmz4\n')
        self.base = self.commit()
        self.git('mv', workflow, 'former-workflow.txt')
        findings, summary = self.check(
            scan_identity, [('IDENTITY.FORBIDDEN_CONTENT', 'blocker')],
            path='former-workflow.txt', line=2,
        )
        self.assertIn('该行内容未修改', findings[0]['evidence'])
        self.assertIn('文件移出工作流豁免目录', summary)

    def test_identity_workflow_exemption_keeps_other_blockers(self):
        workflow = '.github/workflows/bw1100-shaobo.yml'
        self.write(
            workflow,
            'jobs:\n'
            '  check:\n'
            '    runs-on: hygon-bw1100-1card # owner=nmz4\n'
            '    env: {OWNER: shaobo}\n'
            '    steps:\n'
            '      - run: echo hygon-bw1100-1card\n'
            '      - run: echo ' + FORBIDDEN + '\n',
        )
        findings, _ = self.check(
            scan_identity,
            [('IDENTITY.FORBIDDEN_CONTENT', 'blocker')],
            path=workflow, line=7,
        )
        self.assertIn(FORBIDDEN, findings[0]['evidence'])

    def test_identity_workflow_exemption_does_not_cover_other_paths(self):
        yaml_job = 'jobs:\n  check:\n    runs-on: {}\n'
        paths = (
            '.github/workflows/ci.txt',
            '.github/workflows/nested/ci.yml',
            'examples/.github/workflows/ci.yml',
        )
        for path in paths:
            self.write(path, yaml_job.format('hygon-bw1100-1card'))
        findings, _ = self.check(
            scan_identity, [('IDENTITY.FORBIDDEN_CONTENT', 'blocker')] * len(paths),
        )
        self.assertCountEqual(
            [(item['path'], item['line']) for item in findings],
            [(path, 3) for path in paths],
        )

    def test_identity_workflow_exemption_does_not_cover_commit_metadata(self):
        self.write('.github/workflows/ci.yaml', 'jobs:\n  check:\n    runs-on: nmz4\n')
        head = self.commit(subject='test: use nmz4 runner')
        self.check(
            scan_identity,
            [('IDENTITY.FORBIDDEN_COMMIT_SUBJECT', 'blocker')],
            head=head,
        )

    def test_identity_bandwidth_abbreviations_are_allowed(self):
        self.write(
            'bench/bw_measure.txt',
            'webWorker busbw algBw nmz_adapter drawbw1100 teamNmz4 bw1100x\n'
            'bw151 BW1301 bw11000 bw01100 1100 1101 1000\n',
        )
        self.write('bench/bw.txt', 'bw = total_bytes / elapsed\nmode = "bw"\n')
        blocked = (
            'NMZ', 'NMZ4', 'node_nmz4', 'runner_bw1101', '节点BW1100已下线',
            'bw1000', 'bw1100', 'bw1101', 'BW1000', 'BW1100', 'BW1101',
        )
        self.write('docs/identifiers.txt', '\n'.join(blocked) + '\n')
        head = self.commit(subject='perf: report average BW')
        findings, _ = self.check(
            scan_identity, [('IDENTITY.FORBIDDEN_CONTENT', 'blocker')] * len(blocked),
            head=head, path='docs/identifiers.txt',
        )
        self.assertEqual([item['line'] for item in findings], list(range(1, len(blocked) + 1)))

    def test_wording_identifiers_comments_allowed(self):
        self.write('src/compat.py', '# AMD XGMI compatibility\nAMDGPU_TARGETS = "gfx"\nCPU = "amd64"\n')
        self.check(scan_sensitive_diff, [])

    def test_wording_incidental_substring_allowed(self):
        self.write('src/hcu/runtime.py', 'print("abcdamd")\n')
        self.check(scan_sensitive_diff, [])

    def test_wording_case_fix_keeps_word_boundaries(self):
        for word in ('AmD', 'aMd', 'amd', 'AMD', 'XgMi', 'xGmI'):
            with self.subTest(word=word):
                self.assertEqual(len(_term_matches(word, ['amd', 'xgmi'])), 1)
        for word in ('amd64', 'abcdamd', 'xgmi2', 'examplexgmi', 'AmD64'):
            with self.subTest(word=word):
                self.assertEqual(_term_matches(word, ['amd', 'xgmi']), [])

    def test_wording_unchanged_legacy_not_reported(self):
        self.write('src/hcu/runtime.py', 'print("AMD GPU with XGMI")\nVALUE = 1\n')
        self.base = self.commit()
        self.write('src/hcu/runtime.py', 'print("AMD GPU with XGMI")\nVALUE = 2\n')
        self.check(scan_sensitive_diff, [])

    def test_wording_multiline_string_uses_source_lines(self):
        path = 'src/hcu/runtime.py'
        historical = 'src/hcu/historical.py'
        message = 'print("""Ready\\nReady\n{} device\nComplete""")\n'
        history = 'print("""Ready\\nAMD device\n{} status\nComplete""")\n'
        self.write(path, message.format('old'))
        self.write(historical, history.format('old'))
        self.base = self.commit()
        self.write(path, message.format('XGMI'))
        self.write(historical, history.format('current'))
        self.check(scan_sensitive_diff, [('SENSITIVE_DIFF.HCU_RUNTIME_WORDING', 'advisory')],
                   path=path, line=2)

    def test_wording_cr_only_source_uses_git_line_numbers(self):
        path = 'runtime.py'
        (self.repo / path).write_bytes(b'print("ready")\rprint("old device")\r')
        self.base = self.commit()
        (self.repo / path).write_bytes(b'print("ready")\rprint("AMD device")\r')
        self.check(scan_sensitive_diff, [('SENSITIVE_DIFF.HCU_RUNTIME_WORDING', 'advisory')],
                   path=path, line=1)

    def test_sensitive_diff_uses_git_line_boundaries(self):
        path = 'scripts/device.sh'
        historical = 'docs/references.txt'
        self.write(path, '# Existing\u2028inline note\necho "device ready"\n')
        self.write(historical, 'Existing\u2028DCU reference\nOld status\n')
        self.base = self.commit()
        self.write(path, '# Existing\u2028inline note\necho "DCU AMD XGMI"\n')
        self.write(historical, 'Existing\u2028DCU reference\nUpdated status\n')
        self.check(
            scan_sensitive_diff,
            [('SENSITIVE_DIFF.LEGACY_DCU_CONTENT', 'advisory')]
            + [('SENSITIVE_DIFF.HCU_RUNTIME_WORDING', 'advisory')] * 2,
            path=path, line=2,
        )


def metadata_case(field, value, blocked, title):
    def test(self):
        head = self.commit(**{field: value})
        expected = [('IDENTITY.FORBIDDEN_COMMIT_' + field.upper(), 'blocker')] if blocked else []
        findings, summary = self.check(scan_identity, expected, head=head, title=title if blocked else None)
        if blocked:
            self.assertEqual(findings[0]['commit'], head)
            self.assertIn(head[:12], summary)
    return test


for field, title in [('author_email', '作者邮箱'), ('committer_email', '提交者邮箱'),
                     ('subject', 'Commit 标题'), ('body', 'Commit 正文')]:
    for label, value in [('hygon', 'developer@hygon.com'), ('public', '123+fixture@users.noreply.github.com')]:
        setattr(CoreGovernanceTests, 'test_' + field + '_allows_' + label,
                metadata_case(field, value, False, title))
    for label, word in [('first', FORBIDDEN), ('mixed_case', ('ro' + 'gon').upper())]:
        value = 'fixture@' + word + '.invalid' if field.endswith('email') else 'test: synthetic ' + word
        setattr(CoreGovernanceTests, 'test_' + field + '_blocks_' + label,
                metadata_case(field, value, True, title))


def license_template_case(license_id, category, upstream_header):
    def test(self):
        spdx = '# SPDX-License-Identifier: ' + license_id + '\n'
        modified = '# Modified by Hygon Information Technology Co., Ltd., 2026.\n'
        if category == 'H1':
            self.write('new.py', HEADER + spdx + 'VALUE = 1\n')
        else:
            original = UPSTREAM + spdx if upstream_header else ''
            self.write('base.py', original + 'VALUE = 1\n')
            self.base = self.commit()
            addition = ''
            if license_id == 'Apache-2.0':
                addition = HEADER + ('' if upstream_header else spdx) + modified if category == 'H2' else modified
            self.write('base.py', original + addition + 'VALUE = 2\n')
            if license_id != 'Apache-2.0' and category == 'H2':
                self.write('NOTICE', 'HYGON original contributions recorded for synthetic test.\n')
        self.check(scan_compliance, [])
    return test


for license_id in ('Apache-2.0', 'MIT', 'BSD-3-Clause'):
    for category in ('H1', 'H2', 'H3'):
        setattr(CoreGovernanceTests, 'test_template_' + license_id.replace('-', '_').replace('.', '_') + '_' + category,
                license_template_case(license_id, category, True))
for category in ('H2', 'H3'):
    setattr(CoreGovernanceTests, 'test_template_Apache_no_upstream_header_' + category,
            license_template_case('Apache-2.0', category, False))


if __name__ == '__main__':
    unittest.main()
