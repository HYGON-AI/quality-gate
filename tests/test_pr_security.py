# Copyright (c) 2026 Hygon Information Technology Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Inert text fixtures only: no credentials, runner commands or online checks."""
import argparse
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from hygon_pr_gate.audit_pr import run_gate
from hygon_pr_gate.pr_security import _scan_text
from hygon_quality_security.credential_formats import redact_credentials
from hygon_quality_security.scanner_parsers import parse_gitleaks

ROOT = Path(__file__).resolve().parents[1]
MODEL = 'sk-' + 'a0b1c2d3' * 4
CLASSIC = 'gh' + 'p_' + 'Ab9' * 12


def kinds(text, path='fixture.sh', changed=None):
    if changed is None:
        changed = range(1, text.count('\n') + 2)
    return {kind for kind, _ in _scan_text(path, text, changed, False)}


class SecurityTests(unittest.TestCase):
    def test_github_token_families_and_boundaries(self):
        tokens = ['gh' + letter + '_' + 'Ab4' * 12 for letter in 'pousr']
        tokens.extend(['github_' + 'pat_' + 'a1' * 41,
                       'ghs_' + '123_' + 'eyJ' + 'a' * 20 + '.abcd.xyz'])
        for token in tokens:
            self.assertEqual(kinds(token, 'examples.md'), {'GITHUB_TOKEN'})
            self.assertNotIn(token, redact_credentials('url=' + token))
        for text in (CLASSIC[:-1], CLASSIC + 'A', 'github_pat_EXAMPLE', 'ghp_****'):
            self.assertFalse(kinds(text))

    def test_shared_model_format_even_with_untrusted_ignore_comment(self):
        self.assertEqual(kinds('key: ' + MODEL + ' # gitleaks:allow', 'example.md'), {'MODEL_KEY'})
        self.assertNotIn(MODEL, redact_credentials(MODEL))
        for value in ('sk-...', 'sk-YOUR_KEY', MODEL[:-1], MODEL + '1', 'sk-' + '*' * 32):
            self.assertFalse(kinds(value))

    def test_private_key_armor_and_changed_lines(self):
        for family in ('OPENSSH ', 'RSA ', 'EC ', 'DSA ', 'ENCRYPTED ', ''):
            label = family + 'PRIVATE KEY'
            header = '-----BEGIN ' + label + '-----'
            key = header + '\n' + 'abcd' * 32 + '\n-----END ' + label + '-----'
            self.assertEqual(kinds(key, 'fixture.pem', {2}), {'PRIVATE_KEY'})
            self.assertNotIn('abcd', redact_credentials(key))
            self.assertFalse(kinds(key + '\nchanged', 'fixture.pem', {4}))
            self.assertFalse(kinds(header))
            self.assertFalse(kinds(key.replace('PRIVATE', 'PUBLIC')))
        self.assertFalse(kinds('ssh-ed25519 ' + 'abcd' * 32, 'fixture.pub'))

    def test_high_risk_behaviors_and_diff_scope(self):
        mining = 'package=' + 'Wild' + 'Rig-Multi'
        bulk = 'snapshot: $' + '{{ toJSON(' + 'secrets) }}'
        self.assertEqual(kinds(mining), {'MINING'})
        self.assertEqual(kinds(bulk, 'ci.yml'), {'CREDENTIAL_DISCLOSURE'})
        self.assertFalse(kinds(mining + '\nordinary()', changed={2}))
        self.assertFalse(kinds('Report: ' + mining, 'incident.md'))
        self.assertFalse(kinds('# ' + mining))
        for name in ('.ssh/id_ed25519', '.config/gh/hosts.yml', '.kube/config',
                     'serviceaccount/token', '.git-credentials', '.aws/credentials'):
            self.assertIn('CREDENTIAL_READ', kinds('read_text("fixture/' + name + '")'))
        self.assertFalse(kinds('read_text("fixture/.ssh/id_ed25519.pub")'))
        self.assertEqual(kinds('run: ' + 'print' + 'env'), {'CREDENTIAL_DISCLOSURE'})
        alias = 'value = ' + 'process.env.TEST_TOKEN'
        for added in ({1}, {2}):
            self.assertIn('CREDENTIAL_DISCLOSURE', kinds(alias + '\nconsole.log(value)', changed=added))
        self.assertFalse(kinds(alias + '\nvalue = 42\nconsole.log(value)'))
        request = 'requests.post(url, headers={"Authorization": auth},\n data={})'
        self.assertIn('CREDENTIAL_DISCLOSURE', kinds(request.replace('{}', 'process.env.TEST_TOKEN')))

    def test_normal_ci_is_not_a_disclosure(self):
        token = '$' + 'TEST_TOKEN'
        for line in ('echo "{}" | docker login registry --username bot --password-stdin'.format(token),
                     'echo "::add-mask::{}"'.format(token), 'token: $' + '{{ secrets.TEST }}',
                     'print(os.environ.get("PATH"))', 'result = env', 'env: {}',
                     'curl -H "Authorization: Bearer {}" -d @report url'.format(token),
                     'requests.post(url, headers={"Authorization": f"Bearer {os.environ[\'TOKEN\']}"})',
                     'value = os.environ["PATH"]\nprint(value)', 'echo "$CUDA_VISIBLE_DEVICES"'):
            self.assertFalse(kinds(line), line)

    def test_http_status_is_not_the_authentication_token(self):
        token = '$' + '{TEST_TOKEN}'
        status = ('status="$(curl -sS -o /dev/null -w \'%{http_code}\' -X DELETE ' + '\\\n'
                  '  -H "Authorization: Bearer ' + token + '" endpoint)"')
        log = 'echo "HTTP ${status}"'
        for scope in ({1}, {2}, {3}, {1, 2, 3}):
            self.assertFalse(kinds(status + '\n' + log, 'ci.yml', scope))
        rule = 'CREDENTIAL_DISCLOSURE'
        for bad in (status + '\necho "' + token + '"',
                    status.replace('endpoint', '--data ' + token + ' endpoint'),
                    status.replace('-o /dev/null', '') + '\n' + log,
                    status.replace('%{http_code}', '%{json}') + '\n' + log,
                    status.replace('endpoint', 'endpoint --next another') + '\n' + log,
                    status.replace('endpoint', 'endpoint; other') + '\n' + log,
                    'echo curl -H "Authorization: Bearer ' + token + '"'):
            self.assertIn(rule, kinds(bad, 'ci.yml'))

    def test_env_identifiers_are_not_shell_dumps(self):
        for stmt in ('os.environ.update(env)', 'explicit = dict(env)', 'seen.update(env)',
                     'monkeypatch.delenv(env)', 'consume(std::move(env));',
                     'void validate(const std::string &env) {', 'config = dict(os.environ, cmd="/bin/echo")'):
            self.assertFalse(kinds(stmt), stmt)
        for template in ('{}', 'run: {} | tool', 'cmd && {}', 'capture=$({})', '({})',
                         '{} > output', 'run: print{}', '/bin/echo "$' + 'TEST_TOKEN"'):
            cmd = template.format('env')
            self.assertIn('CREDENTIAL_DISCLOSURE', kinds(cmd), cmd)

    def test_distinguish_environment_and_process_metadata_from_payload(self):
        setup = 'child = {}.environ.copy()\nproc = subprocess.Popen(\n    args, env=child,\n)\n'.format('os')
        for field in ('proc.pid', 'proc.returncode', 'child["CUDA_VISIBLE_DEVICES"]'):
            self.assertFalse(kinds(setup + 'logger.info("field=%s", ' + field + ')', 'ci.py'))
        for field in ('child', 'child["TEST_TOKEN"]', 'child[key]', 'proc.stdout',
                      'proc.pid, child', 'child["CUDA_VISIBLE_DEVICES"], child["TEST_TOKEN"]'):
            for scope in ({1}, {5}):
                self.assertIn('CREDENTIAL_DISCLOSURE', kinds(setup + 'print(' + field + ')', 'ci.py', scope))

    def test_child_environment_is_not_a_print_argument(self):
        setup = 'env = {**os.environ, "PYTHONPATH": str(site)}\n'
        probe = '[sys.executable, "-c", "import pkg; print(pkg.__file__)"]'
        for call in (
            'child = _run(' + probe + ', env)',
            'child = subprocess.run(\n    ' + probe + ',\n    env=env, check=True,\n)',
            'subprocess.check_output(["python3", "-c", "print(42)"], env=os.environ.copy())',
        ):
            for changed in ({1}, {2}, {3}, None):
                with self.subTest(call=call, changed=changed):
                    self.assertFalse(kinds(setup + call, 'probe.py', changed))

    def test_probe_exemption_is_local_to_static_metadata_output(self):
        setup = 'env = os.environ.copy()\n'
        call = 'result = subprocess.run([sys.executable, "-c", "import pkg; print(pkg.__file__)"], env=env)'
        for unsafe in (
            call.replace('pkg.__file__', 'os.environ'),
            call.replace('pkg.__file__', 'env'),
            call.replace('pkg.__file__', 'read_value()'),
            call.replace('"import pkg;', 'f"import {env};'),
            call.replace('env=env', 'env=env, input=print(env)'),
            call + '; print(env)',
            call + '\nprint(env)',
            call + '\nprint(result.stdout)',
            call + '\nrequests.post(url, data=env)',
            'logger.info("print", env)',
        ):
            with self.subTest(unsafe=unsafe):
                self.assertIn('CREDENTIAL_DISCLOSURE', kinds(setup + unsafe, 'probe.py'))
        self.assertIn('CREDENTIAL_DISCLOSURE', kinds(setup + call, 'fixture.sh'))

    def test_only_json_data_in_html_is_inert(self):
        data = '<script type="application/json" id="catalog">[{"example":"seen.update(env)"}]</script>'
        leak = 'console.log({}.env.{})'.format('process', 'TEST_TOKEN')
        self.assertFalse(kinds(data, 'guide.html'))
        self.assertFalse(kinds(data.replace('seen.update(env)', leak), 'guide.html'))
        literal = data.replace('seen.update(env)', CLASSIC)
        self.assertIn('GITHUB_TOKEN', kinds(literal, 'guide.html'))
        for script in (data.replace('seen.update(env)', leak).replace('[{', '{'),
                       data + '\n<script>' + leak + '</script>',
                       data + '<script>' + leak + '</script>',
                       data.replace('seen.update(env)', leak).replace('application/json', 'module'),
                       data.replace('seen.update(env)', '</script><script>' + leak + '</script>')):
            self.assertIn('CREDENTIAL_DISCLOSURE', kinds(script, 'guide.html'))

    def test_specific_rules_block_but_ambiguous_matches_warn(self):
        provider = ['github-pat', 'github-app-token', 'github-fine-grained-pat',
                    'github-installation-stateless', 'model-service-key', 'private-key',
                    'openai-api-key', 'gitlab-pat', 'huggingface-access-token',
                    'slack-bot-token', 'npm-access-token', 'gcp-api-key', 'anthropic-api-key']
        generic = ['generic-api-key', 'jwt', 'curl-auth-user', 'unknown', 'aws-access-token']
        reports = [{'RuleID': r, 'File': 'sample.md', 'StartLine': 2, 'Secret': MODEL,
                    'Match': MODEL} for r in provider + generic]
        with patch('hygon_quality_security.scanner_parsers._load_json', return_value=reports):
            findings, _ = parse_gitleaks(Path('unused'))
        self.assertEqual([f['level'] for f in findings],
                         ['blocker'] * len(provider) + ['advisory'] * len(generic))
        self.assertNotIn(MODEL, str(findings))
        with patch('hygon_quality_security.scanner_parsers._load_json', return_value=reports[:1]), \
                patch('hygon_quality_security.scanner_parsers.deterministic_placeholder_reason') as ignore:
            parse_gitleaks(Path('unused'), source_repo=ROOT)
            ignore.assert_not_called()

    def test_security_job_verdict_and_redacted_annotations(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = argparse.Namespace(
                repo=ROOT, repository='test/fixture', base='a' * 40, head='b' * 40,
                policy_root=ROOT / 'policies', summary=Path(tmp) / 'result.md',
                checks='pr-security,gitleaks', native_only=False,
                display_name='Code security', github_annotations=True,
                group_output=Path(tmp) / 'group-output')
            for path, data, result in [('ci.py', b'pass\n', 0),
                                       ('ci.py', MODEL.encode(), 2),
                                       (CLASSIC + '.py', b'pass\n', 2),
                                       ('ci.py', None, 1)]:
                scope = {'head': args.head, 'base': args.base, 'merge_base': args.base,
                         'changes': [{'kind': 'A', 'path': path}], 'changed_lines': {}, 'commits': []}
                with patch('hygon_pr_gate.audit_pr.collect_scope', return_value=scope), \
                        patch('hygon_pr_gate.pr_security.mode', return_value='100644'), \
                        patch('hygon_pr_gate.pr_security.read_blob', return_value=data), \
                        patch('hygon_pr_gate.pr_security.blob_size', return_value=None), \
                        patch('hygon_pr_gate.pr_security.read_blob_prefix', return_value=b''), \
                        patch('hygon_pr_gate.audit_pr.LocalDockerExecutor') as executor, \
                        redirect_stdout(io.StringIO()) as output:
                    scan = executor.return_value.scan
                    scan.return_value = ([], [{'state': 'passed', 'scanner': 'gitleaks'}])
                    summary, code = run_gate(args)
                packet = args.group_output.read_text(encoding='utf-8').split('security<<')[-1]
                self.assertIn({0: '✅ 通过', 1: '扫描无效', 2: '❌ 未通过'}[result], packet)
                text = summary.read_text(encoding='utf-8') + output.getvalue() + packet
                self.assertEqual(code, result, text)
                scan.assert_called_once()
                self.assertNotIn(MODEL, text)
                self.assertNotIn(CLASSIC, text)
                self.assertIn('# Code security', text)
