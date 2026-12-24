# Copyright (c) 2026 Hygon Information Technology Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
import gzip
import hashlib
import io
import struct
import subprocess
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from hygon_pr_gate.artifacts import review_artifact_format
from hygon_pr_gate.policy import load_policy, load_yaml
from hygon_pr_gate.pr_security import scan_pr_security
from hygon_pr_gate.sensitive_diff_check import scan_sensitive_diff

ROOT = Path(__file__).resolve().parents[1]


def binary_headers():
    # Small synthetic layout fixtures, never passed to a codec or loader.
    ir = b'ML\xefR\x01test\0\x01\x03\x00'
    inner = b'\x0a' + bytes([len(ir)]) + ir
    envelope = b'\x0a\x18xla::ifrt::IfrtIRProgram\x12' + bytes([len(inner)]) + inner
    target = b'hip-amdgcn-amd-amdhsa'
    bundle = (b'__CLANG_OFFLOAD_BUNDLE__' + struct.pack('<QQQQ', 1, 56 + len(target), 4, len(target))
              + target + b'\x7fELF')
    return {
        'program.mlir.bytes': ir,
        'packed.mlir.bytes': envelope,
        'kernel.co': bundle,
        'image.webp': b'RIFF' + struct.pack('<I', 18) + b'WEBPVP8L\x05\0\0\0\x2f\0\0\0\0\0',
        'image.bmp': b'BM' + struct.pack('<IIIIiiHH', 58, 0, 54, 40, 1, 1, 1, 24) + bytes(28),
        'movie.webm': b'\x1a\x45\xdf\xa3\x87\x42\x82\x84webm\x18\x53\x80\x67\x81\0',
        'movie.mp4': b'\0\0\0\x14ftypisom\0\0\0\0isom\0\0\0\x09mdat\0',
    }


class BinaryArtifactTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name)
        self.git('init', '-q')
        self.policy = load_policy(ROOT / 'policies', 'test/repo')
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
            info = tarfile.TarInfo('note.txt')
            info.size = 3
            archive.addfile(info, io.BytesIO(b'dcu'))
        tar = stream.getvalue()
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w') as archive:
            archive.writestr('archive/data.pkl', b'untrusted payload')
        self.samples = {'model.pt': stream.getvalue(), 'data.tar': tar, 'data.tgz': gzip.compress(tar)}
        self.samples.update(binary_headers())

    def git(self, *args, data=None):
        return subprocess.check_output(['git', '-C', str(self.repo), *args], input=data).strip()

    def scan(self, path, data, mode='100644', scanner=scan_sensitive_diff):
        blob = self.git('hash-object', '-w', '--stdin', data=data)
        tree = self.git('mktree', data=mode.encode() + b' blob ' + blob + b'\t' + path.encode() + b'\n').decode()
        scope = {'head': tree, 'changes': [{'kind': 'A', 'path': path}], 'changed_lines': {}}
        return scanner(self.repo, scope, self.policy)

    def test_real_formats_require_manual_review(self):
        for path, data in self.samples.items():
            with self.subTest(path=path):
                findings, status = self.scan(path, data)
                self.assertEqual(status['state'], 'findings')
                self.assertEqual(findings[0]['rule_id'], 'SENSITIVE_DIFF.BINARY_ARTIFACT_REVIEW')
                self.assertEqual(findings[0]['level'], 'advisory')
                self.assertIn('内容未扫描', status['detail'])

    def test_header_recognition_before_text_limit_keeps_path_check(self):
        self.policy['git']['max_text_scan_bytes'] = 32
        for path, data in self.samples.items():
            findings, status = self.scan('dcu_' + path, data)
            self.assertNotEqual(status['state'], 'failed')
            self.assertTrue(any(f['rule_id'].endswith('_PATH') for f in findings))

    def test_renamed_text_is_scanned(self):
        for path in self.samples:
            findings, status = self.scan(path, b'dcu\n')
            self.assertNotEqual(status['state'], 'failed')
            self.assertTrue(any(f['rule_id'].endswith('_CONTENT') for f in findings))

    def test_unknown_mismatch_and_pickle_remain_invalid(self):
        for path, data in [('model.pt', b'\x80\x02pickle\0'), ('note.md', self.samples['data.tar']),
                           ('data.tgz', b'\x1f\x8b\x08\xe0' + b'\0' * 20), ('model.pt', b'PK\x03\x04\0')]:
            with self.subTest(path=path, data=data[:8]):
                self.assertEqual(self.scan(path, data)[1]['state'], 'failed')

    def test_invalid_tar_checksum_is_not_exempt(self):
        data = bytearray(self.samples['data.tar'])
        data[0] ^= 1
        self.assertIsNone(review_artifact_format('data.tar', data))

    def test_new_headers_require_matching_suffix_and_structure(self):
        for path, data in binary_headers().items():
            with self.subTest(path=path):
                self.assertIsNotNone(review_artifact_format(path.upper(), data))
                self.assertIsNone(review_artifact_format('fake.txt', data))
                self.assertIsNone(review_artifact_format(path, data[:8]))
                self.assertIsNone(review_artifact_format(path, b'#' + data[1:]))
        for name in ('packed.mlir.bytes', 'kernel.co', 'image.webp', 'image.bmp', 'movie.mp4'):
            self.assertIsNone(review_artifact_format(name, binary_headers()[name][:-2]))
        self.assertIsNone(review_artifact_format('movie.webm', binary_headers()['movie.webm'].replace(b'webm', b'fake')))

    def test_offload_bundle_requires_device_payload_not_just_offsets(self):
        host, device = b'host-x86_64-unknown-linux--', b'hipv4-amdgcn-amd-amdhsa--gfx906'
        header = (b'__CLANG_OFFLOAD_BUNDLE__' + struct.pack('<QQQQ', 2, 160, 0, len(host)) + host)
        for length in (0, 4, 5):
            table = header + struct.pack('<QQQ', 168, length, len(device)) + device
            data = table.ljust(168, b'\0') + b'\x7fELF'
            self.assertEqual(bool(review_artifact_format('kernel.co', data)), length == 4)

    def test_security_recognizes_same_oversized_headers_but_scans_renamed_text(self):
        self.policy['git']['max_text_scan_bytes'] = 8
        for path, data in binary_headers().items():
            self.assertEqual(self.scan(path, data, scanner=scan_pr_security)[1]['state'], 'passed', path)
        self.policy['git']['max_text_scan_bytes'] = 4096
        text = b'gh' + b'p_' + b'Ab9' * 12
        hits, _ = self.scan('movie.mp4', text, scanner=scan_pr_security)
        self.assertEqual(hits[0]['rule_id'], 'PR_SECURITY.GITHUB_TOKEN')
        self.assertEqual(self.scan('data.tar', bytes(data))[1]['state'], 'failed')

    def reviewed_policy(self, entries, repository='test/repo'):
        def fixture(path):
            doc = load_yaml(path)
            if path.parent.name == 'pr':
                doc['reviewed_binary_samples'] = entries
            return doc

        with patch('hygon_pr_gate.policy.load_yaml', side_effect=fixture):
            return load_policy(ROOT / 'policies', repository)

    def test_opaque_sample_requires_exact_blob_path_and_target(self):
        data = b'\0\xff' + bytes(520)
        item = dict(repository='Test/Repo', path='values.f32le', sha256=hashlib.sha256(data).hexdigest())
        path = item['path']
        self.assertEqual(self.scan(path, data)[1]['state'], 'failed')
        self.policy = self.reviewed_policy([item], 'other/repo')
        self.assertEqual(self.scan(path, data)[1]['state'], 'failed')
        self.policy = self.reviewed_policy([item])
        for other, body, mode in [(path.upper(), data, '100644'), (path, data[:-1] + b'x', '100644'),
                                  (path, data, '100755'), (path, data, '120000')]:
            self.assertEqual(self.scan(other, body, mode)[1]['state'], 'failed')
        findings, status = self.scan(path, data)
        self.assertEqual(status['state'], 'findings')
        self.assertEqual(findings[0]['level'], 'advisory')
        self.assertIn('SHA-256', status['detail'])
        self.policy['git']['max_text_scan_bytes'] = 32
        self.assertEqual(self.scan(path, data)[1]['state'], 'findings')
        self.assertEqual(self.scan(path, data, scanner=scan_pr_security)[1]['state'], 'passed')
        self.assertEqual(self.scan(path, data[:-1] + b'x')[1]['state'], 'failed')
        self.assertEqual(self.scan(path, data[:-1] + b'x', scanner=scan_pr_security)[1]['state'], 'failed')
        self.policy['git']['large_file_block_bytes'] = len(data) - 1
        for scanner in (scan_sensitive_diff, scan_pr_security):
            self.assertEqual(self.scan(path, data, scanner=scanner)[1]['state'], 'failed')

    def test_approval_never_exempts_text_or_path(self):
        term = b'd' + b'cu'
        for data in (term, b'\0\xff\x01'):
            path = term.decode() + '_data.f32le'
            self.policy = self.reviewed_policy([dict(repository='test/repo', path=path,
                                                     sha256=hashlib.sha256(data).hexdigest())])
            hits, _ = self.scan(path, data)
            self.assertTrue(any(f['rule_id'].endswith('_PATH') for f in hits))
            self.assertEqual(any(f['rule_id'].endswith('_CONTENT') for f in hits), data == term)

    def test_invalid_central_samples_are_rejected(self):
        item = dict(repository='test/repo', path='data/sample.raw', sha256='0' * 64)
        for bad in (None, {}, [item, dict(item, repository='TEST/repo')], [dict(item, extra=True)],
                    [dict(item, sha256='abc')], [dict(item, repository='test/*')], [{}]):
            with self.assertRaises(ValueError):
                self.reviewed_policy(bad)
        for path in ('/data', '../data', 'data/*', 'a//b', 'a\\b', 'a/./b', 'C:/file'):
            with self.assertRaises(ValueError):
                self.reviewed_policy([dict(item, path=path)])

    def test_oversized_text_still_invalid(self):
        self.policy['git']['max_text_scan_bytes'] = 32
        for path in self.samples:
            self.assertEqual(self.scan(path, b'a' * 33)[1]['state'], 'failed')


if __name__ == '__main__':
    unittest.main()
