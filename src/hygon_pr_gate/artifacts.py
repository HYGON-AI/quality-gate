# Copyright (c) 2026 Hygon Information Technology Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Bounded artifact classification; never execute or unpack a target blob."""
import hashlib
import struct

from .git_scope import read_blob


def approved_binary_sample(repo, head, path, mode, data, policy):
    """Only a complete, centrally pinned, regular binary blob is eligible."""
    expected = policy.get('binary_sample_digests', {}).get(path)
    if not expected or mode != '100644':
        return False
    if data is None:
        # Only the explicitly listed path can exceed the text budget.
        data = read_blob(repo, head, path, policy['git']['large_file_block_bytes'])
    return bool(data and b'\0' in data[:8192] and not data.startswith(b'#!')
                and hashlib.sha256(data).hexdigest() == expected)


def _length(data, pos):
    """Read one bounded protobuf length from the IFRT header."""
    length = 0
    for index, byte in enumerate(data[pos:pos + 5]):
        length |= (byte & 127) << (7 * index)
        if byte < 128:
            return length, pos + index + 1
    return -1, pos


def _mlir(data, size):
    # IFRT stores the bytecode inside two length-delimited protobuf fields.
    wrapper = b'\x0a\x18xla::ifrt::IfrtIRProgram\x12'
    if data.startswith(wrapper):
        outer, pos = _length(data, len(wrapper))
        if pos + outer != size or data[pos:pos + 1] != b'\x0a':
            return False
        inner, pos = _length(data, pos + 1)
        if inner < 8 or pos + inner > size:
            return False
        data = data[pos:pos + inner]
    # Raw MLIR: magic, one-byte version, terminated producer and section.
    if len(data) < 8 or not data.startswith(b'ML\xefR') or not data[4] & 1:
        return False
    end = data.find(b'\0', 5)
    return 5 < end < len(data) - 2 and all(32 <= b < 127 for b in data[5:end])


def _offload_bundle(data, size):
    if len(data) < 32 or not data.startswith(b'__CLANG_OFFLOAD_BUNDLE__'):
        return False
    count, = struct.unpack_from('<Q', data, 24)
    pos, first, last = 32, size, 0
    has_device_payload = False
    # Require the entire descriptor table inside the bounded prefix. A host
    # entry may be empty, but a device bundle must actually have a payload.
    if not 0 < count <= (len(data) - pos) // 25:
        return False
    for _ in range(count):
        if pos + 24 > len(data):
            return False
        offset, length, width = struct.unpack_from('<QQQ', data, pos)
        pos += 24
        if not width or pos + width > len(data) or offset < last or offset + length > size:
            return False
        target = data[pos:pos + width]
        if b'-' not in target or not all(33 <= b <= 126 for b in target):
            return False
        if length and target.startswith((b'hip-', b'hipv4-', b'openmp-', b'cuda-')):
            has_device_payload = True
        pos += width
        first, last = min(first, offset), offset + length
    return has_device_payload and pos <= first < last


def _media_header(name, data, size):
    """Common fixture containers. Compare declared lengths with the Git size."""
    if name.endswith('.webp') and len(data) >= 25 and data.startswith(b'RIFF') and data[8:12] == b'WEBP':
        length, = struct.unpack_from('<I', data, 4)
        chunk, = struct.unpack_from('<I', data, 16)
        if length + 8 == size and 20 + chunk + (chunk % 2) <= size:
            if ((data[12:16] == b'VP8L' and chunk >= 5 and data[20] == 0x2f)
                    or (data[12:16] == b'VP8 ' and chunk >= 10 and data[23:26] == b'\x9d\x01\x2a')
                    or (data[12:16] == b'VP8X' and chunk == 10 and size > 38)):
                return 'WebP'
    if name.endswith('.bmp') and len(data) >= 54 and data[:2] == b'BM':
        length, reserved, offset, dib, width, height, planes, bits = struct.unpack_from('<IIIIiiHH', data, 2)
        if (length == size and not reserved and dib in (40, 52, 56, 108, 124)
                and 14 + dib <= offset < size and width > 0 and height and planes == 1
                and bits in (1, 4, 8, 16, 24, 32)):
            return 'BMP'
    if name.endswith('.mp4') and len(data) >= 24 and data[4:8] == b'ftyp':
        box, = struct.unpack_from('>I', data)
        if (16 <= box <= len(data) - 8 and box % 4 == 0
                and data[8:12] in (b'isom', b'iso2', b'iso5', b'iso6', b'mp41', b'mp42', b'avc1')
                and data[box + 4:box + 8] in (b'free', b'mdat', b'moov', b'wide')
                and 8 <= int.from_bytes(data[box:box + 4], 'big') <= size - box):
            return 'MP4'
    if name.endswith('.webm') and len(data) > 12 and data.startswith(b'\x1a\x45\xdf\xa3'):
        # Common one-byte EBML header length; require both DocType and Segment.
        end = 5 + (data[4] & 0x7f)
        if (0x80 <= data[4] < 0xff and b'\x42\x82\x84webm' in data[5:end]
                and data[end:end + 4] == b'\x18\x53\x80\x67' and size > end + 5):
            return 'WebM'
    return None


def review_artifact_format(path, data, size=None):
    """Recognize bounded headers, NOT validate or execute archive contents.

    Suffix alone never exempts text. Legacy pickle checkpoints deliberately
    remain unsupported: never deserialize untrusted PR data.
    """
    name = path.lower()
    if not data:
        return None
    size = len(data) if size is None else size
    data = data[:512]
    if name.endswith(('.mlir.bytes', '.mlirbc')) and _mlir(data, size):
        return 'MLIR 字节码'
    if name.endswith('.co') and _offload_bundle(data, size):
        return 'Clang Offload Bundle'
    if name.endswith('.pt') and len(data) >= 30 and data.startswith(b'PK\x03\x04'):
        return 'ZIP 格式 .pt 制品'
    if name.endswith('.tgz') and len(data) >= 10 and data[:3] == b'\x1f\x8b\x08' and not data[3] & 0xe0:
        return 'gzip 格式 .tgz 归档'
    if name.endswith('.tar') and len(data) >= 512 and data[257:263] in (b'ustar\0', b'ustar '):
        header = data[:512]
        try:
            expected = int(header[148:156].strip(b'\0 '), 8)
        except ValueError:
            return None
        if expected == sum(header[:148]) + 8 * 32 + sum(header[156:]):
            return 'tar 归档'
    return _media_header(name, data, size)


def compiled_format(data):
    if not data:
        return None
    if data.startswith(b'\x7fELF'):
        return 'ELF 编译产物（共享库、目标文件或可执行文件）'
    if data.startswith((b'BC\xc0\xde', b'\xde\xc0\x17\x0b')):
        return 'LLVM bitcode 编译产物'
    if data.startswith(b'!<arch>\n'):
        return '静态库归档'
    if data.startswith((b'\xfe\xed\xfa\xce', b'\xce\xfa\xed\xfe', b'\xfe\xed\xfa\xcf', b'\xcf\xfa\xed\xfe')):
        return 'Mach-O 编译产物'
    return None
