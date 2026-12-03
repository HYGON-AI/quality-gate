# Copyright (c) 2026 Hygon Information Technology Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Recognize binary formats without parsing image or archive contents."""

import base64
import binascii
import json
import re


ARTIFACT_HEADER_BYTES = 1024
NOTEBOOK_RASTER_TYPES = {
    'png': 'PNG', 'jpeg': 'JPEG', 'gif': 'GIF', 'webp': 'WebP',
}
NOTEBOOK_IMAGE_KEY = re.compile(
    r'(?<!\\)"image(?:/|\\/|\\u002f)(png|jpeg|gif|webp)"\s*:\s*', re.IGNORECASE,
)


def raster_image_format(data):
    """Recognize supported raster image headers without relying on extensions."""
    if not data:
        return None
    if len(data) >= 33 and data.startswith(b'\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR'):
        return 'PNG'
    if len(data) >= 6 and data.startswith(b'\xff\xd8\xff') and data[3] >= 0xc0:
        return 'JPEG'
    if len(data) >= 13 and data.startswith((b'GIF87a', b'GIF89a')):
        color_table_bytes = 3 << ((data[10] & 7) + 1) if data[10] & 0x80 else 0
        first_block = 13 + color_table_bytes
        if data[first_block:first_block + 1] in (b'!', b',', b';'):
            return 'GIF'
    if len(data) >= 20 and data.startswith(b'RIFF') and data[8:16] in (
        b'WEBPVP8 ', b'WEBPVP8L', b'WEBPVP8X',
    ):
        return 'WebP'
    return None


def mask_notebook_images(text: str) -> str:
    """Mask recognized raster payloads in Notebook JSON while retaining Git lines."""
    try:
        json.loads(text)
    except json.JSONDecodeError as error:
        raise ValueError(
            "第 {} 行第 {} 列 Notebook JSON 解析失败：{}".format(error.lineno, error.colno, error.msg)
        ) from error
    decoder = json.JSONDecoder()
    pieces = []
    offset = 0
    for match in NOTEBOOK_IMAGE_KEY.finditer(text):
        start = match.end()
        value, end = decoder.raw_decode(text, start)
        if isinstance(value, list) and all(isinstance(item, str) for item in value):
            value = ''.join(value)
        if not isinstance(value, str):
            continue
        try:
            raw = base64.b64decode(''.join(value.split()), validate=True)
        except (binascii.Error, ValueError):
            continue
        if raster_image_format(raw[:ARTIFACT_HEADER_BYTES]) != NOTEBOOK_RASTER_TYPES[match[1].lower()]:
            continue
        pieces.append(text[offset:start])
        pieces.append(re.sub(r'[^\n]+', lambda part: ' ' * len(part[0]), text[start:end]))
        offset = end
    if not pieces:
        return text
    pieces.append(text[offset:])
    return ''.join(pieces)


def review_artifact_format(path, data):
    """Recognize bounded headers, NOT validate or execute archive contents.

    Suffix alone never exempts text. Legacy pickle checkpoints deliberately
    remain unsupported: never deserialize untrusted PR data.
    """
    name = path.lower()
    if not data:
        return None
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
    return None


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
