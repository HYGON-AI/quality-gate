# Copyright (c) 2026 Hygon Information Technology Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Strong literal formats; never claim the credential is active."""

import re


# Classic, OAuth, App user/installation, refresh, fine-grained, and the
# newer stateless installation format. Never validate by sending a credential.
_FORMAT = (
    r"(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}"
    r"|ghs_[0-9]{1,20}_eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)"
)
GITHUB_TOKEN = re.compile(r"(?<![A-Za-z0-9_])" + _FORMAT + r"(?![A-Za-z0-9_])")
_MODEL = r"sk-[a-z0-9]{32}"
MODEL_KEY = re.compile(r"(?<![A-Za-z0-9_])" + _MODEL + r"(?![A-Za-z0-9_-])")
_REDACT = re.compile(_FORMAT + "|" + _MODEL + r"|sk-(?:proj|ant|svcacct|admin)-[A-Za-z0-9_-]{20,}")
_PEM = re.compile(
    r"-----BEGIN (?P<kind>(?:[A-Z0-9-]+ )?PRIVATE KEY(?: BLOCK)?)-----"
    r"(?P<body>[\sA-Za-z0-9+/=\\:.,()-]{64,32768}?)-----END (?P=kind)-----"
)


def credential_kinds(text):
    if GITHUB_TOKEN.search(text):
        yield 'GITHUB_TOKEN'
    if MODEL_KEY.search(text):
        yield 'MODEL_KEY'


def private_key_spans(text):
    for match in _PEM.finditer(text):
        if re.search(r"[A-Za-z0-9+/]{32}", match['body']):
            yield match.span()


def redact_credentials(text: str) -> str:
    """Also mask embedded tokens in filenames and other scanners' excerpts."""
    return _REDACT.sub("[REDACTED]", _PEM.sub("[REDACTED]", text))
