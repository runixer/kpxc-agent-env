"""Streaming redaction of secret values and their common encodings."""

from __future__ import annotations

import base64
import binascii
import json
import re
import urllib.parse
from typing import BinaryIO

MIN_VARIANT_LEN = 6  # below this, only the raw value is redacted
MIN_FRAGMENT_LEN = 8  # shortest base64 fragment worth matching


def _b64_fragments(data: bytes) -> set[bytes]:
    """Base64 text that ``data`` produces wherever it sits inside a larger
    blob: one fragment per alignment (0, 1, 2 leading bytes), with the edge
    groups that depend on unknown neighbours stripped."""
    out: set[bytes] = set()
    for k in range(3):
        for enc in (base64.b64encode, base64.urlsafe_b64encode):
            full = enc(b"\0" * k + data)
            start = 4 if k else 0
            end = len(full) if (k + len(data)) % 3 == 0 else len(full) - 4
            frag = full[start:end]
            if len(frag) >= MIN_FRAGMENT_LEN:
                out.add(frag)
            if k == 0:  # standalone value, with and without padding
                out.add(full)
                out.add(full.rstrip(b"="))
    return out


def variants(secret: str, login: str | None = None) -> set[bytes]:
    raw = secret.encode("utf-8")
    out = {raw}
    if len(raw) < MIN_VARIANT_LEN:
        return out
    out.add(urllib.parse.quote(secret, safe="").encode())
    out.add(urllib.parse.quote_plus(secret).encode())
    out.add(json.dumps(secret)[1:-1].encode())
    hx = binascii.hexlify(raw)
    out.update({hx, hx.upper()})
    out.update(_b64_fragments(raw))
    if login:  # HTTP Basic auth header
        out.add(base64.b64encode(f"{login}:{secret}".encode()))
    return {v for v in out if v}


class Redactor:
    """Replaces every pattern with its label. Holds back the last
    ``maxlen - 1`` bytes of each stream so a secret split across reads is
    still caught; never emits a prefix of a secret."""

    def __init__(self, patterns: dict[bytes, bytes]):
        # longest first so a raw value inside a longer encoding is not split
        items = sorted(patterns.items(), key=lambda kv: len(kv[0]), reverse=True)
        self._labels = dict(items)
        self._re = re.compile(b"|".join(re.escape(p) for p, _ in items)) if items else None
        self._hold = max((len(p) for p in patterns), default=1) - 1

    def scrub(self, data: bytes) -> bytes:
        if self._re is None:
            return data
        return self._re.sub(lambda m: self._labels[m.group(0)], data)

    def stream(self, src: BinaryIO, dst: BinaryIO, chunk: int = 65536) -> None:
        import os

        fd = src.fileno()
        buf = b""
        while True:
            data = os.read(fd, chunk)
            if not data:
                break
            buf = self.scrub(buf + data)
            if len(buf) > self._hold:
                cut = len(buf) - self._hold
                dst.write(buf[:cut])
                dst.flush()
                buf = buf[cut:]
        if buf:
            dst.write(self.scrub(buf))
            dst.flush()
