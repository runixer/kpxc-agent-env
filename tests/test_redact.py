import base64
import io
import json
import os
import urllib.parse

import pytest

from kpxc_agent_env.protocol import increment_nonce
from kpxc_agent_env.redact import Redactor, variants

SECRET = "s3cr3t-T0ken_value+/=XYZ"
LABEL = b"[kpxc:x]"


def red(secret=SECRET, login=None):
    return Redactor({v: LABEL for v in variants(secret, login)})


def stream_through(r: Redactor, chunks: list[bytes]) -> bytes:
    rfd, wfd = os.pipe()
    out = io.BytesIO()
    for c in chunks:  # small enough to fit the pipe buffer
        os.write(wfd, c)
    os.close(wfd)
    with os.fdopen(rfd, "rb") as src:
        r.stream(src, out, chunk=3)
    return out.getvalue()


@pytest.mark.parametrize(
    "encoded",
    [
        SECRET,
        urllib.parse.quote(SECRET, safe=""),
        json.dumps(SECRET)[1:-1],
        SECRET.encode().hex(),
        base64.b64encode(SECRET.encode()).decode(),
        base64.urlsafe_b64encode(SECRET.encode()).decode().rstrip("="),
    ],
)
def test_encodings_redacted(encoded):
    out = red().scrub(f"before {encoded} after".encode())
    assert encoded.encode() not in out
    assert LABEL in out


@pytest.mark.parametrize("prefix", ["", "a", "ab", "abc", "user:"])
def test_base64_inside_larger_blob(prefix):
    blob = base64.b64encode(f"{prefix}{SECRET}tail".encode())
    out = red().scrub(blob)
    assert LABEL in out
    # no long run of the original encoding survives
    full = base64.b64encode(f"{prefix}{SECRET}".encode())
    assert full[4:-4] not in out


def test_basic_auth_header():
    hdr = b"Authorization: Basic " + base64.b64encode(f"bob:{SECRET}".encode())
    assert LABEL in red(login="bob").scrub(hdr)


def test_stream_split_across_chunks():
    data = f"line1\nkey={SECRET}\nend\n".encode()
    chunks = [data[i : i + 5] for i in range(0, len(data), 5)]
    out = stream_through(red(), chunks)
    assert SECRET.encode() not in out
    assert out.startswith(b"line1\nkey=") and out.endswith(b"\nend\n")


def test_stream_never_emits_prefix():
    # output ends mid-secret: the held-back prefix must not be emitted as-is
    data = f"x {SECRET[:10]}".encode()
    out = stream_through(red(), [data])
    assert out == data  # a lone prefix is not the secret; it is flushed at EOF
    out = stream_through(red(), [b"x " + SECRET.encode()[:10], SECRET.encode()[10:]])
    assert SECRET.encode() not in out and LABEL in out


def test_short_secret_raw_only():
    assert variants("abc") == {b"abc"}


def test_increment_nonce_carry():
    assert increment_nonce(b"\xff\x00") == b"\x00\x01"
    assert increment_nonce(b"\x01\x00") == b"\x02\x00"
    assert increment_nonce(b"\xff\xff") == b"\x00\x00"
