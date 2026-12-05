"""Minimal client for the KeePassXC browser-integration protocol.

Talks to a running KeePassXC through ``keepassxc-proxy`` over stdio using the
native-messaging framing (4-byte little-endian length + UTF-8 JSON). From WSL
the Windows ``keepassxc-proxy.exe`` can be spawned directly: it forwards to the
KeePassXC named pipe, so nothing is exposed on the network.

Spec: https://github.com/keepassxreboot/keepassxc-browser/blob/develop/keepassxc-protocol.md
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import struct
import subprocess
from dataclasses import dataclass
from typing import Any

from nacl.public import Box, PrivateKey, PublicKey
from nacl.utils import random as nacl_random

NONCE_SIZE = 24

WSL_PROXY_CANDIDATES = (
    "/mnt/c/Program Files/KeePassXC/keepassxc-proxy.exe",
    "/mnt/c/Program Files (x86)/KeePassXC/keepassxc-proxy.exe",
)

# errorCode values from KeePassXC's BrowserAction.h
ERR_DATABASE_LOCKED = 1
ERR_ACTION_CANCELLED_OR_DENIED = 6
ERR_ASSOCIATION_FAILED = 9
ERR_NO_LOGINS_FOUND = 15


class ProtocolError(Exception):
    def __init__(self, message: str, code: int | None = None):
        super().__init__(message)
        self.code = code


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(data: str) -> bytes:
    return base64.b64decode(data)


def increment_nonce(nonce: bytes) -> bytes:
    """libsodium ``sodium_increment``: little-endian +1 with carry."""
    out = bytearray(nonce)
    carry = 1
    for i in range(len(out)):
        carry += out[i]
        out[i] = carry & 0xFF
        carry >>= 8
    return bytes(out)


def find_proxy() -> str:
    env = os.environ.get("KPXC_PROXY")
    if env:
        return env
    for cand in WSL_PROXY_CANDIDATES:
        if os.path.exists(cand):
            return cand
    found = shutil.which("keepassxc-proxy") or shutil.which("keepassxc-proxy.exe")
    if found:
        return found
    raise ProtocolError(
        "keepassxc-proxy not found; set KPXC_PROXY to its path "
        "(on Windows it ships next to KeePassXC.exe)"
    )


@dataclass
class Association:
    """A saved association with one database. ``id_key`` is the identity key
    pair; only its public half is ever sent to KeePassXC."""

    id: str
    id_key_private: bytes
    db_hash: str

    @property
    def id_key_public_b64(self) -> str:
        return b64e(bytes(PrivateKey(self.id_key_private).public_key))

    def to_json(self) -> dict[str, str]:
        return {"id": self.id, "idKey": b64e(self.id_key_private), "hash": self.db_hash}

    @classmethod
    def from_json(cls, d: dict[str, str]) -> "Association":
        return cls(id=d["id"], id_key_private=b64d(d["idKey"]), db_hash=d.get("hash", ""))


class Client:
    def __init__(self, proxy: str | None = None):
        self.proxy = proxy or find_proxy()
        self._proc: subprocess.Popen[bytes] | None = None
        self._key = PrivateKey.generate()
        self._client_id = b64e(nacl_random(NONCE_SIZE))
        self._box: Box | None = None
        self.version: str | None = None

    # ---- transport -------------------------------------------------------
    def __enter__(self) -> "Client":
        self.connect()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def connect(self) -> None:
        self._proc = subprocess.Popen(
            [self.proxy],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        self._change_public_keys()

    def close(self) -> None:
        if self._proc is not None:
            try:
                self._proc.stdin.close()  # type: ignore[union-attr]
            except OSError:
                pass
            try:
                self._proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self._proc.kill()
            self._proc = None

    def _write(self, msg: dict[str, Any]) -> None:
        assert self._proc and self._proc.stdin
        data = json.dumps(msg).encode("utf-8")
        self._proc.stdin.write(struct.pack("<I", len(data)) + data)
        self._proc.stdin.flush()

    def _read(self) -> dict[str, Any]:
        assert self._proc and self._proc.stdout
        header = self._proc.stdout.read(4)
        if len(header) < 4:
            raise ProtocolError(
                "keepassxc-proxy closed the connection; is KeePassXC running "
                "with browser integration enabled?"
            )
        (length,) = struct.unpack("<I", header)
        body = self._proc.stdout.read(length)
        return json.loads(body)

    def _read_reply(self, action: str) -> dict[str, Any]:
        # KeePassXC may push unsolicited signals (database-locked/unlocked).
        while True:
            msg = self._read()
            if msg.get("action") in ("database-locked", "database-unlocked"):
                continue
            return msg

    # ---- handshake -------------------------------------------------------
    def _change_public_keys(self) -> None:
        nonce = nacl_random(NONCE_SIZE)
        self._write(
            {
                "action": "change-public-keys",
                "publicKey": b64e(bytes(self._key.public_key)),
                "nonce": b64e(nonce),
                "clientID": self._client_id,
            }
        )
        resp = self._read_reply("change-public-keys")
        if resp.get("success") != "true" or "publicKey" not in resp:
            raise ProtocolError(f"change-public-keys failed: {resp.get('error', resp)}")
        self._check_nonce(nonce, resp)
        self.version = resp.get("version")
        self._box = Box(self._key, PublicKey(b64d(resp["publicKey"])))

    @staticmethod
    def _check_nonce(sent: bytes, resp: dict[str, Any]) -> None:
        got = resp.get("nonce")
        if got is not None and b64d(got) != increment_nonce(sent):
            raise ProtocolError("response nonce mismatch (possible replay)")

    # ---- encrypted request ----------------------------------------------
    def request(self, action: str, payload: dict[str, Any] | None = None,
                trigger_unlock: bool = False) -> dict[str, Any]:
        assert self._box is not None
        inner = {"action": action, **(payload or {})}
        nonce = nacl_random(NONCE_SIZE)
        if "nonce" in inner:  # set-login carries the nonce inside too
            inner["nonce"] = b64e(nonce)
        encrypted = self._box.encrypt(json.dumps(inner).encode("utf-8"), nonce)
        outer: dict[str, Any] = {
            "action": action,
            "message": b64e(encrypted.ciphertext),
            "nonce": b64e(nonce),
            "clientID": self._client_id,
        }
        if trigger_unlock:
            outer["triggerUnlock"] = "true"
        self._write(outer)
        resp = self._read_reply(action)
        if "message" not in resp:
            raise ProtocolError(
                resp.get("error", f"{action} failed"),
                _int_or_none(resp.get("errorCode")),
            )
        self._check_nonce(nonce, resp)
        plain = self._box.decrypt(b64d(resp["message"]), b64d(resp["nonce"]))
        data = json.loads(plain)
        # set-login reports its result as error: "success" | "error"
        if data.get("success") == "false" or "errorCode" in data or data.get("error") == "error":
            raise ProtocolError(
                data.get("error") or f"{action} failed", _int_or_none(data.get("errorCode"))
            )
        return data

    # ---- actions ---------------------------------------------------------
    def associate(self) -> Association:
        id_key = PrivateKey.generate()
        data = self.request(
            "associate",
            {"key": b64e(bytes(self._key.public_key)), "idKey": b64e(bytes(id_key.public_key))},
            trigger_unlock=True,
        )
        return Association(id=data["id"], id_key_private=bytes(id_key), db_hash=data.get("hash", ""))

    def test_associate(self, assoc: Association) -> dict[str, Any]:
        return self.request(
            "test-associate", {"id": assoc.id, "key": assoc.id_key_public_b64},
            trigger_unlock=True,
        )

    def authenticate(self, assocs: list[Association]) -> Association:
        """KeePassXC only serves a connection after a successful
        test-associate on it. Returns the association that matched."""
        last: ProtocolError | None = None
        for a in assocs:
            try:
                self.test_associate(a)
                return a
            except ProtocolError as e:
                last = e
        raise ProtocolError(
            "none of the saved associations is accepted by the open database; "
            "run `kpxc-env associate`", last.code if last else None,
        )

    def database_hash(self) -> str:
        return self.request("get-databasehash", trigger_unlock=True)["hash"]

    def get_logins(self, url: str, assocs: list[Association]) -> list[dict[str, Any]]:
        try:
            data = self.request(
                "get-logins",
                {"url": url, "keys": [{"id": a.id, "key": a.id_key_public_b64} for a in assocs]},
                trigger_unlock=True,
            )
        except ProtocolError as e:
            if e.code == ERR_NO_LOGINS_FOUND:
                return []
            raise
        return list(data.get("entries") or [])

    def create_group(self, path: str) -> str:
        return self.request("create-new-group", {"groupName": path})["uuid"]

    def set_login(self, *, url: str, login: str, password: str, assoc: Association,
                  group: str, group_uuid: str, uuid: str | None = None) -> None:
        payload: dict[str, Any] = {
            "url": url,
            "submitUrl": url,
            "id": assoc.id,
            "nonce": "",  # replaced in request()
            "login": login,
            "password": password,
            "group": group,
            "groupUuid": group_uuid,
            "downloadFavicon": "false",
        }
        if uuid:
            payload["uuid"] = uuid
        self.request("set-login", payload)

    def delete_entry(self, uuid: str) -> None:
        if self.request("delete-entry", {"uuid": uuid}).get("success") != "true":
            raise ProtocolError("delete-entry was refused")


def _int_or_none(v: Any) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None
