#!/usr/bin/env python3
"""Metadata-only inventory of a .kdbx: structure, hygiene, password reuse.

Reads the master password from the first line of stdin (feed it with
`kpxc-env run --stdin REF -- ...`). Prints no secret values: passwords, notes,
custom attribute values and attachment contents stay inside this process.
Only lengths, character-class estimates and reuse cluster ids leave it.

  kpxc-env run --stdin kdbx-master -- kpxc-env kdbx-inventory DB.kdbx \
      --keyfile KEY --json out.json [--compare OTHER.kdbx]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import string
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone

from pykeepass import PyKeePass

TOTP_KEYS = {"otp", "TOTP Seed", "TOTP Settings", "TimeOtp-Secret-Base32", "HmacOtp-Secret"}


def entropy_bits(pw: str) -> float:
    pool = 0
    if any(c in string.ascii_lowercase for c in pw):
        pool += 26
    if any(c in string.ascii_uppercase for c in pw):
        pool += 26
    if any(c in string.digits for c in pw):
        pool += 10
    if any(c in string.punctuation or c == " " for c in pw):
        pool += 33
    if any(ord(c) > 127 for c in pw):
        pool += 64
    if not pw or not pool:
        return 0.0
    # penalise heavy repetition: use distinct-char count as an upper bound
    return round(min(len(pw), len(set(pw)) * 1.5) * math.log2(pool), 1)


def group_path(g) -> str:
    parts = [p for p in (g.path or []) if p]
    return "/".join(parts) or "/"


def iso(dt) -> str | None:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d") if dt else None


def load(path: str, password: str, keyfile: str | None) -> PyKeePass:
    return PyKeePass(path, password=password, keyfile=keyfile)


def inventory(kp: PyKeePass) -> dict:
    recycle = kp.recyclebin_group
    rb_uuid = recycle.uuid if recycle else None
    pw_hash = {}
    entries = []
    for e in kp.entries:
        in_rb = False
        g = e.group
        while g is not None:
            if rb_uuid and g.uuid == rb_uuid:
                in_rb = True
                break
            g = g.parentgroup
        pw = e.password or ""
        custom = {k: v for k, v in (e.custom_properties or {}).items()}
        notes = e.notes or ""
        h = hashlib.sha256(pw.encode()).hexdigest() if pw else None
        rec = {
            "uuid": e.uuid.hex,
            "group": group_path(e.group),
            "recycled": in_rb,
            "title": e.title or "",
            "username": e.username or "",
            "url": e.url or "",
            "tags": list(e.tags or []),
            "created": iso(e.ctime),
            "modified": iso(e.mtime),
            "expires": iso(e.expiry_time) if e.expires else None,
            "pw_len": len(pw),
            "pw_bits": entropy_bits(pw),
            "pw_eq_username": bool(pw) and pw == (e.username or ""),
            "notes_len": len(notes),
            "notes_lines": notes.count("\n") + 1 if notes else 0,
            "otp": bool(e.otp) or any(k in TOTP_KEYS for k in custom),
            "custom_keys": sorted(k for k in custom if k not in TOTP_KEYS),
            "attachments": [{"name": a.filename, "bytes": len(a.data or b"")} for a in e.attachments],
            "history": len(e.history or []),
            "_h": h,
        }
        entries.append(rec)
        if h and not in_rb:
            pw_hash.setdefault(h, []).append(rec)

    # reuse clusters: id by size, then first title
    clusters = sorted((v for v in pw_hash.values() if len(v) > 1), key=lambda v: (-len(v), v[0]["title"]))
    for i, members in enumerate(clusters, 1):
        for r in members:
            r["reuse"] = f"R{i}"
    for r in entries:
        r.pop("_h")
        r.setdefault("reuse", None)

    groups = []
    for g in kp.groups:
        if g is kp.root_group:
            continue
        groups.append({
            "path": group_path(g),
            "uuid": g.uuid.hex,
            "entries": len(g.entries),
            "subgroups": len(g.subgroups),
            "notes_len": len(g.notes or ""),
        })
    return {"entries": entries, "groups": groups, "reuse_clusters": len(clusters),
            "recycle_bin": group_path(recycle) if recycle else None}


def compare(main: PyKeePass, other: PyKeePass) -> dict:
    a = {e.uuid: e for e in main.entries}
    b = {e.uuid: e for e in other.entries}
    only_other = [{"title": e.title, "group": group_path(e.group), "modified": iso(e.mtime)}
                  for u, e in b.items() if u not in a]
    newer_other = []
    for u, e in b.items():
        if u in a and e.mtime and a[u].mtime and e.mtime > a[u].mtime:
            changed = [f for f in ("title", "username", "password", "url", "notes")
                       if (getattr(e, f) or "") != (getattr(a[u], f) or "")]
            newer_other.append({"title": e.title, "group": group_path(e.group),
                                "other_modified": iso(e.mtime), "main_modified": iso(a[u].mtime),
                                "changed_fields": changed})
    return {"only_in_other": only_other, "newer_in_other": newer_other,
            "only_in_main": sum(1 for u in a if u not in b)}


def summary(inv: dict) -> str:
    E = [e for e in inv["entries"] if not e["recycled"]]
    out = []
    out.append(f"entries: {len(E)} live, {sum(e['recycled'] for e in inv['entries'])} in recycle bin; "
               f"groups: {len(inv['groups'])}; reuse clusters: {inv['reuse_clusters']}")
    by_group = Counter(e["group"] for e in E)
    out.append("\n## groups (live entries)")
    for g in sorted(inv["groups"], key=lambda g: g["path"]):
        out.append(f"  {g['path']}: {by_group.get(g['path'], 0)}"
                   + (f" (+{g['subgroups']} sub)" if g["subgroups"] else ""))
    out.append("\n## hygiene")
    out.append(f"  empty password: {sum(1 for e in E if e['pw_len'] == 0)}")
    out.append(f"  weak (<50 bits): {sum(1 for e in E if 0 < e['pw_bits'] < 50)}")
    out.append(f"  password == username: {sum(e['pw_eq_username'] for e in E)}")
    out.append(f"  in reuse clusters: {sum(1 for e in E if e['reuse'])}")
    out.append(f"  no URL: {sum(1 for e in E if not e['url'])}")
    out.append(f"  with TOTP: {sum(e['otp'] for e in E)}; with attachments: {sum(1 for e in E if e['attachments'])}")
    out.append(f"  expired: {sum(1 for e in E if e['expires'] and e['expires'] < datetime.now().strftime('%Y-%m-%d'))}")
    dup = Counter((e["title"].strip().lower(), e["username"].strip().lower()) for e in E)
    out.append(f"  duplicate title+username: {sum(c for c in dup.values() if c > 1)}")
    years = Counter((e["modified"] or "????")[:4] for e in E)
    out.append("  last modified by year: " + ", ".join(f"{y}: {c}" for y, c in sorted(years.items())))
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="kpxc-env kdbx-inventory",
                                 description="metadata-only inventory of a .kdbx (password on stdin)")
    ap.add_argument("db")
    ap.add_argument("--keyfile")
    ap.add_argument("--json", help="write full metadata here")
    ap.add_argument("--compare", help="another .kdbx with the same credentials")
    a = ap.parse_args(argv)
    password = sys.stdin.readline().rstrip("\r\n")
    kp = load(a.db, password, a.keyfile)
    inv = inventory(kp)
    if a.compare:
        inv["compare"] = compare(kp, load(a.compare, password, a.keyfile))
    del password
    if a.json:
        with open(a.json, "w") as f:
            json.dump(inv, f, ensure_ascii=False, indent=1)
    print(summary(inv))
    if a.compare:
        c = inv["compare"]
        print(f"\n## vs {a.compare}\n  only in other: {len(c['only_in_other'])}, "
              f"newer in other: {len(c['newer_in_other'])}, only in main: {c['only_in_main']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
