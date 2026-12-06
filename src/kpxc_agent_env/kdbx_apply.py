#!/usr/bin/env python3
"""Apply a reorganisation plan to a .kdbx, writing a NEW file and verifying it.

Master password: first line of stdin (`kpxc-env run --stdin REF -- ...`).
Never writes in place: --out must differ from the source.

Plan (JSON; uuids are hex, as in kdbx_inventory.py output). Steps run in this
order, so entry targets may name groups created or moved earlier:

{
  "purge_recycle_bin": true,                 # empty the bin's old content first
  "delete":  ["<uuid>", ...],                # hard delete (helper entries only)
  "trash":   ["<uuid>", ...],                # move to recycle bin (duplicates, junk)
  "move_groups":  [{"from": "Old/Path", "to_parent": "New/Parent"}],
  "move_entries": [{"uuid": "<uuid>", "to": "Group/Path"}],   # created if missing
  "retitle": [{"uuid": "<uuid>", "title": "new"}],
  "set_url": [{"uuid": "<uuid>", "url": "https://..."}],     # only if url empty
  "add_urls": [{"uuid": "<uuid>", "url": "http://192.168.1.2"}],  # KeePassXC "Additional URLs"
  "remove_empty_groups": true,
  "keep_groups": ["Group/Path", ...]          # never removed even if empty
}

Verification (refuses to save on failure, then re-checks the saved file):
every entry outside the old recycle bin survives unless listed in "delete",
and its password, username, notes, custom fields, attachments, OTP and history
length are byte-identical. The only custom fields a plan may change are the
additional URLs (KP2A_URL*), and only through "add_urls".

  kpxc-env run --stdin kdbx-master -- kpxc-env kdbx-apply SRC.kdbx --keyfile KEY --plan plan.json --out NEW.kdbx
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import base64
import uuid as uuidlib
from datetime import datetime, timezone

from lxml import etree
from pykeepass import PyKeePass


def gpath(g) -> str:
    return "/".join(p for p in (g.path or []) if p) or "/"


URL_KEY = "KP2A_URL"  # KeePassXC (and KP2A) store additional URLs as KP2A_URL, KP2A_URL_1, ...


def is_url_key(k: str) -> bool:
    return k == URL_KEY or (k.startswith(URL_KEY + "_") and k[len(URL_KEY) + 1:].isdigit())


def extra_urls(e) -> list[str]:
    return [v for k, v in sorted((e.custom_properties or {}).items()) if is_url_key(k)]


def fingerprint(e) -> str:
    h = hashlib.sha256()
    props = {k: v for k, v in (e.custom_properties or {}).items() if not is_url_key(k)}
    parts = (
        e.password, e.username, e.notes, e.otp,
        repr(sorted(props.items())),
        repr([(a.filename, hashlib.sha256(a.data or b"").hexdigest()) for a in e.attachments]),
        str(len(e.history or [])),
    )
    for v in parts:
        h.update((v or "").encode() + b"\0")
    return h.hexdigest()


def snapshot(kp: PyKeePass) -> tuple[dict, set]:
    rb = kp.recyclebin_group
    return ({e.uuid.hex: fingerprint(e) for e in kp.entries},
            {e.uuid.hex for e in rb.entries} if rb else set())


def ensure_group(kp: PyKeePass, path: str):
    g = kp.root_group
    for part in [p for p in path.split("/") if p]:
        nxt = next((s for s in g.subgroups if s.name == part), None)
        g = nxt or kp.add_group(g, part)
    return g


def group_by_path(kp: PyKeePass, path: str):
    return next((g for g in kp.groups if gpath(g) == path), None)


def entry(kp: PyKeePass, hexid: str):
    e = kp.find_entries(uuid=uuidlib.UUID(hex=hexid), first=True)
    if e is None:
        raise SystemExit(f"plan error: no entry {hexid}")
    return e


def mark_moved(kp: PyKeePass, el) -> None:
    """pykeepass leaves Times/LocationChanged alone on move; KeePassXC's
    merge uses it to decide which location wins."""
    lc = el._element.find("Times/LocationChanged")
    if lc is not None:
        lc.text = kp._encode_time(datetime.now(timezone.utc))


def record_deleted(kp: PyKeePass, el) -> None:
    """pykeepass never writes DeletedObjects. KeePass2 / KeePassDX / KP2A use
    them when syncing; KeePassXC only in the Synchronize merge mode (its
    default KeepNewer ignores deletions, so lock the GUI before swapping)."""
    root = kp.tree.getroot().find("Root")
    dels = root.find("DeletedObjects")
    if dels is None:
        dels = etree.SubElement(root, "DeletedObjects")
    d = etree.SubElement(dels, "DeletedObject")
    etree.SubElement(d, "UUID").text = base64.b64encode(el.uuid.bytes).decode()
    etree.SubElement(d, "DeletionTime").text = kp._encode_time(datetime.now(timezone.utc))


def apply(kp: PyKeePass, plan: dict, log: list[str]) -> None:
    rb = kp.recyclebin_group
    if plan.get("purge_recycle_bin") and rb is not None:
        log.append(f"purge bin: {len(rb.entries)} entries, {len(rb.subgroups)} groups")
        for e in rb.entries:
            record_deleted(kp, e)
        for g in rb.subgroups:
            record_deleted(kp, g)
        kp.empty_group(rb)
    for u in plan.get("delete", []):
        e = entry(kp, u); log.append(f"delete: {gpath(e.group)}/{e.title}")
        record_deleted(kp, e); kp.delete_entry(e)
    for u in plan.get("trash", []):
        e = entry(kp, u); log.append(f"trash: {gpath(e.group)}/{e.title}")
        kp.trash_entry(e); mark_moved(kp, e)
    for m in plan.get("move_groups", []):
        g = group_by_path(kp, m["from"])
        if g is None:
            raise SystemExit(f"plan error: no group {m['from']!r}")
        kp.move_group(g, ensure_group(kp, m["to_parent"])); mark_moved(kp, g)
        log.append(f"move group: {m['from']} -> {m['to_parent']}/{g.name}")
    for m in plan.get("move_entries", []):
        e = entry(kp, m["uuid"])
        kp.move_entry(e, ensure_group(kp, m["to"])); mark_moved(kp, e)
    if plan.get("move_entries"):
        log.append(f"move entries: {len(plan['move_entries'])}")
    for r in plan.get("retitle", []):
        e = entry(kp, r["uuid"]); log.append(f"retitle: {e.title!r} -> {r['title']!r}"); e.title = r["title"]
    n = 0
    for r in plan.get("set_url", []):
        e = entry(kp, r["uuid"])
        if not e.url:
            e.url = r["url"]; n += 1
    if n:
        log.append(f"set url: {n}")
    for r in plan.get("add_urls", []):
        e = entry(kp, r["uuid"]); url = r["url"]
        if url == e.url or url in extra_urls(e):
            log.append(f"add url: {e.title!r} already has {url}"); continue
        props = e.custom_properties or {}
        key = URL_KEY if URL_KEY not in props else next(
            f"{URL_KEY}_{i}" for i in range(1, 1000) if f"{URL_KEY}_{i}" not in props)
        e.set_custom_property(key, url)
        e.touch(modify=True)
        log.append(f"add url: {e.title!r} + {url}")
    if plan.get("remove_empty_groups"):
        keep = set(plan.get("keep_groups", []))
        changed = True
        while changed:
            changed = False
            for g in list(kp.groups):
                if g is kp.root_group or (rb is not None and g == rb):
                    continue
                p = gpath(g)
                if p in keep or (rb is not None and p.startswith(gpath(rb) + "/")):
                    continue
                if not g.entries and not g.subgroups:
                    record_deleted(kp, g); kp.delete_group(g)
                    log.append(f"remove empty group: {p}"); changed = True


def verify(before: dict, old_bin: set, after: dict, deleted: set) -> list[str]:
    errors = []
    lost = {u for u in before if u not in after and u not in old_bin}
    if lost - deleted:
        errors.append(f"entries lost that were not in 'delete': {sorted(lost - deleted)}")
    changed = [u for u in before if u in after and before[u] != after[u]]
    if changed:
        errors.append(f"secret fields changed in {len(changed)} entries: {changed[:5]}")
    return errors


def tree(kp: PyKeePass) -> list[str]:
    return [f"{gpath(g)}: {len(g.entries)}" for g in sorted(kp.groups, key=gpath)]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="kpxc-env kdbx-apply", description=__doc__.split("\n")[0])
    ap.add_argument("db")
    ap.add_argument("--keyfile")
    ap.add_argument("--plan", required=True)
    ap.add_argument("--out", help="write here (omit for a dry run)")
    a = ap.parse_args(argv)
    if a.out and os.path.abspath(a.out) == os.path.abspath(a.db):
        raise SystemExit("--out must not be the source file")
    plan = json.load(open(a.plan))
    pw = sys.stdin.readline().rstrip("\r\n")

    kp = PyKeePass(a.db, password=pw, keyfile=a.keyfile)
    before, old_bin = snapshot(kp)
    log: list[str] = []
    apply(kp, plan, log)
    after, _ = snapshot(kp)
    deleted = set(plan.get("delete", []))
    print("\n".join(log))
    print(f"\nentries: {len(before)} -> {len(after)}")
    print("\n## tree\n" + "\n".join(tree(kp)))
    errors = verify(before, old_bin, after, deleted)
    if errors:
        print("\nVERIFY FAILED (not saved):\n" + "\n".join(errors)); return 1
    if not a.out:
        print("\ndry run OK (use --out to write)"); return 0
    kp.save(filename=a.out)
    reopened = PyKeePass(a.out, password=pw, keyfile=a.keyfile)
    errors = verify(before, old_bin, snapshot(reopened)[0], deleted)
    if errors:
        print("\nSAVED FILE FAILED VERIFICATION:\n" + "\n".join(errors)); return 1
    print(f"\nsaved and re-verified: {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
