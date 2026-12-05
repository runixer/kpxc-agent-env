"""Association storage and audit log."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from .protocol import Association


def config_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return Path(base) / "kpxc-agent-env"


def state_dir() -> Path:
    base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
    return Path(base) / "kpxc-agent-env"


def association_path() -> Path:
    return config_dir() / "association.json"


def load_config() -> dict[str, Any]:
    """Optional ~/.config/kpxc-agent-env/config.json, e.g. {"group": "Infra/Agent"}."""
    p = config_dir() / "config.json"
    return json.loads(p.read_text()) if p.exists() else {}


def load_associations() -> list[Association]:
    p = association_path()
    if not p.exists():
        return []
    data = json.loads(p.read_text())
    return [Association.from_json(d) for d in data.get("associations", [])]


def save_associations(assocs: list[Association]) -> None:
    d = config_dir()
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    p = association_path()
    tmp = p.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"associations": [a.to_json() for a in assocs]}, f, indent=2)
    os.replace(tmp, p)


def audit(event: str, **fields: Any) -> None:
    """Append one JSON line. Never pass secret values here."""
    d = state_dir()
    d.mkdir(parents=True, exist_ok=True)
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "event": event, **fields}
    fd = os.open(d / "audit.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
