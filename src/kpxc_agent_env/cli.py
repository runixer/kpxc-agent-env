"""kpxc-env: hand KeePassXC secrets to commands without showing them.

  kpxc-env associate                       pair with the open database (KeePassXC asks you)
  kpxc-env status                          proxy, version, association check
  kpxc-env check REF                       does it resolve? length + sha256 prefix only
  kpxc-env new NAME [--length N]           create an entry with a generated password
  kpxc-env new NAME --stdin                ...or with a value read from stdin (e.g. an API token)
  kpxc-env run -e VAR=REF [-f VAR=REF] -- CMD [ARGS...]

REF is either a short NAME (an entry whose URL is https://NAME.agent.local,
the convention for entries made by `new`) or a full URL, optionally followed
by '#Entry title' to pick one of several matches. Append '::login' to take
the username instead of the password.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import secrets
import shutil
import signal
import string
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass
from typing import Any

from . import __version__
from .protocol import Association, Client, ProtocolError, find_proxy
from .redact import Redactor, variants
from .store import audit, association_path, load_associations, load_config, save_associations

NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
AGENT_DOMAIN = "agent.local"
DEFAULT_GROUP = "Agent"
MIN_ARGV_CHECK = 4


class UsageError(Exception):
    pass


@dataclass(frozen=True)
class Ref:
    text: str
    url: str
    title: str | None
    field: str  # "password" | "login"

    @property
    def short_name(self) -> str | None:
        host = self.url.removeprefix("https://").split("/")[0]
        if host.endswith("." + AGENT_DOMAIN):
            return host[: -len(AGENT_DOMAIN) - 1]
        return None


def name_to_url(name: str) -> str:
    return f"https://{name}.{AGENT_DOMAIN}"


def parse_ref(text: str) -> Ref:
    body, field = text, "password"
    if "::" in text:
        body, field = text.rsplit("::", 1)
        if field not in ("password", "login"):
            raise UsageError(f"{text!r}: field must be 'password' or 'login'")
    title = None
    if "://" in body:
        if "#" in body:
            body, title = body.split("#", 1)
        return Ref(text, body, title, field)
    if not NAME_RE.match(body):
        raise UsageError(f"{text!r}: a short name must match {NAME_RE.pattern}")
    return Ref(text, name_to_url(body), None, field)


def parse_binding(spec: str) -> tuple[str, Ref]:
    if "=" not in spec:
        raise UsageError(f"{spec!r}: expected VAR=REF")
    var, ref = spec.split("=", 1)
    if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", var):
        raise UsageError(f"{var!r} is not a valid environment variable name")
    return var, parse_ref(ref)


def require_associations() -> list[Association]:
    assocs = load_associations()
    if not assocs:
        raise UsageError("not associated yet: run `kpxc-env associate` first")
    return assocs


def pick_entry(ref: Ref, entries: list[dict[str, Any]]) -> dict[str, Any]:
    if ref.title is not None:
        entries = [e for e in entries if e.get("name") == ref.title]
    if not entries:
        raise UsageError(
            f"{ref.text}: no entry found (missing, access denied in KeePassXC, "
            "or the database is locked)"
        )
    if len(entries) > 1:
        names = ", ".join(repr(e.get("name", "?")) for e in entries)
        raise UsageError(f"{ref.text}: {len(entries)} entries match ({names}); add '#Title'")
    return entries[0]


def resolve(client: Client, assocs: list[Association], refs: list[Ref]) -> dict[Ref, dict[str, Any]]:
    client.authenticate(assocs)
    by_url: dict[str, list[dict[str, Any]]] = {}
    out: dict[Ref, dict[str, Any]] = {}
    for ref in refs:
        if ref.url not in by_url:
            by_url[ref.url] = client.get_logins(ref.url, assocs)
        out[ref] = pick_entry(ref, by_url[ref.url])
    return out


# ---- commands -------------------------------------------------------------

def cmd_associate(args: argparse.Namespace) -> int:
    assocs = load_associations()
    with Client() as c:
        print("Waiting for KeePassXC: name this client in its dialog (e.g. 'claude-wsl')...",
              file=sys.stderr)
        a = c.associate()
    assocs = [x for x in assocs if x.db_hash != a.db_hash] + [a]
    save_associations(assocs)
    audit("associate", id=a.id, db_hash=a.db_hash)
    print(f"associated as {a.id!r}; key saved to {association_path()}")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    print(f"kpxc-env {__version__}")
    print(f"proxy:   {find_proxy()}")
    assocs = load_associations()
    with Client() as c:
        print(f"keepassxc: {c.version}")
        for a in assocs:
            try:
                c.test_associate(a)
                state = "ok"
            except ProtocolError as e:
                state = f"FAILED ({e})"
            print(f"association {a.id!r}: {state}")
    if not assocs:
        print("no associations: run `kpxc-env associate`")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    ref = parse_ref(args.ref)
    assocs = require_associations()
    with Client() as c:
        entry = resolve(c, assocs, [ref])[ref]
    value = entry.get(ref.field) or ""
    digest = hashlib.sha256(value.encode()).hexdigest()[:12]
    audit("check", ref=ref.text, found=True)
    print(f"{ref.text}: entry {entry.get('name')!r} uuid={entry.get('uuid', '?')} "
          f"{ref.field}: length={len(value)} sha256={digest}…")
    return 0


def generate_password(length: int, symbols: bool) -> str:
    alphabet = string.ascii_letters + string.digits + ("-_.~!@#%^*+=" if symbols else "")
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if any(c.islower() for c in pw) and any(c.isupper() for c in pw) and any(c.isdigit() for c in pw):
            return pw


def cmd_new(args: argparse.Namespace) -> int:
    if not NAME_RE.match(args.name):
        raise UsageError(f"{args.name!r}: name must match {NAME_RE.pattern}")
    if args.stdin:
        if sys.stdin.isatty():
            raise UsageError("--stdin: pipe the value in, it is never echoed")
        password = sys.stdin.readline().rstrip("\r\n")
        if len(password) < 16:
            raise UsageError(f"--stdin: value too short ({len(password)} chars, need 16+)")
    elif args.length < 16:
        raise UsageError("--length must be at least 16")
    url = name_to_url(args.name)
    args.group = args.group or load_config().get("group") or DEFAULT_GROUP
    assocs = require_associations()
    with Client() as c:
        assoc = c.authenticate(assocs)
        existing = c.get_logins(url, assocs)
        if existing:
            raise UsageError(f"{args.name}: entry already exists ({len(existing)} match)")
        group_uuid = c.create_group(args.group)
        if not args.stdin:
            password = generate_password(args.length, args.symbols)
        c.set_login(url=url, login=args.login or args.name, password=password,
                    assoc=assoc, group=args.group, group_uuid=group_uuid)
    audit("new", name=args.name, group=args.group, length=len(password),
          source="stdin" if args.stdin else "generated")
    print(f"created {args.name!r} in group {args.group!r} (url {url}, password length {len(password)})")
    return 0


SHELLS = {"sh", "bash", "zsh", "dash", "fish", "ksh"}


def cmd_run(args: argparse.Namespace) -> int:
    cmd = args.command
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        raise UsageError("nothing to run: kpxc-env run -e VAR=REF -- CMD [ARGS...]")
    env_b = [parse_binding(s) for s in args.env]
    file_b = [parse_binding(s) for s in args.file]
    stdin_ref = parse_ref(args.stdin) if args.stdin else None
    if not env_b and not file_b and not stdin_ref:
        raise UsageError("give at least one -e VAR=REF, -f VAR=REF or --stdin REF")
    vars_seen = [v for v, _ in env_b + file_b]
    if len(set(vars_seen)) != len(vars_seen):
        raise UsageError("a variable is bound twice")

    assocs = require_associations()
    refs = list({r for _, r in env_b + file_b} | ({stdin_ref} if stdin_ref else set()))
    with Client() as c:
        entries = resolve(c, assocs, refs)

    values: dict[Ref, str] = {}
    patterns: dict[bytes, bytes] = {}
    for ref in refs:
        entry = entries[ref]
        val = entry.get(ref.field) or ""
        if not val:
            raise UsageError(f"{ref.text}: {ref.field} is empty")
        values[ref] = val
        label = f"[kpxc:{ref.short_name or entry.get('name') or ref.text}]".encode()
        for v in variants(val, entry.get("login") if ref.field == "password" else None):
            patterns.setdefault(v, label)

    # A secret in argv means the caller already has it (or is about to leak
    # it via /proc/*/cmdline). Refuse rather than run.
    for ref, val in values.items():
        if len(val) >= MIN_ARGV_CHECK and any(val in a for a in cmd):
            audit("run-refused", reason="secret in argv", ref=ref.text)
            raise UsageError(f"{ref.text}: its value appears in the command line; refusing")

    env = os.environ.copy()
    for var, ref in env_b:
        env[var] = values[ref]
    tmpdir = tempfile.mkdtemp(prefix="kpxc-env-") if file_b else None
    try:
        for var, ref in file_b:
            assert tmpdir
            path = os.path.join(tmpdir, var)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(values[ref])
            env[var] = path
        stdin_data = (values[stdin_ref] + "\n").encode() if stdin_ref else None
        return _spawn(cmd, env, Redactor(patterns), refs, stdin_data)
    finally:
        if tmpdir:
            shutil.rmtree(tmpdir, ignore_errors=True)


def _feed_stdin(proc: subprocess.Popen[bytes], first: bytes) -> None:
    """Secret line first, then whatever our own stdin carries (e.g. a
    command script for an interactive tool), then EOF."""
    assert proc.stdin
    try:
        proc.stdin.write(first)
        proc.stdin.flush()
        if not sys.stdin.isatty():
            fd = sys.stdin.fileno()
            while data := os.read(fd, 65536):
                proc.stdin.write(data)
                proc.stdin.flush()
    except (BrokenPipeError, OSError):
        pass
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass


def _spawn(cmd: list[str], env: dict[str, str], redactor: Redactor, refs: list[Ref],
           stdin_data: bytes | None = None) -> int:
    try:
        proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                stdin=subprocess.PIPE if stdin_data is not None else None)
    except FileNotFoundError:
        raise UsageError(f"command not found: {cmd[0]}")
    if stdin_data is not None:
        threading.Thread(target=_feed_stdin, args=(proc, stdin_data), daemon=True).start()

    def forward(signum: int, _frame: object) -> None:
        proc.send_signal(signum)

    old = {s: signal.signal(s, forward) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    threads = [
        threading.Thread(target=redactor.stream, args=(proc.stdout, sys.stdout.buffer), daemon=True),
        threading.Thread(target=redactor.stream, args=(proc.stderr, sys.stderr.buffer), daemon=True),
    ]
    for t in threads:
        t.start()
    rc = proc.wait()
    for t in threads:
        t.join()
    for s, h in old.items():
        signal.signal(s, h)
    audit("run", refs=[r.text for r in refs], argv=cmd, exit=rc,
          shell=os.path.basename(cmd[0]) in SHELLS)
    return rc if rc >= 0 else 128 - rc


def cmd_kdbx(args: argparse.Namespace) -> int:
    try:
        if args.cmd == "kdbx-inventory":
            from . import kdbx_inventory as mod
        else:
            from . import kdbx_apply as mod
    except ImportError as e:
        raise UsageError(f"{e}; install the extra: uv tool install 'kpxc-agent-env[kdbx]'")
    return mod.main(args.rest)


# ---- entry point ------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="kpxc-env", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"kpxc-env {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("associate", help="pair with the open KeePassXC database").set_defaults(fn=cmd_associate)
    sub.add_parser("status", help="show proxy, version and association state").set_defaults(fn=cmd_status)

    sp = sub.add_parser("check", help="resolve a REF and show length + hash prefix only")
    sp.add_argument("ref")
    sp.set_defaults(fn=cmd_check)

    sp = sub.add_parser("new", help="create an entry with a generated password")
    sp.add_argument("name")
    sp.add_argument("--length", type=int, default=32)
    sp.add_argument("--symbols", action="store_true", help="include punctuation")
    sp.add_argument("--stdin", action="store_true",
                    help="store the first line of stdin instead of generating (never echoed)")
    sp.add_argument("--login", help="username (default: NAME)")
    sp.add_argument("--group", default=None,
                    help=f"target group path (default: 'group' in config.json, else {DEFAULT_GROUP!r})")
    sp.set_defaults(fn=cmd_new)

    sp = sub.add_parser("run", help="run a command with secrets in its environment")
    sp.add_argument("-e", "--env", action="append", default=[], metavar="VAR=REF",
                    help="put the secret into $VAR")
    sp.add_argument("-f", "--file", action="append", default=[], metavar="VAR=REF",
                    help="write the secret to a 0600 temp file, put its path into $VAR")
    sp.add_argument("--stdin", metavar="REF",
                    help="write the secret as the first line of the child's stdin, then pass our stdin through")
    sp.add_argument("command", nargs=argparse.REMAINDER)
    sp.set_defaults(fn=cmd_run)

    for name, hlp in (("kdbx-inventory", "metadata-only audit of a .kdbx file (needs [kdbx] extra)"),
                      ("kdbx-apply", "apply a verified reorganisation plan to a copy of a .kdbx (needs [kdbx] extra)")):
        sp = sub.add_parser(name, help=hlp, add_help=False)
        sp.add_argument("rest", nargs=argparse.REMAINDER)
        sp.set_defaults(fn=cmd_kdbx)
    return p


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in ("kdbx-inventory", "kdbx-apply"):
        # hand the rest over untouched: argparse REMAINDER drops leading options
        args = argparse.Namespace(cmd=argv[0], rest=argv[1:], fn=cmd_kdbx)
    else:
        args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except UsageError as e:
        print(f"kpxc-env: {e}", file=sys.stderr)
        return 2
    except ProtocolError as e:
        code = f" (code {e.code})" if e.code is not None else ""
        print(f"kpxc-env: KeePassXC: {e}{code}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
