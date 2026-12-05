# kpxc-agent-env

Let an AI coding agent (Claude Code, Codex, …) **use** secrets from your
existing KeePassXC database **without seeing them**: values are injected into
a child process's environment (or a 0600 temp file) and scrubbed from its
output. The agent can also **create** entries with generated passwords that
nobody, including the agent, ever sees.

Built for the case none of the existing tools covered: **KeePassXC GUI on
Windows, agent in WSL2**. It also works on plain Linux and macOS: anywhere
`keepassxc-proxy` runs.

```console
$ kpxc-env run -e GITEA_TOKEN=gitea-token -- sh -c 'curl -sf -H "Authorization: token $GITEA_TOKEN" https://git.example/api/v1/user'
$ kpxc-env run -f PGPASSFILE=db-pass -- psql ...
$ kpxc-env new immich-db --length 40      # generated, stored in group "Agent", never printed
$ kpxc-env check gitea-token
gitea-token: entry 'gitea-token.agent.local' uuid=… password: length=40 sha256=e8fc88f8e2d9…
```

## How it works

- Speaks the **KeePassXC browser-integration protocol** (the one
  KeePassXC-Browser uses): NaCl-encrypted JSON over `keepassxc-proxy`'s
  stdio. From WSL the Windows `keepassxc-proxy.exe` is spawned directly. It
  forwards to KeePassXC's named pipe, so **no TCP bridge and nothing on the
  network**.
- **Your existing database, unlocked in the GUI.** No master password, no
  copy of the `.kdbx`, no keyfile.
- **Per-entry approval by KeePassXC itself.** The first time a secret is
  requested KeePassXC asks *"claude-wsl requests access to: …"*. Tick
  "Remember" for routine entries, leave it unticked for anything you want to
  approve every time. Revoke the whole client in *Settings → Browser
  Integration → Connected databases*.
- **Entries created by the agent** go to the `Agent` group and are
  auto-allowed for this client.

### Naming entries

The protocol finds entries by URL. A short `NAME` means the entry whose URL is
`https://NAME.agent.local` (what `kpxc-env new NAME` creates). For an
existing entry either add that URL to it (KeePassXC → entry → *Browser
Integration → Additional URLs*), or reference it by its real URL:
`-e TOKEN='https://git.example#My Gitea token'` (`#Title` picks one of several
matches). Append `::login` to take the username instead of the password.

> KeePassXC 2.8.0 is known to crash on browser requests touching entries with
> no URL. Give agent-visible entries a URL.

### Redaction

The child's stdout and stderr are streamed through a redactor that replaces the
value with `[kpxc:NAME]`, along with its URL-encoded, JSON-escaped, hex and
base64 forms (standard and URL-safe alphabets, at every byte alignment inside
a larger blob) and the HTTP Basic `login:password` header. The last
*len(longest pattern) − 1* bytes are held back, so a value split across reads
is still caught. Values shorter than 6 characters are redacted raw only.

`run` refuses to start if a secret's value already appears in the command
line. Every `associate`/`check`/`new`/`run` is appended to
`~/.local/state/kpxc-agent-env/audit.jsonl` (refs and argv, never values).

## Threat model, honestly

This protects against **accidental** disclosure: a secret echoed into the
transcript, a log, `ps`, shell history, or the agent's context, which the LLM
provider sees. It is **not** a sandbox against a deliberately hostile agent
running as your user. Such an agent can run
`kpxc-env run -e T=x -- sh -c 'echo "$T" | rev'` and no output filter catches
every transformation. It could also read the association key and talk to
KeePassXC directly.

What narrows that:

1. **KeePassXC's own dialog.** For entries that matter, don't tick "Remember".
   You see every request.
2. **The Claude Code guard hook** (`hooks/claude_pretooluse.py`) denies tool
   calls that touch the association file, `keepassxc-proxy`, the pipe, or the
   client internals. It's string matching: it stops accidents and lazy
   bypasses.
3. **The audit log and the transcript.** An attempt to exfiltrate is visible.

A real boundary would be a broker running as a different OS user that executes
commands itself. Out of scope for now.

## Install

```bash
uv tool install kpxc-agent-env            # or 'kpxc-agent-env[kdbx]' for the database tools
pipx install kpxc-agent-env               # works too
```

1. KeePassXC → *Settings → Browser Integration → Enable browser integration*.
   No browser checkbox is needed.
2. Unlock the database, then run `kpxc-env associate` and name the client in
   the dialog, e.g. `claude-wsl`.
3. `kpxc-env status` should print `association 'claude-wsl': ok`.

`keepassxc-proxy` is auto-detected in `C:\Program Files\KeePassXC` (from WSL)
and on `PATH`. Override it with `KPXC_PROXY=/path/to/keepassxc-proxy`.

### Claude Code guard hook

`~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Read|Edit|Write|Grep|Glob",
        "hooks": [{"type": "command", "command": "python3 /path/to/kpxc-agent-env/hooks/claude_pretooluse.py"}]
      }
    ]
  }
}
```

(The hook also blocks the agent from editing this repo's protocol internals,
so turn it off when developing kpxc-agent-env itself.)

## Agent skill and database tools

`skills/keepassxc/` is an [Agent Skills](https://agentskills.io) skill (Claude
Code, pi, Codex, …): how to use and create secrets with `kpxc-env`, plus
[tidy-database.md](skills/keepassxc/tidy-database.md), a step-by-step playbook
for auditing and reorganising a database while seeing metadata only. Install
for Claude Code with `ln -s "$PWD/skills/keepassxc" ~/.claude/skills/keepassxc`.

Database tools (install the extra: `uv tool install 'kpxc-agent-env[kdbx]'`; master password on stdin, e.g. via `kpxc-env run --stdin REF`):

- `kpxc-env kdbx-inventory`: metadata-only inventory. Groups, titles, URLs,
  usernames, dates, password length and strength estimate, password-reuse
  clusters (compared by hash in-process), OTP, attachment and custom-field
  names; `--compare` against a sync conflict copy.
- `kpxc-env kdbx-apply`: applies a JSON plan (move groups/entries by uuid,
  trash, delete, retitle, set URL, drop empty groups) to a **new** file. It
  refuses to save if any entry is lost unplanned or any secret field changes,
  and re-verifies the saved file. It also writes `LocationChanged` and
  `DeletedObjects`, which pykeepass skips.

## Development

```bash
uv sync && uv run pytest
```

Protocol reference:
[keepassxc-protocol.md](https://github.com/keepassxreboot/keepassxc-browser/blob/develop/keepassxc-protocol.md)
and KeePassXC's `src/browser/BrowserAction.cpp`. Two things the spec doesn't
mention: every connection must pass `test-associate` before other requests
(otherwise errorCode 8), and `set-login` reports its result as
`"error": "success"`.

## Prior art

[derN3rd/agent-keepassxc](https://github.com/derN3rd/agent-keepassxc) (macOS/Linux, excellent redaction),
[yarrasys/kdbx](https://github.com/yarrasys/kdbx) (per-project vaults, PreToolUse guard),
[MaximilianGaedig/kpxc-mcp](https://github.com/MaximilianGaedig/kpxc-mcp) (per-entry command policy),
[tuaris/keepassxc-mcp](https://github.com/tuaris/keepassxc-mcp) (Windows pipe bridge).

## License

MIT
