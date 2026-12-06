---
name: keepassxc
description: >-
  Use secrets from the user's KeePassXC database without seeing them, create
  new secrets with generated passwords, and audit or reorganise the database
  (inventory, duplicates, password reuse, group structure) with metadata only.
  Use when a task needs a password, token or key that lives in KeePassXC
  ("возьми токен из кипаса", "use the API key from KeePass", "заведи пароль
  для сервиса"), or when the user asks to tidy, sort, audit or clean up their
  KeePass/KeePassXC database ("приведи в порядок базу", "посмотри что у меня
  в кипасе", "найди повторы паролей").
---

# KeePassXC via kpxc-env

`kpxc-env` talks to the running KeePassXC (browser-integration protocol via
`keepassxc-proxy`; from WSL it spawns the Windows `keepassxc-proxy.exe`).
The user approves each entry in KeePassXC's own dialog.

## Rules

- **Never print a secret value.** No `echo $VAR`, no `cat` of temp files, no
  debugging output of env. Check presence with `kpxc-env check` (length and a
  sha256 prefix only).
- Do not read `~/.config/kpxc-agent-env/association.json` and do not talk to
  `keepassxc-proxy` directly: that skips redaction and the audit log.
- If a value does show up in output by accident, tell the user which entry, so
  they can rotate it.
- `kpxc-env check NAME` fails with "no entry found" for three reasons: the entry
  is missing, access was denied in the dialog, or the database is locked. Ask
  the user which one; don't retry in a loop (every retry pops a dialog).

## Using a secret

A REF is a short `NAME` (an entry with URL `https://NAME.agent.local`) or a
full URL, optionally `URL#Entry title`. Append `::login` for the username.

```bash
kpxc-env status                                    # proxy, version, association ok?
kpxc-env check gitea-token                         # exists? length + hash prefix
kpxc-env run -e T=gitea-token -- sh -c 'curl -sf -H "Authorization: token $T" https://…'
kpxc-env run -f KEY=deploy-key -- ssh -i "$KEY" …  # 0600 temp file, removed after
kpxc-env run --stdin db-pass -- psql …             # secret as first stdin line, then our stdin
```

`$T` must be expanded by a shell **inside** `kpxc-env run` (hence `sh -c '…'`
with single quotes). Output is redacted to `[kpxc:NAME]`, including base64, hex,
URL and JSON forms.

To give the agent an existing entry, the user adds the Additional URL
`https://NAME.agent.local` to it in KeePassXC (entry → Browser Integration).

## Creating a secret

```bash
kpxc-env new immich-db --length 40        # generated locally, stored, never printed
kpxc-env run -e PW=immich-db -- <command that stores PW where it is needed>
```

A value made elsewhere (an API token a server prints) goes straight from the
pipe into a new entry, never through the terminal:

```bash
ssh host 'gitea admin user generate-access-token … --raw' | kpxc-env new gitea-x --stdin --login me
```

New entries go to the group from `~/.config/kpxc-agent-env/config.json`
(`{"group": "…"}`), default `Agent`. Entries created by this client are
pre-approved, so using one right after `new` shows no dialog.

## Auditing or reorganising the database

The browser protocol can't list groups' contents, move entries or rename them.
That needs the `.kdbx` file and the master password. Follow
[tidy-database.md](tidy-database.md) step by step.

The same goes for adding a URL to an existing entry (browser autofill on a
LAN device, or an agent name for an entry the user made). `set-login` in the
browser protocol updates only the username and password. Use a plan with only
`add_urls` and the backup, dry run, apply and swap steps from tidy-database.md.
Ask the user first which is easier for them: adding the URL by hand in
KeePassXC takes a minute, while the swap means locking the database.
