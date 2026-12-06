# Tidying a KeePassXC database

The flow that was used on a real database with 520 entries: inventory, proposal,
plan, dry run, apply to a copy, verify, swap. The agent sees metadata only. It
asks the user at two points: approving the structure, and locking the database
before the swap.

Tools: `kpxc-env kdbx-inventory` (read-only) and `kpxc-env kdbx-apply`
(writes a new file and verifies it). Both read the master password from the
first line of stdin and need the extra: `uv tool install 'kpxc-agent-env[kdbx]'`.

## 0. Find the database

Ask, or read KeePassXC's state file: on Windows
`%LOCALAPPDATA%\KeePassXC\keepassxc.ini` → `LastActiveDatabase`,
`LastOpenedDatabases`, and `LastKeyFiles` (which key file goes with which
database). From WSL that is `/mnt/c/Users/<user>/AppData/Local/KeePassXC/`.
`LastChallengeResponse` shows whether a YubiKey is involved.

Note whether the file sits in a synced folder (Yandex.Disk, Dropbox,
Syncthing). Sync conflict copies such as `name (копия с компьютера X).kdbx`
are worth comparing with `--compare` (step 2).

## 1. Master password without showing it

The user keeps the master password in their head. Ask them to create a
**temporary** entry:

- title `kdbx-master`, password = the master password,
- URL `https://kdbx-master.agent.local`, then save the database.

On first use KeePassXC asks for access. Several runs follow, and the entry is
deleted at the end, so ticking "Remember" is fine here. Delete the entry in
the apply plan (step 5).

## 2. Backup, snapshot, inventory

```bash
B=<backup dir outside the synced folder>; S=<private scratch dir>
cp -p "$DB" "$B/$(basename "$DB" .kdbx)-$(date +%Y%m%d-%H%M%S).kdbx"
cp "$DB" "$S/main.kdbx"; cp "$KEYFILE" "$S/key"; chmod 600 "$S"/*
kpxc-env run --stdin kdbx-master -- \
  kpxc-env kdbx-inventory "$S/main.kdbx" --keyfile "$S/key" --json "$S/inv.json" \
  [--compare "$S/conflict.kdbx"]
```

The summary lists groups, empty and weak passwords, reuse clusters (`R1`,
`R2`, …: the same password, compared by hash inside the process), entries
without a URL, duplicates, and modification years. `inv.json` has one record
per entry: uuid, group, title, username, url, dates, `pw_len`, `pw_bits`,
`reuse`, OTP, attachment names, custom field **names**, notes length.

Read `inv.json` group by group. Watch out for:

- Usernames can hold sensitive data (card numbers, phones). Tell the user
  before printing listings if that matters to them.
- Seed phrases and recovery codes show up as custom field names (`seed`) or
  long notes. Mention them, but never move them out of the database.
- Entries with `{REF:…}` in the username reference another entry. Moving them
  is fine, deleting their target is not.

## 3. Propose, then wait for approval

Show the user:

- the target tree, with which old groups go where;
- what goes to an `Archive` group (dead services, entries not modified for
  years, old jobs). Archive, don't delete;
- duplicates to trash (same title and login; keep the newer one and copy over
  a missing URL);
- the password problems, ranked: reuse clusters that include live important
  accounts first, then family accounts, then weak unique passwords. Leave
  CVV/PIN-length entries out. Rotation happens on the sites, so it's the
  user's job; the agent can generate passwords with `kpxc-env new` or fill
  them in.

Ask about groups you can't place, such as a group named after a person.

## 4. Write the plan

Build `plan.json` **by uuid** from `inv.json` with a small throwaway script:
rules by (old group, title), plus a default per old group. The schema is in
`kpxc-env kdbx-apply --help` and the module docstring. Things to get right:

- Use `move_groups` to move whole subtrees (work archives, family), and
  `move_entries` to spread mixed groups (`Internet`, root).
- Steps run in this order: purge bin → delete → trash → move groups → move
  entries → retitle → set_url → add_urls → remove empty groups. Entry targets may
  therefore point into moved groups. Don't create a target group with the
  same name as one that is about to be moved there: you get twin groups.
- `keep_groups`: groups that must survive empty, e.g. the group kpxc-env
  creates entries in, and `KeePassXC-Browser Passwords`.
- `retitle` titles that are URLs (`https://x.io/` → `x.io`). Slashes in titles
  break `keepassxc-cli` paths.
- `set_url` = `https://<title>` when the title is a bare domain. Skip internal
  or work hosts whose title is a product name (`rocket.chat`).
- `add_urls`: extra URLs (KeePassXC *Browser Integration → Additional URLs*,
  stored as `KP2A_URL`, `KP2A_URL_1`…). The main URL stays as it is, so an
  agent name `https://NAME.agent.local` keeps working. A URL the entry already
  has is skipped. Verification allows changes only to these fields.
- `delete`: only the helper entries (`kdbx-master`, test entries). Everything
  else goes to `trash`.

## 5. Dry run, apply to a copy, cross-check

```bash
kpxc-env run --stdin kdbx-master -- \
  kpxc-env kdbx-apply "$S/main.kdbx" --keyfile "$S/key" --plan plan.json          # dry run
kpxc-env run --stdin kdbx-master -- \
  kpxc-env kdbx-apply "$S/main.kdbx" --keyfile "$S/key" --plan plan.json --out "$B/new.kdbx"
```

Read the printed tree after the dry run: look for twin groups and for groups
removed that should have stayed. `kdbx_apply` refuses to save if any entry
outside the old bin disappeared without being in `delete`, or if any secret
field changed. It re-checks the saved file the same way.

Then confirm that KeePassXC's own parser accepts the file. From WSL use the
Windows CLI, with Windows paths for the key and the database:

```bash
kpxc-env run --stdin kdbx-master -- sh -c '"/mnt/c/Program Files/KeePassXC/keepassxc-cli.exe" \
  ls -q -R -f -k "D:\\path\\to.key" "$(wslpath -w "$1")" | tr -d "\r" | grep -vc "/$"' _ "$B/new.kdbx"
```

Entries with an empty title print as `Group/` and look like groups, so the
count can come out lower by that many.

## 6. Swap

1. Ask the user to **lock** the database in KeePassXC (Ctrl+L) and to choose
   *Don't save* if asked. If the GUI holds unsaved changes while the file is
   replaced underneath it, KeePassXC offers to merge, and the merge
   **resurrects every deleted entry and group**. `kdbx_apply` does record
   `DeletedObjects`, but KeePassXC applies them only in the *Synchronize*
   merge mode, and groups default to *KeepNewer*. Checked against
   KeePassXC 2.8.0 `Merger::mergeDeletions` and an actual
   `keepassxc-cli merge`. Moves do survive a merge, because `kdbx_apply`
   updates `LocationChanged`. Locking is the only reliable protection.
2. Check that the live file still matches the snapshot (sha256). If it
   changed, start over from step 2.
3. `cp new.kdbx DB.tmp && mv DB.tmp DB`, from the same directory, so the sync
   client sees a single atomic replace.
4. Delete sync conflict copies the user agreed to remove.
5. User unlocks the database. Run `kpxc-env status` (the association lives in
   the database and survives) and `ssh-add -l` if KeePassXC's SSH agent is in
   use (keys come back on unlock).
6. Remove the key file and database copies from the scratch dir. Tell the user
   where the backups are and that they can delete them later.

## 7. Afterwards

- Suggest Argon2 (d or id) if the database still uses AES-KDF: *Database →
  Database Settings → Security → Encryption*. The key file matters more than
  the KDF: without the key file, brute-forcing the password doesn't help.
- Hand over the ranked rotation list from step 3.
