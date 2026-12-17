# Degoo CLI — Command Reference

> **Note:** This is an independent, community-developed tool and is not affiliated with or endorsed
> by [Degoo](https://degoo.com). See the project README for the full disclaimer.

## Table of Contents

- [Authentication](#authentication)
  - [`cligoo login`](#cligoo-login)
  - [`cligoo login --browser`](#cligoo-login---browser)
  - [`cligoo logout`](#cligoo-logout)
  - [`cligoo token`](#cligoo-token)
  - [`cligoo whoami`](#cligoo-whoami)
  - [`cligoo quota`](#cligoo-quota)
- [Browsing](#browsing)
  - [`cligoo ls`](#cligoo-ls-path)
  - [`cligoo ll`](#cligoo-ll-path)
  - [`cligoo tree`](#cligoo-tree-path)
  - [`cligoo info`](#cligoo-info-pathid)
  - [`cligoo search`](#cligoo-search-term)
  - [`cligoo cd`](#cligoo-cd-path)
  - [`cligoo pwd`](#cligoo-pwd)
- [File Operations](#file-operations)
  - [`cligoo mkdir`](#cligoo-mkdir-path)
  - [`cligoo upload`](#cligoo-upload-file--t-dest---name-name--r---exclude-pattern---workers-n)
  - [`cligoo download`](#cligoo-download-item--t-dest---name-name--r---skip-existing---workers-n)
  - [`cligoo mv`](#cligoo-mv-src-dest)
  - [`cligoo cp`](#cligoo-cp-src-dest_folder)
  - [`cligoo rename`](#cligoo-rename-pathid-new_name)
  - [`cligoo rm`](#cligoo-rm-pathid)
- [Recycle Bin](#recycle-bin)
  - [`cligoo trash`](#cligoo-trash--n-n)
  - [`cligoo empty-trash`](#cligoo-empty-trash)
- [Sharing](#sharing)
  - [`cligoo shared`](#cligoo-shared)
  - [`cligoo share`](#cligoo-share-pathid-user)
  - [`cligoo unshare`](#cligoo-unshare-pathid)
- [Feed](#feed)
  - [`cligoo feed`](#cligoo-feed)
  - [`cligoo feed --watch`](#cligoo-feed---watch)
- [Transparent Encryption](#transparent-encryption-vaults)
  - [`cligoo vault-keygen`](#cligoo-vault-keygen)
- [Configuration](#configuration)
  - [`cligoo config`](#cligoo-config)
  - [Storage locations](#storage-locations)
  - [`config.toml` schema](#configtoml-schema)
- [Interactive Shell](#interactive-shell)
  - [`cligoo shell`](#cligoo-shell)
- [Exit Codes](#exit-codes)
- [JSON Output](#json-output)
- [Global Options](#global-options)

---

## Authentication

### `cligoo login`

Prompts for email and password interactively. Tokens are stored in the system
keyring (macOS Keychain, GNOME Keyring, Windows Credential Manager) with a
plaintext fallback.

```bash
cligoo login
cligoo login --email user@example.com --password secret
```

Bare `cligoo login` uses the method configured via `cligoo config`. If no method
is configured it falls back to the email/password prompt.

### `cligoo login --browser`

Opens system Chrome (or a Playwright-managed Chromium fallback) at
`app.degoo.com`, captures the access token and refresh token from cookies, and
saves them.

```bash
# One-time dependency install
make install-browser
# or
pip install 'cligoo[browser]'

# Authenticate
cligoo login --browser
```

If a Chrome profile is configured via `cligoo config`, the temporary browser is
seeded with that profile's cookies before launch. When both an existing Google
session and a Degoo session are still active, the token is captured
automatically with no user interaction.

> If Chrome is not installed, `make install-browser` downloads a
> Playwright-managed Chromium (~130 MB) as a fallback.

### `cligoo logout`

Clears all stored tokens and credentials.

```bash
cligoo logout
```

### `cligoo token`

Store tokens manually — useful when extracting them from Chrome DevTools.

```bash
cligoo token <ACCESS_TOKEN>
cligoo token <ACCESS_TOKEN> --refresh <REFRESH_TOKEN>
```

**Steps to extract tokens manually:**

1. Open [app.degoo.com](https://app.degoo.com) and sign in.
2. Open DevTools → Network tab (`F12` or `⌥⌘I`).
3. Click any request to `production-appsync.degoo.com`.
4. Open the **Payload** tab.
5. Copy the value of `"Token"` from the request variables.
6. Run `cligoo token <paste-token-here>`.

> Access tokens expire in ~1 hour. If a refresh token is saved (automatically
> via `cligoo login --browser`), the CLI renews tokens silently. Run
> `cligoo whoami` to verify your session.

### `cligoo whoami`

Shows name, email, account type, storage usage, and per-file size limit.

```bash
cligoo whoami
cligoo whoami --output json
```

### `cligoo quota`

Compact storage summary: used, total, free, and usage percentage.

```bash
cligoo quota
cligoo quota --output json
```

---

## Browsing

### `cligoo ls [PATH]`

List a Degoo directory. PATH defaults to the saved working directory.

```bash
cligoo ls
cligoo ls /Web/Photos
cligoo ls -l /Web
cligoo ls -S -r /Web/Videos
cligoo ls -d 3 /Web
```

| Flag | Description |
| --- | --- |
| `-l`, `--long` | Detailed table — ID, type, name, size, modified, category |
| `-S` | Sort by size, largest first |
| `-t` | Sort by modification time, newest first |
| `-r`, `--reverse` | Reverse sort order (applies to `-S`, `-t`, or default name sort) |
| `-R`, `--recursive` | List all levels (equivalent to `-d 99`) |
| `-d N`, `--depth N` | Show subtree up to N levels deep |
| `-n N`, `--limit N` | Max items per directory (default 100) |
| `-o`, `--output` | Output format: `table` (default) or `json` |

### `cligoo ll [PATH]`

Alias for `ls -l`. Available inside `cligoo shell` only.

### `cligoo tree [PATH]`

Print a tree view of the Degoo filesystem.

```bash
cligoo tree
cligoo tree /Web --depth 4
cligoo tree /Web/Photos -n 50
```

| Flag | Description |
| --- | --- |
| `-d N`, `--depth N` | Max depth (default 2) |
| `-n N`, `--limit N` | Max items per directory (default 200) |
| `-o`, `--output` | Output format: `table` (default) or `json` (flat list with full paths) |

### `cligoo info <PATH|ID>`

Full metadata for a single item — works for both files and folders: ID, name,
category, size, parent ID, file path, timestamps, download URL, and more.

```bash
# By absolute path (file or folder)
cligoo info /Web/report.pdf
cligoo info /Web/Photos/2024

# By bare name — resolved against the current working directory (degoo cd)
cligoo info report.pdf        # → /Web/report.pdf  when CWD is /Web
cligoo info Photos/2024       # → /Web/Photos/2024 when CWD is /Web

# By numeric ID
cligoo info 123456789
```

All commands that accept a `PATH|ID` argument resolve bare names relative to
the CWD set by `cligoo cd`. This means you can `cligoo cd /Web/Photos` and then
run `cligoo info holiday.jpg` without typing the full path.

The **ID** field in the output can be used with any command that accepts a
numeric ID (e.g. `cligoo download 123456789 .`).

For folders, `info` walks the full tree to report total **Content Size**, **Files**, and **Sub-folders**.
Pass `--no-size` to skip the walk for very large trees.

| Flag | Description |
| --- | --- |
| `--no-size` | Skip recursive content-size calculation (fast for large folders) |
| `-o`, `--output` | Output format: `table` (default) or `json` |

### `cligoo search <TERM>`

Search for items by name across the whole account.

```bash
cligoo search "vacation photos"
cligoo search "report.pdf" -n 10
cligoo search GoPro --output json
cligoo search "report" --vault-scan /Web/Backups/private   # scan decrypted names in a vault
```

| Flag | Description |
| --- | --- |
| `-n N`, `--limit N` | Maximum results to return |
| `--vault-scan PATH` | Also scan decrypted (logical) names under vault PATH client-side |
| `--no-server` | Skip the server search (requires `--vault-scan`; never sends the term to Degoo) |
| `-o`, `--output` | Output format: `table` (default) or `json` |

> Server search cannot match encrypted names. When vaults are configured a
> notice is shown; use `--vault-scan PATH` for a recursive logical-name scan.
> An incomplete local scan is reported as a failure, not an empty result.

### `cligoo cd [PATH]`

Set the working directory, persisted to `~/.config/cligoo/cwd.json`. All
commands use this as the default PATH when none is given.

```bash
cligoo cd /Web/Photos
cligoo cd ..
```

### `cligoo pwd`

Print the saved working directory.

```bash
cligoo pwd
```

---

## File Operations

### `cligoo mkdir <PATH>`

Create a folder. Intermediate directories are created automatically. Relative
paths are resolved against the working directory.

```bash
cligoo mkdir /Web/NewFolder
cligoo mkdir Projects/2024/Q1
```

### `cligoo upload <FILE...> [-t DEST] [--name NAME] [-r] [--exclude PATTERN] [--workers N]`

Upload one or more local files or directories to Degoo.  All transfers run in
parallel (default 20 concurrent workers) with a single shared live progress
display showing byte-accurate overall and per-file progress.  Directory
creation on Degoo is sequential before parallel file uploads begin.

```bash
# Upload a single file to the working directory
cligoo upload report.pdf

# Upload to a specific remote folder
cligoo upload report.pdf -t /Web/Documents

# Upload with a custom remote filename (single file only)
cligoo upload photo.jpg -t /Web/Photos --name "holiday_2024.jpg"

# Upload multiple files to the same destination in one command
cligoo upload a.jpg b.jpg c.jpg -t /Web/Photos

# Upload an entire directory recursively
cligoo upload ~/Pictures/holiday -t /Web/Photos -r
# result: /Web/Photos/holiday/<original tree recreated>

# Recursive upload, excluding macOS metadata and temp files
cligoo upload ~/myproject -t /Web/Code -r \
  --exclude ".DS_Store" --exclude "*.tmp" --exclude "__pycache__"

# Override the concurrency level for this command
cligoo upload bigfile.iso -t /Web/Backups --workers 4
```

| Argument / Flag | Description |
| --- | --- |
| `FILE...` | One or more local file or directory paths |
| `-t`, `--dest PATH` | Degoo destination folder (default: current working directory) |
| `--name NAME` | Override the remote filename — single file only |
| `-r`, `--recursive` | Required when any source is a directory; walks the tree and uploads each file |
| `--exclude PATTERN` | Exclude files matching a glob pattern (repeatable, e.g. `--exclude "*.tmp"`) |
| `--workers N` | Number of concurrent upload threads for this invocation (overrides `config.toml`) |

#### Upload summary and exit codes

After all transfers complete, the CLI prints a one-line summary:

```text
✓  3 uploaded                    ← all succeeded, exit 0
✓  2 uploaded, 1 skipped         ← mix of new + duplicate, exit 0
⚠  3 skipped                     ← all already existed, exit 0
⚠  2 uploaded, 1 failed          ← at least one hard failure, exit 1
```

#### Duplicate detection (deduplication)

Degoo performs server-side deduplication by checksum.  If a file with the same
content already exists anywhere in your account, the upload auth call returns
`"Already exist!"`.  The CLI treats this as a **skip** (yellow `~` indicator),
not a failure:

```text
⠦ ~ report.csv (already exists)   0% 0/328 bytes
⚠  1 skipped
```

Exit code is **0** when all failures are skips.

#### Unsupported file types (storage rejected)

Certain file types are blocked by Degoo's GCS upload policy (e.g. `.DS_Store`,
`.exe` on some plans). The CLI catches HTTP 4xx responses from storage and
treats them as skips rather than hard failures:

```text
~ .DS_Store (skipped: storage rejected)
```

**Recommended**: always exclude `.DS_Store` on macOS:

```bash
cligoo upload ~/mydir -r -t /Web --exclude ".DS_Store"
```

> **Breaking change from 1.0.x:** the destination is now the `--dest / -t`
> option instead of a positional argument.  Replace `upload file.jpg /Web`
> with `upload file.jpg -t /Web`.
>
> Passing a directory without `-r` exits with code 1.
>
> Sub-folder creation on Degoo is done via `mkdir` sequentially before the
> files in each folder are uploaded in parallel.  Upload progress shows
> byte-accurate incremental progress per file and a shared overall bar.

### `cligoo download <ITEM...> [-t DEST] [--name NAME] [-r] [--skip-existing] [--workers N]`

Download one or more files or folders from Degoo (path or numeric ID).  All
file transfers run in parallel with a single shared live progress display that
shows real incremental byte progress (streaming CDN download with
`Content-Length`).

```bash
# Download a single file to the current local directory
cligoo download /Web/report.pdf

# Download to a specific local directory
cligoo download /Web/report.pdf -t ~/Downloads

# Download by numeric ID (find IDs with cligoo info)
cligoo download 123456789 -t ~/Downloads

# Download with a custom local filename (single file only)
cligoo download 123456789 -t ~/Downloads --name "my_report.pdf"

# Download multiple files in one command
cligoo download /Web/a.jpg /Web/b.jpg -t ~/Downloads

# Download an entire Degoo folder recursively
cligoo download /Web/Photos/2024 -t ~/Pictures -r
# result: ~/Pictures/2024/<original tree recreated>

# Resume an interrupted recursive download — already-present files are skipped
cligoo download /Web/Photos -t ~/Pictures -r --skip-existing

# Override the concurrency level for this command
cligoo download /Web/BigFolder -t . -r --workers 8
```

| Argument / Flag | Description |
| --- | --- |
| `ITEM...` | One or more Degoo paths or numeric item IDs (files or folders) |
| `-t`, `--dest PATH` | Local destination directory (default: current directory `.`) |
| `--name NAME` | Override the local filename — single file only |
| `-r`, `--recursive` | Required when any item is a folder; walks the Degoo tree and downloads each file |
| `--skip-existing` | Skip files whose local path already exists — useful to resume interrupted downloads |
| `--workers N` | Number of concurrent download threads for this invocation (overrides `config.toml`) |

#### Folder detection

The CLI detects folders by checking the item's `Category` field **or** the
absence of a download URL.  Some folders created via the API may be returned
with `Category=Document` and no URL; `download -r` handles these correctly.

#### Resume an interrupted download

Use `--skip-existing` to safely re-run a partial download:

```bash
cligoo download /Web/Photos -t ~/Pictures -r --skip-existing
```

Files already present on disk are silently skipped; only missing files are
transferred.

> **Breaking change from 1.0.x:** the destination is now the `--dest / -t`
> option instead of a positional argument.  Replace `download 999 ~/Downloads`
> with `download 999 -t ~/Downloads`.
>
> Passing a folder without `-r` exits with code 1.
>
> The local destination directory is created automatically if it does not exist.
>
> Use `cligoo info <PATH>` to find the numeric ID of any item.

### `cligoo mv <SRC> <DEST>`

Move or rename an item. Follows explicit-intent semantics to prevent accidental
overwrites.

| DEST form | DEST exists? | Behaviour |
| --- | --- | --- |
| `path/` (trailing slash) | Yes (folder) | Move SRC **inside** DEST |
| `path/` (trailing slash) | No | **Error** — destination not found |
| `path` (no slash) | No | **Rename/move** SRC to DEST (parent must exist) |
| `path` (no slash) | Yes | **Error** — append `/` to move inside, or choose a different name |
| numeric ID | — | Always move SRC **inside** the folder with that ID |

```bash
# Move a file INTO a folder — trailing slash required
cligoo mv /Web/Photos/img.jpg /Web/Archive/
# result: /Web/Archive/img.jpg

# Rename a folder in-place — dest must not exist
cligoo mv /Web/OldProject /Web/NewProject
# result: /Web/NewProject/

# Move and rename in one step — parent must exist, new name must not
cligoo mv /Web/OldProject /Web/Archive/NewProject
# result: /Web/Archive/NewProject/

# Move using numeric IDs — no trailing slash needed
cligoo mv 123456789 987654321

# These error — add '/' to resolve
cligoo mv /Web/Photos /Web/Archive   # /Web/Archive already exists → error
```

### `cligoo cp <SRC> <DEST_FOLDER>`

Copy an item to a different folder. Same argument format as `mv`.

```bash
cligoo cp /Web/report.pdf /Web/Archive
cligoo cp 123456789 987654321
```

### `cligoo rename <PATH|ID> <NEW_NAME>`

Rename an item in place.

```bash
cligoo rename /Web/old_name.txt "new_name.txt"
cligoo rename 123456789 "final_report.pdf"
```

### `cligoo rm <PATH|ID>...`

Delete one or more items.

```bash
# Move to recycle bin
cligoo rm /Web/file.txt

# Delete multiple items
cligoo rm file1.txt /Web/folder

# Delete a directory (required flag for any directory)
cligoo rm -r /Web/OldFolder

# Permanently delete, skipping the recycle bin
cligoo rm --permanent /Web/file.txt
cligoo rm -r --permanent /Web/OldFolder
```

| Flag | Description |
| --- | --- |
| `-r`, `--recursive` | Required for directories (empty or not); the server deletes the entire tree in one call |
| `--permanent` | Skip the recycle bin and delete immediately |

Multiple paths and IDs can be mixed in a single call:
`cligoo rm file1.txt 987654321 /Web/other.pdf`

---

## Recycle Bin

The recycle bin is a virtual location — it has no path in the Degoo folder
tree. You access it exclusively through the `trash`, `rm --permanent`, and
`empty-trash` commands.

### `cligoo trash [-n N]`

List the contents of the recycle bin (default limit 50). The table shows the
numeric **ID**, type icon, name, and size of each item.

```bash
cligoo trash
cligoo trash -n 100
```

Use the **ID** shown in the table to permanently delete individual items:

```bash
# Permanently delete one item from the bin by its ID
cligoo rm --permanent 12345678

# Permanently delete several items at once
cligoo rm --permanent 12345678 23456789
```

### `cligoo empty-trash`

Permanently delete **every item** in the recycle bin in one shot. Because
this is irreversible, the command asks for two confirmations:

```text
$ cligoo empty-trash

⚠️  WARNING  You are about to permanently delete 7 items (142.3 MB) from the recycle bin.
  This action is irreversible. Items cannot be recovered.

  Type YES to continue: YES

⛔  FINAL WARNING  7 items will be gone forever.
  Type EMPTY TRASH to permanently delete everything: EMPTY TRASH

✓ Permanently deleted 7 items (142.3 MB). Recycle bin is now empty.
```

| Flag | Description |
| --- | --- |
| `--yes` | Skip the interactive prompts (for non-interactive scripts where you are certain) |

---

## Sharing

### `cligoo shared`

List all items that are currently shared.

```bash
cligoo shared
cligoo shared -l
```

| Flag | Description |
| --- | --- |
| `-l`, `--long` | Add a "Shared with" column showing the email addresses of all users the item is shared with |
| `-n N`, `--limit N` | Maximum results to return (default 50) |

Without `-l` the output is a compact table that renders instantly. With `-l`
the CLI fetches permissions for each item individually, so the response is
slightly slower but shows exactly who can access each file.

### `cligoo share <PATH|ID> [USER...]`

Share an item. Optionally specify one or more usernames to share with directly.

```bash
cligoo share /Web/report.pdf
cligoo share 123456789 alice bob
cligoo share /Web/Backups/private/report.csv --allow-vault   # ciphertext sharing, explicit
```

> Sharing a vault item only grants access to the encrypted bytes — recipients
> without the vault key cannot read it. Refused without `--allow-vault`.
> `unshare` is always allowed.

### `cligoo unshare <PATH|ID>`

Remove sharing from an item.

```bash
cligoo unshare /Web/report.pdf
cligoo unshare 123456789
```

---

## Feed

### `cligoo feed`

Show the upload feed / moments timeline. Degoo returns items in reverse-chronological
order. The table columns are:

| Column | Description |
| --- | --- |
| ID | Degoo item ID |
| Type | File category icon |
| Name | File name |
| Size | File size (humanised) |
| Source path | Local device path at upload time (iOS/Android path, not a Degoo cloud path) |
| Platform | Client that uploaded the file: iOS, Android, Web, Windows, macOS, Linux, or `—` if not recorded |
| Date | Upload timestamp when available (`LastUploadTime`); falls back to original file creation date (`CreationTime`) for legacy mobile uploads — labelled "Date" rather than "Uploaded" to reflect this |

```bash
cligoo feed           # last 30 items (default)
cligoo feed -n 100    # last 100 items
cligoo feed -o json   # JSON envelope: {"items": [...], "count": N}
```

**Options:**

| Flag | Default | Description |
| --- | --- | --- |
| `-n` / `--limit` | `30` | Maximum number of items to fetch |
| `-w` / `--watch` | off | Poll continuously for new uploads (see below) |
| `-i` / `--interval` | `30` | Seconds between polls (only used with `--watch`) |
| `-o` / `--output` | table | `json` for machine-readable output |

---

### `cligoo feed --watch`

Poll the feed on a fixed interval and print **only newly appeared items** as they
arrive — from any client (iOS, Android, web, cligoo, etc.). Useful for monitoring
uploads in real time or triggering downstream automation.

On the first poll a full snapshot is printed for context. Every subsequent poll emits
only items that were not present in the previous response. Press **Ctrl-C** to stop.

```bash
cligoo feed --watch                  # poll every 30 s (default)
cligoo feed --watch --interval 10    # poll every 10 s
cligoo feed -w -i 60                 # shorthand, poll every 60 s

# Pipe new uploads to jq in real time
cligoo feed --watch --output json | jq '.item.name'
```

In `--output json` watch mode each new item is emitted as a standalone JSON object
on stdout so the stream can be consumed line-by-line:

```json
{"event": "snapshot", "items": [...], "count": 7}
{"event": "new", "item": {"id": "...", "name": "photo.jpg", ...}}
{"event": "new", "item": {"id": "...", "name": "video.mp4", ...}}
```

Progress/status messages (polling interval notice, "Stopped." on Ctrl-C) are written
to **stderr** so they do not interfere with stdout pipelines.

---

## Transparent Encryption (Vaults)

A vault maps one configured Degoo remote root to a local master key. Below
that root every file/folder name and every file content is stored
AES-256-GCM encrypted, while all commands keep using the original (logical)
names — no separate encrypt/decrypt step. See `docs/VAULT_DESIGN.md` for the
wire format and design notes.

```bash
# 1. Generate a master key (0600) and back it up separately
cligoo vault-keygen --out ~/.config/cligoo/keys/private.key

# 2. Register the vault in ~/.config/cligoo/config.toml
# [[vault]]
# remote = "/Web/Backups/private"
# key_file = "~/.config/cligoo/keys/private.key"

# 3. Create the (plaintext) entry-point root, then use it transparently
cligoo mkdir /Web/Backups/private
cligoo upload ./data -t /Web/Backups/private -r
cligoo ls /Web/Backups/private/data
cligoo download /Web/Backups/private/data/report.csv -t ./restore
```

Transparent commands: `upload`, `download` (single + `-r`), `ls`, `tree`,
`info`, `mkdir`, `cd`/`pwd`/completion, `rm`, and same-vault `mv`/`cp`/`rename`.
`search` needs `--vault-scan PATH` to match encrypted names (`--no-server` for
a local-only scan). Moves/copies across a vault boundary are refused
(re-encrypt via download + upload); vault roots and their ancestors cannot be
moved, renamed or deleted while configured, and reserved vault paths cannot be
populated from outside. Re-uploads reuse existing logical folders and skip
existing logical files instead of duplicating; colliding or ambiguous logical
names are refused before any write (an explicit numeric ID still repairs a
reported duplicate). Uploads resolve the destination once, verify the
registered entry (name, parent, size) with bounded retries, and check the
account `FileSizeLimit` before staging. A registered entry whose download URL
has not propagated yet is reported as a warning, not a failure — the bytes
were received with the upload. Downloads verify every transfer before
publishing, stage on the destination filesystem, and refuse corrupt names,
symlink escapes, and unusable destinations; foreign entries are
restored byte-identical under raw names and reported as such, never decrypted.
`feed`/`trash`/`shared` show decrypted names where possible (context-free
guesses are marked, never trusted as membership proof). `share`/`unshare`
resolve paths to IDs first; vault `share` needs `--allow-vault` (ciphertext
sharing).

JSON keeps `name` logical and adds `stored_name` + `vault`; `size_bytes` is
always stored (encrypted, +32 B) bytes.

### `cligoo vault-keygen`

Generate a 32-byte master key file (mode `0600`).

```bash
cligoo vault-keygen --out ~/.config/cligoo/keys/private.key
cligoo vault-keygen --out ./k.key --force --output json
```

| Flag | Description |
| --- | --- |
| `--out PATH` | Where to write the key (default `~/.config/cligoo/keys/vault.key`) |
| `--force` | Overwrite an existing key file (the old key is lost) |
| `-o`, `--output` | Output format: `table` (default) or `json` |

---

## Configuration

### `cligoo config`

Interactive wizard. Re-run at any time to change settings. `make reconfigure`
also re-runs the wizard.

The wizard covers two sections:

#### 1. Login method

```text
1) Browser   (degoo login --browser)
2) Password  (degoo login — email + password)
```

Sets `login_method` in `config.toml`. Bare `cligoo login` uses this choice
automatically.

#### 2. Chrome profile (shown when browser method is selected)

```text
0)  Fresh temporary profile  (no session)
1)  Default  (user@gmail.com)
2)  Work     (user@company.com)
```

Sets `chrome_profile` in `config.toml`. When set, `cligoo login --browser`
copies that profile's cookies into a temporary browser so existing Google and
Degoo sessions carry over automatically.

### Storage locations

| What | Where |
| --- | --- |
| User preferences | `~/.config/cligoo/config.toml` |
| Auth tokens (primary) | macOS Keychain / GNOME Keyring / Windows Credential Manager |
| Auth tokens (fallback) | `~/.config/cligoo/tokens.json` |
| Credentials (fallback) | `~/.config/cligoo/credentials.json` |
| Working directory | `~/.config/cligoo/cwd.json` |

> **Legacy:** `config.json` (flat JSON) is still read as a fallback when `config.toml`
> does not exist. Migrate by running `cligoo config` once — it writes a fresh
> `config.toml` and the JSON file is then ignored.

### `config.toml` schema

```toml
[api]
graphql_url   = ""                            # GraphQL endpoint override (leave blank for default)
api_key       = "da2-vs6twz5vnjdavpqndtbzg3prra"  # AppSync key override (env DEGOO_API_KEY takes precedence)
timeout       = 60                            # HTTP timeout in seconds
debug         = false                         # Verbose HTTP request/response logging

[session]
login_method       = "password"               # "password" | "browser"
chrome_profile     = "Default"               # Chrome profile dir for --browser login
transfer_workers   = 20                       # Concurrent upload/download threads
auto_relogin       = true                     # Re-authenticate silently when token expires
default_upload_dir = "/Web"                   # Default remote destination for uploads
upload_retries     = 5                        # GCS upload retry attempts on transient errors

[output]
format       = "table"                        # "table" | "json"  (default output format)
compact_json = false                          # true = single-line JSON; false = pretty-printed

[advanced]
standalone_nav = false                        # Allow cd/pwd outside the shell (disabled by default)

[[vault]]                                     # Repeatable: one section per encrypted root
remote   = "/Web/Backups/private"             # Absolute Degoo path of the encrypted root
key_file = "~/.config/cligoo/keys/private.key"  # 32-byte master key (raw/base64/hex); never uploaded
```

> Vault keys live outside `config.toml` — generate one with
> `cligoo vault-keygen --out ~/.config/cligoo/keys/private.key` and back it
> up separately. See [Transparent Encryption](#transparent-encryption-vaults).

#### Key reference

**`[api]` section**

| Key | Default | Meaning |
| --- | --- | --- |
| `graphql_url` | *(built-in)* | Override the GraphQL endpoint |
| `api_key` | *(built-in)* | AppSync client key override. `DEGOO_API_KEY` env var takes precedence |
| `timeout` | `60` | HTTP timeout in seconds for all API requests |
| `debug` | `false` | Log every request URL and response status to stderr |

**`[session]` section**

| Key | Default | Meaning |
| --- | --- | --- |
| `login_method` | `null` | `"password"` or `"browser"`. `null` = prompt on each `cligoo login` |
| `chrome_profile` | `null` | Chrome profile dir name for `--browser` login. `null` = fresh temporary profile |
| `transfer_workers` | `20` | Concurrent threads for parallel upload/download. Override per-command with `--workers N` |
| `auto_relogin` | `true` | Silently re-authenticate using saved credentials when the access token expires |
| `default_upload_dir` | `"/Web"` | Default remote destination when `--dest` is omitted from `cligoo upload` |
| `upload_retries` | `5` | Retry attempts for failed GCS uploads (network errors and 5xx). Set `0` to disable. Exponential backoff: 1 s, 2 s, 4 s … max 30 s |

**`[output]` section**

| Key | Default | Meaning |
| --- | --- | --- |
| `format` | `"table"` | `"table"` or `"json"` — permanent default output format for all commands |
| `compact_json` | `false` | `true` = single-line JSON; `false` = pretty-printed with indentation |

**`[advanced]` section**

| Key | Default | Meaning |
| --- | --- | --- |
| `standalone_nav` | `false` | Enable `cligoo cd` and `cligoo pwd` as standalone commands (outside the shell). Off by default — use `cligoo shell` instead |

#### Overriding the API key

The AppSync key embedded in the package is the same one visible in any
browser's network inspector when visiting `app.degoo.com` — it is **not** a
secret. If Degoo rotates it you can update without reinstalling:

```bash
# Option A — environment variable (takes highest priority, no file edit needed)
export DEGOO_API_KEY=da2-newkeyhere

# Option B — config.toml (persists across shells)
# Edit ~/.config/cligoo/config.toml and set:
# [api]
# api_key = "da2-newkeyhere"
```

---

## Interactive Shell

### `cligoo shell`

Drops into a REPL for navigating the Degoo filesystem without re-authenticating
on every command. The prompt shows both the local and Degoo working directories:

```text
[~/Desktop] cligoo:/Web/Photos
❯ _
```

The shell starts in the Degoo directory last set by `cligoo cd`.

#### Degoo commands

| Command | Description |
| --- | --- |
| `ls [opts] [path]` | List Degoo directory — all `ls` flags work (`-l`, `-S`, `-t`, `-r`, `-R`, `-d N`) |
| `ll [path]` | Long listing — alias for `ls -l` |
| `cd [path]` | Change Degoo directory — supports `..`, relative paths, absolute paths, `~` for root |
| `pwd` | Print current Degoo directory |
| `tree [opts] [path]` | Tree view |
| `info <path\|id>` | Show full metadata for a single item |
| `search <term>` | Search by filename |
| `mkdir <path>` | Create a folder (absolute or relative path) |
| `mv <src> <dest>` | Move or rename — same semantics as `cligoo mv` (trailing `/` = move inside) |
| `cp <src> <dest>` | Copy item into a folder |
| `rename <path\|id> <name>` | Rename item |
| `rm [-r] [--permanent] <path\|id> [...]` | Remove item(s); supports glob patterns (e.g. `rm -r 2024-*`) |
| `trash [-n N]` | List the recycle bin |
| `empty-trash` | Permanently delete everything in the bin (double confirmation) |
| `upload [-r] [--exclude P] <local>` | Upload a local file or folder to the current Degoo directory; `-r` required for directories |
| `download [-r] [--skip-existing] <degoo> [local]` | Download a Degoo file or folder; `-r` required for folders; local defaults to current local dir |

All path arguments accept absolute paths, paths relative to the current Degoo
directory, or numeric IDs. `upload` and `download` resolve local paths against
the current local directory shown in the prompt.

`upload` and `download` obey the same duplicate / skip rules as the standalone
commands: already-existing files are shown in yellow as `~ name (already
exists)` and counted as skipped, not failures.

#### Glob patterns in `rm`

The `rm` command expands shell-style glob patterns (`*`, `?`, `[…]`) against
the current Degoo directory. For example:

```text
❯ rm -r cligoo-regression-*
```

expands to all items in the current folder whose name starts with
`cligoo-regression-` and deletes them all in one call.

#### Local helpers

| Command | Description |
| --- | --- |
| `lcd [path]` | Change local working directory (empty = home) |
| `lpwd` | Print local working directory |
| `lls [FLAGS] [path]` | Run `ls` on a local directory; all `ls` flags are forwarded (e.g. `lls -1`, `lls -lah`) |

#### Tab completion

Tab completion is available for all path arguments:

| Command | Completion source |
| --- | --- |
| `cd` | Degoo filesystem (live API) |
| `ls` | Degoo filesystem (live API) |
| `ll` | Degoo filesystem (live API) |
| `tree` | Degoo filesystem (live API) |
| `info` | Degoo filesystem (live API) |
| `mkdir` | Degoo filesystem (live API) |
| `mv` | Degoo filesystem (live API) |
| `cp` | Degoo filesystem (live API) |
| `rename` | Degoo filesystem (live API) |
| `rm` | Degoo filesystem (live API) |
| `trash` | No completion needed (no path argument) |
| `empty-trash` | No completion needed (no path argument) |
| `download` first arg | Degoo filesystem (live API) |
| `download` second arg | Local filesystem |
| `upload` | Local filesystem |
| `lcd` | Local filesystem |
| `lls` | Local filesystem |

Degoo completion works like fish/zsh: it lists the children of the deepest
resolvable path component and filters by whatever has been typed so far.
Typing `cd /Web/Ph<TAB>` on a folder named `Photos` expands to `cd /Web/Photos/`.
Completion is case-insensitive and appends `/` to directories automatically.

#### System shell pass-through

Any command not listed above is forwarded verbatim to your system shell
(`bash -c …`) and runs inside the current local directory. Standard tools such
as `cat`, `grep`, `cp`, `open`, and `python3` all work normally. Prefix any
line with `!` to force pass-through for names that clash with built-in shell
commands.

#### Ctrl-C behaviour

Pressing Ctrl-C while a command is running (e.g. during a long upload or
download) **does not exit the shell**.  The current command is interrupted and
the shell returns to the prompt, ready for the next command.  Press Ctrl-D or
type `exit` to leave the shell.

#### Exiting

Type `exit`, `quit`, or press Ctrl-D.

#### Example session

```text
$ cligoo shell

  Degoo Shell
  ──────────────────────────────────────────────────────────
  Degoo:  ls  ll  cd  pwd  tree  upload  download
          info  mv  cp  rm  rename  mkdir  search
  Local:  lcd  lpwd  lls
  Other:  any command is forwarded to your system shell
  Quit:   exit  /  quit  /  Ctrl-D

[~] cligoo:/Web
❯ cd Photos/2024

[~] cligoo:/Web/Photos/2024
❯ ls -l

[~] cligoo:/Web/Photos/2024
❯ info holiday.jpg

[~] cligoo:/Web/Photos/2024
❯ mv holiday.jpg summer_holiday.jpg

[~] cligoo:/Web/Photos/2024
❯ rm -r cligoo-regression-*

[~] cligoo:/Web/Photos/2024
❯ lcd ~/Desktop

[~/Desktop] cligoo:/Web/Photos/2024
❯ upload holiday.jpg

[~/Desktop] cligoo:/Web/Photos/2024
❯ download ../budget.pdf ./

[~/Desktop] cligoo:/Web/Photos/2024
❯ exit
```

---

## Exit Codes

| Code | Meaning |
| --- | --- |
| 0 | Success — includes cases where all files were skipped (already exist or storage rejected) |
| 1 | At least one hard failure (auth error, API error, path not found, network error) |

For `upload` and `download`, skipped files (duplicates or unsupported types) do **not** cause a
non-zero exit code.  Only unrecoverable errors do.

---

## JSON Output

Every command that returns structured data accepts `--output json` (short: `-o json`).
The default format (`table`) can be permanently changed in `config.toml`:

```toml
[output]
format = "json"        # "table" or "json"
compact_json = false   # true = single-line output
```

### Commands with JSON support

| Command | JSON shape |
| --- | --- |
| `whoami` | `{name, email, account_type, used_bytes, total_bytes, free_bytes, usage_pct, file_size_limit_bytes}` |
| `quota` | `{used_bytes, total_bytes, free_bytes, usage_pct}` |
| `ls` | `{path, items: [...], count}` |
| `tree` | `{root, items: [...], count}` — flat list with full paths |
| `info` | item object + optional `folder_stats: {total_bytes, files, subfolders, incomplete}` |
| `search` | `{term, items: [...], count}` |
| `trash` | `{items: [...], count, total_bytes}` |
| `shared` | `{items: [...], count}` |
| `feed` | `{items: [...], count}` (one-shot); in `--watch` mode: `{event: "snapshot", items: [...], count}` then `{event: "new", item: {...}}` per new arrival |
| `mkdir` | `{ok, name, path}` |
| `upload` | `{uploaded, skipped, failed, errors: [...]}` |
| `download` | `{downloaded, failed, errors: [...]}` |
| `mv` | `{ok, src, dest}` |
| `cp` | `{ok, src, dest}` |
| `rename` | `{ok, src, new_name}` |
| `rm` | `{ok, deleted: [...], permanent}` |
| `share` | `{ok, item_id}` |
| `unshare` | `{ok, item_id}` |

### Item object schema

All list commands (`ls`, `tree`, `search`, `trash`, `shared`, `feed`) return items
with a consistent structure:

```json
{
  "id": "123456789",
  "name": "holiday.mp4",
  "category": 6,
  "category_name": "Video",
  "is_folder": false,
  "size_bytes": 45678901,
  "parent_id": "987654321",
  "path": "/Web/GoPro/holiday.mp4",
  "created": "1700000000",
  "modified": "1700000000",
  "uploaded": "1700000000",
  "url": "https://c.degoo.media/...",
  "thumbnail_url": null,
  "in_recycle_bin": false
}
```

### Agent usage examples

```bash
# List a folder and pipe to jq
cligoo ls /Web/GoPro --output json | jq '.items[] | select(.is_folder == false) | .name'

# Get the ID of a file by name
cligoo search "report.pdf" --output json | jq -r '.items[0].id'

# Check quota programmatically
cligoo quota --output json | jq '{used: .used_bytes, free: .free_bytes}'

# Recursive tree as a flat JSON list
cligoo tree /Web --depth 3 --output json | jq '.items[] | select(.is_folder == false) | .path'

# Upload and capture result
result=$(cligoo upload file.pdf --output json)
echo $result | jq '.uploaded'

# Get folder size
cligoo info /Web/GoPro --output json | jq '.folder_stats.total_bytes'
```

### Error handling in JSON mode

Errors (API failures, path not found, auth errors) are always written to **stderr** as
plain text regardless of `--output json`. The exit code is still non-zero on failure.
This means stdout remains clean JSON for piping, while stderr carries diagnostics.

---

## Global Options

```bash
cligoo --version
cligoo --help
degoo <command> --help
```
