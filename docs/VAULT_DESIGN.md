# Vault design memo (issue #1040 / etoro-mcp#1040)

Transparent per-folder encryption for a configured Degoo remote root.
Logical names/content are handled by every command; stored names/content
go over the wire. No separate pre/post command is required.

## Scheme (v1)

- Dependency: `cryptography` (AES-256-GCM). No self-made ciphers.
- Master key: 32 random bytes in a `key_file` (0600). Never stored in
  `config.toml`, never sent to Degoo, never logged.
- Domain-separated sub-keys via HMAC-SHA256(master, label):
  `cligoo-vault-content-v1`, `cligoo-vault-name-v1`.
- Content: `MAGIC("CG01") + nonce(12, random) + AES-GCM ciphertext + tag(16)`.
  Overhead is exactly 32 bytes/file. Streamed in 1 MiB chunks through a temp
  file; plaintext is only renamed into place after GCM verification.
- Names: each path component is UTF-8 encoded and AES-GCM encrypted with a
  **random** nonce: `c1_ + base64url_nopad(0x01 + nonce(12) + ct + tag)`.
  Random nonces mean equal names do not produce equal stored names, and
  server-side move/copy inside one vault stays valid. Name encryption is
  never reused for file content.
- Versioning: name blob starts with `0x01`, content with `CG01`. Unknown
  version / wrong key / corrupt data fails explicitly; never falls back to
  sending plaintext.
- Name limits: plaintext component must be 1–180 bytes UTF-8, must not be
  `.`/`..`, must not contain `/` or NUL. Decrypted names are re-validated
  (path-traversal writes outside the destination are rejected).

## Roots and namespace

- Config: repeatable `[[vault]]` with `remote = "/Web/Backups/private"` and
  `key_file = "~/.config/cligoo/keys/private.key"`.
- Matching is component-wise prefix on the logical path (so `/Web/Backup`
  never matches `/Web/Backups/private`). Nested or duplicate vault remotes
  are rejected at load. The vault root folder itself stays plaintext; only
  its children are converted.
- All conversion lives in `src/cligoo/vault.py` (`VaultRegistry` + helpers).
  Commands convert logical↔stored at the boundary; `DegooClient` stays raw.
- Numeric IDs are resolved by walking `ParentID` up to a known vault-root ID,
  then decrypting back down — so ID, relative-path, CWD and shell-glob
  addressing all follow the same rule.

## Command scope (v1)

- Transparent: `upload`, `download` (single + `-r`), `ls`, `tree`, `info`,
  path resolution, `mkdir`, `cd`/`pwd`/completion, `rm` (by logical path or
  ID), same-vault `mv`/`cp`/`rename`.
- Explicitly refused: moves/copies across a vault boundary (plaintext ↔
  vault or vault A ↔ vault B) — the stored names would otherwise decrypt
  under the wrong key. The error tells the user to download + re-upload.
- `search` is server-side and cannot match encrypted names: results carry an
  explicit vault-exclusion notice, plus `--vault-scan PATH` does a
  client-side recursive logical-name scan.
- `feed` / `trash` / `shared` display decrypted names where possible
  (best-effort `decrypt-any`, marked with 🔒); `share`/`unshare` (ID-only)
  are unaffected.
- Mixed foreign/plaintext items inside a vault dir (written by another
  client) are never auto-migrated or re-encrypted: they are shown with their
  raw name plus a `[foreign]`/`[corrupt]` marker. JSON keeps `name` logical
  and adds `stored_name` + `vault` info; `size_bytes` is always stored bytes.
- Hidden on purpose: file sizes (+32 B), mtimes, tree shape. Plain bucket
  names stay visible. No manifest file is needed: the same key file on
  another host restores everything (key loss = unrecoverable, by design).

## Guarantee scope (v1)

- AES-GCM authenticates every stored byte: tampered, truncated or wrong-key
  data fails closed and never reaches the restore path. Corrupt names are
  never published (the restore fails naming them); foreign entries are
  restored byte-identical under raw names and reported as such. Uploads
  verify that the registered entry has the expected stored name, parent,
  non-folder type and exact ciphertext size, with bounded retries; a missing
  or mismatched registration and storage-policy rejections are errors, never
  silent skips, and confirmed duplicates are re-verified before counting a
  skip. The download URL is *not* part of that requirement: the bytes were
  already received when the signed-URL upload succeeded, so a URL that has
  not propagated yet is reported as a warning, not a failed upload.
- Item identity comes from the Degoo ID plus logical-name resolution, decided
  once per command from a single config snapshot. Ancestry that cannot be
  decided (unresolvable roots, failed lookups) is *unknown*, never plaintext:
  reads proceed marked, mutations refuse. Names and contents are authenticated
  independently per object: swapping two *valid* blobs that share one key is
  not detected in v1. Cross-key and bit-level tampering are detected.
- Every level of a logical path must resolve unambiguously (the Degoo
  folder/ghost pair counts once); path operations never pick among distinct
  duplicates, while explicit numeric IDs stay usable for repair. One upload
  batch cannot claim the same parent + logical name twice. Reserved vault
  paths cannot be populated from outside, and vault roots/ancestors cannot be
  moved, renamed or deleted while configured.
- Staging budget: each upload holds one ciphertext; each download can hold
  one ciphertext plus one plaintext transiently; `workers` bound concurrency
  (no aggregate byte cap in v1 — documented limitation). Ciphertext is
  staged on the destination filesystem and cleaned up per file; restore
  targets are claimed without pre-creating files, so an interrupted run
  leaves nothing a later `--skip-existing` could mistake for a finished
  file. The verified publish is a hard link (atomic, refused when the target
  already exists), so concurrent restores from separate processes fall
  through to the next numbered copy instead of racing; `--overwrite` keeps
  last-wins replace semantics. Re-uploads are idempotent: logical folders
  are reused, existing logical files are skipped.
- Same logical names must not be created twice by hand: distinct stored
  items decrypting to one name are treated as ambiguous and refused before
  mutation. Re-uploads reuse/skip instead of duplicating.
- Hidden on purpose: file sizes (+32 B), mtimes, tree shape. Plain bucket
  names stay visible. No manifest file is needed: the same key file on
  another host restores everything (key loss = unrecoverable, by design).

## Validation

- `tests/test_vault.py` (75 tests): name/content round-trips (unicode,
  empty, binary, 3MiB streamed), wrong-key/unknown-version/traversal
  rejection, prefix-boundary matching, mocked upload/download SHA-256
  equality, logical skip-existing, cross-boundary mv refusal,
  malformed-config refusal, root/ancestor guards, ambiguous-name refusal,
  incomplete-walk failure, cross-process publish races, strict config shape.
- Live transfer against an empty remote test root is still required before
  production use (no credentials in this environment); see PR description.
