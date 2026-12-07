"""Transparent per-folder encryption ("vaults").

A vault maps one configured Degoo remote root (e.g. ``/Web/Backups/private``)
to a local master key.  Below that root every path component and every file
content is converted before upload and restored after download, while all
commands keep working with the original (logical) names.

Wire format (versioned, authenticated — never silent plaintext fallback):

* Names: ``c1_ + base64url_nopad(0x01 + nonce(12) + AES-256-GCM(name))``.
  The nonce is random per encryption, so equal names do not produce equal
  stored names and server-side move/copy inside one vault stays valid.
* Content: ``CG01 + nonce(12) + AES-256-GCM(content) + tag(16)`` streamed
  through temp files; the plaintext is renamed into place only after the
  GCM tag verifies.

``DegooClient`` itself stays raw (stored names on the wire).  All conversion
happens in this module plus thin call-site integration in ``cli.py`` /
``shell.py`` so every command shares one namespace layer.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# ── Wire format ───────────────────────────────────────────────────────────────
VAULT_NAME_PREFIX = "c1_"
_NAME_VERSION = b"\x01"
_CONTENT_MAGIC = b"CG01"
_NONCE_LEN = 12
_TAG_LEN = 16
_CHUNK_LEN = 1024 * 1024
#: Max UTF-8 bytes of one logical path component (keeps stored names small).
MAX_LOGICAL_NAME_BYTES = 180

CONTENT_OVERHEAD = len(_CONTENT_MAGIC) + _NONCE_LEN + _TAG_LEN  # exactly 32


# ── Errors ────────────────────────────────────────────────────────────────────
class VaultError(Exception):
    """Base class for all vault failures (never silent, never plaintext fallback)."""


class VaultConfigError(VaultError):
    """Invalid ``[[vault]]`` configuration (bad remote, nested roots, key file)."""


class VaultKeyError(VaultError):
    """The key file is missing, unreadable or malformed."""


class VaultAuthError(VaultError):
    """Decryption failed: wrong key, corrupt data or unknown format version."""


class VaultBoundaryError(VaultError):
    """An operation would cross a vault boundary (plaintext ↔ vault, vault ↔ vault)."""


class VaultNameError(VaultError):
    """A logical name is invalid or a decrypted name fails validation."""


# ── Keys ──────────────────────────────────────────────────────────────────────
def _subkey(master: bytes, label: str) -> bytes:
    """Derive a domain-separated 32-byte sub-key from the master key."""
    return hmac.new(master, label.encode("utf-8"), hashlib.sha256).digest()


def load_master_key(key_file: str, *, vault_remote: str = "") -> bytes:
    """Load a 32-byte master key from *key_file*.

    Accepts raw 32 bytes, base64(-url) or hex text (surrounding whitespace
    is ignored).  A ``~`` prefix and environment variables are expanded.
    """
    where = f" (vault {vault_remote!r})" if vault_remote else ""
    path = Path(os.path.expandvars(os.path.expanduser(key_file)))
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise VaultKeyError(f"Cannot read key file {path}{where}: {exc}") from exc
    text = raw.strip()
    candidates: list[bytes] = []
    if len(raw) == 32 and not _looks_like_text(raw):
        candidates.append(raw)
    if text:
        for decoder in (_b64decode, _hexdecode):
            try:
                candidates.append(decoder(text))
            except Exception:  # noqa: BLE001
                continue
    for cand in candidates:
        if len(cand) == 32:
            return cand
    raise VaultKeyError(
        f"Invalid key in {path}{where}: expected 32 raw bytes or base64/hex text "
        f"decoding to 32 bytes (got {len(raw)} raw bytes)"
    )


def _looks_like_text(raw: bytes) -> bool:
    try:
        raw.decode("ascii")
    except UnicodeDecodeError:
        return False
    return all(32 <= b < 127 or b in (9, 10, 13) for b in raw)


def _b64decode(text: bytes) -> bytes:
    pad = b"=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _hexdecode(text: bytes) -> bytes:
    return bytes.fromhex(text.decode("ascii"))


def key_fingerprint(master: bytes) -> str:
    """Short public identifier of a key (first 16 hex chars of SHA-256)."""
    return hashlib.sha256(master).hexdigest()[:16]


# ── Vault / registry ──────────────────────────────────────────────────────────
def _split_comps(abs_path: str) -> tuple[str, ...]:
    return tuple(p for p in abs_path.strip("/").split("/") if p)


def _norm_remote(remote: str) -> str:
    if not remote.startswith("/"):
        raise VaultConfigError(f"Invalid vault remote {remote!r}: must be an absolute Degoo path")
    comps = _split_comps(remote)
    if not comps:
        raise VaultConfigError(f"Invalid vault remote {remote!r}: must be an absolute Degoo path")
    return "/" + "/".join(comps)


@dataclass
class Vault:
    """One encrypted root: a logical remote prefix plus its keys."""

    remote: str
    master: bytes
    source: str = ""
    comps: tuple[str, ...] = field(init=False)
    content_key: bytes = field(init=False)
    name_key: bytes = field(init=False)

    def __post_init__(self) -> None:
        self.remote = _norm_remote(self.remote)
        self.comps = _split_comps(self.remote)
        self.content_key = _subkey(self.master, "cligoo-vault-content-v1")
        self.name_key = _subkey(self.master, "cligoo-vault-name-v1")

    @property
    def fingerprint(self) -> str:
        return key_fingerprint(self.master)


class VaultRegistry:
    """The configured vaults, longest-prefix-first.  Empty when unconfigured."""

    def __init__(self, vaults: Optional[list[Vault]] = None) -> None:
        self.vaults: list[Vault] = sorted(vaults or [], key=lambda v: -len(v.comps))

    def __bool__(self) -> bool:
        return bool(self.vaults)

    def __len__(self) -> int:
        return len(self.vaults)

    def find(self, abs_logical_path: str) -> Optional[tuple[Vault, tuple[str, ...]]]:
        """Match *abs_logical_path* against vault remotes (component-wise).

        Returns ``(vault, rel)`` where *rel* are the logical components below
        the vault root (``()`` for the root itself), or ``None`` when the path
        is outside every vault.  The longest remote wins.
        """
        comps = _split_comps(abs_logical_path)
        for vault in self.vaults:
            if tuple(comps[: len(vault.comps)]) == vault.comps:
                return vault, tuple(comps[len(vault.comps) :])
        return None

    def is_vault_root(self, abs_logical_path: str) -> bool:
        match = self.find(abs_logical_path)
        return match is not None and match[1] == ()

    def vault_below(self, abs_logical_path: str) -> Optional[Vault]:
        """Return a vault whose remote is strictly below *abs_logical_path* (else None).

        Mutating such a path (move/rename/delete of an ancestor) would detach
        the vault from its configured location and must be refused.
        """
        comps = _split_comps(abs_logical_path)
        for vault in self.vaults:
            if len(vault.comps) > len(comps) and tuple(vault.comps[: len(comps)]) == tuple(comps):
                return vault
        return None

    @staticmethod
    def from_entries(entries: list[dict[str, Any]]) -> "VaultRegistry":
        """Build a registry from raw ``[[vault]]`` config entries."""
        # Validate remotes (shape, duplicates, nesting) before touching key
        # files so configuration errors report as VaultConfigError.
        norms: list[tuple[str, str]] = []
        seen: set[str] = set()
        for entry in entries:
            remote = entry.get("remote", "")
            key_file = entry.get("key_file", "")
            if not remote or not key_file:
                raise VaultConfigError("Each [[vault]] needs 'remote' and 'key_file'")
            norm = _norm_remote(str(remote))
            if norm in seen:
                raise VaultConfigError(f"Duplicate vault remote {norm!r}")
            seen.add(norm)
            norms.append((norm, str(key_file)))
        for i, (ra, _ka) in enumerate(norms):
            for rb, _kb in norms[i + 1 :]:
                ca, cb = _split_comps(ra), _split_comps(rb)
                shorter, longer = (ca, cb) if len(ca) <= len(cb) else (cb, ca)
                if tuple(longer[: len(shorter)]) == shorter:
                    raise VaultConfigError(f"Vault remotes must not nest or overlap: {ra!r} vs {rb!r}")
        vaults = [
            Vault(remote=norm, master=load_master_key(key_file, vault_remote=norm), source=key_file)
            for norm, key_file in norms
        ]
        return VaultRegistry(vaults)


# ── Name conversion ───────────────────────────────────────────────────────────
def _check_logical_component(name: str) -> bytes:
    if not name or name in (".", ".."):
        raise VaultNameError(f"Invalid name {name!r}")
    if "/" in name or "\x00" in name:
        raise VaultNameError(f"Invalid name {name!r}: must be a single path component")
    blob = name.encode("utf-8")
    if len(blob) > MAX_LOGICAL_NAME_BYTES:
        raise VaultNameError(f"Name {name!r} is too long ({len(blob)} bytes, max {MAX_LOGICAL_NAME_BYTES})")
    return blob


def _check_decrypted_component(name: str, *, stored: str = "") -> str:
    if not name or name in (".", "..") or "/" in name or "\x00" in name:
        raise VaultAuthError(
            f"Decrypted name failed validation (stored {stored!r}) — refusing to write outside destination"
        )
    return name


def encrypt_name(vault: Vault, logical_name: str) -> str:
    """Encrypt one logical path component to its stored form."""
    plaintext = _check_logical_component(logical_name)
    nonce = secrets.token_bytes(_NONCE_LEN)
    ct = _aesgcm_encrypt(vault.name_key, nonce, plaintext)
    blob = _NAME_VERSION + nonce + ct
    return VAULT_NAME_PREFIX + base64.urlsafe_b64encode(blob).decode("ascii").rstrip("=")


def decrypt_name(vault: Vault, stored_name: str) -> Optional[str]:
    """Decrypt *stored_name* with *vault*; ``None`` if it is not a vault name.

    Raises :class:`VaultAuthError` when the prefix matches but decryption or
    validation fails (wrong key, corrupt data, unknown version).
    """
    if not stored_name.startswith(VAULT_NAME_PREFIX):
        return None
    try:
        blob = _b64decode(stored_name[len(VAULT_NAME_PREFIX) :].encode("ascii"))
    except Exception as exc:
        raise VaultAuthError(f"Stored name {stored_name!r} is not valid base64") from exc
    if len(blob) < 1 + _NONCE_LEN + _TAG_LEN or blob[:1] != _NAME_VERSION:
        raise VaultAuthError(f"Stored name {stored_name!r} has an unknown version or is truncated")
    nonce, ct = blob[1 : 1 + _NONCE_LEN], blob[1 + _NONCE_LEN :]
    try:
        plaintext = _aesgcm_decrypt(vault.name_key, nonce, ct)
    except InvalidTag as exc:
        raise VaultAuthError(
            f"Cannot decrypt stored name {stored_name!r}: wrong key or corrupt data "
            f"(vault {vault.remote!r}, key {vault.fingerprint})"
        ) from exc
    try:
        logical = plaintext.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VaultAuthError(f"Stored name {stored_name!r} decrypts to invalid UTF-8") from exc
    return _check_decrypted_component(logical, stored=stored_name)


def decrypt_name_any(registry: VaultRegistry, stored_name: str) -> Optional[tuple[Vault, str]]:
    """Try every vault; ``None`` when *stored_name* is not vault-encrypted.

    Raises :class:`VaultAuthError` when the prefix matches but no configured
    vault can decrypt it (wrong key / corrupt / foreign key).
    """
    if not stored_name.startswith(VAULT_NAME_PREFIX):
        return None
    last_exc: Optional[VaultAuthError] = None
    for vault in registry.vaults:
        try:
            logical = decrypt_name(vault, stored_name)
        except VaultAuthError as exc:
            last_exc = exc
            continue
        if logical is not None:
            return vault, logical
    assert last_exc is not None
    raise last_exc


def _aesgcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    ct = encryptor.update(plaintext) + encryptor.finalize()
    return ct + encryptor.tag


def _aesgcm_decrypt(key: bytes, nonce: bytes, ct_and_tag: bytes) -> bytes:
    ct, tag = ct_and_tag[:-_TAG_LEN], ct_and_tag[-_TAG_LEN:]
    decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
    return decryptor.update(ct) + decryptor.finalize()


# ── Content conversion (streamed, constant memory) ────────────────────────────
def encrypt_file(vault: Vault, src: Path, dst: Path) -> str:
    """Encrypt *src* to *dst*; returns the hex SHA-256 of the plaintext."""
    nonce = secrets.token_bytes(_NONCE_LEN)
    encryptor = Cipher(algorithms.AES(vault.content_key), modes.GCM(nonce)).encryptor()
    digest = hashlib.sha256()
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        fout.write(_CONTENT_MAGIC + nonce)
        while True:
            chunk = fin.read(_CHUNK_LEN)
            if not chunk:
                break
            digest.update(chunk)
            fout.write(encryptor.update(chunk))
        fout.write(encryptor.finalize() + encryptor.tag)
    return digest.hexdigest()


def decrypt_file(vault: Vault, src: Path, dst: Path) -> None:
    """Decrypt *src* to *dst*; raises :class:`VaultAuthError` on failure.

    The caller must only move *dst* into place after this returns cleanly.
    """
    size = src.stat().st_size
    if size < len(_CONTENT_MAGIC) + _NONCE_LEN + _TAG_LEN:
        raise VaultAuthError(f"Encrypted file {src} is truncated ({size} bytes)")
    with open(src, "rb") as fin:
        header = fin.read(len(_CONTENT_MAGIC) + _NONCE_LEN)
        if header[: len(_CONTENT_MAGIC)] != _CONTENT_MAGIC:
            raise VaultAuthError(f"Encrypted file {src} has an unknown format (no CG01 magic)")
        nonce = header[len(_CONTENT_MAGIC) :]
        fin.seek(-_TAG_LEN, os.SEEK_END)
        tag = fin.read(_TAG_LEN)
        fin.seek(len(header))
        decryptor = Cipher(algorithms.AES(vault.content_key), modes.GCM(nonce, tag)).decryptor()
        with open(dst, "wb") as fout:
            remaining = size - len(header) - _TAG_LEN
            try:
                while remaining > 0:
                    chunk = fin.read(min(_CHUNK_LEN, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                    fout.write(decryptor.update(chunk))
                decryptor.finalize()
            except InvalidTag as exc:
                raise VaultAuthError(
                    f"Cannot decrypt {src}: wrong key or corrupt data (vault {vault.remote!r}, key {vault.fingerprint})"
                ) from exc


# ── Server-side namespace helpers (stored names on the wire) ────────────────
def vault_root_id(client: Any, vault: Vault, _cache: Optional[dict[str, str]] = None) -> str:
    """Return the Degoo ID of the (plaintext) vault root; fail when missing."""
    if _cache is not None and vault.remote in _cache:
        return _cache[vault.remote]
    from .api import DegooAPIError

    item = client.resolve_path(vault.remote)
    if item is None:
        raise VaultError(
            f"Vault root {vault.remote!r} not found on Degoo — create it first "
            f"(e.g. cligoo mkdir {vault.remote!r}); refusing to write encrypted data elsewhere"
        ) from None
    try:
        if item.get("URL"):
            raise VaultError(f"Vault root {vault.remote!r} is a file, not a folder")
    except AttributeError:
        raise DegooAPIError(f"Unexpected response resolving vault root {vault.remote!r}")
    root_id = str(item["ID"])
    if _cache is not None:
        _cache[vault.remote] = root_id
    return root_id


def find_child_by_logical(client: Any, parent_id: str, vault: Vault, logical_name: str) -> Optional[dict]:
    """Return the best direct child of *parent_id* whose decrypted name matches."""
    best: Optional[dict] = None
    for item in client.list_dir(str(parent_id), limit=None):
        try:
            logical = decrypt_name(vault, item.get("Name", ""))
        except VaultAuthError:
            continue  # foreign or corrupt entry — never auto-migrate, never match
        if logical != logical_name:
            continue
        if client.is_folder(item):
            return item
        if best is None:
            best = item
    return best


def find_all_by_logical(client: Any, parent_id: str, vault: Vault, logical_name: str) -> list[dict]:
    """Return every direct child decrypting to *logical_name* (distinct stored names).

    Entries sharing one stored name (e.g. a Degoo folder/ghost pair) count
    once.  More than one result means genuinely ambiguous duplicates that
    mutation commands must refuse to choose between.
    """
    matches: list[dict] = []
    seen_stored: set[str] = set()
    for item in client.list_dir(str(parent_id), limit=None):
        try:
            logical = decrypt_name(vault, item.get("Name", ""))
        except VaultAuthError:
            continue
        if logical != logical_name or item.get("Name", "") in seen_stored:
            continue
        seen_stored.add(item.get("Name", ""))
        matches.append(item)
    return matches


def resolve_logical(
    client: Any, registry: VaultRegistry, abs_path: str, _root_cache: Optional[dict] = None
) -> Optional[dict]:
    """Resolve a logical absolute path (vault-aware); ``None`` when missing."""
    match = registry.find(abs_path if abs_path.startswith("/") else "/" + abs_path)
    if match is None:
        return client.resolve_path(abs_path)
    vault, rel = match
    if not rel:
        return client.resolve_path(vault.remote)
    current_id = vault_root_id(client, vault, _root_cache)
    current_item: Optional[dict] = None
    for comp in rel:
        current_item = find_child_by_logical(client, current_id, vault, comp)
        if current_item is None:
            return None
        current_id = str(current_item["ID"])
    return current_item


def resolve_parent_id_logical(
    client: Any, registry: VaultRegistry, abs_parent_path: str, _root_cache: Optional[dict] = None
) -> str:
    """Return the stored folder ID for a logical absolute parent path."""
    if abs_parent_path in ("/", "", "0"):
        return "0"
    item = resolve_logical(client, registry, abs_parent_path, _root_cache)
    if item is None:
        raise VaultError(f"Parent path not found: {abs_parent_path}")
    return str(item["ID"])


def vault_root_ids(client: Any, registry: VaultRegistry, _cache: Optional[dict[str, str]] = None) -> dict[str, Vault]:
    """Map each resolvable vault-root ID to its vault (unresolvable roots skipped)."""
    root_ids: dict[str, Vault] = {}
    for vault in registry.vaults:
        try:
            root_ids[vault_root_id(client, vault, _cache)] = vault
        except VaultError:
            continue
    return root_ids


def vault_contains_id(
    client: Any, registry: VaultRegistry, item_id: str, _root_cache: Optional[dict] = None
) -> Optional[Vault]:
    """Return the vault owning *item_id* by pure ID ancestry (no name decryption).

    Unlike :func:`logical_path_for_id` this also matches items whose names do
    not decrypt (foreign/plaintext entries below a vault root), so callers can
    tell "inside a vault but undecryptable" apart from "outside every vault".
    """
    if not registry:
        return None
    root_ids = vault_root_ids(client, registry, _root_cache)
    if not root_ids:
        return None
    seen: set[str] = set()
    current: Optional[dict] = client.get_item(str(item_id))
    while current is not None and str(current.get("ID")) not in root_ids:
        if str(current.get("ID")) in seen:
            return None
        seen.add(str(current.get("ID")))
        parent_id = str(current.get("ParentID") or "")
        if not parent_id or parent_id == "0":
            return None
        current = client.get_item(parent_id)
    if current is None:
        return None
    return root_ids.get(str(current.get("ID")))


def is_ancestor_of_vault(
    client: Any, registry: VaultRegistry, item_id: str, _root_cache: Optional[dict] = None
) -> Optional[Vault]:
    """Return the vault for which *item_id* is a proper ancestor of its root (else None)."""
    if not registry:
        return None
    root_ids = vault_root_ids(client, registry, _root_cache)
    target = str(item_id)
    if target in root_ids or target == "0":
        return None
    for root_id, vault in root_ids.items():
        seen: set[str] = set()
        current: Optional[dict] = client.get_item(root_id)
        while current is not None and str(current.get("ID")) not in seen:
            seen.add(str(current.get("ID")))
            parent_id = str(current.get("ParentID") or "")
            if parent_id == target:
                return vault
            if not parent_id or parent_id == "0":
                break
            current = client.get_item(parent_id)
    return None


def logical_path_for_id(
    client: Any, registry: VaultRegistry, item_id: str, _root_cache: Optional[dict] = None
) -> Optional[tuple[Vault, str]]:
    """Map a numeric Degoo ID to ``(vault, logical_abs_path)``; ``None`` outside vaults.

    Also returns ``None`` for foreign/plaintext entries below a vault root —
    those are inside a vault but not addressable logically (use
    :func:`vault_contains_id` to detect that case instead of treating them
    as plaintext).
    """
    if not registry:
        return None
    root_ids = vault_root_ids(client, registry, _root_cache)
    chain: list[dict] = []
    current = client.get_item(str(item_id))
    while current is not None and str(current.get("ID")) != "0" and str(current.get("ID")) not in root_ids:
        chain.append(current)
        parent_id = str(current.get("ParentID") or "")
        if not parent_id or parent_id == "0":
            return None
        current = client.get_item(parent_id)
    if current is None or str(current.get("ID")) not in root_ids:
        return None
    vault = root_ids[str(current.get("ID"))]
    rel: list[str] = []
    for stored_item in reversed(chain):
        logical = decrypt_name(vault, stored_item.get("Name", ""))
        if logical is None:
            return None  # foreign/plaintext item below a vault root — not addressable logically
        rel.append(logical)
    return vault, vault.remote + "".join("/" + c for c in rel)


def decorate_item(item: dict, vault: Vault, logical_name: str, logical_path: str) -> dict:
    """Return a copy of *item* with the logical name/path surfaced.

    The raw stored values stay available as ``_StoredName`` / ``FilePath``
    (server path).  JSON output uses ``name`` = logical plus ``stored_name``.
    """
    copy = dict(item)
    copy["_StoredName"] = item.get("Name", "")
    copy["_VaultRoot"] = vault.remote
    copy["Name"] = logical_name
    copy["_LogicalPath"] = logical_path
    return copy


def decorate_root(item: dict, vault: Vault) -> dict:
    """Decorate a vault root: plaintext entry point, but vault-owned.

    The root itself is never renamed/removed/moved by vault commands, and
    anything addressed *inside* it inherits ``_VaultRoot`` from here.
    """
    copy = dict(item)
    copy["_VaultRoot"] = vault.remote
    copy["_IsVaultRoot"] = True
    copy["_LogicalPath"] = vault.remote
    return copy


def decorate_child(registry: VaultRegistry, vault: Vault, item: dict, logical_parent: str) -> tuple[dict, str]:
    """Decorate one listed child; status is ``ok`` | ``foreign`` | ``corrupt``.

    Foreign (non-vault, e.g. written by another client) and corrupt entries
    are shown with their raw name — never renamed, migrated or hidden.
    """
    raw = item.get("Name", "")
    try:
        logical = decrypt_name(vault, raw)
    except VaultAuthError:
        copy = dict(item)
        copy["_StoredName"] = raw
        copy["_VaultRoot"] = vault.remote
        copy["_VaultStatus"] = "corrupt"
        return copy, "corrupt"
    if logical is None:
        copy = dict(item)
        copy["_StoredName"] = raw
        copy["_VaultRoot"] = vault.remote
        copy["_VaultStatus"] = "foreign"
        return copy, "foreign"
    return decorate_item(item, vault, logical, logical_parent.rstrip("/") + "/" + logical), "ok"


def present_name(item: dict) -> str:
    """Display name for tables/trees: logical name, marked when not decrypted."""
    status = item.get("_VaultStatus")
    if status == "foreign":
        return f"{item.get('Name', '?')} [foreign]"
    if status == "corrupt":
        return f"{item.get('Name', '?')} [corrupt]"
    if "_StoredName" in item:
        return f"🔒 {item.get('Name', '?')}"
    return item.get("Name", "?")


def vault_tempdir(dir: Optional[str] = None) -> tempfile.TemporaryDirectory:
    """Staging dir for encrypted temp files (caller must clean up).

    Pass the destination directory as *dir* when the staged file must end up
    on the same filesystem (atomic publish via rename).
    """
    return tempfile.TemporaryDirectory(prefix="cligoo-vault-", dir=dir)


def check_same_vault(src_vault: Optional[Vault], dst_vault: Optional[Vault], *, op: str) -> None:
    """Refuse operations that would cross a vault boundary."""
    src_root = src_vault.remote if src_vault else None
    dst_root = dst_vault.remote if dst_vault else None
    if src_root != dst_root:
        raise VaultBoundaryError(
            f"Refusing to {op} across encryption boundaries "
            f"(src: {src_root or 'plaintext'}, dst: {dst_root or 'plaintext'}). "
            "Stored names are bound to their vault key — move/copy across "
            "boundaries would corrupt the namespace. Download and re-upload instead."
        )
