"""Tests for transparent per-folder encryption (vaults).

Unit tests cover the crypto/namespace layer in ``cligoo.vault`` directly;
CLI tests run offline with a dict-backed fake Degoo tree (no network I/O).
"""

from __future__ import annotations

import base64
import json
import os
import stat
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from cligoo.api import DegooClient
from cligoo.cli import main
from cligoo.config import get_vault_entries
from cligoo.vault import (
    Vault,
    VaultAuthError,
    VaultBoundaryError,
    VaultConfigError,
    VaultKeyError,
    VaultNameError,
    VaultRegistry,
    check_same_vault,
    decrypt_file,
    decrypt_name,
    decrypt_name_any,
    encrypt_file,
    encrypt_name,
    find_child_by_logical,
    key_fingerprint,
    load_master_key,
    logical_path_for_id,
    resolve_logical,
)

VAULT_REMOTE = "/Web/Backups/private"
MASTER = bytes(range(32))


def _runner():
    return CliRunner()


def _make_vault(remote: str = VAULT_REMOTE) -> Vault:
    return Vault(remote=remote, master=MASTER, source="test")


def _make_registry() -> VaultRegistry:
    return VaultRegistry([_make_vault()])


# ═══════════════════════════════════════════════════════════════════════════════
# Name conversion
# ═══════════════════════════════════════════════════════════════════════════════


def test_name_round_trip_ascii():
    vault = _make_vault()
    stored = encrypt_name(vault, "report.csv")
    assert stored.startswith("c1_")
    assert "report" not in stored and "csv" not in stored
    assert decrypt_name(vault, stored) == "report.csv"


def test_name_round_trip_unicode_and_edge_cases():
    vault = _make_vault()
    for logical in ["レポート.csv", "résumé final (2).PDF", "空白 名前.txt", "a" * 180, ".hidden", "UPPER.JPG"]:
        assert decrypt_name(vault, encrypt_name(vault, logical)) == logical


def test_name_random_nonce_no_equality_leak():
    vault = _make_vault()
    assert encrypt_name(vault, "same.txt") != encrypt_name(vault, "same.txt")


def test_name_wrong_key_fails():
    vault = _make_vault()
    other = Vault(remote=VAULT_REMOTE, master=b"\x99" * 32, source="other")
    stored = encrypt_name(vault, "secret.txt")
    with pytest.raises(VaultAuthError):
        decrypt_name(other, stored)


def test_name_unknown_version_and_corrupt_fail():
    vault = _make_vault()
    with pytest.raises(VaultAuthError):
        decrypt_name(vault, "c1_!!!not-base64!!!")
    truncated = encrypt_name(vault, "x.txt")[:10]
    with pytest.raises(VaultAuthError):
        decrypt_name(vault, truncated)
    # Flip the version byte: still prefixed, must fail, never return plaintext.
    blob = base64.urlsafe_b64decode(encrypt_name(vault, "x.txt")[3:] + "===")
    bad = base64.urlsafe_b64encode(b"\x02" + blob[1:]).decode().rstrip("=")
    with pytest.raises(VaultAuthError):
        decrypt_name(vault, "c1_" + bad)


def test_name_non_vault_passthrough():
    vault = _make_vault()
    assert decrypt_name(vault, "plain.txt") is None


def test_name_validation_rejects_bad_logical_names():
    vault = _make_vault()
    for bad in ["", ".", "..", "a/b", "a\x00b", "x" * 181]:
        with pytest.raises(VaultNameError):
            encrypt_name(vault, bad)


def test_decrypt_any_picks_right_vault_and_rejects_unknown_key():
    reg = VaultRegistry([_make_vault(), Vault(remote="/Web/other", master=b"\x07" * 32, source="s2")])
    stored = encrypt_name(reg.vaults[0], "hello.txt")
    found_vault, logical = decrypt_name_any(reg, stored)
    assert logical == "hello.txt"
    assert found_vault.remote == VAULT_REMOTE
    assert decrypt_name_any(reg, "plain.txt") is None
    foreign = encrypt_name(Vault(remote="/Web/x", master=b"\x08" * 32, source="x"), "y.txt")
    with pytest.raises(VaultAuthError):
        decrypt_name_any(reg, foreign)


# ═══════════════════════════════════════════════════════════════════════════════
# Content conversion (streamed)
# ═══════════════════════════════════════════════════════════════════════════════


def test_content_round_trip_empty_and_binary(tmp_path):
    vault = _make_vault()
    for payload in [b"", b"\x00\xff binary \x00 data", "日本語テキスト\n".encode("utf-8")]:
        src = tmp_path / "in.bin"
        src.write_bytes(payload)
        enc = tmp_path / "enc.bin"
        out = tmp_path / "out.bin"
        fingerprint = encrypt_file(vault, src, enc)
        assert enc.stat().st_size == len(payload) + 32
        decrypt_file(vault, enc, out)
        assert out.read_bytes() == payload
        import hashlib

        assert fingerprint == hashlib.sha256(payload).hexdigest()


def test_content_round_trip_large_streamed(tmp_path):
    vault = _make_vault()
    payload = os.urandom(3 * 1024 * 1024 + 123)
    src = tmp_path / "big.bin"
    src.write_bytes(payload)
    enc = tmp_path / "big.enc"
    out = tmp_path / "big.out"
    encrypt_file(vault, src, enc)
    decrypt_file(vault, enc, out)
    assert out.read_bytes() == payload


def test_content_wrong_key_truncated_and_bad_magic_fail(tmp_path):
    vault = _make_vault()
    src = tmp_path / "in.bin"
    src.write_bytes(b"secret data here")
    enc = tmp_path / "enc.bin"
    encrypt_file(vault, src, enc)
    other = Vault(remote=VAULT_REMOTE, master=b"\x99" * 32, source="other")
    with pytest.raises(VaultAuthError):
        decrypt_file(other, enc, tmp_path / "o1.bin")
    short = tmp_path / "short.bin"
    short.write_bytes(enc.read_bytes()[:10])
    with pytest.raises(VaultAuthError):
        decrypt_file(vault, short, tmp_path / "o2.bin")
    bad = tmp_path / "bad.bin"
    bad.write_bytes(b"XXXX" + enc.read_bytes()[4:])
    with pytest.raises(VaultAuthError):
        decrypt_file(vault, bad, tmp_path / "o3.bin")


# ═══════════════════════════════════════════════════════════════════════════════
# Keys and registry
# ═══════════════════════════════════════════════════════════════════════════════


def test_key_loading_raw_base64_hex(tmp_path):
    raw = tmp_path / "k.raw"
    raw.write_bytes(MASTER)
    assert load_master_key(str(raw)) == MASTER
    b64 = tmp_path / "k.b64"
    b64.write_text(base64.urlsafe_b64encode(MASTER).decode())
    assert load_master_key(str(b64)) == MASTER
    hx = tmp_path / "k.hex"
    hx.write_text(MASTER.hex())
    assert load_master_key(str(hx)) == MASTER
    bad = tmp_path / "k.bad"
    bad.write_text("too short")
    with pytest.raises(VaultKeyError):
        load_master_key(str(bad))
    with pytest.raises(VaultKeyError):
        load_master_key(str(tmp_path / "missing.key"))
    assert len(key_fingerprint(MASTER)) == 16


def test_registry_prefix_boundary_and_longest_match():
    reg = VaultRegistry(
        [
            Vault(remote="/Web/Backups/private", master=MASTER, source="a"),
            Vault(remote="/Web/media", master=b"\x01" * 32, source="b"),
        ]
    )
    assert reg.find("/Web/Backups/private/a.txt")[0].remote == "/Web/Backups/private"
    # Component-wise: similar prefixes must NOT match.
    assert reg.find("/Web/Backup") is None
    assert reg.find("/Web/Backups/private2/x") is None
    assert reg.find("/Web/other") is None
    assert reg.find("/Web/media")[1] == ()
    assert reg.is_vault_root("/Web/media")
    assert not reg.is_vault_root("/Web/media/x")


def test_registry_rejects_nested_duplicate_and_bad_entries(tmp_path):
    with pytest.raises(VaultConfigError):
        VaultRegistry.from_entries(
            [
                {"remote": "/Web/a", "key_file": "k1"},
                {"remote": "/Web/a/b", "key_file": "k2"},
            ]
        )
    key = tmp_path / "k"
    key.write_bytes(MASTER)
    with pytest.raises(VaultConfigError):
        VaultRegistry.from_entries(
            [
                {"remote": "/Web/a", "key_file": str(key)},
                {"remote": "/Web/a/", "key_file": str(key)},
            ]
        )
    with pytest.raises(VaultConfigError):
        VaultRegistry.from_entries([{"remote": "/Web/a", "key_file": ""}])
    with pytest.raises(VaultConfigError):
        VaultRegistry.from_entries([{"remote": "relative/path", "key_file": str(key)}])
    with pytest.raises(VaultKeyError):
        VaultRegistry.from_entries([{"remote": "/Web/a", "key_file": str(tmp_path / "nope")}])


def test_check_same_vault_boundary():
    a = _make_vault("/Web/a")
    b = _make_vault("/Web/b")
    check_same_vault(a, a, op="move")  # same vault is fine
    check_same_vault(None, None, op="move")  # plaintext is fine
    with pytest.raises(VaultBoundaryError):
        check_same_vault(a, b, op="move")
    with pytest.raises(VaultBoundaryError):
        check_same_vault(a, None, op="copy")
    with pytest.raises(VaultBoundaryError):
        check_same_vault(None, b, op="move")


def test_get_vault_entries_from_toml(tmp_path, monkeypatch):
    toml_file = tmp_path / "config.toml"
    toml_file.write_text('[[vault]]\nremote = "/Web/Backups/private"\nkey_file = "/tmp/k.key"\n')
    monkeypatch.setattr("cligoo.config.TOML_FILE", toml_file)
    assert get_vault_entries() == [{"remote": "/Web/Backups/private", "key_file": "/tmp/k.key"}]


# ═══════════════════════════════════════════════════════════════════════════════
# Fake Degoo tree (dict-backed, stored names on the wire)
# ═══════════════════════════════════════════════════════════════════════════════


class _FakeTree:
    """Minimal dict-backed stand-in for the Degoo namespace."""

    def __init__(self):
        self.items: dict[str, dict] = {}
        self.children: dict[str, list[str]] = {}

    def add(self, item_id: str, parent_id: str, name: str, category: int = 2, url: str = "") -> dict:
        item = {
            "ID": item_id,
            "Name": name,
            "Category": category,
            "Size": "123" if url else "0",
            "ParentID": parent_id,
            "URL": url,
            "FilePath": f"/fake/{name}",
            "LastModificationTime": "1000",
        }
        self.items[item_id] = item
        self.children.setdefault(parent_id, []).append(item_id)
        return item

    def list_dir(self, parent_id: str = "0", *, limit=None, order=None) -> list[dict]:
        return [dict(self.items[i]) for i in self.children.get(str(parent_id), [])]

    def get_item(self, item_id: str) -> dict:
        return dict(self.items[str(item_id)])

    def resolve_path(self, path: str) -> dict | None:
        parts = [p for p in path.strip("/").split("/") if p]
        if not parts:
            return {"ID": "0", "Name": "/", "Category": 2}
        current_id = "0"
        current = None
        for part in parts:
            found = None
            for cid in self.children.get(current_id, []):
                cand = self.items[cid]
                if cand["Name"] == part:
                    if DegooClient.is_folder(cand):
                        found = cand
                        break
                    found = found or cand
            if found is None:
                return None
            current, current_id = found, found["ID"]
        return dict(current) if current else None

    def resolve_path_under(self, parent_id: str, name: str) -> dict | None:
        best = None
        for cid in self.children.get(str(parent_id), []):
            cand = self.items[cid]
            if cand["Name"] != name:
                continue
            if DegooClient.is_folder(cand):
                return dict(cand)
            best = best or cand
        return dict(best) if best else None


def _vault_tree() -> tuple[Vault, _FakeTree, dict[str, str]]:
    """Tree: /Web/Backups/private/{docs/report.csv, photos/2024/img.jpg} (stored names)."""
    vault = _make_vault()
    tree = _FakeTree()
    tree.add("1", "0", "Web", category=2)
    tree.add("2", "1", "Backups", category=2)
    tree.add("3", "2", "private", category=2)
    logical = {
        "10": "report.csv",
        "11": "docs",
        "12": "img.jpg",
    }
    tree.add("10", "3", encrypt_name(vault, logical["10"]), category=6, url="https://cdn.example/x")
    tree.add("11", "3", encrypt_name(vault, logical["11"]), category=2)
    tree.add("12", "11", encrypt_name(vault, logical["12"]), category=6, url="https://cdn.example/y")
    return vault, tree, logical


def _mock_from_tree(tree: _FakeTree, **kwargs) -> MagicMock:
    mock = MagicMock()
    mock.is_folder.side_effect = DegooClient.is_folder
    mock.list_dir.side_effect = tree.list_dir
    mock.get_item.side_effect = tree.get_item
    mock.resolve_path.side_effect = tree.resolve_path
    mock.resolve_path_under.side_effect = tree.resolve_path_under
    for k, v in kwargs.items():
        setattr(mock, k, v)
    return mock


def _patch_vault_registry(reg: VaultRegistry):
    return patch("cligoo.cli._vault_registry", return_value=reg)


# ═══════════════════════════════════════════════════════════════════════════════
# Namespace resolution
# ═══════════════════════════════════════════════════════════════════════════════


def test_resolve_logical_file_and_folder():
    vault, tree, logical = _vault_tree()
    reg = VaultRegistry([vault])
    mock = _mock_from_tree(tree)
    item = resolve_logical(mock, reg, "/Web/Backups/private/report.csv")
    assert item is not None and item["ID"] == "10"
    item = resolve_logical(mock, reg, "/Web/Backups/private/docs")
    assert item is not None and item["ID"] == "11"
    assert resolve_logical(mock, reg, "/Web/Backups/private/missing.csv") is None
    # Vault root itself resolves to the plaintext folder.
    root = resolve_logical(mock, reg, "/Web/Backups/private")
    assert root is not None and root["ID"] == "3"


def test_resolve_logical_missing_root_fails_explicitly():
    vault = _make_vault()
    reg = VaultRegistry([vault])
    tree = _FakeTree()
    tree.add("1", "0", "Web", category=2)
    mock = _mock_from_tree(tree)
    from cligoo.vault import VaultError

    with pytest.raises(VaultError):
        resolve_logical(mock, reg, "/Web/Backups/private/x.txt")


def test_find_child_prefers_folder_on_ghost_collision():
    vault = _make_vault()
    tree = _FakeTree()
    stored = encrypt_name(vault, "dup")
    tree.add("20", "3", stored, category=6)
    tree.add("21", "3", stored, category=2)
    mock = _mock_from_tree(tree)
    found = find_child_by_logical(mock, "3", vault, "dup")
    assert found is not None and found["ID"] == "21"


def test_logical_path_for_id_walks_parents():
    vault, tree, logical = _vault_tree()
    reg = VaultRegistry([vault])
    mock = _mock_from_tree(tree)
    found = logical_path_for_id(mock, reg, "10")
    assert found is not None
    assert found[0].remote == VAULT_REMOTE
    assert found[1] == "/Web/Backups/private/report.csv"
    found = logical_path_for_id(mock, reg, "12")
    assert found is not None and found[1] == "/Web/Backups/private/docs/img.jpg"
    assert logical_path_for_id(mock, reg, "1") is None  # outside every vault


# ═══════════════════════════════════════════════════════════════════════════════
# CLI: ls / tree / info show logical names
# ═══════════════════════════════════════════════════════════════════════════════


def test_cli_ls_shows_logical_names_json():
    vault, tree, logical = _vault_tree()
    mock = _mock_from_tree(tree)
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["ls", "/Web/Backups/private", "--output", "json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    names = {it["name"] for it in payload["items"]}
    assert names == {"report.csv", "docs"}
    for it in payload["items"]:
        assert it["stored_name"].startswith("c1_")
        assert it["vault"]["root"] == VAULT_REMOTE


def test_cli_ls_foreign_plaintext_shown_with_marker():
    vault, tree, logical = _vault_tree()
    tree.add("13", "3", "plain-other-client.txt", category=6, url="https://cdn.example/z")
    mock = _mock_from_tree(tree)
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["ls", "/Web/Backups/private", "--output", "json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    foreign = [it for it in payload["items"] if it["name"] == "plain-other-client.txt"]
    assert len(foreign) == 1 and foreign[0]["vault_status"] == "foreign"


def test_cli_download_by_logical_path_restores(tmp_path):
    vault, tree, logical = _vault_tree()
    plaintext = "monthly report,日本語,Σ\n".encode("utf-8") * 100
    src = tmp_path / "report.csv"
    src.write_bytes(plaintext)
    stored_blob = tmp_path / "stored.bin"
    encrypt_file(vault, src, stored_blob)
    blob = stored_blob.read_bytes()

    def fake_download(item_id, dest=".", *, name=None, progress_callback=None, overwrite=False):
        dest = Path(dest)
        if dest.is_dir():
            dest = dest / (name or f"degoo_{item_id}")
        dest.write_bytes(blob)
        if progress_callback:
            progress_callback(len(blob), len(blob))
        return dest

    mock = _mock_from_tree(tree, download=fake_download)
    outdir = tmp_path / "out"
    outdir.mkdir()
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["download", "/Web/Backups/private/report.csv", "-t", str(outdir)])
    assert result.exit_code == 0, result.output
    restored = outdir / "report.csv"
    assert restored.read_bytes() == plaintext
    # The ciphertext itself must not look like the plaintext.
    assert b"monthly report" not in blob
    assert b"\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e" not in blob


def test_cli_download_by_id_restores_logical_name(tmp_path):
    vault, tree, logical = _vault_tree()
    plaintext = b"id-based download payload"
    src = tmp_path / "payload.bin"
    src.write_bytes(plaintext)
    stored_blob = tmp_path / "stored.bin"
    encrypt_file(vault, src, stored_blob)
    blob = stored_blob.read_bytes()

    def fake_download(item_id, dest=".", *, name=None, progress_callback=None, overwrite=False):
        dest = Path(dest)
        if dest.is_dir():
            dest = dest / (name or f"degoo_{item_id}")
        dest.write_bytes(blob)
        return dest

    mock = _mock_from_tree(tree, download=fake_download)
    outdir = tmp_path / "out"
    outdir.mkdir()
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["download", "10", "-t", str(outdir)])
    assert result.exit_code == 0, result.output
    assert (outdir / "report.csv").read_bytes() == plaintext


def test_cli_download_corrupt_leaves_existing_file(tmp_path):
    vault, tree, logical = _vault_tree()
    corrupt = b"CG01" + b"\x00" * 12 + b"not-valid-ciphertext..........."
    tree.items["10"] = dict(tree.items["10"], Size=str(len(corrupt)))

    def fake_download(item_id, dest=".", *, name=None, progress_callback=None, overwrite=False):
        dest = Path(dest)
        if dest.is_dir():
            dest = dest / (name or f"degoo_{item_id}")
        dest.write_bytes(corrupt)
        return dest

    mock = _mock_from_tree(tree, download=fake_download)
    outdir = tmp_path / "out"
    outdir.mkdir()
    existing = outdir / "report.csv"
    existing.write_bytes(b"precious existing data")
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["download", "/Web/Backups/private/report.csv", "-t", str(outdir)])
    assert result.exit_code == 1, result.output
    assert existing.read_bytes() == b"precious existing data"


def test_cli_upload_encrypts_name_and_content(tmp_path):
    vault = _make_vault()
    reg = VaultRegistry([vault])
    captured: list[tuple[str, bytes, str]] = []

    staged: dict[str, tuple[str, str, int]] = {}  # id -> (stored name, parent id, size)

    def fake_upload(filepath, parent_id="0", *, name=None, progress_callback=None, **kw):
        data = Path(filepath).read_bytes()
        captured.append((name or Path(filepath).name, data, str(parent_id)))
        staged["new-id-1"] = (name or Path(filepath).name, str(parent_id), len(data))
        return "new-id-1"

    def fake_get_item(item_id):
        stored, pid, size = staged.get(str(item_id), ("?", "?", -1))
        return {
            "ID": str(item_id),
            "Name": stored,
            "ParentID": pid,
            "Size": str(size),
            "Category": 6,
            "URL": "https://cdn.example/f",
        }

    tree = _FakeTree()
    tree.add("1", "0", "Web", category=2)
    tree.add("2", "1", "Backups", category=2)
    tree.add("3", "2", "private", category=2)
    mock = _mock_from_tree(tree, upload=fake_upload, get_user_info=lambda: {"FileSizeLimit": str(10**12)})
    mock.get_item.side_effect = fake_get_item
    local = tmp_path / "report.csv"
    local.write_bytes("secret body\n".encode())
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(reg):
        result = _runner().invoke(main, ["upload", str(local), "-t", "/Web/Backups/private"])
    assert result.exit_code == 0, result.output
    assert len(captured) == 1
    stored_name, stored_bytes, parent_id = captured[0]
    assert stored_name.startswith("c1_") and "report" not in stored_name
    assert parent_id == "3"
    assert b"secret body" not in stored_bytes
    # Ciphertext decrypts back to the original.
    enc_tmp = tmp_path / "cap.enc"
    enc_tmp.write_bytes(stored_bytes)
    plain_tmp = tmp_path / "cap.out"
    decrypt_file(vault, enc_tmp, plain_tmp)
    assert plain_tmp.read_bytes() == "secret body\n".encode()


def test_cli_upload_recursive_uses_encrypted_dirs(tmp_path):
    vault = _make_vault()
    reg = VaultRegistry([vault])
    mkdir_names: list[str] = []

    def fake_mkdir(name, parent_id="0"):
        mkdir_names.append(name)
        return "4242"

    staged: dict[str, tuple[str, str, int]] = {}  # id -> (stored name, parent id, size)

    def fake_upload(filepath, parent_id="0", *, name=None, **kw):
        staged["new-id"] = (name or Path(filepath).name, str(parent_id), Path(filepath).stat().st_size)
        return "new-id"

    def fake_get_item(item_id):
        # get_item("4242") used for mkdir recovery — return a ghost folder entry.
        if str(item_id) == "4242":
            return {"ID": "4242", "Name": "ghost", "Category": 2, "ParentID": "3", "URL": ""}
        stored, pid, size = staged.get(str(item_id), ("?", "?", -1))
        return {
            "ID": str(item_id),
            "Name": stored,
            "ParentID": pid,
            "Size": str(size),
            "Category": 6,
            "URL": "https://cdn.example/f",
        }

    tree = _FakeTree()
    tree.add("1", "0", "Web", category=2)
    tree.add("2", "1", "Backups", category=2)
    tree.add("3", "2", "private", category=2)
    mock = _mock_from_tree(
        tree, mkdir=fake_mkdir, upload=fake_upload, get_user_info=lambda: {"FileSizeLimit": str(10**12)}
    )
    mock.get_item.side_effect = fake_get_item
    local_dir = tmp_path / "data"
    (local_dir / "sub").mkdir(parents=True)
    (local_dir / "sub" / "a.txt").write_text("a")
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(reg):
        result = _runner().invoke(main, ["upload", str(local_dir), "-t", "/Web/Backups/private", "-r"])
    assert result.exit_code == 0, result.output
    assert mkdir_names, "expected encrypted mkdir calls"
    for name in mkdir_names:
        assert name.startswith("c1_"), name
        assert "data" not in name and "sub" not in name


def test_cli_rename_inside_vault_encrypts():
    vault, tree, logical = _vault_tree()
    renamed: list[tuple[str, str]] = []
    mock = _mock_from_tree(tree, rename=lambda i, n: renamed.append((i, n)) or True)
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["rename", "/Web/Backups/private/report.csv", "final.csv"])
    assert result.exit_code == 0, result.output
    assert len(renamed) == 1
    assert renamed[0][0] == "10"
    assert renamed[0][1].startswith("c1_")


def test_cli_mv_across_boundary_refused():
    vault, tree, logical = _vault_tree()
    tree.add("4", "1", "Plain", category=2)
    mock = _mock_from_tree(tree)
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["mv", "/Web/Backups/private/report.csv", "/Web/Plain/"])
    assert result.exit_code == 1, result.output
    assert "encryption boundaries" in result.output


def test_cli_search_warns_about_vaults():
    vault, tree, logical = _vault_tree()
    mock = _mock_from_tree(tree)
    mock.search = lambda term, *, limit=50: []
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["search", "nothing-here-xyz"])
    assert result.exit_code == 0, result.output
    assert "cannot match encrypted names" in result.output


def test_cli_search_vault_scan_finds_logical_names():
    vault, tree, logical = _vault_tree()
    mock = _mock_from_tree(tree)
    mock.search = lambda term, *, limit=50: []
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(
            main, ["search", "report", "--vault-scan", "/Web/Backups/private", "--output", "json"]
        )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert [it["name"] for it in payload["vault_items"]] == ["report.csv"]


def test_collect_upload_tasks_retries_delayed_folder_visibility(tmp_path, monkeypatch):
    """A freshly created folder that appears late still resolves (bounded poll)."""
    from cligoo.cli import _collect_upload_tasks

    vault = _make_vault()
    tree = _FakeTree()
    tree.add("1", "0", "Web", category=2)
    mock = _mock_from_tree(tree)
    mock.mkdir = lambda name, pid="0": "OK"  # no numeric ID: forces listing recovery
    created = {"ID": "9", "Name": "placeholder", "Category": 2, "ParentID": "1"}
    calls = {"n": 0}

    def flaky_resolve(pid, name):
        calls["n"] += 1
        if calls["n"] < 3:
            return None  # not yet visible in the parent listing
        return dict(created, Name=name)

    mock.resolve_path_under.side_effect = flaky_resolve
    monkeypatch.setattr("cligoo.cli.time.sleep", lambda s: None)
    local_dir = tmp_path / "data"
    local_dir.mkdir()
    (local_dir / "a.txt").write_text("x")
    with _patch_vault_registry(VaultRegistry([vault])):
        tasks, skipped = _collect_upload_tasks(
            mock, local_dir, "1", (), _vault=None, _registry=None, _logical_parent=None
        )
    assert calls["n"] >= 3
    assert [t[0].name for t in tasks] == ["a.txt"]


def test_collect_upload_tasks_refreshes_cat2_parent_while_waiting(tmp_path, monkeypatch):
    """Recovery re-resolves the Cat-2 parent each round (ghost listings stay empty)."""
    from cligoo.cli import _collect_upload_tasks

    vault = _make_vault()
    created = {"ID": "21", "Name": "sub", "Category": 0, "ParentID": "20"}
    mock = MagicMock()
    mock.is_folder.side_effect = DegooClient.is_folder
    mock.mkdir.return_value = "OK"  # no numeric ID: forces listing recovery
    resolutions = {"parent": "20", "n": 0}

    def fake_resolve(pid, name):
        resolutions["n"] += 1
        if str(pid) == "2" and name == "sub":
            return dict(created, ParentID="20")
        return None

    mock.resolve_path_under.side_effect = fake_resolve
    # Parent promotes from ghost "20" to real folder "2" on the second round.
    mock_parent_resolver = MagicMock(side_effect=["20", "2", "2"])
    monkeypatch.setattr("cligoo.cli.time.sleep", lambda s: None)
    local_dir = tmp_path / "sub"
    local_dir.mkdir()
    (local_dir / "a.txt").write_text("x")
    with _patch_vault_registry(VaultRegistry([vault])):
        tasks, skipped = _collect_upload_tasks(
            mock,
            local_dir,
            "20",
            (),
            _cat2_resolver=mock_parent_resolver,
            _vault=None,
            _registry=None,
            _logical_parent=None,
        )
    assert mock_parent_resolver.call_count >= 2
    assert [t[0].name for t in tasks] == ["a.txt"]
    assert tasks[0][1] == "21"


def test_collect_upload_tasks_reuses_cat0_ghost(tmp_path, monkeypatch):
    """A Category-0 ghost left by an interrupted run is reused, not refused."""
    from cligoo.cli import _collect_upload_tasks

    vault = _make_vault()
    ghost_stored = encrypt_name(vault, "data")
    tree = _FakeTree()
    tree.add("1", "0", "Web", category=2)
    tree.add("2", "1", "Backups", category=2)
    tree.add("3", "2", "private", category=2)
    tree.add("9", "3", ghost_stored, category=0, url="")
    mock = _mock_from_tree(tree)
    mock.mkdir = lambda name, pid="0": (_ for _ in ()).throw(AssertionError("must reuse, not mkdir"))
    mock.get_item.side_effect = lambda i: tree.get_item(str(i))
    monkeypatch.setattr("cligoo.cli.time.sleep", lambda s: None)
    local_dir = tmp_path / "data"
    local_dir.mkdir()
    (local_dir / "a.txt").write_text("x")
    with _patch_vault_registry(VaultRegistry([vault])):
        tasks, skipped = _collect_upload_tasks(
            mock,
            local_dir,
            "3",
            (),
            _vault=vault,
            _registry=VaultRegistry([vault]),
            _logical_parent="/Web/Backups/private",
        )
    assert [t[0].name for t in tasks] == ["a.txt"]
    assert tasks[0][1] == "9"  # uploads target the ghost's ID


def test_collect_download_tasks_skip_existing_logical(tmp_path):
    from cligoo.cli import _collect_download_tasks

    vault, tree, logical = _vault_tree()
    mock = _mock_from_tree(tree)
    local = tmp_path / "restore"
    local.mkdir()
    (local / "private" / "report.csv").parent.mkdir(parents=True, exist_ok=True)
    (local / "private" / "report.csv").write_text("already here")
    tasks, incomplete, corrupt, foreign = _collect_download_tasks(
        mock, "3", "private", local, skip_existing=True, _vault=vault, _logical_parent="/Web/Backups/private"
    )
    assert not incomplete and not corrupt and not foreign
    names = [t[1] for t in tasks]
    assert "report.csv" not in names  # skipped by logical name
    assert "img.jpg" in names  # nested file still collected
    assert all(t[4] is vault for t in tasks)  # every task carries its vault


def test_cli_vault_keygen(tmp_path):
    out = tmp_path / "keys" / "vault.key"
    with patch("cligoo.cli._client", autospec=True):
        result = _runner().invoke(main, ["vault-keygen", "--out", str(out), "--output", "json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["ok"] is True
    data = out.read_bytes()
    assert len(data) == 32
    assert payload["fingerprint"] == key_fingerprint(data)
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o600
    # No --force: refuse to overwrite.
    result = _runner().invoke(main, ["vault-keygen", "--out", str(out)])
    assert result.exit_code == 1


# ═══════════════════════════════════════════════════════════════════════════════
# Review follow-ups: fail-closed behavior must be covered by tests that fail
# without the corresponding fix.
# ═══════════════════════════════════════════════════════════════════════════════


def test_malformed_config_refuses_to_run(tmp_path):
    """Unparsable config or bad vault shapes must fail, never disable vaults."""
    from cligoo import config

    bad_toml = tmp_path / "config.toml"
    bad_toml.write_text("[broken\n")
    with (
        patch.object(config, "TOML_FILE", bad_toml),
        patch.object(config, "CONFIG_FILE", tmp_path / "legacy.json"),
    ):
        with pytest.raises(config.ConfigError):
            config.get_vault_entries()
    wrong_shape = tmp_path / "config2.toml"
    wrong_shape.write_text("vault = 123\n")
    with (
        patch.object(config, "TOML_FILE", wrong_shape),
        patch.object(config, "CONFIG_FILE", tmp_path / "legacy.json"),
    ):
        with pytest.raises(config.ConfigError):
            config.get_vault_entries()


def test_malformed_config_cli_refuses(tmp_path):
    """Any vault-aware command exits non-zero instead of uploading plaintext."""
    from cligoo import config

    vault, tree, logical = _vault_tree()
    mock = _mock_from_tree(tree)
    bad_toml = tmp_path / "config.toml"
    bad_toml.write_text("vault = [123]\n")
    with (
        patch("cligoo.cli._client", return_value=mock),
        patch.object(config, "TOML_FILE", bad_toml),
        patch.object(config, "CONFIG_FILE", tmp_path / "legacy.json"),
    ):
        result = _runner().invoke(main, ["ls", "/"])
    assert result.exit_code == 1, result.output
    assert "Invalid [[vault]]" in result.output


def test_recursive_upload_crossing_into_vault_refused(tmp_path):
    """Uploading a plaintext ancestor must not write plaintext into a vault."""
    vault, tree, logical = _vault_tree()
    uploaded: list = []
    mock = _mock_from_tree(tree, upload=lambda fp, pid="0", **kw: uploaded.append(fp) or "x")
    mock.get_user_info = lambda: {"FileSizeLimit": str(10**12)}
    local_dir = tmp_path / "Backups"
    (local_dir / "private").mkdir(parents=True)
    (local_dir / "private" / "evil.txt").write_text("plaintext")
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["upload", str(local_dir), "-t", "/Web", "-r"])
    assert result.exit_code == 1, result.output
    assert "inside vault" in result.output
    assert uploaded == [], "no file byte may be uploaded once the crossing is detected"


def test_vault_root_mutations_refused():
    vault, tree, logical = _vault_tree()
    tree.add("4", "1", "Other", category=2)
    mock = _mock_from_tree(tree)
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        assert _runner().invoke(main, ["rename", "/Web/Backups/private", "newroot"]).exit_code == 1
        assert _runner().invoke(main, ["rm", "-r", "/Web/Backups/private"]).exit_code == 1
        assert _runner().invoke(main, ["mv", "/Web/Backups", "/Web/Other/"]).exit_code == 1
        # ... and by ID as well.
        assert _runner().invoke(main, ["rename", "3", "newroot"]).exit_code == 1
    assert mock.rename.call_count == 0
    assert mock.delete.call_count == 0


def test_foreign_folder_id_as_move_dest_refused():
    """A foreign entry below a vault is not usable as a plaintext destination."""
    vault, tree, logical = _vault_tree()
    tree.add("20", "1", "note.txt", category=6, url="https://cdn.example/n")
    tree.add("21", "3", "rawdir", category=2)  # plaintext folder inside the vault
    mock = _mock_from_tree(tree)
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["mv", "/Web/note.txt", "21/"])
    assert result.exit_code == 1, result.output
    assert "foreign entry" in result.output and "usable logical name" in result.output
    assert mock.move.call_count == 0


def test_ambiguous_logical_name_refused():
    """Two distinct stored items with one logical name must not resolve silently."""
    vault = _make_vault()
    tree = _FakeTree()
    tree.add("1", "0", "Web", category=2)
    tree.add("2", "1", "Backups", category=2)
    tree.add("3", "2", "private", category=2)
    tree.add("10", "3", encrypt_name(vault, "dup.txt"), category=6, url="https://cdn.example/a")
    tree.add("11", "3", encrypt_name(vault, "dup.txt"), category=6, url="https://cdn.example/b")
    mock = _mock_from_tree(tree)
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["download", "/Web/Backups/private/dup.txt", "-t", "."])
    assert result.exit_code == 1, result.output
    assert "Ambiguous logical name" in result.output
    assert mock.download.call_count == 0


def test_mv_validates_name_before_moving():
    """An invalid new name must fail before the item is moved anywhere."""
    vault, tree, logical = _vault_tree()
    mock = _mock_from_tree(tree)
    long_name = "x" * 181
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["mv", "/Web/Backups/private/report.csv", f"/Web/Backups/private/{long_name}"])
    assert result.exit_code == 1, result.output
    assert mock.move.call_count == 0
    assert mock.rename.call_count == 0


def test_download_from_ancestor_enters_vault(tmp_path):
    """Recursive restore starting above the vault restores decrypted names."""
    vault, tree, logical = _vault_tree()
    payloads = {"10": b"ancestor restore payload", "12": "ネスト画像\x00bin".encode()}

    def fake_download(item_id, dest=".", *, name=None, progress_callback=None, overwrite=False):
        dest = Path(dest)
        if dest.is_dir():
            dest = dest / (name or f"degoo_{item_id}")
        src = tmp_path / f"cipher-{item_id}.bin"
        src.write_bytes(payloads[str(item_id)])
        enc = tmp_path / f"cipher-{item_id}.enc"
        encrypt_file(vault, src, enc)
        dest.write_bytes(enc.read_bytes())
        return dest

    mock = _mock_from_tree(tree, download=fake_download)
    outdir = tmp_path / "restore"
    outdir.mkdir()
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["download", "/Web", "-t", str(outdir), "-r"])
    assert result.exit_code == 0, result.output
    for item_id, payload in payloads.items():
        logical_name = logical[item_id]
        sub = "private" if item_id == "10" else "private/docs"
        restored = outdir / "Web" / "Backups" / sub / logical_name
        # Restored through the vault layer: already decrypted with logical names.
        assert restored.read_bytes() == payload


def test_download_incomplete_walk_fails(tmp_path):
    """A listing failure mid-restore fails the command instead of partial success."""
    vault, tree, logical = _vault_tree()

    def boom_list(parent_id="0", *, limit=None, order=None):
        if str(parent_id) == "3":
            raise RuntimeError("boom")
        return tree.list_dir(parent_id, limit=limit, order=order)

    mock = _mock_from_tree(tree)
    mock.list_dir.side_effect = boom_list
    outdir = tmp_path / "restore"
    outdir.mkdir()
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["download", "/Web/Backups/private", "-t", str(outdir), "-r"])
    assert result.exit_code == 1, result.output
    assert "incomplete" in result.output.lower()


def test_download_corrupt_with_overwrite_keeps_existing(tmp_path):
    vault, tree, logical = _vault_tree()
    corrupt = b"CG01" + b"\x00" * 12 + b"not-valid-ciphertext..........."

    def fake_download(item_id, dest=".", *, name=None, progress_callback=None, overwrite=False):
        dest = Path(dest)
        if dest.is_dir():
            dest = dest / (name or f"degoo_{item_id}")
        dest.write_bytes(corrupt)
        return dest

    mock = _mock_from_tree(tree, download=fake_download)
    outdir = tmp_path / "out"
    outdir.mkdir()
    existing = outdir / "report.csv"
    existing.write_bytes(b"precious existing data")
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(
            main, ["download", "/Web/Backups/private/report.csv", "-t", str(outdir), "--overwrite"]
        )
    assert result.exit_code == 1, result.output
    assert existing.read_bytes() == b"precious existing data"


def test_download_single_file_skip_existing(tmp_path):
    vault, tree, logical = _vault_tree()
    mock = _mock_from_tree(tree, download=MagicMock())
    outdir = tmp_path / "out"
    outdir.mkdir()
    (outdir / "report.csv").write_bytes(b"already here")
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(
            main, ["download", "/Web/Backups/private/report.csv", "-t", str(outdir), "--skip-existing"]
        )
    assert result.exit_code == 0, result.output
    assert "skip" in result.output.lower()
    assert mock.download.call_count == 0


def test_upload_logical_collision_refused(tmp_path):
    """Uploading an existing logical name must not create an unresolvable duplicate."""
    vault, tree, logical = _vault_tree()
    mock = _mock_from_tree(tree, get_user_info=lambda: {"FileSizeLimit": str(10**12)})
    local = tmp_path / "report.csv"
    local.write_text("second copy")
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["upload", str(local), "-t", "/Web/Backups/private"])
    assert result.exit_code == 1, result.output
    assert "already exists" in result.output
    assert mock.upload.call_count == 0


def test_upload_size_cap_refused(tmp_path):
    vault = _make_vault()
    tree = _FakeTree()
    tree.add("1", "0", "Web", category=2)
    tree.add("2", "1", "Backups", category=2)
    tree.add("3", "2", "private", category=2)
    mock = _mock_from_tree(tree, get_user_info=lambda: {"FileSizeLimit": "40"})
    local = tmp_path / "report.csv"
    local.write_bytes(b"0123456789")
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["upload", str(local), "-t", "/Web/Backups/private"])
    assert result.exit_code == 1, result.output
    assert "FileSizeLimit" in result.output
    assert mock.upload.call_count == 0


def test_upload_registration_mismatch_fails(tmp_path):
    vault = _make_vault()
    tree = _FakeTree()
    tree.add("1", "0", "Web", category=2)
    tree.add("2", "1", "Backups", category=2)
    tree.add("3", "2", "private", category=2)
    mock = _mock_from_tree(
        tree,
        upload=lambda fp, pid="0", **kw: "new-id-9",
        get_user_info=lambda: {"FileSizeLimit": str(10**12)},
    )
    mock.get_item.side_effect = lambda i: {"ID": str(i), "Size": "1"}
    local = tmp_path / "report.csv"
    local.write_bytes(b"0123456789")
    with (
        patch("cligoo.cli._client", return_value=mock),
        _patch_vault_registry(VaultRegistry([vault])),
        patch("cligoo.cli.time.sleep", return_value=None),
    ):
        result = _runner().invoke(main, ["upload", str(local), "-t", "/Web/Backups/private"])
    assert result.exit_code == 1, result.output
    assert "not registered" in result.output and "size is 1, expected 42" in result.output


def test_share_vault_item_needs_allow_vault():
    vault, tree, logical = _vault_tree()
    mock = _mock_from_tree(tree)
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        refused = _runner().invoke(main, ["share", "10"])
        assert refused.exit_code == 1, refused.output
        assert "--allow-vault" in refused.output
        allowed = _runner().invoke(main, ["share", "10", "--allow-vault"])
        assert allowed.exit_code == 0, allowed.output
    assert mock.share.call_count == 1
    # Revoking is never gated.
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        assert _runner().invoke(main, ["unshare", "10"]).exit_code == 0


def test_trash_json_decorates_vault_names():
    vault, tree, logical = _vault_tree()
    stored = dict(tree.items["10"])
    mock = _mock_from_tree(tree, list_trash=lambda *, limit=50: [stored])
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["trash", "--output", "json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["items"][0]["name"] == "report.csv"
    assert payload["items"][0]["stored_name"].startswith("c1_")


def test_search_no_server_skips_server_search():
    vault, tree, logical = _vault_tree()
    mock = _mock_from_tree(tree)
    mock.search.side_effect = AssertionError("server search must not run with --no-server")
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(
            main, ["search", "report", "--vault-scan", "/Web/Backups/private", "--no-server", "--output", "json"]
        )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert [it["name"] for it in payload["vault_items"]] == ["report.csv"]


def test_search_empty_scan_propagates_incomplete():
    from cligoo.api import DegooAPIError

    vault, tree, logical = _vault_tree()
    mock = _mock_from_tree(tree)
    mock.search = lambda term, *, limit=50: []

    def boom_list(parent_id="0", *, limit=None, order=None):
        if str(parent_id) == "3":
            raise DegooAPIError("listing unavailable")
        return tree.list_dir(parent_id, limit=limit, order=order)

    mock.list_dir.side_effect = boom_list
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(
            main, ["search", "zzz-no-match", "--vault-scan", "/Web/Backups/private", "--output", "json"]
        )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["vault_items"] == [] and payload["vault_incomplete"] is True


def test_vault_keygen_refuses_symlink(tmp_path):
    real = tmp_path / "real.key"
    real.write_bytes(b"\x00" * 32)
    link = tmp_path / "link.key"
    link.symlink_to(real)
    result = _runner().invoke(main, ["vault-keygen", "--out", str(link), "--force"])
    assert result.exit_code == 1, result.output
    assert "symlink" in result.output.lower()


def test_vault_tempdir_dir_param(tmp_path):
    from cligoo.vault import vault_tempdir

    with vault_tempdir(dir=str(tmp_path)) as staging:
        assert Path(staging).parent == tmp_path


def test_item_json_uses_logical_path():
    from cligoo.cli import _item_json

    vault = _make_vault()
    stored = encrypt_name(vault, "report.csv")
    item = {"ID": "10", "Name": stored, "Category": 6, "Size": "100", "FilePath": f"/fake/{stored}"}
    from cligoo.vault import decorate_item

    decorated = decorate_item(item, vault, "report.csv", "/Web/Backups/private/report.csv")
    payload = _item_json(decorated)
    assert payload["name"] == "report.csv"
    assert payload["path"] == "/Web/Backups/private/report.csv"
    assert payload["stored_name"].startswith("c1_")


# ═══════════════════════════════════════════════════════════════════════════════
# Second review round: fail-closed follow-ups must fail without their fix.
# ═══════════════════════════════════════════════════════════════════════════════


def test_resolve_parent_uses_absolute_path(tmp_path):
    """A relative dest is classified and resolved at the same absolute path."""
    from cligoo.cli import _resolve_parent_id

    vault = _make_vault()
    tree = _FakeTree()
    tree.add("1", "0", "Web", category=2)
    tree.add("2", "1", "Backups", category=2)
    tree.add("3", "2", "private", category=2)
    mock = _mock_from_tree(tree)
    seen: list[str] = []
    orig_resolve = tree.resolve_path

    def spy(path):
        seen.append(path)
        return orig_resolve(path)

    mock.resolve_path.side_effect = spy
    with (
        patch("cligoo.cli._client", return_value=mock),
        patch("cligoo.cli._load_cwd", return_value="/Web/Backups"),
        _patch_vault_registry(VaultRegistry([vault])),
    ):
        assert _resolve_parent_id(mock, "private") == "3"
    assert seen and all(p.startswith("/") for p in seen), seen


def test_unknown_ancestry_mutation_refused():
    """An ID whose ancestry cannot be decided is never treated as plaintext."""
    good = _make_vault("/Web/good")
    bad = _make_vault("/Web/missing")
    tree = _FakeTree()
    tree.add("1", "0", "Web", category=2)
    tree.add("2", "1", "good", category=2)
    tree.add("9", "1", "note.txt", category=6, url="https://cdn.example/n")
    mock = _mock_from_tree(tree)

    def resolve_one(path):
        return {"ID": "2", "Name": "good", "Category": 2, "ParentID": "1"} if path == "/Web/good" else None

    mock.resolve_path.side_effect = resolve_one
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([good, bad])):
        result = _runner().invoke(main, ["rm", "9"])
    assert result.exit_code == 1, result.output
    assert "cannot be decided" in result.output
    assert mock.delete.call_count == 0


def test_recursive_restore_refuses_corrupt(tmp_path):
    """Corrupt entries are never published: the restore fails instead."""
    vault, tree, logical = _vault_tree()
    tree.add("13", "3", "c1_broken", category=6, url="https://cdn.example/z")
    mock = _mock_from_tree(tree)
    outdir = tmp_path / "restore"
    outdir.mkdir()
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["download", "/Web/Backups/private", "-t", str(outdir), "-r"])
    assert result.exit_code == 1, result.output
    assert "not restored" in result.output
    assert not (outdir / "private" / "c1_broken").exists()


def test_recursive_restore_downloads_foreign_raw(tmp_path):
    """Foreign entries are restored byte-identical under raw names, explicitly."""
    vault, tree, logical = _vault_tree()
    payloads = {
        "10": b"vault file one",
        "12": b"vault file two",
        "13": b"foreign bytes, untouched",
    }
    tree.add("13", "3", "plain-other.txt", category=6, url="https://cdn.example/z")

    def fake_download(item_id, dest=".", *, name=None, progress_callback=None, overwrite=False):
        dest = Path(dest)
        if dest.is_dir():
            dest = dest / (name or f"degoo_{item_id}")
        payload = payloads[str(item_id)]
        if str(item_id) == "13":
            dest.write_bytes(payload)
        else:
            src = tmp_path / f"cipher-{item_id}.bin"
            src.write_bytes(payload)
            enc = tmp_path / f"cipher-{item_id}.enc"
            encrypt_file(vault, src, enc)
            dest.write_bytes(enc.read_bytes())
        return dest

    mock = _mock_from_tree(tree, download=fake_download)
    outdir = tmp_path / "restore"
    outdir.mkdir()
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["download", "/Web/Backups/private", "-t", str(outdir), "-r"])
    assert result.exit_code == 0, result.output
    assert (outdir / "private" / "plain-other.txt").read_bytes() == payloads["13"]
    assert (outdir / "private" / "report.csv").read_bytes() == payloads["10"]
    assert "1 foreign item(s) restored raw" in result.output


def test_restore_reservation_claims_distinct_paths(tmp_path):
    """Concurrent claims on one target yield distinct paths with no files."""
    from cligoo.cli import _release_restore_path, _reserve_restore_path

    dest = tmp_path / "report.pdf"
    dest.write_bytes(b"existing")
    first = _reserve_restore_path(dest, overwrite=False)
    second = _reserve_restore_path(dest, overwrite=False)
    assert first != second
    assert first == dest.parent / "report (1).pdf"
    assert not first.exists() and not second.exists()
    _release_restore_path(first)
    assert _reserve_restore_path(dest, overwrite=False) == first
    _release_restore_path(first)
    _release_restore_path(second)


def test_recursive_walk_disambiguates_ghosts(tmp_path):
    """URL-less Cat6 with overlay URL is a file; without is a folder."""
    from cligoo.cli import _collect_download_tasks

    vault, tree, logical = _vault_tree()
    tree.add("30", "3", encrypt_name(vault, "maybe.bin"), category=6, url="")
    mock = _mock_from_tree(tree)
    mock.get_item.side_effect = lambda i: (
        {"ID": "30", "URL": "https://cdn.example/m"} if str(i) == "30" else tree.get_item(str(i))
    )
    local = tmp_path / "r"
    local.mkdir()
    tasks, incomplete, corrupt, foreign = _collect_download_tasks(
        mock, "3", "private", local, _vault=vault, _logical_parent="/Web/Backups/private"
    )
    assert not incomplete and not corrupt and not foreign
    file_tasks = [t for t in tasks if t[1] == "maybe.bin"]
    assert len(file_tasks) == 1 and file_tasks[0][4] is vault
    # Overlay without URL -> folder branch (recursed; the empty fake child list keeps it silent).
    mock.get_item.side_effect = lambda i: {"ID": "30", "URL": ""} if str(i) == "30" else tree.get_item(str(i))
    tasks, incomplete, corrupt, foreign = _collect_download_tasks(
        mock, "3", "private", local, _vault=vault, _logical_parent="/Web/Backups/private"
    )
    assert [t[1] for t in tasks if t[1] == "maybe.bin"] == []


def test_api_download_leaves_no_partial_on_failure(tmp_path):
    """Exhausted CDN retries raise without leaving partial or temp files."""
    from unittest.mock import patch as _patch

    import httpx

    from cligoo.api import DegooAPIError, DegooClient

    client = DegooClient.__new__(DegooClient)
    client.get_item = lambda i: {"ID": i, "Name": "f.bin", "URL": "https://cdn.example/f"}
    dest = tmp_path / "f.bin"
    with _patch.object(httpx, "stream", side_effect=httpx.ConnectError("down")):
        with _patch("time.sleep", return_value=None):
            try:
                client.download("1", dest)
            except DegooAPIError as e:
                assert "3 attempts" in str(e)
            else:
                raise AssertionError("expected DegooAPIError")
    assert not dest.exists()
    assert list(tmp_path.glob(".cligoo-dl-*.part")) == []


def test_mkdir_existing_logical_refused():
    vault, tree, logical = _vault_tree()
    mock = _mock_from_tree(tree)
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["mkdir", "/Web/Backups/private/docs"])
    assert result.exit_code == 1, result.output
    assert "already exists" in result.output
    assert mock.mkdir.call_count == 0


def test_cp_incoming_collision_refused():
    vault, tree, logical = _vault_tree()
    # A vault file that already exists under the destination (logical name).
    tree.add("15", "11", encrypt_name(vault, "report.csv"), category=6, url="https://cdn.example/dup")
    mock = _mock_from_tree(tree)
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["cp", "/Web/Backups/private/report.csv", "/Web/Backups/private/docs/"])
    assert result.exit_code == 1, result.output
    assert "already holds" in result.output
    assert mock.move.call_count == 0
    # Copying into a foreign (plaintext) folder inside the vault is refused:
    # it has no usable logical identity.
    tree.add("16", "3", "rawdir", category=2)
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["cp", "/Web/Backups/private/report.csv", "16"])
    assert result.exit_code == 1, result.output
    assert "usable logical name" in result.output


def test_share_path_uses_resolved_id():
    vault, tree, logical = _vault_tree()
    shared_with: list = []
    mock = _mock_from_tree(tree, share=lambda i, u=None: shared_with.append(i))
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["share", "/Web/Backups/private/report.csv", "--allow-vault"])
    assert result.exit_code == 0, result.output
    assert shared_with == ["10"]


def test_unshare_path_uses_resolved_id():
    vault, tree, logical = _vault_tree()
    unshared: list = []
    mock = _mock_from_tree(tree, unshare=lambda i: unshared.append(i))
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["unshare", "/Web/Backups/private/report.csv"])
    assert result.exit_code == 0, result.output
    assert unshared == ["10"]


def test_batch_duplicate_logical_targets_refused(tmp_path):
    """Two inputs claiming one logical name in one batch are refused pre-write."""
    vault, tree, logical = _vault_tree()
    mock = _mock_from_tree(tree, get_user_info=lambda: {"FileSizeLimit": str(10**12)})
    local = tmp_path / "dup.txt"
    local.write_bytes(b"x")
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["upload", str(local), str(local), "-t", "/Web/Backups/private"])
    assert result.exit_code == 1, result.output
    assert "already targeted" in result.output and "batch" in result.output
    assert mock.upload.call_count == 0


def test_dedup_verified_skip_and_mismatch(tmp_path):
    """A confirmed duplicate skips only after the existing entry verifies."""
    from cligoo.api import DegooAlreadyExistsError

    vault = _make_vault()
    tree = _FakeTree()
    tree.add("1", "0", "Web", category=2)
    tree.add("2", "1", "Backups", category=2)
    tree.add("3", "2", "private", category=2)

    def boom_upload(fp, pid="0", **kw):
        raise DegooAlreadyExistsError("already there")

    mock = _mock_from_tree(tree, upload=boom_upload, get_user_info=lambda: {"FileSizeLimit": str(10**12)})

    def resolved_entry(pid, name):
        return {
            "ID": "55",
            "Name": name,  # echo the requested stored name (random per upload)
            "ParentID": str(pid),
            "Size": "42",
            "Category": 6,
            "URL": "https://cdn.example/s",
        }

    mock.resolve_path_under = resolved_entry
    local = tmp_path / "same.txt"
    local.write_bytes(b"0123456789")
    with (
        patch("cligoo.cli._client", return_value=mock),
        _patch_vault_registry(VaultRegistry([vault])),
        patch("cligoo.cli.time.sleep", return_value=None),
    ):
        result = _runner().invoke(main, ["upload", str(local), "-t", "/Web/Backups/private"])
    assert result.exit_code == 0, result.output
    assert "skipped" in result.output.lower()

    # Mismatched existing entry turns the skip into a failure.
    def bad_entry(pid, name):
        entry = resolved_entry(pid, name)
        entry["Size"] = "1"
        return entry

    mock.resolve_path_under = bad_entry
    with (
        patch("cligoo.cli._client", return_value=mock),
        _patch_vault_registry(VaultRegistry([vault])),
        patch("cligoo.cli.time.sleep", return_value=None),
    ):
        result = _runner().invoke(main, ["upload", str(local), "-t", "/Web/Backups/private"])
    assert result.exit_code == 1, result.output
    assert "not registered" in result.output


def test_all_skipped_reports_counts(tmp_path):
    """A fully skipped recursive rerun reports skipped instead of zero/empty."""
    vault, tree, logical = _vault_tree()
    mock = _mock_from_tree(tree, get_user_info=lambda: {"FileSizeLimit": str(10**12)})

    def fake_upload(fp, pid="0", **kw):
        raise AssertionError("no upload should happen when everything is skipped")

    mock.upload.side_effect = fake_upload
    # "docs"/"img.jpg" already exist logically in the fixture tree.
    local = tmp_path / "docs"
    local.mkdir()
    (local / "img.jpg").write_text("already there")
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["upload", str(local), "-t", "/Web/Backups/private", "-r"])
    assert result.exit_code == 0, result.output
    assert "1 skipped" in result.output
    assert mock.upload.call_count == 0


def test_printable_raw_key_accepted(tmp_path):
    from cligoo.vault import load_master_key

    key = tmp_path / "printable.key"
    key.write_bytes(b"A" * 32)
    assert load_master_key(str(key)) == b"A" * 32


def test_intermediate_ambiguity_refused():
    """Ambiguity below the final component also fails closed."""
    vault = _make_vault()
    tree = _FakeTree()
    tree.add("1", "0", "Web", category=2)
    tree.add("2", "1", "Backups", category=2)
    tree.add("3", "2", "private", category=2)
    tree.add("20", "3", encrypt_name(vault, "dup"), category=2)
    tree.add("21", "3", encrypt_name(vault, "dup"), category=2)
    tree.add("22", "20", encrypt_name(vault, "leaf.txt"), category=6, url="https://cdn.example/l")
    mock = _mock_from_tree(tree)
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["download", "/Web/Backups/private/dup/leaf.txt", "-t", "."])
    assert result.exit_code == 1, result.output
    assert "Ambiguous logical name" in result.output


def test_verify_retries_delayed_registration(tmp_path):
    """Registration that appears after a delay still verifies."""
    from cligoo.api import DegooAPIError

    vault = _make_vault()
    tree = _FakeTree()
    tree.add("1", "0", "Web", category=2)
    tree.add("2", "1", "Backups", category=2)
    tree.add("3", "2", "private", category=2)
    calls: list = []

    def flaky_upload(fp, pid="0", **kw):
        data = Path(fp).read_bytes()
        calls.append((fp, pid, kw.get("name"), len(data)))
        return "new-id-7"

    mock = _mock_from_tree(tree, upload=flaky_upload, get_user_info=lambda: {"FileSizeLimit": str(10**12)})
    attempts = {"n": 0}

    def counting_get(item_id):
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise DegooAPIError("not yet visible")
        stored, pid, size = calls[0][2], calls[0][1], calls[0][3]
        return {
            "ID": str(item_id),
            "Name": stored,
            "ParentID": pid,
            "Size": str(size),
            "Category": 6,
            "URL": "https://cdn.example/f",
        }

    def counting_get_classify_aware(item_id):
        # Classification walks (parents) always succeed; only the fresh
        # registration is delayed.
        if str(item_id) != "new-id-7":
            return tree.get_item(str(item_id))
        return counting_get(item_id)

    mock.get_item.side_effect = counting_get_classify_aware
    local = tmp_path / "f.txt"
    local.write_text("delayed visibility")
    with (
        patch("cligoo.cli._client", return_value=mock),
        _patch_vault_registry(VaultRegistry([vault])),
        patch("cligoo.cli.time.sleep", return_value=None),
    ):
        result = _runner().invoke(main, ["upload", str(local), "-t", "/Web/Backups/private"])
    assert result.exit_code == 0, result.output
    assert attempts["n"] >= 3


def test_upload_succeeds_when_url_still_propagating(tmp_path):
    """A registered entry whose download URL has not propagated is a success.

    The bytes were received (signed-URL POST succeeded) and the registration
    is confirmed (exact stored name, parent and ciphertext size).  A pending
    download URL is a publication lag, not a failed upload: the upload must
    not be reported as an error.
    """
    vault = _make_vault()
    tree = _FakeTree()
    tree.add("1", "0", "Web", category=2)
    tree.add("2", "1", "Backups", category=2)
    tree.add("3", "2", "private", category=2)
    calls: list = []

    def fake_upload(fp, pid="0", **kw):
        data = Path(fp).read_bytes()
        calls.append((fp, pid, kw.get("name"), len(data)))
        return "new-id-11"

    mock = _mock_from_tree(tree, upload=fake_upload, get_user_info=lambda: {"FileSizeLimit": str(10**12)})

    def get_item(item_id):
        # The fresh entry is registered but has no download URL yet.
        if str(item_id) == "new-id-11":
            stored, pid, size = calls[0][2], calls[0][1], calls[0][3]
            return {
                "ID": str(item_id),
                "Name": stored,
                "ParentID": pid,
                "Size": str(size),
                "Category": 0,
                "URL": "",
            }
        return tree.get_item(str(item_id))

    mock.get_item.side_effect = get_item
    local = tmp_path / "pending.txt"
    local.write_text("pending url")
    with (
        patch("cligoo.cli._client", return_value=mock),
        _patch_vault_registry(VaultRegistry([vault])),
        patch("cligoo.cli.time.sleep", return_value=None),
    ):
        result = _runner().invoke(main, ["upload", str(local), "-t", "/Web/Backups/private"])
    assert result.exit_code == 0, result.output
    assert "uploaded" in result.output.lower()
    assert "✗" not in result.output
    assert "propagating" in result.output.lower()


def test_upload_mismatch_fails_without_long_polling(tmp_path):
    """A registered-but-wrong entry fails immediately instead of polling.

    The entry exists but does not match the upload (different size), so
    waiting cannot change the outcome — the upload must fail fast rather
    than burn the whole polling budget.
    """
    vault = _make_vault()
    tree = _FakeTree()
    tree.add("1", "0", "Web", category=2)
    tree.add("2", "1", "Backups", category=2)
    tree.add("3", "2", "private", category=2)
    mock = _mock_from_tree(
        tree,
        upload=lambda fp, pid="0", **kw: "new-id-13",
        get_user_info=lambda: {"FileSizeLimit": str(10**12)},
    )
    mock.get_item.side_effect = lambda i: {"ID": str(i), "Size": "1"}
    local = tmp_path / "mismatch.txt"
    local.write_bytes(b"0123456789")
    with (
        patch("cligoo.cli._client", return_value=mock),
        _patch_vault_registry(VaultRegistry([vault])),
        patch("cligoo.cli.time.sleep", return_value=None) as mock_sleep,
    ):
        result = _runner().invoke(main, ["upload", str(local), "-t", "/Web/Backups/private"])
    assert result.exit_code == 1, result.output
    assert "not registered" in result.output and "size is 1, expected 42" in result.output
    # The mismatch is decisive: no long polling loop.
    assert mock_sleep.call_count <= 1, mock_sleep.call_count


def test_upload_fails_when_entry_is_not_registered(tmp_path):
    """No entry under the target parent is a hard failure, never a warning."""
    vault = _make_vault()
    tree = _FakeTree()
    tree.add("1", "0", "Web", category=2)
    tree.add("2", "1", "Backups", category=2)
    tree.add("3", "2", "private", category=2)
    mock = _mock_from_tree(
        tree,
        upload=lambda fp, pid="0", **kw: "new-id-12",
        get_user_info=lambda: {"FileSizeLimit": str(10**12)},
    )
    mock.get_item.side_effect = lambda i: {"ID": str(i), "Size": "1"}
    local = tmp_path / "missing.txt"
    local.write_text("never registered")
    with (
        patch("cligoo.cli._client", return_value=mock),
        _patch_vault_registry(VaultRegistry([vault])),
        patch("cligoo.cli.time.sleep", return_value=None),
    ):
        result = _runner().invoke(main, ["upload", str(local), "-t", "/Web/Backups/private"])
    assert result.exit_code == 1, result.output
    assert "not registered" in result.output


# ═══════════════════════════════════════════════════════════════════════════════
# Third review round: cross-process publish and strict config shape.
# ═══════════════════════════════════════════════════════════════════════════════


def test_publish_retries_when_link_loses_race(tmp_path):
    """A hard-link loss against a concurrent publisher picks the next copy."""
    import os as _os

    from cligoo.cli import _publish_restored_file

    src = tmp_path / "plain.bin"
    src.write_bytes(b"verified plaintext")
    first = tmp_path / "report.pdf"
    calls = {"n": 0}
    real_link = _os.link

    def flaky_link(existing, new, **kw):
        calls["n"] += 1
        if calls["n"] == 1:
            # Simulate another process publishing report.pdf first.
            Path(new).write_bytes(b"other process won")
            raise FileExistsError(new)
        return real_link(existing, new, **kw)

    with patch("os.link", side_effect=flaky_link):
        _publish_restored_file(src, first, overwrite=False)
    second = tmp_path / "report (1).pdf"
    assert second.read_bytes() == b"verified plaintext"
    assert first.read_bytes() == b"other process won"
    assert calls["n"] == 2


def test_publish_overwrite_still_replaces(tmp_path):
    """--overwrite keeps last-wins replace semantics (documented scope)."""
    from cligoo.cli import _publish_restored_file

    src = tmp_path / "plain.bin"
    src.write_bytes(b"new content")
    dest = tmp_path / "report.pdf"
    dest.write_bytes(b"old content")
    with patch("os.link", side_effect=AssertionError("link must not be used with overwrite")):
        _publish_restored_file(src, dest, overwrite=True)
    assert dest.read_bytes() == b"new content"


def test_vault_section_dict_form_rejected(tmp_path):
    """A bare [vault] table is a config error, not one silent vault."""
    from cligoo import config

    toml_file = tmp_path / "config.toml"
    toml_file.write_text('[vault]\nremote = "/Web/x"\nkey_file = "/tmp/k.key"\n')
    with (
        patch.object(config, "TOML_FILE", toml_file),
        patch.object(config, "CONFIG_FILE", tmp_path / "legacy.json"),
    ):
        with pytest.raises(config.ConfigError):
            config.get_vault_entries()


def test_vault_section_dict_form_cli_refuses(tmp_path):
    """The CLI refuses to run instead of misreading a [vault] table."""
    from cligoo import config

    vault, tree, _logical = _vault_tree()
    mock = _mock_from_tree(tree)
    toml_file = tmp_path / "config.toml"
    toml_file.write_text('[vault]\nremote = "/Web/x"\nkey_file = "/tmp/k.key"\n')
    with (
        patch("cligoo.cli._client", return_value=mock),
        patch.object(config, "TOML_FILE", toml_file),
        patch.object(config, "CONFIG_FILE", tmp_path / "legacy.json"),
    ):
        result = _runner().invoke(main, ["ls", "/"])
    assert result.exit_code == 1, result.output
    assert "Invalid [[vault]]" in result.output
