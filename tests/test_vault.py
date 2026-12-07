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

    staged_sizes: dict[str, int] = {}

    def fake_upload(filepath, parent_id="0", *, name=None, progress_callback=None, **kw):
        data = Path(filepath).read_bytes()
        captured.append((name or Path(filepath).name, data, str(parent_id)))
        staged_sizes["new-id-1"] = len(data)
        return "new-id-1"

    def fake_get_item(item_id):
        return {"ID": str(item_id), "Size": str(staged_sizes.get(str(item_id), -1)), "URL": "https://cdn.example/f"}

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

    staged_sizes: dict[str, int] = {}

    def fake_upload(filepath, parent_id="0", *, name=None, **kw):
        staged_sizes["new-id"] = Path(filepath).stat().st_size
        return "new-id"

    def fake_get_item(item_id):
        # get_item("4242") used for mkdir recovery — return a ghost folder entry.
        if str(item_id) == "4242":
            return {"ID": "4242", "Name": "ghost", "Category": 2, "ParentID": "3", "URL": ""}
        return {"ID": str(item_id), "Size": str(staged_sizes.get(str(item_id), -1))}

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


def test_collect_download_tasks_skip_existing_logical(tmp_path):
    from cligoo.cli import _collect_download_tasks

    vault, tree, logical = _vault_tree()
    mock = _mock_from_tree(tree)
    local = tmp_path / "restore"
    local.mkdir()
    (local / "private" / "report.csv").parent.mkdir(parents=True, exist_ok=True)
    (local / "private" / "report.csv").write_text("already here")
    tasks, incomplete = _collect_download_tasks(
        mock, "3", "private", local, skip_existing=True, _vault=vault, _logical_parent="/Web/Backups/private"
    )
    assert not incomplete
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
    assert "encryption boundaries" in result.output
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
    with patch("cligoo.cli._client", return_value=mock), _patch_vault_registry(VaultRegistry([vault])):
        result = _runner().invoke(main, ["upload", str(local), "-t", "/Web/Backups/private"])
    assert result.exit_code == 1, result.output
    assert "registered with size" in result.output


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
