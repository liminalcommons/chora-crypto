"""Tests for key derivation and storage."""

import tempfile
from pathlib import Path

import pytest
from nacl.exceptions import CryptoError

from chora_crypto.keys import (
    KEY_SIZE,
    MasterKey,
    WorkspaceKey,
    derive_master_key,
    derive_workspace_key,
    generate_workspace_key,
    hash_workspace_id,
    load_encrypted_key,
    store_encrypted_key,
)


class TestMasterKeyDerivation:
    """Tests for derive_master_key."""

    def test_derives_key_from_password(self):
        """Master key can be derived from password."""
        master_key, salt = derive_master_key("test-password")
        assert isinstance(master_key, MasterKey)
        assert len(master_key.key) == KEY_SIZE
        assert len(salt) > 0

    def test_same_password_same_salt_same_key(self):
        """Same password and salt produce same key."""
        master_key1, salt = derive_master_key("test-password")
        master_key2, _ = derive_master_key("test-password", salt)
        assert master_key1.key == master_key2.key

    def test_different_password_different_key(self):
        """Different passwords produce different keys."""
        master_key1, salt = derive_master_key("password1")
        master_key2, _ = derive_master_key("password2", salt)
        assert master_key1.key != master_key2.key

    def test_different_salt_different_key(self):
        """Different salts produce different keys."""
        master_key1, salt1 = derive_master_key("test-password")
        master_key2, salt2 = derive_master_key("test-password")
        # Random salts should differ
        assert salt1 != salt2
        assert master_key1.key != master_key2.key

    def test_master_key_repr_hides_key(self):
        """MasterKey repr does not expose key material."""
        master_key, _ = derive_master_key("test-password")
        repr_str = repr(master_key)
        assert "redacted" in repr_str
        assert master_key.key.hex() not in repr_str


class TestWorkspaceKeyDerivation:
    """Tests for workspace key derivation."""

    def test_derives_workspace_key(self):
        """Workspace key can be derived from master key."""
        master_key, _ = derive_master_key("test-password")
        workspace_key = derive_workspace_key(master_key, "workspace-1")
        assert isinstance(workspace_key, WorkspaceKey)
        assert len(workspace_key.key) == KEY_SIZE
        assert workspace_key.workspace_id == "workspace-1"

    def test_same_inputs_same_key(self):
        """Same master key and workspace ID produce same key."""
        master_key, _salt = derive_master_key("test-password")
        ws_key1 = derive_workspace_key(master_key, "workspace-1")
        ws_key2 = derive_workspace_key(master_key, "workspace-1")
        assert ws_key1.key == ws_key2.key

    def test_different_workspace_different_key(self):
        """Different workspace IDs produce different keys."""
        master_key, _ = derive_master_key("test-password")
        ws_key1 = derive_workspace_key(master_key, "workspace-1")
        ws_key2 = derive_workspace_key(master_key, "workspace-2")
        assert ws_key1.key != ws_key2.key

    def test_workspace_key_repr_hides_key(self):
        """WorkspaceKey repr does not expose key material."""
        master_key, _ = derive_master_key("test-password")
        workspace_key = derive_workspace_key(master_key, "workspace-1")
        repr_str = repr(workspace_key)
        assert "redacted" in repr_str
        assert "workspace-1" in repr_str


class TestGenerateWorkspaceKey:
    """Tests for random workspace key generation."""

    def test_generates_random_key(self):
        """Generated keys are random."""
        key1 = generate_workspace_key("workspace-1")
        key2 = generate_workspace_key("workspace-1")
        assert key1.key != key2.key  # Random, should differ

    def test_correct_size(self):
        """Generated keys are correct size."""
        key = generate_workspace_key("workspace-1")
        assert len(key.key) == KEY_SIZE

    def test_includes_workspace_id(self):
        """Generated key includes workspace ID."""
        key = generate_workspace_key("my-workspace")
        assert key.workspace_id == "my-workspace"


class TestKeyStorage:
    """Tests for encrypted key storage."""

    def test_store_and_load_key(self):
        """Can store and load encrypted key."""
        master_key, _ = derive_master_key("test-password")
        workspace_key = generate_workspace_key("workspace-1")

        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "keys" / "workspace-1.key"
            store_encrypted_key(path, workspace_key, master_key)
            loaded = load_encrypted_key(path, master_key)

            assert loaded.key == workspace_key.key
            assert loaded.workspace_id == workspace_key.workspace_id

    def test_wrong_password_fails(self):
        """Loading with wrong password fails."""
        master_key1, _ = derive_master_key("password1")
        master_key2, _ = derive_master_key("password2")
        workspace_key = generate_workspace_key("workspace-1")

        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "workspace-1.key"
            store_encrypted_key(path, workspace_key, master_key1)

            with pytest.raises(CryptoError):
                load_encrypted_key(path, master_key2)

    def test_file_not_found(self):
        """Loading non-existent file raises FileNotFoundError."""
        master_key, _ = derive_master_key("test-password")
        with pytest.raises(FileNotFoundError):
            load_encrypted_key(Path("/nonexistent/key.json"), master_key)

    def test_creates_parent_directories(self):
        """store_encrypted_key creates parent directories."""
        master_key, _ = derive_master_key("test-password")
        workspace_key = generate_workspace_key("workspace-1")

        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "deep" / "nested" / "dir" / "key.json"
            store_encrypted_key(path, workspace_key, master_key)
            assert path.exists()


class TestHashWorkspaceId:
    """Tests for workspace ID hashing."""

    def test_produces_consistent_hash(self):
        """Same workspace ID produces same hash."""
        hash1 = hash_workspace_id("my-workspace")
        hash2 = hash_workspace_id("my-workspace")
        assert hash1 == hash2

    def test_different_ids_different_hash(self):
        """Different workspace IDs produce different hashes."""
        hash1 = hash_workspace_id("workspace-1")
        hash2 = hash_workspace_id("workspace-2")
        assert hash1 != hash2

    def test_hash_is_url_safe(self):
        """Hash is URL-safe base64."""
        h = hash_workspace_id("my-workspace")
        # URL-safe base64 only contains these characters
        allowed = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        assert all(c in allowed for c in h)
