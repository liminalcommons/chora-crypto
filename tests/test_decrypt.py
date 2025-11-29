"""Tests for entity and changeset decryption."""

import pytest
from datetime import datetime

from chora_crypto.keys import derive_master_key, generate_workspace_key
from chora_crypto.encrypt import (
    encrypt_entity,
    encrypt_changeset,
    encrypt_raw,
    EncryptedBlob,
    EntityChange,
)
from chora_crypto.decrypt import (
    decrypt_entity,
    decrypt_changeset,
    decrypt_raw,
    verify_blob,
    DecryptionError,
)


class TestDecryptEntity:
    """Tests for decrypt_entity."""

    def test_decrypts_to_dict(self):
        """Can decrypt entity to dict."""
        key = generate_workspace_key("test")
        entity = {"id": "feature-test", "name": "Test Feature"}
        blob = encrypt_entity(entity, key)
        decrypted = decrypt_entity(blob, key)
        assert decrypted == entity

    def test_decrypts_with_entity_class(self):
        """Can decrypt entity to custom class."""
        key = generate_workspace_key("test")

        class SimpleEntity:
            def __init__(self, id, name):
                self.id = id
                self.name = name

            @classmethod
            def from_dict(cls, d):
                return cls(d["id"], d["name"])

        entity = {"id": "simple-1", "name": "Simple Entity"}
        blob = encrypt_entity(entity, key)
        decrypted = decrypt_entity(blob, key, SimpleEntity)
        assert decrypted.id == "simple-1"
        assert decrypted.name == "Simple Entity"

    def test_wrong_key_raises_error(self):
        """Decryption with wrong key raises DecryptionError."""
        key1 = generate_workspace_key("workspace-1")
        key2 = generate_workspace_key("workspace-2")
        entity = {"id": "test", "data": "secret"}
        blob = encrypt_entity(entity, key1)

        with pytest.raises(DecryptionError, match="wrong key"):
            decrypt_entity(blob, key2)

    def test_tampered_data_raises_error(self):
        """Tampered ciphertext raises DecryptionError."""
        key = generate_workspace_key("test")
        entity = {"id": "test", "data": "secret"}
        blob = encrypt_entity(entity, key)

        # Tamper with ciphertext
        tampered = EncryptedBlob(
            nonce=blob.nonce,
            ciphertext=bytes([b ^ 0xFF for b in blob.ciphertext[:10]]) + blob.ciphertext[10:],
        )

        with pytest.raises(DecryptionError):
            decrypt_entity(tampered, key)

    def test_corrupted_nonce_raises_error(self):
        """Corrupted nonce raises DecryptionError."""
        key = generate_workspace_key("test")
        entity = {"id": "test", "data": "secret"}
        blob = encrypt_entity(entity, key)

        # Corrupt nonce
        corrupted = EncryptedBlob(
            nonce=bytes([b ^ 0xFF for b in blob.nonce]),
            ciphertext=blob.ciphertext,
        )

        with pytest.raises(DecryptionError):
            decrypt_entity(corrupted, key)


class TestDecryptChangeset:
    """Tests for decrypt_changeset."""

    def test_decrypts_changeset(self):
        """Can decrypt a changeset."""
        key = generate_workspace_key("test")
        changes = [
            EntityChange(
                operation="create",
                entity_id="feature-new",
                entity_type="feature",
                timestamp="2025-01-01T00:00:00",
                data={"name": "New Feature"},
            ),
        ]
        blob = encrypt_changeset(changes, key)
        decrypted = decrypt_changeset(blob, key)

        assert len(decrypted) == 1
        assert decrypted[0].operation == "create"
        assert decrypted[0].entity_id == "feature-new"
        assert decrypted[0].data == {"name": "New Feature"}

    def test_decrypts_empty_changeset(self):
        """Can decrypt empty changeset."""
        key = generate_workspace_key("test")
        blob = encrypt_changeset([], key)
        decrypted = decrypt_changeset(blob, key)
        assert decrypted == []

    def test_wrong_key_raises_error(self):
        """Decryption with wrong key raises DecryptionError."""
        key1 = generate_workspace_key("workspace-1")
        key2 = generate_workspace_key("workspace-2")
        changes = [
            EntityChange(
                operation="delete",
                entity_id="feature-old",
                entity_type="feature",
                timestamp="2025-01-01T00:00:00",
            ),
        ]
        blob = encrypt_changeset(changes, key1)

        with pytest.raises(DecryptionError):
            decrypt_changeset(blob, key2)


class TestDecryptRaw:
    """Tests for decrypt_raw."""

    def test_decrypts_raw_bytes(self):
        """Can decrypt raw bytes."""
        key = generate_workspace_key("test")
        plaintext = b"arbitrary binary data \x00\x01\x02"
        blob = encrypt_raw(plaintext, key)
        decrypted = decrypt_raw(blob, key)
        assert decrypted == plaintext

    def test_decrypts_empty_bytes(self):
        """Can decrypt empty bytes."""
        key = generate_workspace_key("test")
        blob = encrypt_raw(b"", key)
        decrypted = decrypt_raw(blob, key)
        assert decrypted == b""

    def test_wrong_key_raises_error(self):
        """Decryption with wrong key raises DecryptionError."""
        key1 = generate_workspace_key("workspace-1")
        key2 = generate_workspace_key("workspace-2")
        blob = encrypt_raw(b"secret data", key1)

        with pytest.raises(DecryptionError):
            decrypt_raw(blob, key2)


class TestVerifyBlob:
    """Tests for verify_blob."""

    def test_returns_true_for_valid_key(self):
        """Returns True when key is correct."""
        key = generate_workspace_key("test")
        blob = encrypt_raw(b"test data", key)
        assert verify_blob(blob, key) is True

    def test_returns_false_for_invalid_key(self):
        """Returns False when key is wrong."""
        key1 = generate_workspace_key("workspace-1")
        key2 = generate_workspace_key("workspace-2")
        blob = encrypt_raw(b"test data", key1)
        assert verify_blob(blob, key2) is False

    def test_does_not_raise(self):
        """verify_blob never raises, just returns bool."""
        key1 = generate_workspace_key("workspace-1")
        key2 = generate_workspace_key("workspace-2")
        blob = encrypt_raw(b"test data", key1)

        # Should not raise
        result = verify_blob(blob, key2)
        assert result is False
