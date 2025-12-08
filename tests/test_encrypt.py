"""Tests for entity and changeset encryption."""

from datetime import datetime

import pytest

from chora_crypto.encrypt import (
    EncryptedBlob,
    EntityChange,
    encrypt_changeset,
    encrypt_entity,
    encrypt_raw,
)
from chora_crypto.keys import derive_master_key, generate_workspace_key


class TestEncryptedBlob:
    """Tests for EncryptedBlob serialization."""

    def test_to_bytes_and_back(self):
        """Blob can be serialized to bytes and back."""
        blob = EncryptedBlob(
            nonce=b"0" * 24,  # XChaCha20 nonce size
            ciphertext=b"encrypted data here",
        )
        serialized = blob.to_bytes()
        restored = EncryptedBlob.from_bytes(serialized)
        assert restored.nonce == blob.nonce
        assert restored.ciphertext == blob.ciphertext

    def test_to_base64_and_back(self):
        """Blob can be serialized to base64 and back."""
        blob = EncryptedBlob(
            nonce=b"0" * 24,
            ciphertext=b"encrypted data here",
        )
        b64 = blob.to_base64()
        restored = EncryptedBlob.from_base64(b64)
        assert restored.nonce == blob.nonce
        assert restored.ciphertext == blob.ciphertext

    def test_from_bytes_too_short(self):
        """from_bytes raises on data too short for nonce."""
        with pytest.raises(ValueError, match="too short"):
            EncryptedBlob.from_bytes(b"short")


class TestEncryptEntity:
    """Tests for encrypt_entity."""

    def test_encrypts_dict_entity(self):
        """Can encrypt a dict entity."""
        key = generate_workspace_key("test")
        entity = {
            "id": "feature-test",
            "type": "feature",
            "status": "planned",
            "data": {"name": "Test Feature"},
        }
        blob = encrypt_entity(entity, key)
        assert isinstance(blob, EncryptedBlob)
        assert len(blob.nonce) == 24  # XChaCha20 nonce
        assert len(blob.ciphertext) > 0

    def test_encrypts_entity_with_to_dict(self):
        """Can encrypt an object with to_dict method."""
        key = generate_workspace_key("test")

        class FakeEntity:
            def to_dict(self):
                return {"id": "fake-entity", "name": "Fake"}

        entity = FakeEntity()
        blob = encrypt_entity(entity, key)
        assert isinstance(blob, EncryptedBlob)

    def test_accepts_raw_key_bytes(self):
        """Can use raw bytes as key."""
        key = b"0" * 32  # 256-bit key
        entity = {"id": "test", "data": "value"}
        blob = encrypt_entity(entity, key)
        assert isinstance(blob, EncryptedBlob)

    def test_accepts_workspace_key(self):
        """Can use WorkspaceKey object."""
        workspace_key = generate_workspace_key("test-workspace")
        entity = {"id": "test", "data": "value"}
        blob = encrypt_entity(entity, workspace_key)
        assert isinstance(blob, EncryptedBlob)

    def test_accepts_master_key(self):
        """Can use MasterKey object."""
        master_key, _ = derive_master_key("test-password")
        entity = {"id": "test", "data": "value"}
        blob = encrypt_entity(entity, master_key)
        assert isinstance(blob, EncryptedBlob)

    def test_different_encryptions_produce_different_blobs(self):
        """Each encryption produces different ciphertext (random nonce)."""
        key = generate_workspace_key("test")
        entity = {"id": "test", "data": "same data"}
        blob1 = encrypt_entity(entity, key)
        blob2 = encrypt_entity(entity, key)
        # Nonces should differ (random)
        assert blob1.nonce != blob2.nonce
        # Ciphertexts should differ (different nonces)
        assert blob1.ciphertext != blob2.ciphertext

    def test_rejects_invalid_entity_type(self):
        """Raises TypeError for non-dict, non-to_dict objects."""
        key = generate_workspace_key("test")
        with pytest.raises(TypeError):
            encrypt_entity("just a string", key)


class TestEncryptChangeset:
    """Tests for encrypt_changeset."""

    def test_encrypts_changeset(self):
        """Can encrypt a list of changes."""
        key = generate_workspace_key("test")
        changes = [
            EntityChange(
                operation="create",
                entity_id="feature-new",
                entity_type="feature",
                timestamp=datetime.utcnow().isoformat(),
                data={"name": "New Feature"},
            ),
            EntityChange(
                operation="update",
                entity_id="feature-existing",
                entity_type="feature",
                timestamp=datetime.utcnow().isoformat(),
                data={"status": "complete"},
            ),
        ]
        blob = encrypt_changeset(changes, key)
        assert isinstance(blob, EncryptedBlob)

    def test_encrypts_empty_changeset(self):
        """Can encrypt empty changeset."""
        key = generate_workspace_key("test")
        blob = encrypt_changeset([], key)
        assert isinstance(blob, EncryptedBlob)


class TestEncryptRaw:
    """Tests for encrypt_raw."""

    def test_encrypts_raw_bytes(self):
        """Can encrypt arbitrary bytes."""
        key = generate_workspace_key("test")
        plaintext = b"arbitrary binary data \x00\x01\x02"
        blob = encrypt_raw(plaintext, key)
        assert isinstance(blob, EncryptedBlob)

    def test_encrypts_empty_bytes(self):
        """Can encrypt empty bytes."""
        key = generate_workspace_key("test")
        blob = encrypt_raw(b"", key)
        assert isinstance(blob, EncryptedBlob)


class TestEntityChange:
    """Tests for EntityChange dataclass."""

    def test_to_dict(self):
        """EntityChange can be serialized to dict."""
        change = EntityChange(
            operation="create",
            entity_id="feature-test",
            entity_type="feature",
            timestamp="2025-01-01T00:00:00",
            data={"name": "Test"},
        )
        d = change.to_dict()
        assert d["operation"] == "create"
        assert d["entity_id"] == "feature-test"
        assert d["data"] == {"name": "Test"}

    def test_from_dict(self):
        """EntityChange can be deserialized from dict."""
        d = {
            "operation": "delete",
            "entity_id": "feature-old",
            "entity_type": "feature",
            "timestamp": "2025-01-01T00:00:00",
        }
        change = EntityChange.from_dict(d)
        assert change.operation == "delete"
        assert change.entity_id == "feature-old"
        assert change.data is None

    def test_roundtrip(self):
        """EntityChange can roundtrip through dict."""
        original = EntityChange(
            operation="update",
            entity_id="pattern-arch-test",
            entity_type="pattern",
            timestamp="2025-01-01T12:00:00",
            data={"status": "active"},
        )
        restored = EntityChange.from_dict(original.to_dict())
        assert restored.operation == original.operation
        assert restored.entity_id == original.entity_id
        assert restored.data == original.data
