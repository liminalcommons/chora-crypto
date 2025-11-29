"""End-to-end roundtrip tests for encryption/decryption."""

import pytest
import tempfile
from pathlib import Path
from datetime import datetime

from chora_crypto.keys import (
    derive_master_key,
    derive_workspace_key,
    generate_workspace_key,
    store_encrypted_key,
    load_encrypted_key,
)
from chora_crypto.encrypt import (
    encrypt_entity,
    encrypt_changeset,
    EntityChange,
)
from chora_crypto.decrypt import (
    decrypt_entity,
    decrypt_changeset,
    DecryptionError,
)


class TestFullRoundtrip:
    """Full encryption roundtrip tests."""

    def test_entity_roundtrip(self):
        """Entity survives encrypt → decrypt roundtrip."""
        # Setup keys
        master_key, salt = derive_master_key("test-password")
        workspace_key = derive_workspace_key(master_key, "my-workspace")

        # Original entity
        entity = {
            "id": "feature-voice-canvas",
            "type": "feature",
            "status": "in_progress",
            "data": {
                "name": "Voice Canvas",
                "description": "Voice-driven canvas editing",
                "requirements": ["voice-input", "canvas-sync"],
            },
            "version": 3,
            "created_at": "2025-01-01T00:00:00",
            "updated_at": "2025-01-15T12:30:00",
        }

        # Encrypt
        blob = encrypt_entity(entity, workspace_key)

        # Decrypt
        decrypted = decrypt_entity(blob, workspace_key)

        # Verify
        assert decrypted == entity

    def test_changeset_roundtrip(self):
        """Changeset survives encrypt → decrypt roundtrip."""
        key = generate_workspace_key("workspace-1")

        # Original changes
        changes = [
            EntityChange(
                operation="create",
                entity_id="feature-new",
                entity_type="feature",
                timestamp="2025-01-01T00:00:00",
                data={"name": "New Feature", "status": "planned"},
            ),
            EntityChange(
                operation="update",
                entity_id="feature-existing",
                entity_type="feature",
                timestamp="2025-01-01T00:01:00",
                data={"status": "complete"},
            ),
            EntityChange(
                operation="delete",
                entity_id="feature-old",
                entity_type="feature",
                timestamp="2025-01-01T00:02:00",
            ),
        ]

        # Encrypt
        blob = encrypt_changeset(changes, key)

        # Decrypt
        decrypted = decrypt_changeset(blob, key)

        # Verify
        assert len(decrypted) == len(changes)
        for orig, dec in zip(changes, decrypted):
            assert dec.operation == orig.operation
            assert dec.entity_id == orig.entity_id
            assert dec.entity_type == orig.entity_type
            assert dec.data == orig.data

    def test_key_storage_roundtrip(self):
        """Key survives store → load roundtrip."""
        master_key, salt = derive_master_key("secure-password")
        workspace_key = generate_workspace_key("my-workspace")

        with tempfile.TemporaryDirectory() as tmpdir:
            key_path = Path(tmpdir) / "workspace.key"

            # Store
            store_encrypted_key(key_path, workspace_key, master_key)

            # Load
            loaded = load_encrypted_key(key_path, master_key)

            # Verify
            assert loaded.key == workspace_key.key
            assert loaded.workspace_id == workspace_key.workspace_id

    def test_full_workflow(self):
        """
        Complete workflow:
        1. Derive master key from password
        2. Generate workspace key
        3. Store encrypted workspace key
        4. Later: derive master key again
        5. Load workspace key
        6. Encrypt entity
        7. Decrypt entity
        """
        password = "user-password-123"
        workspace_id = "my-project"

        with tempfile.TemporaryDirectory() as tmpdir:
            keys_dir = Path(tmpdir) / "keys"
            key_path = keys_dir / f"{workspace_id}.key"

            # === Initial Setup ===
            # 1. Derive master key
            master_key, salt = derive_master_key(password)

            # 2. Generate workspace key
            workspace_key = generate_workspace_key(workspace_id)

            # 3. Store encrypted workspace key
            store_encrypted_key(key_path, workspace_key, master_key)

            # Also save salt (in real app, would be stored separately)
            salt_path = keys_dir / "salt"
            salt_path.write_bytes(salt)

            # === Later Session ===
            # 4. Derive master key again (same password + salt)
            loaded_salt = salt_path.read_bytes()
            master_key_2, _ = derive_master_key(password, loaded_salt)

            # 5. Load workspace key
            loaded_ws_key = load_encrypted_key(key_path, master_key_2)

            # 6. Encrypt entity
            entity = {
                "id": "task-implement-feature",
                "type": "task",
                "status": "pending",
                "data": {"title": "Implement the feature"},
            }
            blob = encrypt_entity(entity, loaded_ws_key)

            # 7. Decrypt entity
            decrypted = decrypt_entity(blob, loaded_ws_key)

            # Verify
            assert decrypted == entity

    def test_cross_session_sync_scenario(self):
        """
        Simulates sync scenario:
        - Device A encrypts entity
        - Blob is sent to server (server cannot read)
        - Device B decrypts entity with same workspace key
        """
        # Both devices have same workspace key (shared during setup)
        master_key, salt = derive_master_key("shared-password")
        workspace_key = derive_workspace_key(master_key, "shared-workspace")

        # Device A encrypts
        entity = {
            "id": "pattern-arch-local-first",
            "type": "pattern",
            "status": "active",
            "data": {
                "name": "Local-First Architecture",
                "context": "Offline-capable apps",
                "solution": "SQLite + CRDT sync",
            },
        }
        blob = encrypt_entity(entity, workspace_key)

        # === Blob travels through server ===
        # Server sees only: blob.to_base64() - opaque encrypted data
        serialized = blob.to_base64()

        # Device B receives blob
        from chora_crypto.encrypt import EncryptedBlob
        received_blob = EncryptedBlob.from_base64(serialized)

        # Device B decrypts with same key
        decrypted = decrypt_entity(received_blob, workspace_key)

        # Same entity
        assert decrypted == entity

    def test_different_workspaces_isolated(self):
        """Different workspace keys cannot decrypt each other's data."""
        master_key, _ = derive_master_key("password")
        ws_key_1 = derive_workspace_key(master_key, "workspace-1")
        ws_key_2 = derive_workspace_key(master_key, "workspace-2")

        # Encrypt with workspace 1's key
        entity = {"id": "test-1", "secret": "workspace 1 data"}
        blob = encrypt_entity(entity, ws_key_1)

        # Cannot decrypt with workspace 2's key
        with pytest.raises(DecryptionError):
            decrypt_entity(blob, ws_key_2)


class TestEdgeCases:
    """Edge case tests."""

    def test_large_entity(self):
        """Can encrypt/decrypt large entity."""
        key = generate_workspace_key("test")

        # Large data
        large_data = {
            "id": "data-large",
            "type": "data",
            "status": "active",
            "data": {
                "content": "x" * 100_000,  # 100KB of data
                "items": list(range(10_000)),
            },
        }

        blob = encrypt_entity(large_data, key)
        decrypted = decrypt_entity(blob, key)
        assert decrypted == large_data

    def test_unicode_entity(self):
        """Can encrypt/decrypt entity with unicode."""
        key = generate_workspace_key("test")

        entity = {
            "id": "unicode-test",
            "type": "test",
            "status": "active",
            "data": {
                "emoji": "🚀🔐💡",
                "chinese": "中文测试",
                "japanese": "日本語テスト",
                "arabic": "اختبار عربي",
            },
        }

        blob = encrypt_entity(entity, key)
        decrypted = decrypt_entity(blob, key)
        assert decrypted == entity

    def test_nested_entity(self):
        """Can encrypt/decrypt deeply nested entity."""
        key = generate_workspace_key("test")

        entity = {
            "id": "nested-test",
            "type": "test",
            "status": "active",
            "data": {
                "level1": {
                    "level2": {
                        "level3": {
                            "level4": {
                                "value": "deep",
                            },
                        },
                    },
                },
            },
        }

        blob = encrypt_entity(entity, key)
        decrypted = decrypt_entity(blob, key)
        assert decrypted == entity

    def test_empty_entity(self):
        """Can encrypt/decrypt minimal entity."""
        key = generate_workspace_key("test")
        entity = {"id": "minimal"}

        blob = encrypt_entity(entity, key)
        decrypted = decrypt_entity(blob, key)
        assert decrypted == entity
