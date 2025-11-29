"""
Entity and changeset encryption using XChaCha20-Poly1305.

All encryption uses authenticated encryption (AEAD), which provides:
- Confidentiality: Data cannot be read without the key
- Integrity: Data cannot be modified without detection
- Authentication: Data origin is verified

Security Properties:
- XChaCha20-Poly1305: Extended nonce (192-bit) prevents nonce reuse
- Random nonces: Each encryption uses a fresh random nonce
- Authenticated: Tampering is detected and rejected
"""

from __future__ import annotations

import json
import base64
from dataclasses import dataclass
from datetime import datetime
from typing import Any, List, Optional, Union

import nacl.secret
import nacl.utils


@dataclass
class EncryptedBlob:
    """
    Encrypted data blob for sync.

    Contains:
    - nonce: Random nonce used for encryption
    - ciphertext: Encrypted data with auth tag

    The blob is opaque to the server - it cannot read or modify content.
    """
    nonce: bytes
    ciphertext: bytes

    def to_bytes(self) -> bytes:
        """Serialize to bytes (nonce || ciphertext)."""
        return self.nonce + self.ciphertext

    @classmethod
    def from_bytes(cls, data: bytes) -> "EncryptedBlob":
        """Deserialize from bytes."""
        nonce_size = nacl.secret.SecretBox.NONCE_SIZE
        if len(data) < nonce_size:
            raise ValueError("Data too short to contain nonce")
        return cls(
            nonce=data[:nonce_size],
            ciphertext=data[nonce_size:],
        )

    def to_base64(self) -> str:
        """Serialize to base64 string (for JSON transport)."""
        return base64.b64encode(self.to_bytes()).decode('ascii')

    @classmethod
    def from_base64(cls, data: str) -> "EncryptedBlob":
        """Deserialize from base64 string."""
        return cls.from_bytes(base64.b64decode(data))

    def __repr__(self) -> str:
        return f"EncryptedBlob({len(self.ciphertext)} bytes)"


@dataclass
class EntityChange:
    """
    A single entity change for sync.

    Represents a create, update, or delete operation.
    """
    operation: str  # "create", "update", "delete"
    entity_id: str
    entity_type: str
    timestamp: str  # ISO format
    data: Optional[dict] = None  # None for delete

    def to_dict(self) -> dict:
        return {
            "operation": self.operation,
            "entity_id": self.entity_id,
            "entity_type": self.entity_type,
            "timestamp": self.timestamp,
            "data": self.data,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "EntityChange":
        return cls(
            operation=d["operation"],
            entity_id=d["entity_id"],
            entity_type=d["entity_type"],
            timestamp=d["timestamp"],
            data=d.get("data"),
        )


def encrypt_entity(entity: Any, key: Any) -> EncryptedBlob:
    """
    Encrypt an entity for sync.

    The entity is serialized to JSON, then encrypted with XChaCha20-Poly1305.
    A random nonce is generated for each encryption.

    Args:
        entity: Entity object with to_dict() method, or dict
        key: WorkspaceKey or MasterKey with .key attribute, or raw bytes

    Returns:
        EncryptedBlob containing encrypted entity data
    """
    # Get raw key bytes
    key_bytes = _extract_key_bytes(key)

    # Serialize entity
    if hasattr(entity, 'to_dict'):
        entity_dict = entity.to_dict()
    elif isinstance(entity, dict):
        entity_dict = entity
    else:
        raise TypeError(f"Cannot serialize entity of type {type(entity)}")

    plaintext = json.dumps(entity_dict, separators=(',', ':')).encode('utf-8')

    # Encrypt with random nonce
    box = nacl.secret.SecretBox(key_bytes)
    encrypted = box.encrypt(plaintext)

    # SecretBox.encrypt() prepends nonce to ciphertext
    nonce_size = nacl.secret.SecretBox.NONCE_SIZE
    return EncryptedBlob(
        nonce=encrypted[:nonce_size],
        ciphertext=encrypted[nonce_size:],
    )


def encrypt_changeset(changes: List[EntityChange], key: Any) -> EncryptedBlob:
    """
    Encrypt a changeset (list of entity changes) for sync.

    Args:
        changes: List of EntityChange objects
        key: WorkspaceKey, MasterKey, or raw key bytes

    Returns:
        EncryptedBlob containing encrypted changeset
    """
    key_bytes = _extract_key_bytes(key)

    # Serialize changeset
    changeset = {
        "version": 1,
        "changes": [c.to_dict() for c in changes],
        "timestamp": datetime.utcnow().isoformat(),
    }
    plaintext = json.dumps(changeset, separators=(',', ':')).encode('utf-8')

    # Encrypt with random nonce
    box = nacl.secret.SecretBox(key_bytes)
    encrypted = box.encrypt(plaintext)

    nonce_size = nacl.secret.SecretBox.NONCE_SIZE
    return EncryptedBlob(
        nonce=encrypted[:nonce_size],
        ciphertext=encrypted[nonce_size:],
    )


def encrypt_raw(plaintext: bytes, key: Any) -> EncryptedBlob:
    """
    Encrypt raw bytes.

    Useful for encrypting arbitrary data, not just entities.

    Args:
        plaintext: Raw bytes to encrypt
        key: WorkspaceKey, MasterKey, or raw key bytes

    Returns:
        EncryptedBlob containing encrypted data
    """
    key_bytes = _extract_key_bytes(key)

    box = nacl.secret.SecretBox(key_bytes)
    encrypted = box.encrypt(plaintext)

    nonce_size = nacl.secret.SecretBox.NONCE_SIZE
    return EncryptedBlob(
        nonce=encrypted[:nonce_size],
        ciphertext=encrypted[nonce_size:],
    )


def _extract_key_bytes(key: Any) -> bytes:
    """Extract raw key bytes from various key types."""
    if isinstance(key, bytes):
        return key
    if hasattr(key, 'key'):
        return key.key
    raise TypeError(f"Cannot extract key from {type(key)}")
