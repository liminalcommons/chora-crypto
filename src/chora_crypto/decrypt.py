"""
Entity and changeset decryption with authentication verification.

All decryption verifies the Poly1305 authentication tag, ensuring:
- Data was encrypted with the correct key
- Data has not been tampered with

Security Properties:
- Fails fast: Wrong key or tampered data raises DecryptionError
- No partial decryption: Either fully succeeds or fails completely
"""

from __future__ import annotations

import json
from typing import Any, List, Type, TypeVar

import nacl.secret
from nacl.exceptions import CryptoError

from .encrypt import EncryptedBlob, EntityChange


class DecryptionError(Exception):
    """
    Raised when decryption fails.

    Causes:
    - Wrong key used for decryption
    - Data has been tampered with
    - Data is corrupted
    """
    pass


T = TypeVar('T')


def decrypt_entity(
    blob: EncryptedBlob,
    key: Any,
    entity_class: Type[T] = None
) -> T:
    """
    Decrypt an entity from an encrypted blob.

    Verifies the authentication tag before returning data.

    Args:
        blob: EncryptedBlob containing encrypted entity
        key: WorkspaceKey, MasterKey, or raw key bytes
        entity_class: Optional class with from_dict() method.
                      If None, returns dict.

    Returns:
        Decrypted entity (dict or entity_class instance)

    Raises:
        DecryptionError: If decryption fails (wrong key or tampered data)
    """
    key_bytes = _extract_key_bytes(key)

    # Reconstruct the encrypted message (nonce || ciphertext)
    encrypted = blob.nonce + blob.ciphertext

    # Decrypt with authentication verification
    box = nacl.secret.SecretBox(key_bytes)
    try:
        plaintext = box.decrypt(encrypted)
    except CryptoError as e:
        raise DecryptionError(
            "Decryption failed: wrong key or tampered data"
        ) from e

    # Deserialize
    try:
        entity_dict = json.loads(plaintext.decode('utf-8'))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise DecryptionError("Decryption succeeded but data is invalid JSON") from e

    # Return dict or convert to entity class
    if entity_class is None:
        return entity_dict
    if hasattr(entity_class, 'from_dict'):
        return entity_class.from_dict(entity_dict)
    raise TypeError(f"{entity_class} has no from_dict method")


def decrypt_changeset(
    blob: EncryptedBlob,
    key: Any
) -> List[EntityChange]:
    """
    Decrypt a changeset from an encrypted blob.

    Args:
        blob: EncryptedBlob containing encrypted changeset
        key: WorkspaceKey, MasterKey, or raw key bytes

    Returns:
        List of EntityChange objects

    Raises:
        DecryptionError: If decryption fails
    """
    key_bytes = _extract_key_bytes(key)

    # Decrypt
    encrypted = blob.nonce + blob.ciphertext
    box = nacl.secret.SecretBox(key_bytes)
    try:
        plaintext = box.decrypt(encrypted)
    except CryptoError as e:
        raise DecryptionError(
            "Decryption failed: wrong key or tampered data"
        ) from e

    # Deserialize
    try:
        changeset = json.loads(plaintext.decode('utf-8'))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise DecryptionError("Decryption succeeded but data is invalid JSON") from e

    # Validate format
    if changeset.get("version") != 1:
        raise DecryptionError(f"Unsupported changeset version: {changeset.get('version')}")

    changes_data = changeset.get("changes", [])
    if not isinstance(changes_data, list):
        raise DecryptionError("Invalid changeset format: changes must be a list")

    # Convert to EntityChange objects
    return [EntityChange.from_dict(c) for c in changes_data]


def decrypt_raw(blob: EncryptedBlob, key: Any) -> bytes:
    """
    Decrypt raw bytes from an encrypted blob.

    Args:
        blob: EncryptedBlob containing encrypted data
        key: WorkspaceKey, MasterKey, or raw key bytes

    Returns:
        Decrypted bytes

    Raises:
        DecryptionError: If decryption fails
    """
    key_bytes = _extract_key_bytes(key)

    encrypted = blob.nonce + blob.ciphertext
    box = nacl.secret.SecretBox(key_bytes)
    try:
        return box.decrypt(encrypted)
    except CryptoError as e:
        raise DecryptionError(
            "Decryption failed: wrong key or tampered data"
        ) from e


def verify_blob(blob: EncryptedBlob, key: Any) -> bool:
    """
    Verify an encrypted blob without returning the plaintext.

    Useful for checking if a key is correct without exposing data.

    Args:
        blob: EncryptedBlob to verify
        key: Key to verify against

    Returns:
        True if blob can be decrypted with key, False otherwise
    """
    try:
        decrypt_raw(blob, key)
        return True
    except DecryptionError:
        return False


def _extract_key_bytes(key: Any) -> bytes:
    """Extract raw key bytes from various key types."""
    if isinstance(key, bytes):
        return key
    if hasattr(key, 'key'):
        return key.key
    raise TypeError(f"Cannot extract key from {type(key)}")
