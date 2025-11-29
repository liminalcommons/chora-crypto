"""
Key derivation and storage for chora workspace encryption.

Key Hierarchy:
    Password (user remembers)
        │
        ▼ Argon2id (key derivation)
    Master Key (256-bit, never stored)
        │
        ▼ HKDF (key derivation)
    Workspace Key (encrypted at rest)

Security Properties:
- Master key is derived from password, never stored
- Workspace key is encrypted with master key
- Keys use libsodium's secure memory handling
"""

from __future__ import annotations

import os
import json
import base64
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import nacl.pwhash.argon2id
import nacl.secret
import nacl.utils
import nacl.hash
import nacl.encoding
from nacl.exceptions import CryptoError


# Argon2id parameters (libsodium defaults for sensitive data)
ARGON2_OPS_LIMIT = nacl.pwhash.argon2id.OPSLIMIT_SENSITIVE
ARGON2_MEM_LIMIT = nacl.pwhash.argon2id.MEMLIMIT_SENSITIVE
ARGON2_SALTBYTES = nacl.pwhash.argon2id.SALTBYTES

# Key sizes
KEY_SIZE = nacl.secret.SecretBox.KEY_SIZE  # 32 bytes (256 bits)


@dataclass(frozen=True)
class MasterKey:
    """
    Master key derived from password. Never stored.

    This key is used to encrypt/decrypt workspace keys.
    It should be derived once per session and held in memory.
    """
    key: bytes

    def __post_init__(self):
        if len(self.key) != KEY_SIZE:
            raise ValueError(f"Master key must be {KEY_SIZE} bytes")

    def __repr__(self) -> str:
        return "MasterKey(<redacted>)"

    def __str__(self) -> str:
        return "MasterKey(<redacted>)"


@dataclass(frozen=True)
class WorkspaceKey:
    """
    Workspace-specific encryption key.

    Encrypted at rest using master key.
    Used to encrypt/decrypt entity data for sync.
    """
    key: bytes
    workspace_id: str

    def __post_init__(self):
        if len(self.key) != KEY_SIZE:
            raise ValueError(f"Workspace key must be {KEY_SIZE} bytes")

    def __repr__(self) -> str:
        return f"WorkspaceKey(workspace_id={self.workspace_id!r}, key=<redacted>)"

    def __str__(self) -> str:
        return f"WorkspaceKey({self.workspace_id})"


def derive_master_key(password: str, salt: Optional[bytes] = None) -> tuple[MasterKey, bytes]:
    """
    Derive master key from password using Argon2id.

    Args:
        password: User's password (will be encoded as UTF-8)
        salt: Optional salt. If None, generates random salt.
              MUST store salt for future derivation.

    Returns:
        Tuple of (MasterKey, salt)

    Example:
        # First time: generate new salt
        master_key, salt = derive_master_key("my-secure-password")
        store_salt(salt)  # Save salt securely

        # Future sessions: use stored salt
        master_key, _ = derive_master_key("my-secure-password", stored_salt)
    """
    if salt is None:
        salt = nacl.utils.random(ARGON2_SALTBYTES)

    if len(salt) != ARGON2_SALTBYTES:
        raise ValueError(f"Salt must be {ARGON2_SALTBYTES} bytes")

    # Argon2id key derivation
    key = nacl.pwhash.argon2id.kdf(
        KEY_SIZE,
        password.encode('utf-8'),
        salt,
        opslimit=ARGON2_OPS_LIMIT,
        memlimit=ARGON2_MEM_LIMIT,
    )

    return MasterKey(key=key), salt


def derive_workspace_key(
    master_key: MasterKey,
    workspace_id: str
) -> WorkspaceKey:
    """
    Derive workspace-specific key from master key.

    Uses BLAKE2b (via nacl.hash) as a PRF for key derivation.
    This allows multiple workspaces with a single password.

    Args:
        master_key: The master key derived from password
        workspace_id: Unique workspace identifier

    Returns:
        WorkspaceKey for the specified workspace
    """
    # Use BLAKE2b as key derivation function
    # Context: "chora-ws-key" + workspace_id
    context = f"chora-ws-key:{workspace_id}".encode('utf-8')

    # BLAKE2b with key and personalization
    # Use RawEncoder to get raw bytes (default is HexEncoder)
    derived = nacl.hash.blake2b(
        context,
        key=master_key.key,
        digest_size=KEY_SIZE,
        encoder=nacl.encoding.RawEncoder,
    )

    return WorkspaceKey(key=derived, workspace_id=workspace_id)


def generate_workspace_key(workspace_id: str) -> WorkspaceKey:
    """
    Generate a random workspace key.

    Use this for new workspaces. The key should then be
    encrypted and stored using store_encrypted_key().

    Args:
        workspace_id: Unique workspace identifier

    Returns:
        Randomly generated WorkspaceKey
    """
    key = nacl.utils.random(KEY_SIZE)
    return WorkspaceKey(key=key, workspace_id=workspace_id)


def store_encrypted_key(
    path: Path,
    workspace_key: WorkspaceKey,
    master_key: MasterKey
) -> None:
    """
    Store workspace key encrypted with master key.

    Storage format (JSON):
    {
        "version": 1,
        "workspace_id": "...",
        "encrypted_key": "<base64>",  # nonce + ciphertext
    }

    Args:
        path: Where to store the encrypted key
        workspace_key: The workspace key to encrypt
        master_key: Master key for encryption
    """
    # Create secret box with master key
    box = nacl.secret.SecretBox(master_key.key)

    # Encrypt workspace key (nonce is prepended automatically)
    encrypted = box.encrypt(workspace_key.key)

    # Prepare storage format
    data = {
        "version": 1,
        "workspace_id": workspace_key.workspace_id,
        "encrypted_key": base64.b64encode(encrypted).decode('ascii'),
    }

    # Ensure directory exists
    path.parent.mkdir(parents=True, exist_ok=True)

    # Write atomically
    temp_path = path.with_suffix('.tmp')
    temp_path.write_text(json.dumps(data, indent=2), encoding='utf-8')
    temp_path.replace(path)


def load_encrypted_key(
    path: Path,
    master_key: MasterKey
) -> WorkspaceKey:
    """
    Load and decrypt workspace key.

    Args:
        path: Path to encrypted key file
        master_key: Master key for decryption

    Returns:
        Decrypted WorkspaceKey

    Raises:
        FileNotFoundError: If key file doesn't exist
        CryptoError: If decryption fails (wrong password)
        ValueError: If file format is invalid
    """
    # Read stored data
    data = json.loads(path.read_text(encoding='utf-8'))

    if data.get("version") != 1:
        raise ValueError(f"Unsupported key file version: {data.get('version')}")

    workspace_id = data.get("workspace_id")
    if not workspace_id:
        raise ValueError("Missing workspace_id in key file")

    encrypted_key = data.get("encrypted_key")
    if not encrypted_key:
        raise ValueError("Missing encrypted_key in key file")

    # Decode and decrypt
    encrypted = base64.b64decode(encrypted_key)
    box = nacl.secret.SecretBox(master_key.key)

    try:
        key = box.decrypt(encrypted)
    except CryptoError as e:
        raise CryptoError("Failed to decrypt workspace key (wrong password?)") from e

    return WorkspaceKey(key=key, workspace_id=workspace_id)


def get_default_keys_dir() -> Path:
    """Get the default directory for storing keys."""
    return Path.home() / ".chora" / "keys"


def hash_workspace_id(workspace_id: str) -> str:
    """
    Hash workspace ID for use as filename or server identifier.

    This prevents leaking workspace names while allowing
    consistent identification.

    Args:
        workspace_id: The workspace identifier

    Returns:
        Base64-encoded hash (URL-safe)
    """
    h = nacl.hash.blake2b(
        workspace_id.encode('utf-8'),
        digest_size=16,  # 128 bits is enough for identification
        encoder=nacl.encoding.RawEncoder,
    )
    return base64.urlsafe_b64encode(h).decode('ascii').rstrip('=')
