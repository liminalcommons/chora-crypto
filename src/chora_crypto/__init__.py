"""
chora-crypto: E2E encryption for chora workspace sync.

Zero-knowledge architecture: Server cannot read synced data.
"""

from .keys import (
    derive_master_key,
    derive_workspace_key,
    generate_workspace_key,
    MasterKey,
    WorkspaceKey,
    store_encrypted_key,
    load_encrypted_key,
)
from .encrypt import (
    encrypt_entity,
    encrypt_changeset,
    EncryptedBlob,
)
from .decrypt import (
    decrypt_entity,
    decrypt_changeset,
    DecryptionError,
)

__version__ = "0.1.0"
__all__ = [
    # Keys
    "derive_master_key",
    "derive_workspace_key",
    "generate_workspace_key",
    "MasterKey",
    "WorkspaceKey",
    "store_encrypted_key",
    "load_encrypted_key",
    # Encrypt
    "encrypt_entity",
    "encrypt_changeset",
    "EncryptedBlob",
    # Decrypt
    "decrypt_entity",
    "decrypt_changeset",
    "DecryptionError",
]
