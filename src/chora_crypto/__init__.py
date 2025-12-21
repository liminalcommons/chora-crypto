"""
chora-crypto: E2E encryption for chora workspace sync.

Zero-knowledge architecture: Server cannot read synced data.
"""

from .decrypt import (
    DecryptionError,
    decrypt_changeset,
    decrypt_entity,
)
from .encrypt import (
    EncryptedBlob,
    encrypt_changeset,
    encrypt_entity,
)
from .keys import (
    MasterKey,
    WorkspaceKey,
    derive_master_key,
    derive_workspace_key,
    generate_workspace_key,
    load_encrypted_key,
    store_encrypted_key,
)
from .ssh_keys import (
    SSHKeyError,
    SSHKeyPair,
    decrypt_with_private_key,
    derive_circle_key,
    encrypt_for_recipient,
    generate_circle_key,
    load_ssh_private_key,
    parse_ssh_private_key,
    parse_ssh_public_key,
)
from .invitation import (
    Invitation,
    InvitationError,
    GitHubKeyNotFoundError,
    create_invitation,
    decrypt_invitation,
    fetch_github_ssh_key,
    list_circle_members,
    list_pending_invites,
    get_default_access_dir,
    get_default_private_key,
)
from .keyring import (
    CircleBinding,
    Identity,
    Keyring,
    SyncPolicy,
    create_keyring,
    load_keyring,
    save_keyring,
    get_default_keyring_path,
)

# Primitives registration (optional - requires chora-kernel)
# Import to register primitives: from chora_crypto import primitives
from . import primitives as _primitives_module
PRIMITIVES_REGISTERED = _primitives_module.PRIMITIVES_REGISTERED

__version__ = "0.1.0"
__all__ = [
    # Encryption/decryption
    "DecryptionError",
    "EncryptedBlob",
    "MasterKey",
    "SSHKeyError",
    "SSHKeyPair",
    "WorkspaceKey",
    "decrypt_changeset",
    "decrypt_entity",
    "decrypt_with_private_key",
    "derive_circle_key",
    "derive_master_key",
    "derive_workspace_key",
    "encrypt_changeset",
    "encrypt_entity",
    "encrypt_for_recipient",
    "generate_circle_key",
    "generate_workspace_key",
    "load_encrypted_key",
    "load_ssh_private_key",
    "parse_ssh_private_key",
    "parse_ssh_public_key",
    "store_encrypted_key",
    # Invitation flow
    "Invitation",
    "InvitationError",
    "GitHubKeyNotFoundError",
    "create_invitation",
    "decrypt_invitation",
    "fetch_github_ssh_key",
    "list_circle_members",
    "list_pending_invites",
    "get_default_access_dir",
    "get_default_private_key",
    # Keyring
    "CircleBinding",
    "Identity",
    "Keyring",
    "SyncPolicy",
    "create_keyring",
    "load_keyring",
    "save_keyring",
    "get_default_keyring_path",
    # Primitives
    "PRIMITIVES_REGISTERED",
]
