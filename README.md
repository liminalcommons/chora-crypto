# chora-crypto

E2E encryption for chora workspace sync.

## Overview

Zero-knowledge architecture: the sync server cannot read your data. All encryption/decryption happens locally using libsodium (via PyNaCl).

## Key Hierarchy

```
Password (you remember)
    │
    ▼ Argon2id
Master Key (256-bit, never stored)
    │
    ▼ HKDF
Workspace Key (encrypted at rest)
```

## Encryption Stack

| Layer | Technology |
|-------|------------|
| Symmetric | XChaCha20-Poly1305 |
| Key Exchange | X25519 |
| Key Derivation | Argon2id |
| Signatures | Ed25519 |
| Library | PyNaCl (libsodium) |

## Usage

### Key Derivation

```python
from chora_crypto import derive_master_key, derive_workspace_key

# Derive master key from password (first time - save salt!)
master_key, salt = derive_master_key("your-password")
# Store salt securely for future sessions

# Derive workspace key
workspace_key = derive_workspace_key(master_key, "my-workspace")
```

### Encrypting Entities

```python
from chora_crypto import encrypt_entity, decrypt_entity

entity = {
    "id": "feature-voice-canvas",
    "type": "feature",
    "status": "planned",
    "data": {"name": "Voice Canvas"},
}

# Encrypt
blob = encrypt_entity(entity, workspace_key)

# Decrypt
decrypted = decrypt_entity(blob, workspace_key)
assert decrypted == entity
```

### Encrypting Changesets (for sync)

```python
from chora_crypto.encrypt import encrypt_changeset, EntityChange
from chora_crypto.decrypt import decrypt_changeset

changes = [
    EntityChange(
        operation="create",
        entity_id="feature-new",
        entity_type="feature",
        timestamp="2025-01-01T00:00:00",
        data={"name": "New Feature"},
    ),
]

# Encrypt
blob = encrypt_changeset(changes, workspace_key)

# Decrypt
decrypted_changes = decrypt_changeset(blob, workspace_key)
```

### Storing Workspace Keys

```python
from chora_crypto import store_encrypted_key, load_encrypted_key
from pathlib import Path

# Store (encrypted with master key)
store_encrypted_key(
    Path("~/.chora/keys/workspace.key").expanduser(),
    workspace_key,
    master_key,
)

# Load (later session)
loaded_key = load_encrypted_key(
    Path("~/.chora/keys/workspace.key").expanduser(),
    master_key,
)
```

## Security Properties

1. **Master key never stored**: Derived from password each session
2. **Workspace key encrypted at rest**: Only accessible with master key
3. **Random nonces**: Each encryption uses fresh random nonce
4. **Authenticated encryption**: Tampering is detected and rejected
5. **Zero-knowledge sync**: Server only sees encrypted blobs

## Development

```bash
# Install dependencies
pip install -e ".[dev]"

# Run tests
pytest

# Run tests with coverage
pytest --cov=chora_crypto
```
