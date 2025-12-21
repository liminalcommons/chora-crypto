# chora-crypto

E2E encryption for chora workspace sync.

## Role in System

Part of the **Sync Triad** (chora-crypto + chora-sync + chora-cloud):
- `chora-crypto`: E2E encryption (local) ← **this package**
- `chora-sync`: CRDT merge logic (local)
- `chora-cloud`: Cloudflare relay (server)

## Key Property

**Zero-knowledge architecture**: All encryption/decryption happens locally. The sync server only sees encrypted blobs.

## Key Hierarchy

```
Password → Argon2id → Master Key → HKDF → Workspace Key
```

Master key never stored. Workspace key encrypted at rest.

## Encryption Stack

- XChaCha20-Poly1305 (symmetric)
- X25519 (key exchange)
- Argon2id (key derivation)
- Ed25519 (signatures)
- PyNaCl/libsodium (library)

## When to Touch This

- Changing encryption scheme
- Debugging decryption failures
- Adding new encrypted data types

## Tests

```bash
cd packages/chora-crypto
pip install -e ".[dev]"
pytest
```

## Security Notes

- Passwords hashed with 100k+ iterations
- Random nonces for each encryption
- Tampering detected via authentication
