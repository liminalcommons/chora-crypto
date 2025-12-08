# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | ✅        |

## Reporting a Vulnerability

Please report security vulnerabilities via GitHub's private vulnerability reporting.

1. Go to the Security tab
2. Click "Report a vulnerability"
3. Provide details

We aim to respond within 72 hours.

## Security Features

This package provides end-to-end encryption using libsodium (via PyNaCl):

- **Key derivation**: Argon2id for password-based key derivation
- **Symmetric encryption**: XChaCha20-Poly1305 (AEAD)
- **Asymmetric encryption**: X25519 key exchange + XChaCha20-Poly1305

All cryptographic operations use constant-time implementations to prevent timing attacks.
