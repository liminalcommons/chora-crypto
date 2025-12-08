"""
SSH key encryption for circle invitations.

Uses Ed25519 SSH keys (converted to X25519) for asymmetric encryption.
This enables zero-friction invitation: encrypt circle keys for recipients
using their public SSH keys from GitHub.

Key Flow:
    Ed25519 (SSH signing key)
        │
        ▼ Birational map
    X25519 (Encryption key)
        │
        ▼ SealedBox
    Encrypted circle key

Security Properties:
- Only the recipient can decrypt (requires private key)
- Sender is anonymous (sealed box pattern)
- Ed25519→X25519 conversion is cryptographically sound
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import nacl.encoding
import nacl.hash
import nacl.public
import nacl.signing
import nacl.utils
from nacl.exceptions import CryptoError

if TYPE_CHECKING:
    pass

# Key sizes
KEY_SIZE = 32  # 256 bits


class SSHKeyError(Exception):
    """Error parsing or using SSH keys."""

    pass


@dataclass(frozen=True)
class SSHKeyPair:
    """
    An SSH key pair for encryption.

    Holds both Ed25519 (original) and X25519 (encryption) forms.
    """

    private_key: nacl.signing.SigningKey
    public_key: nacl.signing.VerifyKey

    @property
    def x25519_private(self) -> nacl.public.PrivateKey:
        """Get X25519 private key for encryption."""
        return self.private_key.to_curve25519_private_key()

    @property
    def x25519_public(self) -> nacl.public.PublicKey:
        """Get X25519 public key for encryption."""
        return self.public_key.to_curve25519_public_key()


def parse_ssh_private_key(key_data: bytes | str) -> SSHKeyPair:
    """
    Parse an OpenSSH Ed25519 private key.

    Args:
        key_data: Raw key data (PEM format with markers)

    Returns:
        SSHKeyPair with both signing and encryption keys

    Raises:
        SSHKeyError: If key format is invalid or not Ed25519
    """
    if isinstance(key_data, str):
        key_data = key_data.encode("utf-8")

    # Try to parse as OpenSSH format
    try:
        # Remove PEM markers and whitespace
        lines = key_data.decode("utf-8").strip().split("\n")
        if lines[0] != "-----BEGIN OPENSSH PRIVATE KEY-----":
            raise SSHKeyError("Not an OpenSSH private key")
        if lines[-1] != "-----END OPENSSH PRIVATE KEY-----":
            raise SSHKeyError("Invalid OpenSSH key format")

        # Decode base64 body
        body = base64.b64decode("".join(lines[1:-1]))

        # Parse OpenSSH format
        # Format: AUTH_MAGIC || ciphername || kdfname || kdfoptions || number_of_keys || pubkey || private_section
        auth_magic = b"openssh-key-v1\x00"
        if not body.startswith(auth_magic):
            raise SSHKeyError("Invalid OpenSSH key magic")

        pos = len(auth_magic)

        def read_string(data: bytes, offset: int) -> tuple[bytes, int]:
            length = int.from_bytes(data[offset : offset + 4], "big")
            value = data[offset + 4 : offset + 4 + length]
            return value, offset + 4 + length

        # Read cipher name
        cipher_name, pos = read_string(body, pos)
        if cipher_name != b"none":
            raise SSHKeyError(
                f"Encrypted keys not supported (cipher: {cipher_name.decode()})"
            )

        # Read KDF name
        kdf_name, pos = read_string(body, pos)
        if kdf_name != b"none":
            raise SSHKeyError(f"Encrypted keys not supported (kdf: {kdf_name.decode()})")

        # Read KDF options (empty for unencrypted)
        _, pos = read_string(body, pos)

        # Number of keys
        num_keys = int.from_bytes(body[pos : pos + 4], "big")
        pos += 4
        if num_keys != 1:
            raise SSHKeyError(f"Expected 1 key, got {num_keys}")

        # Skip public key section
        _, pos = read_string(body, pos)

        # Read private section
        private_section, _ = read_string(body, pos)

        # Private section: checkint || checkint || keytype || pubkey || privkey || comment || padding
        check1 = int.from_bytes(private_section[0:4], "big")
        check2 = int.from_bytes(private_section[4:8], "big")
        if check1 != check2:
            raise SSHKeyError("Checksum mismatch (key may be corrupt)")

        priv_pos = 8
        key_type, priv_pos = read_string(private_section, priv_pos)
        if key_type != b"ssh-ed25519":
            raise SSHKeyError(f"Expected ssh-ed25519, got {key_type.decode()}")

        # Ed25519 public key (32 bytes)
        ed_pub, priv_pos = read_string(private_section, priv_pos)
        if len(ed_pub) != 32:
            raise SSHKeyError(f"Invalid Ed25519 public key length: {len(ed_pub)}")

        # Ed25519 private key (64 bytes: 32 seed + 32 public)
        ed_priv, priv_pos = read_string(private_section, priv_pos)
        if len(ed_priv) != 64:
            raise SSHKeyError(f"Invalid Ed25519 private key length: {len(ed_priv)}")

        # Extract seed (first 32 bytes)
        seed = ed_priv[:32]

        # Create nacl signing key from seed
        signing_key = nacl.signing.SigningKey(seed)

        return SSHKeyPair(private_key=signing_key, public_key=signing_key.verify_key)

    except Exception as e:
        if isinstance(e, SSHKeyError):
            raise
        raise SSHKeyError(f"Failed to parse SSH private key: {e}") from e


def parse_ssh_public_key(key_data: bytes | str) -> nacl.signing.VerifyKey:
    """
    Parse an OpenSSH Ed25519 public key.

    Args:
        key_data: Raw key data (e.g., "ssh-ed25519 AAAA... comment")

    Returns:
        Ed25519 verify key

    Raises:
        SSHKeyError: If key format is invalid or not Ed25519
    """
    if isinstance(key_data, bytes):
        key_data = key_data.decode("utf-8")

    # Parse authorized_keys format: keytype base64data comment
    parts = key_data.strip().split()
    if len(parts) < 2:
        raise SSHKeyError("Invalid public key format")

    key_type = parts[0]
    if key_type != "ssh-ed25519":
        raise SSHKeyError(f"Expected ssh-ed25519, got {key_type}")

    # Decode base64
    try:
        key_blob = base64.b64decode(parts[1])
    except Exception as e:
        raise SSHKeyError(f"Invalid base64 in public key: {e}") from e

    # Parse key blob: keytype_string || pubkey_bytes
    def read_string(data: bytes, offset: int) -> tuple[bytes, int]:
        length = int.from_bytes(data[offset : offset + 4], "big")
        value = data[offset + 4 : offset + 4 + length]
        return value, offset + 4 + length

    blob_type, pos = read_string(key_blob, 0)
    if blob_type != b"ssh-ed25519":
        raise SSHKeyError(f"Key blob type mismatch: {blob_type.decode()}")

    ed_pub, _ = read_string(key_blob, pos)
    if len(ed_pub) != 32:
        raise SSHKeyError(f"Invalid Ed25519 public key length: {len(ed_pub)}")

    return nacl.signing.VerifyKey(ed_pub)


def load_ssh_private_key(path: Path) -> SSHKeyPair:
    """
    Load an SSH private key from file.

    Args:
        path: Path to SSH private key (e.g., ~/.ssh/id_ed25519)

    Returns:
        SSHKeyPair

    Raises:
        SSHKeyError: If file cannot be read or parsed
        FileNotFoundError: If file doesn't exist
    """
    path = Path(path).expanduser()
    if not path.exists():
        raise FileNotFoundError(f"SSH key not found: {path}")

    return parse_ssh_private_key(path.read_bytes())


def encrypt_for_recipient(data: bytes, recipient_public_key: nacl.signing.VerifyKey) -> bytes:
    """
    Encrypt data for a specific recipient using their SSH public key.

    Uses SealedBox (anonymous sender, known recipient).
    The recipient can decrypt with their private key.

    Args:
        data: Data to encrypt (e.g., circle symmetric key)
        recipient_public_key: Recipient's Ed25519 verify key

    Returns:
        Encrypted blob (ciphertext only, no nonce needed for SealedBox)
    """
    # Convert Ed25519 to X25519 for encryption
    x25519_public = recipient_public_key.to_curve25519_public_key()

    # Create sealed box (anonymous encryption to known recipient)
    sealed_box = nacl.public.SealedBox(x25519_public)

    return bytes(sealed_box.encrypt(data))


def decrypt_with_private_key(encrypted: bytes, private_key: SSHKeyPair) -> bytes:
    """
    Decrypt data using local SSH private key.

    Args:
        encrypted: Encrypted blob from encrypt_for_recipient
        private_key: SSHKeyPair with private key

    Returns:
        Decrypted data

    Raises:
        CryptoError: If decryption fails (wrong key or tampered data)
    """
    # Use X25519 private key for decryption
    sealed_box = nacl.public.SealedBox(private_key.x25519_private)

    try:
        return bytes(sealed_box.decrypt(encrypted))
    except CryptoError as e:
        raise CryptoError("Decryption failed: wrong key or tampered data") from e


def derive_circle_key(master_secret: bytes, circle_id: str) -> bytes:
    """
    Derive a per-circle symmetric key from master secret.

    Uses BLAKE2b as key derivation function with circle_id as context.
    This allows multiple circles to have different keys from single master.

    Args:
        master_secret: Master secret bytes (e.g., from password derivation)
        circle_id: Circle identifier (e.g., "circle-victor")

    Returns:
        32-byte symmetric key for circle encryption
    """
    # Use BLAKE2b with keyed mode
    context = f"chora-circle-key:{circle_id}".encode("utf-8")

    derived = nacl.hash.blake2b(
        context,
        key=master_secret,
        digest_size=KEY_SIZE,
        encoder=nacl.encoding.RawEncoder,
    )

    return bytes(derived)


def generate_circle_key() -> bytes:
    """
    Generate a random circle encryption key.

    Returns:
        32-byte random key suitable for symmetric encryption
    """
    return bytes(nacl.utils.random(KEY_SIZE))


def ed25519_to_x25519_public(verify_key: nacl.signing.VerifyKey) -> nacl.public.PublicKey:
    """
    Convert Ed25519 verify key to X25519 public key.

    Args:
        verify_key: Ed25519 verification key

    Returns:
        X25519 public key for encryption
    """
    return verify_key.to_curve25519_public_key()
