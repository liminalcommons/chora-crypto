"""Tests for SSH key encryption."""

import tempfile
from pathlib import Path

import nacl.signing
import pytest
from nacl.exceptions import CryptoError

from chora_crypto.ssh_keys import (
    KEY_SIZE,
    SSHKeyError,
    SSHKeyPair,
    decrypt_with_private_key,
    derive_circle_key,
    ed25519_to_x25519_public,
    encrypt_for_recipient,
    generate_circle_key,
    load_ssh_private_key,
    parse_ssh_private_key,
    parse_ssh_public_key,
)


def generate_test_keypair() -> SSHKeyPair:
    """Generate a test Ed25519 key pair."""
    signing_key = nacl.signing.SigningKey.generate()
    return SSHKeyPair(private_key=signing_key, public_key=signing_key.verify_key)


def generate_openssh_private_key(signing_key: nacl.signing.SigningKey) -> bytes:
    """Generate OpenSSH format private key for testing."""
    import base64
    import os

    # Construct key blob
    seed = bytes(signing_key)
    pubkey = bytes(signing_key.verify_key)

    def write_string(s: bytes) -> bytes:
        return len(s).to_bytes(4, "big") + s

    # Public key blob
    pub_blob = write_string(b"ssh-ed25519") + write_string(pubkey)

    # Private section
    check = os.urandom(4)
    priv_section = (
        check
        + check
        + write_string(b"ssh-ed25519")
        + write_string(pubkey)
        + write_string(seed + pubkey)  # Ed25519 private = seed || public
        + write_string(b"")  # comment
    )
    # Add padding
    padding = bytes(range(1, 8 - (len(priv_section) % 8) + 1))
    if len(padding) < 8:
        priv_section += padding

    # Full key
    body = (
        b"openssh-key-v1\x00"
        + write_string(b"none")  # cipher
        + write_string(b"none")  # kdf
        + write_string(b"")  # kdf options
        + (1).to_bytes(4, "big")  # number of keys
        + write_string(pub_blob)
        + write_string(priv_section)
    )

    # PEM format
    b64 = base64.b64encode(body).decode("ascii")
    lines = [b64[i : i + 70] for i in range(0, len(b64), 70)]
    pem = "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    pem += "\n".join(lines)
    pem += "\n-----END OPENSSH PRIVATE KEY-----\n"

    return pem.encode("utf-8")


def generate_openssh_public_key(verify_key: nacl.signing.VerifyKey) -> str:
    """Generate OpenSSH format public key for testing."""
    import base64

    def write_string(s: bytes) -> bytes:
        return len(s).to_bytes(4, "big") + s

    blob = write_string(b"ssh-ed25519") + write_string(bytes(verify_key))
    return f"ssh-ed25519 {base64.b64encode(blob).decode('ascii')} test@example.com"


class TestSSHKeyParsing:
    """Tests for parsing SSH keys."""

    def test_parse_private_key(self):
        """Parse OpenSSH Ed25519 private key."""
        signing_key = nacl.signing.SigningKey.generate()
        pem = generate_openssh_private_key(signing_key)

        keypair = parse_ssh_private_key(pem)

        assert isinstance(keypair, SSHKeyPair)
        assert bytes(keypair.private_key) == bytes(signing_key)
        assert bytes(keypair.public_key) == bytes(signing_key.verify_key)

    def test_parse_public_key(self):
        """Parse OpenSSH Ed25519 public key."""
        signing_key = nacl.signing.SigningKey.generate()
        pubkey_str = generate_openssh_public_key(signing_key.verify_key)

        verify_key = parse_ssh_public_key(pubkey_str)

        assert bytes(verify_key) == bytes(signing_key.verify_key)

    def test_parse_invalid_private_key(self):
        """Invalid private key raises SSHKeyError."""
        with pytest.raises(SSHKeyError):
            parse_ssh_private_key(b"not a key")

    def test_parse_invalid_public_key(self):
        """Invalid public key raises SSHKeyError."""
        with pytest.raises(SSHKeyError):
            parse_ssh_public_key("not-a-key")

    def test_load_private_key_from_file(self):
        """Load private key from file."""
        signing_key = nacl.signing.SigningKey.generate()
        pem = generate_openssh_private_key(signing_key)

        with tempfile.NamedTemporaryFile(delete=False, suffix=".key") as f:
            f.write(pem)
            f.flush()

            keypair = load_ssh_private_key(Path(f.name))
            assert bytes(keypair.private_key) == bytes(signing_key)

    def test_load_nonexistent_key(self):
        """Loading nonexistent key raises FileNotFoundError."""
        with pytest.raises(FileNotFoundError):
            load_ssh_private_key(Path("/nonexistent/key"))


class TestEncryptionRoundtrip:
    """Tests for encrypt/decrypt with SSH keys."""

    def test_encrypt_decrypt_roundtrip(self):
        """Encrypt and decrypt circle key."""
        alice = generate_test_keypair()
        circle_key = generate_circle_key()

        # Encrypt for alice
        encrypted = encrypt_for_recipient(circle_key, alice.public_key)

        # Alice decrypts
        decrypted = decrypt_with_private_key(encrypted, alice)

        assert decrypted == circle_key

    def test_encrypted_differs_from_original(self):
        """Encrypted data differs from original."""
        alice = generate_test_keypair()
        circle_key = generate_circle_key()

        encrypted = encrypt_for_recipient(circle_key, alice.public_key)

        assert encrypted != circle_key
        assert len(encrypted) > len(circle_key)  # Includes overhead

    def test_wrong_key_fails_decrypt(self):
        """Wrong private key fails to decrypt."""
        alice = generate_test_keypair()
        bob = generate_test_keypair()
        circle_key = generate_circle_key()

        # Encrypt for alice
        encrypted = encrypt_for_recipient(circle_key, alice.public_key)

        # Bob tries to decrypt
        with pytest.raises(CryptoError):
            decrypt_with_private_key(encrypted, bob)

    def test_tampered_data_fails_decrypt(self):
        """Tampered data fails to decrypt."""
        alice = generate_test_keypair()
        circle_key = generate_circle_key()

        encrypted = encrypt_for_recipient(circle_key, alice.public_key)

        # Tamper with data
        tampered = bytearray(encrypted)
        tampered[10] ^= 0xFF
        tampered = bytes(tampered)

        with pytest.raises(CryptoError):
            decrypt_with_private_key(tampered, alice)


class TestCircleKeyDerivation:
    """Tests for circle key derivation."""

    def test_derive_produces_correct_size(self):
        """Derived keys are 32 bytes."""
        master_secret = generate_circle_key()

        derived = derive_circle_key(master_secret, "circle-victor")

        assert len(derived) == KEY_SIZE

    def test_same_inputs_same_output(self):
        """Same inputs produce same derived key."""
        master_secret = generate_circle_key()

        key1 = derive_circle_key(master_secret, "circle-victor")
        key2 = derive_circle_key(master_secret, "circle-victor")

        assert key1 == key2

    def test_different_circles_different_keys(self):
        """Different circle IDs produce different keys."""
        master_secret = generate_circle_key()

        key_victor = derive_circle_key(master_secret, "circle-victor")
        key_chora = derive_circle_key(master_secret, "circle-chora")

        assert key_victor != key_chora

    def test_different_secrets_different_keys(self):
        """Different master secrets produce different keys."""
        secret1 = generate_circle_key()
        secret2 = generate_circle_key()

        key1 = derive_circle_key(secret1, "circle-victor")
        key2 = derive_circle_key(secret2, "circle-victor")

        assert key1 != key2


class TestX25519Conversion:
    """Tests for Ed25519 to X25519 conversion."""

    def test_ed25519_to_x25519(self):
        """Ed25519 key converts to X25519."""
        keypair = generate_test_keypair()

        x25519_pub = ed25519_to_x25519_public(keypair.public_key)

        assert len(bytes(x25519_pub)) == 32

    def test_keypair_provides_x25519(self):
        """SSHKeyPair provides X25519 keys."""
        keypair = generate_test_keypair()

        assert len(bytes(keypair.x25519_public)) == 32
        assert len(bytes(keypair.x25519_private)) == 32

    def test_conversion_is_deterministic(self):
        """Same Ed25519 key always produces same X25519 key."""
        signing_key = nacl.signing.SigningKey.generate()
        keypair1 = SSHKeyPair(
            private_key=signing_key, public_key=signing_key.verify_key
        )
        keypair2 = SSHKeyPair(
            private_key=signing_key, public_key=signing_key.verify_key
        )

        assert bytes(keypair1.x25519_public) == bytes(keypair2.x25519_public)


class TestGenerateCircleKey:
    """Tests for circle key generation."""

    def test_generates_random_key(self):
        """Generated keys are random."""
        key1 = generate_circle_key()
        key2 = generate_circle_key()

        assert key1 != key2

    def test_correct_size(self):
        """Generated keys are 32 bytes."""
        key = generate_circle_key()

        assert len(key) == KEY_SIZE
