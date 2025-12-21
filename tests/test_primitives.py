"""
Integration tests for chora-crypto primitives with chora-kernel.

These tests verify that the invitation primitives work correctly
when registered with the chora-kernel primitive registry.
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# Import chora-kernel components
try:
    from chora_kernel.functional_core import BUILTIN_PRIMITIVES
    from chora_kernel.store import Store
    from chora_kernel.kernel import Entity

    KERNEL_AVAILABLE = True
except ImportError:
    KERNEL_AVAILABLE = False

# Import chora-crypto primitives (this registers them)
from chora_crypto import PRIMITIVES_REGISTERED
from chora_crypto.primitives import (
    primitive_invite,
    primitive_arrive,
    primitive_list_pending_invites,
    primitive_list_keyring_bindings,
    primitive_add_keyring_binding,
)


pytestmark = pytest.mark.skipif(
    not KERNEL_AVAILABLE,
    reason="chora-kernel not available"
)


class MockProtocolContext:
    """Mock protocol context for testing primitives."""

    def __init__(self, store: Store):
        self.store = store


class TestPrimitivesRegistered:
    """Test that primitives are registered correctly."""

    def test_primitives_registered_flag(self):
        """PRIMITIVES_REGISTERED is True when kernel is available."""
        assert PRIMITIVES_REGISTERED is True

    def test_invite_primitive_registered(self):
        """invite primitive is in BUILTIN_PRIMITIVES."""
        assert "invite" in BUILTIN_PRIMITIVES

    def test_arrive_primitive_registered(self):
        """arrive primitive is in BUILTIN_PRIMITIVES."""
        assert "arrive" in BUILTIN_PRIMITIVES

    def test_list_pending_invites_registered(self):
        """list-pending-invites primitive is in BUILTIN_PRIMITIVES."""
        assert "list-pending-invites" in BUILTIN_PRIMITIVES

    def test_list_keyring_bindings_registered(self):
        """list-keyring-bindings primitive is in BUILTIN_PRIMITIVES."""
        assert "list-keyring-bindings" in BUILTIN_PRIMITIVES

    def test_add_keyring_binding_registered(self):
        """add-keyring-binding primitive is in BUILTIN_PRIMITIVES."""
        assert "add-keyring-binding" in BUILTIN_PRIMITIVES


class TestInvitePrimitiveValidation:
    """Test invite primitive parameter validation."""

    @pytest.fixture
    def store(self):
        """Create a fresh in-memory store."""
        with tempfile.TemporaryDirectory() as tmpdir:
            store = Store(str(Path(tmpdir) / "test.db"))
            yield store

    @pytest.fixture
    def ctx(self, store):
        """Create a mock protocol context."""
        return MockProtocolContext(store)

    def test_invite_requires_username(self, ctx):
        """invite fails when username is missing."""
        result = primitive_invite(ctx, {"circle_id": "circle-test"})
        assert result.success is False
        assert "username" in result.error.lower()

    def test_invite_requires_circle_id(self, ctx):
        """invite fails when circle_id is missing."""
        result = primitive_invite(ctx, {"username": "testuser"})
        assert result.success is False
        assert "circle_id" in result.error.lower()

    def test_invite_validates_circle_exists(self, ctx):
        """invite fails when circle does not exist."""
        result = primitive_invite(ctx, {
            "username": "testuser",
            "circle_id": "circle-nonexistent",
        })
        assert result.success is False
        assert "not found" in result.error.lower()

    def test_invite_validates_circle_invitable(self, ctx, store):
        """invite fails when circle is not invitable."""
        # Create a non-invitable circle
        circle = Entity(
            id="circle-private",
            type="circle",
            data={
                "name": "Private",
                "care_for": "Testing",
                "scale": "solo",
                "invitable": False,
            },
        )
        store.save_entity(circle)

        result = primitive_invite(ctx, {
            "username": "testuser",
            "circle_id": "circle-private",
        })
        assert result.success is False
        assert "not invitable" in result.error.lower()


class TestArrivePrimitiveValidation:
    """Test arrive primitive parameter validation."""

    @pytest.fixture
    def store(self):
        """Create a fresh in-memory store."""
        with tempfile.TemporaryDirectory() as tmpdir:
            store = Store(str(Path(tmpdir) / "test.db"))
            yield store

    @pytest.fixture
    def ctx(self, store):
        """Create a mock protocol context."""
        return MockProtocolContext(store)

    def test_arrive_requires_username(self, ctx):
        """arrive fails when username is missing."""
        result = primitive_arrive(ctx, {})
        assert result.success is False
        assert "username" in result.error.lower()


class TestListPendingInvitesPrimitive:
    """Test list-pending-invites primitive."""

    @pytest.fixture
    def store(self):
        """Create a fresh in-memory store."""
        with tempfile.TemporaryDirectory() as tmpdir:
            store = Store(str(Path(tmpdir) / "test.db"))
            yield store

    @pytest.fixture
    def ctx(self, store):
        """Create a mock protocol context."""
        return MockProtocolContext(store)

    def test_requires_username(self, ctx):
        """list-pending-invites fails when username is missing."""
        result = primitive_list_pending_invites(ctx, {})
        assert result.success is False
        assert "username" in result.error.lower()

    def test_returns_empty_when_no_invites(self, ctx):
        """list-pending-invites returns empty list when no invites exist."""
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("chora_crypto.primitives.get_default_access_dir") as mock_dir:
                mock_dir.return_value = Path(tmpdir) / "access"
                result = primitive_list_pending_invites(ctx, {"username": "testuser"})

        assert result.success is True
        assert result.output["count"] == 0
        assert result.output["invites"] == []


class TestListKeyringBindingsPrimitive:
    """Test list-keyring-bindings primitive."""

    @pytest.fixture
    def store(self):
        """Create a fresh in-memory store."""
        with tempfile.TemporaryDirectory() as tmpdir:
            store = Store(str(Path(tmpdir) / "test.db"))
            yield store

    @pytest.fixture
    def ctx(self, store):
        """Create a mock protocol context."""
        return MockProtocolContext(store)

    def test_returns_empty_when_no_bindings(self, ctx):
        """list-keyring-bindings returns empty list when keyring is empty."""
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("chora_crypto.primitives.get_default_keyring_path") as mock_path:
                mock_path.return_value = Path(tmpdir) / "keyring.toml"
                result = primitive_list_keyring_bindings(ctx, {})

        assert result.success is True
        assert result.output["count"] == 0
        assert result.output["bindings"] == []


class TestAddKeyringBindingPrimitive:
    """Test add-keyring-binding primitive."""

    @pytest.fixture
    def store(self):
        """Create a fresh in-memory store."""
        with tempfile.TemporaryDirectory() as tmpdir:
            store = Store(str(Path(tmpdir) / "test.db"))
            yield store

    @pytest.fixture
    def ctx(self, store):
        """Create a mock protocol context."""
        return MockProtocolContext(store)

    def test_requires_circle_id(self, ctx):
        """add-keyring-binding fails when circle_id is missing."""
        result = primitive_add_keyring_binding(ctx, {})
        assert result.success is False
        assert "circle_id" in result.error.lower()

    def test_adds_binding_successfully(self, ctx):
        """add-keyring-binding adds a binding to the keyring."""
        with tempfile.TemporaryDirectory() as tmpdir:
            keyring_path = Path(tmpdir) / "keyring.toml"
            with patch("chora_crypto.primitives.get_default_keyring_path") as mock_path:
                mock_path.return_value = keyring_path
                result = primitive_add_keyring_binding(ctx, {
                    "circle_id": "circle-test",
                    "sync_policy": "cloud",
                })

        assert result.success is True
        assert result.output["circle_id"] == "circle-test"
        assert result.output["sync_policy"] == "cloud"


class TestInvitationRoundtrip:
    """
    Integration test for the full invitation flow.

    This tests v0.1.8 circle-activation behavior:
    - invite creates encrypted invitation for invitable circle
    - arrive decrypts invitation and adds to keyring
    - sync_policy propagates from circle to keyring binding
    - mounts bond is created from home circle to invited circle
    """

    @pytest.fixture
    def test_keypair(self):
        """Generate a test SSH key pair."""
        import nacl.signing
        signing_key = nacl.signing.SigningKey.generate()
        return signing_key

    @pytest.fixture
    def openssh_private_key(self, test_keypair):
        """Generate OpenSSH format private key."""
        import base64
        import os

        seed = bytes(test_keypair)
        pubkey = bytes(test_keypair.verify_key)

        def write_string(s: bytes) -> bytes:
            return len(s).to_bytes(4, "big") + s

        pub_blob = write_string(b"ssh-ed25519") + write_string(pubkey)

        check = os.urandom(4)
        priv_section = (
            check
            + check
            + write_string(b"ssh-ed25519")
            + write_string(pubkey)
            + write_string(seed + pubkey)
            + write_string(b"")
        )
        padding = bytes(range(1, 8 - (len(priv_section) % 8) + 1))
        if len(padding) < 8:
            priv_section += padding

        body = (
            b"openssh-key-v1\x00"
            + write_string(b"none")
            + write_string(b"none")
            + write_string(b"")
            + (1).to_bytes(4, "big")
            + write_string(pub_blob)
            + write_string(priv_section)
        )

        b64 = base64.b64encode(body).decode("ascii")
        lines = [b64[i : i + 70] for i in range(0, len(b64), 70)]
        pem = "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        pem += "\n".join(lines)
        pem += "\n-----END OPENSSH PRIVATE KEY-----\n"

        return pem.encode("utf-8")

    @pytest.fixture
    def openssh_public_key(self, test_keypair):
        """Generate OpenSSH format public key."""
        import base64

        def write_string(s: bytes) -> bytes:
            return len(s).to_bytes(4, "big") + s

        blob = write_string(b"ssh-ed25519") + write_string(bytes(test_keypair.verify_key))
        return f"ssh-ed25519 {base64.b64encode(blob).decode('ascii')} test@example.com"

    @pytest.fixture
    def store_with_invitable_circle(self):
        """Create a store with an invitable circle."""
        with tempfile.TemporaryDirectory() as tmpdir:
            store = Store(str(Path(tmpdir) / "test.db"))
            # Create invitable circle with cloud sync policy
            circle = Entity(
                id="circle-project",
                type="circle",
                data={
                    "name": "Project Circle",
                    "care_for": "Testing invitation flow",
                    "scale": "team",
                    "sync_policy": "cloud",
                    "invitable": True,
                },
            )
            store.save_entity(circle)
            yield store, tmpdir

    def test_full_invitation_roundtrip(
        self,
        store_with_invitable_circle,
        test_keypair,
        openssh_private_key,
        openssh_public_key,
    ):
        """
        Full invitation roundtrip:
        1. invite creates encrypted invitation
        2. arrive decrypts and adds to keyring
        3. sync_policy propagates correctly
        4. mounts bond is created
        """
        store, tmpdir = store_with_invitable_circle
        ctx = MockProtocolContext(store)
        username = "testuser"
        circle_id = "circle-project"

        # Create directories for access and keyring
        access_dir = Path(tmpdir) / ".chora" / "access"
        keyring_path = Path(tmpdir) / ".chora" / "keyring.toml"
        private_key_path = Path(tmpdir) / "id_ed25519"

        # Write the private key file
        private_key_path.write_bytes(openssh_private_key)

        # Mock GitHub key fetch and default paths
        with patch("chora_crypto.primitives.fetch_github_ssh_key") as mock_fetch:
            with patch("chora_crypto.primitives.get_default_access_dir") as mock_access:
                with patch("chora_crypto.primitives.get_default_keyring_path") as mock_keyring:
                    with patch("chora_crypto.primitives.get_default_private_key") as mock_privkey:
                        mock_fetch.return_value = openssh_public_key
                        mock_access.return_value = access_dir
                        mock_keyring.return_value = keyring_path
                        mock_privkey.return_value = private_key_path

                        # Step 1: Invite the user
                        invite_result = primitive_invite(ctx, {
                            "username": username,
                            "circle_id": circle_id,
                        })

                        assert invite_result.success is True, f"Invite failed: {invite_result.error}"
                        assert invite_result.output["username"] == username
                        assert invite_result.output["circle_id"] == circle_id

                        # Verify invitation file was created
                        invite_path = access_dir / circle_id / f"{username}.enc"
                        assert invite_path.exists(), "Invitation file not created"

                        # Step 2: Arrive (accept invitation)
                        arrive_result = primitive_arrive(ctx, {
                            "username": username,
                        })

                        assert arrive_result.success is True, f"Arrive failed: {arrive_result.error}"
                        assert len(arrive_result.output["accepted"]) == 1
                        assert arrive_result.output["accepted"][0]["circle_id"] == circle_id
                        assert arrive_result.output["accepted"][0]["sync_policy"] == "cloud"

                        # Step 3: Verify keyring has binding with correct sync_policy
                        from chora_crypto.keyring import load_keyring
                        keyring = load_keyring(keyring_path)
                        binding = keyring.get_binding(circle_id)
                        assert binding is not None, "Keyring binding not created"
                        assert binding.sync_policy == "cloud", "sync_policy not propagated"

                        # Step 4: Verify mounts bond was created
                        home_circle_id = f"circle-{username}"
                        bonds = store.get_bonds(
                            from_id=home_circle_id,
                            to_id=circle_id,
                            type="mounts",
                        )
                        assert len(bonds) == 1, "mounts bond not created"
                        assert bonds[0].data.get("created_by") == "arrive"

    def test_invitation_with_personal_sync_policy(
        self,
        test_keypair,
        openssh_private_key,
        openssh_public_key,
    ):
        """Test that personal sync_policy propagates correctly."""
        with tempfile.TemporaryDirectory() as tmpdir:
            store = Store(str(Path(tmpdir) / "test.db"))

            # Create circle with personal sync policy
            circle = Entity(
                id="circle-personal",
                type="circle",
                data={
                    "name": "Personal Circle",
                    "sync_policy": "personal",
                    "invitable": True,
                },
            )
            store.save_entity(circle)
            ctx = MockProtocolContext(store)

            access_dir = Path(tmpdir) / ".chora" / "access"
            keyring_path = Path(tmpdir) / ".chora" / "keyring.toml"
            private_key_path = Path(tmpdir) / "id_ed25519"
            private_key_path.write_bytes(openssh_private_key)

            with patch("chora_crypto.primitives.fetch_github_ssh_key") as mock_fetch:
                with patch("chora_crypto.primitives.get_default_access_dir") as mock_access:
                    with patch("chora_crypto.primitives.get_default_keyring_path") as mock_keyring:
                        with patch("chora_crypto.primitives.get_default_private_key") as mock_privkey:
                            mock_fetch.return_value = openssh_public_key
                            mock_access.return_value = access_dir
                            mock_keyring.return_value = keyring_path
                            mock_privkey.return_value = private_key_path

                            # Invite and arrive
                            primitive_invite(ctx, {"username": "user", "circle_id": "circle-personal"})
                            primitive_arrive(ctx, {"username": "user"})

                            # Verify personal policy propagated
                            from chora_crypto.keyring import load_keyring
                            keyring = load_keyring(keyring_path)
                            binding = keyring.get_binding("circle-personal")
                            assert binding.sync_policy == "personal"

    def test_invitable_guard_rejects_non_invitable_circle(self):
        """Test that invite rejects non-invitable circles."""
        with tempfile.TemporaryDirectory() as tmpdir:
            store = Store(str(Path(tmpdir) / "test.db"))

            # Create non-invitable circle
            circle = Entity(
                id="circle-private",
                type="circle",
                data={
                    "name": "Private Circle",
                    "invitable": False,
                },
            )
            store.save_entity(circle)
            ctx = MockProtocolContext(store)

            result = primitive_invite(ctx, {
                "username": "testuser",
                "circle_id": "circle-private",
            })

            assert result.success is False
            assert "not invitable" in result.error.lower()
