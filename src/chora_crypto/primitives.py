"""
Kernel primitive registration for chora-crypto.

This module registers invitation and keyring primitives with chora-kernel's
primitive registry. Import this module after chora-kernel to enable the
invite/arrive/keyring tools.

Usage:
    from chora_kernel.functional_core import BUILTIN_PRIMITIVES
    from chora_crypto import primitives  # Registers primitives

    # Now invite/arrive tools work
"""

from __future__ import annotations

from pathlib import Path

# Import from chora-kernel (optional dependency)
try:
    from chora_kernel.functional_core import (
        ProtocolContext,
        StepResult,
        register_primitive,
    )

    KERNEL_AVAILABLE = True
except ImportError:
    KERNEL_AVAILABLE = False

    # Stub types for when kernel isn't available
    class ProtocolContext:  # type: ignore[no-redef]
        pass

    class StepResult:  # type: ignore[no-redef]
        def __init__(self, success: bool, output: dict | None = None, error: str | None = None):
            self.success = success
            self.output = output
            self.error = error

    def register_primitive(name: str):  # type: ignore[no-redef]
        def decorator(func):
            return func
        return decorator


from .invitation import (
    Invitation,
    InvitationError,
    GitHubKeyNotFoundError,
    create_invitation,
    decrypt_invitation,
    fetch_github_ssh_key,
    list_pending_invites,
    get_default_access_dir,
    get_default_private_key,
)
from .keyring import (
    CircleBinding,
    Keyring,
    create_keyring,
    load_keyring,
    save_keyring,
    get_default_keyring_path,
)
from .ssh_keys import generate_circle_key


@register_primitive("invite")
def primitive_invite(ctx: ProtocolContext, params: dict) -> StepResult:
    """
    Invite a GitHub user to a circle.

    Fetches their SSH public key from GitHub and encrypts the circle key.
    Creates an encrypted invite file at .chora/access/<circle-id>/<username>.enc
    """
    username = params.get("username")
    circle_id = params.get("circle_id")

    if not username:
        return StepResult(success=False, error="Missing 'username' parameter")
    if not circle_id:
        return StepResult(success=False, error="Missing 'circle_id' parameter")

    # Check if circle exists and is invitable
    circle = ctx.store.get_entity(circle_id)
    if not circle:
        return StepResult(success=False, error=f"Circle not found: {circle_id}")
    if not circle.data.get("invitable", False):
        return StepResult(success=False, error=f"Circle is not invitable: {circle_id}")

    try:
        # Fetch GitHub SSH key
        ssh_key = fetch_github_ssh_key(username)

        # Get or generate circle key
        circle_key_b64 = params.get("circle_key")
        if circle_key_b64:
            import base64
            circle_key = base64.b64decode(circle_key_b64)
        else:
            # Generate new circle key if not provided
            circle_key = generate_circle_key()

        # Create invitation
        invitation = create_invitation(
            username=username,
            circle_id=circle_id,
            circle_key=circle_key,
            recipient_ssh_key=ssh_key,
        )

        # Write to access directory
        access_dir = get_default_access_dir()
        invite_path = invitation.to_file(access_dir)

        return StepResult(
            success=True,
            output={
                "success": True,
                "username": username,
                "circle_id": circle_id,
                "invite_path": str(invite_path),
            },
        )

    except GitHubKeyNotFoundError as e:
        return StepResult(success=False, error=str(e))
    except InvitationError as e:
        return StepResult(success=False, error=str(e))
    except Exception as e:
        return StepResult(success=False, error=f"Invitation failed: {e}")


@register_primitive("arrive")
def primitive_arrive(ctx: ProtocolContext, params: dict) -> StepResult:
    """
    Decrypt pending invitations and add circles to keyring.

    Scans .chora/access/ for invites, decrypts with local SSH key,
    and adds bindings to the keyring.
    """
    username = params.get("username")
    if not username:
        return StepResult(success=False, error="Missing 'username' parameter")

    private_key_path = params.get("private_key_path")
    if private_key_path:
        private_key_path = Path(private_key_path).expanduser()
    else:
        private_key_path = get_default_private_key()

    access_dir = get_default_access_dir()
    keyring_path = get_default_keyring_path()

    # Load existing keyring or create new one
    keyring = load_keyring(keyring_path)
    if keyring.user_id == "anonymous":
        keyring = create_keyring(username)

    # Find pending invites
    pending = list_pending_invites(access_dir, username)

    accepted = []
    errors = []

    for circle_id, invite_path in pending:
        try:
            # Load and decrypt invitation
            invitation = Invitation.from_file(invite_path)
            circle_key = decrypt_invitation(invitation, private_key_path)

            # Get circle sync policy from store if available
            circle = ctx.store.get_entity(circle_id)
            sync_policy = "cloud"
            if circle:
                sync_policy = circle.data.get("sync_policy", "cloud")

            # Add binding to keyring
            binding = CircleBinding(
                circle_id=circle_id,
                sync_policy=sync_policy,
                encryption_key=circle_key,
            )
            keyring.add_binding(binding)

            # Create mounts bond from home circle to invited circle
            home_circle_id = f"circle-{username}"
            bond_id = f"mounts-{username}-to-{circle_id}"

            # Check if bond already exists
            existing_bonds = ctx.store.get_bonds(
                from_id=home_circle_id,
                to_id=circle_id,
                type="mounts",
            )
            if not existing_bonds:
                from chora_kernel.kernel import Bond
                bond = Bond(
                    id=bond_id,
                    type="mounts",
                    from_id=home_circle_id,
                    to_id=circle_id,
                    data={"created_by": "arrive"},
                )
                ctx.store.save_bond(bond)

            accepted.append({
                "circle_id": circle_id,
                "sync_policy": sync_policy,
            })

        except Exception as e:
            errors.append({
                "circle_id": circle_id,
                "error": str(e),
            })

    # Save updated keyring
    save_keyring(keyring, keyring_path)

    return StepResult(
        success=len(errors) == 0,
        output={
            "success": len(errors) == 0,
            "accepted": accepted,
            "errors": errors,
            "keyring_path": str(keyring_path),
        },
    )


@register_primitive("list-pending-invites")
def primitive_list_pending_invites(ctx: ProtocolContext, params: dict) -> StepResult:
    """List pending invitation files for a user."""
    username = params.get("username")
    if not username:
        return StepResult(success=False, error="Missing 'username' parameter")

    access_dir = get_default_access_dir()
    pending = list_pending_invites(access_dir, username)

    invites = [
        {"circle_id": circle_id, "path": str(path)}
        for circle_id, path in pending
    ]

    return StepResult(
        success=True,
        output={
            "success": True,
            "invites": invites,
            "count": len(invites),
        },
    )


@register_primitive("list-keyring-bindings")
def primitive_list_keyring_bindings(ctx: ProtocolContext, params: dict) -> StepResult:
    """List circle bindings in the local keyring."""
    keyring_path = get_default_keyring_path()
    keyring = load_keyring(keyring_path)

    sync_policy_filter = params.get("sync_policy")

    bindings = keyring.list_bindings()
    if sync_policy_filter:
        bindings = [b for b in bindings if b.sync_policy == sync_policy_filter]

    binding_list = [
        {
            "circle_id": b.circle_id,
            "sync_policy": b.sync_policy,
            "is_default": b.is_default,
        }
        for b in bindings
    ]

    return StepResult(
        success=True,
        output={
            "success": True,
            "bindings": binding_list,
            "count": len(binding_list),
            "user_id": keyring.user_id,
        },
    )


@register_primitive("add-keyring-binding")
def primitive_add_keyring_binding(ctx: ProtocolContext, params: dict) -> StepResult:
    """Add a circle binding to the local keyring."""
    circle_id = params.get("circle_id")
    if not circle_id:
        return StepResult(success=False, error="Missing 'circle_id' parameter")

    sync_policy = params.get("sync_policy", "cloud")
    is_default = params.get("is_default", False)

    keyring_path = get_default_keyring_path()
    keyring = load_keyring(keyring_path)

    binding = CircleBinding(
        circle_id=circle_id,
        sync_policy=sync_policy,
        is_default=is_default,
    )
    keyring.add_binding(binding)
    save_keyring(keyring, keyring_path)

    return StepResult(
        success=True,
        output={
            "success": True,
            "circle_id": circle_id,
            "sync_policy": sync_policy,
        },
    )


# =============================================================================
# CIRCLE HIERARCHY PRIMITIVES
# =============================================================================


def get_default_circles_dir() -> Path:
    """Get the default circles mount directory."""
    return Path.cwd() / "circles"


def validate_mount_path(path: Path, circles_dir: Path) -> str | None:
    """
    Validate that a mount path is safe.

    Returns None if valid, error message if invalid.
    Prevents path traversal attacks by ensuring path is under circles/.
    """
    # Reject absolute paths
    if path.is_absolute():
        return "Absolute paths not allowed; use relative path under circles/"

    # Reject parent references
    path_str = str(path)
    if ".." in path_str:
        return "Parent directory references (..) not allowed in mount path"

    # Resolve to check it stays under circles/
    resolved = (circles_dir / path.name).resolve()
    circles_resolved = circles_dir.resolve()

    if not str(resolved).startswith(str(circles_resolved)):
        return f"Mount path must be under {circles_dir}/"

    return None


def get_default_repo_url(circle_id: str) -> str:
    """
    Get the default git repo URL for a circle.

    Assumes GitHub with liminalcommons org by default.
    Can be overridden via CHORA_GIT_ORG environment variable.
    """
    import os

    org = os.environ.get("CHORA_GIT_ORG", "liminalcommons")
    return f"git@github.com:{org}/{circle_id}.git"


def validate_repo_url(url: str) -> str | None:
    """
    Validate that a repo URL is safe for git operations.

    Returns None if valid, error message if invalid.
    Prevents command injection by only allowing SSH or HTTPS URLs.
    """
    import re

    if not url:
        return "Repository URL cannot be empty"

    # Reject shell metacharacters that could enable command injection
    dangerous_chars = [";", "&", "|", "$", "`", "(", ")", "{", "}", "[", "]", "<", ">", "\\", "\n", "\r"]
    for char in dangerous_chars:
        if char in url:
            return f"Repository URL contains invalid character: {repr(char)}"

    # Only allow SSH or HTTPS URLs
    # SSH: git@host:path/repo.git or ssh://user@host/path/repo.git
    ssh_pattern = r"^(git@[\w.-]+:[\w./-]+\.git|ssh://[\w@.-]+/[\w./-]+\.git)$"
    # HTTPS: https://host/path/repo.git
    https_pattern = r"^https://[\w.-]+/[\w./-]+\.git$"

    if re.match(ssh_pattern, url):
        return None
    if re.match(https_pattern, url):
        return None

    # Reject file:// URLs explicitly
    if url.startswith("file://"):
        return "Local file:// URLs are not allowed"

    return "Repository URL must be SSH (git@...) or HTTPS (https://...) format ending in .git"


@register_primitive("mount-circle")
def primitive_mount_circle(ctx: ProtocolContext, params: dict) -> StepResult:
    """
    Mount a circle into the workspace as a git submodule.

    Adds the circle's repo to circles/<circle-id>/ directory.
    """
    import subprocess

    circle_id = params.get("circle_id")
    if not circle_id:
        return StepResult(success=False, error="Missing 'circle_id' parameter")

    repo_url = params.get("repo_url") or get_default_repo_url(circle_id)

    # Validate repo URL to prevent command injection
    url_error = validate_repo_url(repo_url)
    if url_error:
        return StepResult(success=False, error=f"Invalid repository URL: {url_error}")

    circles_dir = get_default_circles_dir()
    mount_path = params.get("path")
    if mount_path:
        mount_path = Path(mount_path)
        # Validate custom path
        error = validate_mount_path(mount_path, circles_dir)
        if error:
            return StepResult(success=False, error=error)
        mount_path = circles_dir / mount_path.name
    else:
        mount_path = circles_dir / circle_id

    # Check if already mounted
    if mount_path.exists():
        return StepResult(
            success=True,
            output={
                "success": True,
                "circle_id": circle_id,
                "path": str(mount_path),
                "repo_url": repo_url,
                "already_mounted": True,
            },
        )

    # Ensure circles directory exists
    mount_path.parent.mkdir(parents=True, exist_ok=True)

    try:
        # Add as git submodule
        result = subprocess.run(
            ["git", "submodule", "add", repo_url, str(mount_path)],
            capture_output=True,
            text=True,
            cwd=Path.cwd(),
        )

        if result.returncode != 0:
            # Check if it's because submodule already exists in .gitmodules
            if "already exists in the index" in result.stderr:
                return StepResult(
                    success=True,
                    output={
                        "success": True,
                        "circle_id": circle_id,
                        "path": str(mount_path),
                        "repo_url": repo_url,
                        "already_mounted": True,
                    },
                )
            return StepResult(
                success=False,
                error=f"git submodule add failed: {result.stderr}",
            )

        # Initialize the submodule
        subprocess.run(
            ["git", "submodule", "update", "--init", str(mount_path)],
            capture_output=True,
            text=True,
            cwd=Path.cwd(),
        )

        return StepResult(
            success=True,
            output={
                "success": True,
                "circle_id": circle_id,
                "path": str(mount_path),
                "repo_url": repo_url,
                "already_mounted": False,
            },
        )

    except FileNotFoundError:
        return StepResult(success=False, error="git command not found")
    except Exception as e:
        return StepResult(success=False, error=f"Mount failed: {e}")


@register_primitive("unmount-circle")
def primitive_unmount_circle(ctx: ProtocolContext, params: dict) -> StepResult:
    """
    Unmount a circle from the workspace.

    Removes the git submodule from circles/<circle-id>/.
    Does not revoke keyring access.
    """
    import subprocess

    circle_id = params.get("circle_id")
    if not circle_id:
        return StepResult(success=False, error="Missing 'circle_id' parameter")

    circles_dir = get_default_circles_dir()
    mount_path = params.get("path")
    if mount_path:
        mount_path = Path(mount_path)
        # Validate custom path
        error = validate_mount_path(mount_path, circles_dir)
        if error:
            return StepResult(success=False, error=error)
        mount_path = circles_dir / mount_path.name
    else:
        mount_path = circles_dir / circle_id

    # Check if mounted
    if not mount_path.exists():
        return StepResult(
            success=True,
            output={
                "success": True,
                "circle_id": circle_id,
                "path": str(mount_path),
                "was_mounted": False,
            },
        )

    try:
        # Deinitialize the submodule
        subprocess.run(
            ["git", "submodule", "deinit", "-f", str(mount_path)],
            capture_output=True,
            text=True,
            cwd=Path.cwd(),
        )

        # Remove from git
        subprocess.run(
            ["git", "rm", "-f", str(mount_path)],
            capture_output=True,
            text=True,
            cwd=Path.cwd(),
        )

        # Clean up .git/modules directory
        git_modules_path = Path.cwd() / ".git" / "modules" / str(mount_path)
        if git_modules_path.exists():
            import shutil

            shutil.rmtree(git_modules_path)

        return StepResult(
            success=True,
            output={
                "success": True,
                "circle_id": circle_id,
                "path": str(mount_path),
                "was_mounted": True,
            },
        )

    except FileNotFoundError:
        return StepResult(success=False, error="git command not found")
    except Exception as e:
        return StepResult(success=False, error=f"Unmount failed: {e}")


@register_primitive("list-mounted-circles")
def primitive_list_mounted_circles(ctx: ProtocolContext, params: dict) -> StepResult:
    """
    List circles mounted in the workspace.

    Scans the circles/ directory for submodules.
    """
    circles_dir = get_default_circles_dir()

    if not circles_dir.exists():
        return StepResult(
            success=True,
            output={
                "success": True,
                "mounted": [],
                "count": 0,
            },
        )

    mounted = []
    for item in circles_dir.iterdir():
        if item.is_dir():
            # Check if it's a git repo (has .git file or directory)
            git_marker = item / ".git"
            if git_marker.exists():
                mounted.append({
                    "circle_id": item.name,
                    "path": str(item),
                })

    return StepResult(
        success=True,
        output={
            "success": True,
            "mounted": mounted,
            "count": len(mounted),
        },
    )


# Module-level flag to check if primitives were registered
PRIMITIVES_REGISTERED = KERNEL_AVAILABLE

__all__ = [
    "primitive_invite",
    "primitive_arrive",
    "primitive_list_pending_invites",
    "primitive_list_keyring_bindings",
    "primitive_add_keyring_binding",
    "primitive_mount_circle",
    "primitive_unmount_circle",
    "primitive_list_mounted_circles",
    "PRIMITIVES_REGISTERED",
]
