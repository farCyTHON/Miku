"""AUD-03: an "owner-only" DACL is only meaningful when the owner is trusted.

A Windows object's owner always holds implicit READ_CONTROL and WRITE_DAC, so
an object owned by another account can have its DACL rewritten at any time, no
matter how restrictive the DACL looks at check time. ``acl_is_owner_only`` must
therefore refuse a foreign-owned object even when every ACE names only the
current user.

Changing an object's owner to another account needs SeRestorePrivilege, which
an ordinary test process does not hold, so the foreign owner is simulated at
the single native boundary where the owner SID is rendered. The DACL, the
security-descriptor query and every ACE walk are the real Win32 calls.
"""

import subprocess
import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows ACL semantics")

FOREIGN_OWNER = "S-1-5-21-1111111111-2222222222-3333333333-1099"


def _restrict_to_current_user(path) -> None:
    from miku.storage._win32 import current_user_sid

    result = subprocess.run(
        ["icacls", str(path), "/inheritance:r", "/grant:r", f"*{current_user_sid()}:F"],
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0


def _render_owner_as(monkeypatch, owner_sid: str) -> None:
    """Make the owner SID — the second SID rendered — read as ``owner_sid``.

    Rendering order inside ``acl_is_owner_only`` is: current user, object
    owner, then one trustee per ACE. Only the owner is substituted.
    """
    from miku.storage import _win32

    real = _win32._string_sid
    calls = {"count": 0}

    def render(address: int) -> str:
        calls["count"] += 1
        return owner_sid if calls["count"] == 2 else real(address)

    monkeypatch.setattr(_win32, "_string_sid", render)


def test_user_owned_user_only_object_is_accepted(tmp_path):
    from miku.storage._win32 import acl_is_owner_only

    target = tmp_path / "policy.cedar"
    target.write_text("permit(principal, action, resource);", encoding="utf-8")
    _restrict_to_current_user(target)
    assert acl_is_owner_only(target)


def test_foreign_owned_object_is_refused_despite_a_user_only_dacl(tmp_path, monkeypatch):
    from miku.storage._win32 import acl_is_owner_only

    target = tmp_path / "policy.cedar"
    target.write_text("permit(principal, action, resource);", encoding="utf-8")
    _restrict_to_current_user(target)
    _render_owner_as(monkeypatch, FOREIGN_OWNER)
    assert not acl_is_owner_only(target)


@pytest.mark.parametrize("trusted_owner", ["S-1-5-18", "S-1-5-32-544"])
def test_system_and_administrators_owners_remain_accepted(tmp_path, monkeypatch, trusted_owner):
    """Objects created by an elevated process are owned by Administrators."""
    from miku.storage._win32 import acl_is_owner_only

    target = tmp_path / "policy.cedar"
    target.write_text("permit(principal, action, resource);", encoding="utf-8")
    _restrict_to_current_user(target)
    _render_owner_as(monkeypatch, trusted_owner)
    assert acl_is_owner_only(target)


def test_foreign_owned_state_directory_refuses_the_store(tmp_path, monkeypatch):
    from miku.storage.database import open_store
    from miku.storage.errors import StoreError, StoreFailure

    state = tmp_path / "state"
    open_store(state).close()
    _render_owner_as(monkeypatch, FOREIGN_OWNER)
    with pytest.raises(StoreError) as caught:
        open_store(state)
    assert caught.value.code is StoreFailure.UNSAFE_STATE_PERMISSIONS
