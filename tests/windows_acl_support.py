"""Shared Windows ACL helpers for tests.

Temporary configuration files written under pytest's ``tmp_path`` inherit the
machine's temp-directory DACL. On a workstation profile that chain grants the
user explicitly, but on a provisioned CI runner it may not — the inherited
entries can be limited to SYSTEM and Administrators or carry foreign trustees,
both of which the production configuration validation (AUD-06) correctly
refuses. Test fixtures must therefore apply the accepted private ACL policy
explicitly instead of depending on inheritance luck, exactly as a careful
operator would. These helpers do that through the same native Windows security
APIs the production code uses, and every application is verified with the
production predicate itself — a helper that cannot produce a compliant file
fails loudly here, not deep inside a server startup.
"""

import ctypes as c
import sys
from ctypes import wintypes as w
from pathlib import Path

_SE_FILE_OBJECT = 1
_DACL_SECURITY_INFORMATION = 0x00000004
_PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000

if sys.platform == "win32":
    _advapi = c.WinDLL("advapi32", use_last_error=True)
    _kernel = c.WinDLL("kernel32", use_last_error=True)
    _advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        w.LPCWSTR,
        w.DWORD,
        c.POINTER(c.c_void_p),
        c.c_void_p,
    ]
    _advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = w.BOOL
    _advapi.SetNamedSecurityInfoW.argtypes = [
        w.LPCWSTR,
        c.c_int,
        w.DWORD,
        c.c_void_p,
        c.c_void_p,
        c.c_void_p,
        c.c_void_p,
    ]
    _advapi.SetNamedSecurityInfoW.restype = w.DWORD
    _kernel.LocalFree.argtypes = [c.c_void_p]
    _kernel.LocalFree.restype = c.c_void_p


def _apply_protected_dacl(path: Path, sddl: str) -> None:
    """Replace ``path``'s DACL with the protected SDDL DACL, or fail the test."""
    descriptor = c.c_void_p()
    if not _advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl,
        1,
        c.byref(descriptor),
        None,  # SDDL_REVISION_1
    ):
        raise AssertionError("test helper could not parse its own fixed SDDL")
    try:
        # SECURITY_DESCRIPTOR for a self-relative DACL: the DACL pointer inside a
        # converted descriptor is obtained with GetSecurityDescriptorDacl.
        dacl = c.c_void_p()
        present = w.BOOL()
        defaulted = w.BOOL()
        _advapi.GetSecurityDescriptorDacl.argtypes = [
            c.c_void_p,
            c.POINTER(w.BOOL),
            c.POINTER(c.c_void_p),
            c.POINTER(w.BOOL),
        ]
        _advapi.GetSecurityDescriptorDacl.restype = w.BOOL
        if (
            not _advapi.GetSecurityDescriptorDacl(
                descriptor, c.byref(present), c.byref(dacl), c.byref(defaulted)
            )
            or not present.value
        ):
            raise AssertionError("test helper SDDL carries no DACL")
        result = _advapi.SetNamedSecurityInfoW(
            str(path),
            _SE_FILE_OBJECT,
            _DACL_SECURITY_INFORMATION | _PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            dacl,
            None,
        )
        if result != 0:
            raise AssertionError(f"test helper could not protect {path.name}: win32 {result}")
    finally:
        _kernel.LocalFree(descriptor)


def secure_private_file(path: Path) -> Path:
    """Apply the accepted private policy to one file and prove it with production code.

    The DACL becomes exactly full control for the current user, SYSTEM and
    Administrators — the same shape ``create_private_directory`` uses for the
    state directory — with inheritance broken so no foreign or missing trustee
    from the machine's temp tree can influence the result. The production
    predicate ``acl_is_owner_only`` is the oracle: if the result does not
    satisfy it, the helper itself fails the test loudly.
    """
    from miku.storage._win32 import acl_is_owner_only, current_user_sid

    sddl = f"D:P(A;;FA;;;{current_user_sid()})(A;;FA;;;SY)(A;;FA;;;BA)"
    _apply_protected_dacl(path, sddl)
    assert acl_is_owner_only(path), (
        f"secured configuration {path.name} still fails the production ACL predicate; "
        "the helper cannot produce a compliant file on this machine"
    )
    return path


def secure_private_directory_for_inheritance(path: Path) -> Path:
    """Protect one directory with inheritable entries, for inheritance-acceptance tests."""
    from miku.storage._win32 import acl_is_owner_only, current_user_sid

    sddl = f"D:P(A;OICI;FA;;;{current_user_sid()})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
    _apply_protected_dacl(path, sddl)
    assert acl_is_owner_only(path)
    return path


def write_private_config(path: Path, text: str) -> Path:
    """Write a test configuration and secure it as an operator must.

    On non-Windows platforms the file is only written: the production backend
    is Windows-only, so server-startup tests never pass there anyway.
    """
    path.write_text(text, encoding="utf-8")
    if sys.platform == "win32":
        secure_private_file(path)
    return path
