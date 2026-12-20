"""Private Windows-native helpers for the durable store: lock, volume and ACL checks.

Security-sensitive (M4.1). The store may only live on a local fixed NTFS volume in a
directory whose effective DACL grants access to no one but the owner, SYSTEM and
Administrators. All Win32 errors are sanitized into closed ``StoreError`` codes;
paths, native error text and SIDs never leak through public exceptions.
"""

import ctypes as c
import sys
from ctypes import wintypes as w
from pathlib import Path

from miku.storage.errors import StoreError, StoreFailure

if sys.platform != "win32" or c.sizeof(c.c_void_p) != 8:
    raise StoreError(StoreFailure.UNSUPPORTED_PLATFORM)

_kernel = c.WinDLL("kernel32", use_last_error=True)
_advapi = c.WinDLL("advapi32", use_last_error=True)

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_ALWAYS = 4
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
INVALID_HANDLE = c.c_void_p(-1).value

_ERROR_SHARING_VIOLATION = 32
_ERROR_LOCK_VIOLATION = 33
_ERROR_ACCESS_DENIED = 5

_DRIVE_FIXED = 3

_SE_FILE_OBJECT = 1
_OWNER_SECURITY_INFORMATION = 0x00000001
_DACL_SECURITY_INFORMATION = 0x00000004
_ACCESS_ALLOWED_ACE_TYPE = 0x0
_ACL_SIZE_INFORMATION_CLASS = 2  # AclSizeInformation
_TOKEN_QUERY = 0x0008
_TOKEN_USER_CLASS = 1  # TokenUser

_SYSTEM_SID = "S-1-5-18"
_ADMINISTRATORS_SID = "S-1-5-32-544"
_OWNER_RIGHTS_SID = "S-1-3-4"

_kernel.CreateFileW.argtypes = [
    w.LPCWSTR,
    w.DWORD,
    w.DWORD,
    c.c_void_p,
    w.DWORD,
    w.DWORD,
    w.HANDLE,
]
_kernel.CreateFileW.restype = w.HANDLE
_kernel.CloseHandle.argtypes = [w.HANDLE]
_kernel.CloseHandle.restype = w.BOOL
_kernel.GetDriveTypeW.argtypes = [w.LPCWSTR]
_kernel.GetDriveTypeW.restype = w.UINT
_kernel.GetVolumeInformationByHandleW.argtypes = [
    w.HANDLE,
    w.LPWSTR,
    w.DWORD,
    c.POINTER(w.DWORD),
    c.POINTER(w.DWORD),
    c.POINTER(w.DWORD),
    w.LPWSTR,
    w.DWORD,
]
_kernel.GetVolumeInformationByHandleW.restype = w.BOOL
_kernel.GetFinalPathNameByHandleW.argtypes = [w.HANDLE, w.LPWSTR, w.DWORD, w.DWORD]
_kernel.GetFinalPathNameByHandleW.restype = w.DWORD
_kernel.CreateDirectoryW.argtypes = [w.LPCWSTR, c.c_void_p]
_kernel.CreateDirectoryW.restype = w.BOOL
_kernel.LocalFree.argtypes = [c.c_void_p]
_kernel.LocalFree.restype = c.c_void_p
_kernel.GetCurrentProcess.argtypes = []
_kernel.GetCurrentProcess.restype = w.HANDLE

_advapi.GetNamedSecurityInfoW.argtypes = [
    w.LPCWSTR,
    c.c_int,
    w.DWORD,
    c.c_void_p,
    c.c_void_p,
    c.POINTER(c.c_void_p),
    c.c_void_p,
    c.POINTER(c.c_void_p),
]
_advapi.GetNamedSecurityInfoW.restype = w.DWORD
_advapi.GetAclInformation.argtypes = [c.c_void_p, c.c_void_p, w.DWORD, c.c_int]
_advapi.GetAclInformation.restype = w.BOOL
_advapi.GetAce.argtypes = [c.c_void_p, w.DWORD, c.POINTER(c.c_void_p)]
_advapi.GetAce.restype = w.BOOL
_advapi.ConvertSidToStringSidW.argtypes = [c.c_void_p, c.POINTER(w.LPWSTR)]
_advapi.ConvertSidToStringSidW.restype = w.BOOL
_advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
    w.LPCWSTR,
    w.DWORD,
    c.POINTER(c.c_void_p),
    c.c_void_p,
]
_advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = w.BOOL
_advapi.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, c.POINTER(w.HANDLE)]
_advapi.OpenProcessToken.restype = w.BOOL
_advapi.GetTokenInformation.argtypes = [w.HANDLE, c.c_int, c.c_void_p, w.DWORD, c.POINTER(w.DWORD)]
_advapi.GetTokenInformation.restype = w.BOOL


class _AclSizeInformation(c.Structure):
    _fields_ = [("ace_count", w.DWORD), ("bytes_in_use", w.DWORD), ("bytes_free", w.DWORD)]


class _AceHeader(c.Structure):
    _fields_ = [("ace_type", c.c_ubyte), ("ace_flags", c.c_ubyte), ("ace_size", w.USHORT)]


class _SecurityAttributes(c.Structure):
    _fields_ = [("length", w.DWORD), ("descriptor", c.c_void_p), ("inherit", w.BOOL)]


def _string_sid(sid_address: int) -> str:
    """Render the SID at a memory address as text, freeing the native string."""
    rendered = w.LPWSTR()
    if not _advapi.ConvertSidToStringSidW(c.c_void_p(sid_address), c.byref(rendered)):
        raise StoreError(StoreFailure.STORE_UNAVAILABLE)
    try:
        value = rendered.value
    finally:
        _kernel.LocalFree(c.cast(rendered, c.c_void_p))
    if not isinstance(value, str):
        raise StoreError(StoreFailure.STORE_UNAVAILABLE)
    return value


def current_user_sid() -> str:
    """The text SID of the current process user, or a closed failure."""
    token = w.HANDLE()
    if not _advapi.OpenProcessToken(_kernel.GetCurrentProcess(), _TOKEN_QUERY, c.byref(token)):
        raise StoreError(StoreFailure.STORE_UNAVAILABLE)
    try:
        needed = w.DWORD(0)
        _advapi.GetTokenInformation(token, _TOKEN_USER_CLASS, None, 0, c.byref(needed))
        if not needed.value or needed.value > 4096:
            raise StoreError(StoreFailure.STORE_UNAVAILABLE)
        buffer = c.create_string_buffer(needed.value)
        if not _advapi.GetTokenInformation(
            token, _TOKEN_USER_CLASS, buffer, needed, c.byref(needed)
        ):
            raise StoreError(StoreFailure.STORE_UNAVAILABLE)
        # TOKEN_USER: a single SID_AND_ATTRIBUTES; the SID pointer is first.
        sid_pointer = c.cast(buffer, c.POINTER(c.c_void_p)).contents
        return _string_sid(sid_pointer.value or 0)
    finally:
        _kernel.CloseHandle(token)


def acl_is_owner_only(path: Path) -> bool:
    """True only if the owner and every DACL entry are the user, SYSTEM or Administrators.

    Inherited entries are accepted when their trustees are restricted, because the
    inheritance source is the same user's own profile tree; any other trustee
    (Everyone, Users, domain groups, deny entries, unknown types) fails closed.
    A missing DACL or any query failure also fails closed.
    """
    owner = c.c_void_p()
    dacl = c.c_void_p()
    descriptor = c.c_void_p()
    result = _advapi.GetNamedSecurityInfoW(
        str(path),
        _SE_FILE_OBJECT,
        _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION,
        c.byref(owner),
        None,
        c.byref(dacl),
        None,
        c.byref(descriptor),
    )
    if result != 0 or not descriptor:
        return False
    try:
        if not dacl or not dacl.value or not owner.value:
            return False
        info = _AclSizeInformation()
        if not _advapi.GetAclInformation(
            dacl, c.byref(info), c.sizeof(info), _ACL_SIZE_INFORMATION_CLASS
        ):
            return False
        if info.ace_count == 0 or info.ace_count > 64:
            return False
        try:
            user = current_user_sid()
        except StoreError:
            return False
        allowed = {user, _SYSTEM_SID, _ADMINISTRATORS_SID}
        owner_sid = _string_sid(owner.value)
        # The owner always holds implicit READ_CONTROL and WRITE_DAC, so a
        # restrictive DACL on an object owned by anyone else proves nothing:
        # that owner can rewrite the DACL the moment after this check.
        if owner_sid not in allowed:
            return False
        # OWNER RIGHTS is a pseudo-SID resolved to the object's owner at access
        # time; it is acceptable only when the owner is itself a restricted SID.
        if owner_sid in allowed:
            allowed.add(_OWNER_RIGHTS_SID)
        user_granted = False
        for index in range(info.ace_count):
            ace = c.c_void_p()
            if not _advapi.GetAce(dacl, index, c.byref(ace)) or not ace.value:
                return False
            header = _AceHeader.from_address(ace.value)
            if header.ace_type != _ACCESS_ALLOWED_ACE_TYPE or header.ace_size < 12:
                return False
            # ACCESS_ALLOWED_ACE layout: header(4) + mask(4) + SID at offset 8.
            trustee = _string_sid(ace.value + 8)
            if trustee not in allowed:
                return False
            if trustee == user or (trustee == _OWNER_RIGHTS_SID and owner_sid == user):
                user_granted = True
        return user_granted
    except (StoreError, OSError, ValueError):
        return False
    finally:
        _kernel.LocalFree(descriptor)


def create_private_directory(path: Path, user_sid: str) -> None:
    """Create one missing directory with a protected owner/SYSTEM/Administrators DACL."""
    sddl = f"D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
    descriptor = c.c_void_p()
    if not _advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, 1, c.byref(descriptor), None
    ):  # SDDL_REVISION_1
        raise StoreError(StoreFailure.STORE_UNAVAILABLE)
    try:
        attributes = _SecurityAttributes(c.sizeof(_SecurityAttributes), descriptor.value, False)
        if not _kernel.CreateDirectoryW(str(path), c.byref(attributes)):
            raise StoreError(StoreFailure.STORE_UNAVAILABLE)
    finally:
        _kernel.LocalFree(descriptor)


def acquire_instance_lock(path: Path) -> int:
    """Open the single-instance lock file with no sharing; return the raw handle.

    The handle must stay open for the lifetime of the store. A second opener gets
    a sharing violation, mapped to ``store_locked``.
    """
    value = _kernel.CreateFileW(
        str(path), GENERIC_READ | GENERIC_WRITE, 0, None, OPEN_ALWAYS, 0x80, None
    )  # FILE_ATTRIBUTE_NORMAL
    if value is None or value == INVALID_HANDLE:
        error = c.get_last_error()
        if error in (_ERROR_SHARING_VIOLATION, _ERROR_LOCK_VIOLATION):
            raise StoreError(StoreFailure.STORE_LOCKED)
        if error == _ERROR_ACCESS_DENIED:
            raise StoreError(StoreFailure.UNSAFE_STATE_PERMISSIONS)
        raise StoreError(StoreFailure.STORE_UNAVAILABLE)
    return int(value)


def release_instance_lock(handle: int) -> None:
    """Close the lock handle; failure is not security-relevant at teardown."""
    _kernel.CloseHandle(w.HANDLE(handle))


def validate_local_ntfs_directory(path: Path) -> None:
    """Require an absolute fixed-drive NTFS directory that is not a redirection.

    UNC paths, removable or remote drives, non-NTFS volumes, and any path whose
    final location differs from the configured spelling (a junction, symlink or
    short-name respelling) are rejected with closed codes.
    """
    if not path.is_absolute() or str(path).startswith(("\\\\", "//")):
        raise StoreError(StoreFailure.UNSAFE_STATE_LOCATION)
    anchor = path.anchor
    if len(anchor) != 3 or anchor[1:] != ":\\":
        raise StoreError(StoreFailure.UNSAFE_STATE_LOCATION)
    if int(_kernel.GetDriveTypeW(anchor)) != _DRIVE_FIXED:
        raise StoreError(StoreFailure.UNSAFE_STATE_LOCATION)
    value = _kernel.CreateFileW(
        str(path),
        0x80,  # FILE_READ_ATTRIBUTES
        0x1 | 0x2,  # share read+write: inspecting must not block other opens
        None,
        3,  # OPEN_EXISTING
        FILE_FLAG_BACKUP_SEMANTICS,
        None,
    )
    if value is None or value == INVALID_HANDLE:
        raise StoreError(StoreFailure.UNSAFE_STATE_LOCATION)
    handle = int(value)
    try:
        filesystem = c.create_unicode_buffer(64)
        if not _kernel.GetVolumeInformationByHandleW(
            w.HANDLE(handle), None, 0, None, None, None, filesystem, len(filesystem)
        ):
            raise StoreError(StoreFailure.STORE_UNAVAILABLE)
        if filesystem.value != "NTFS":
            raise StoreError(StoreFailure.UNSAFE_STATE_LOCATION)
        final = c.create_unicode_buffer(1024)
        length = int(_kernel.GetFinalPathNameByHandleW(w.HANDLE(handle), final, 1023, 0))
        if length == 0 or length > 1023:
            raise StoreError(StoreFailure.STORE_UNAVAILABLE)
    finally:
        _kernel.CloseHandle(w.HANDLE(handle))
    resolved = final.value
    for prefix in ("\\\\?\\UNC\\", "\\\\?\\"):
        if resolved.startswith(prefix):
            resolved = ("\\\\" if "UNC" in prefix else "") + resolved[len(prefix) :]
            break
    if resolved.casefold() != str(path).casefold().rstrip("\\"):
        raise StoreError(StoreFailure.UNSAFE_STATE_LOCATION)
