"""Private Windows x64 native handle operations.

Each untrusted open is a SINGLE component relative to an existing directory
handle. FILE_OPEN_REPARSE_POINT suppresses leaf reparse processing; handle
inspection then rejects every reparse tag. Do not replace these operations with
path-based Python I/O. Native errors are always sanitized.
"""

import ctypes as c
import struct
import sys
from ctypes import wintypes as w
from dataclasses import dataclass
from typing import Self

from miku.workspace.errors import WorkspaceError

if sys.platform != "win32" or c.sizeof(c.c_void_p) != 8:
    raise WorkspaceError("unsupported_platform")

_kernel = c.WinDLL("kernel32", use_last_error=True)
_nt = c.WinDLL("ntdll")

_READ_DATA = 0x0001  # Also FILE_LIST_DIRECTORY on directory handles.
_WRITE_DATA = 0x0002
_READ_ATTRIBUTES = 0x0080
_DELETE = 0x00010000
_SYNCHRONIZE = 0x00100000
_DIRECTORY = 0x0010
_REPARSE = 0x0400
_OPEN_REPARSE = 0x00200000
_SYNC_IO = 0x0020
_SHARE_READ = 0x0001
_SHARE_WRITE = 0x0002
_STATUS_NOT_FOUND = 0xC0000034
_STATUS_NO_MORE_FILES = 0x80000006


class _UnicodeString(c.Structure):
    _fields_ = [
        ("Length", w.USHORT),
        ("MaximumLength", w.USHORT),
        ("Buffer", c.c_void_p),
    ]


class _ObjectAttributes(c.Structure):
    _fields_ = [
        ("Length", w.ULONG),
        ("RootDirectory", w.HANDLE),
        ("ObjectName", c.POINTER(_UnicodeString)),
        ("Attributes", w.ULONG),
        ("SecurityDescriptor", c.c_void_p),
        ("SecurityQualityOfService", c.c_void_p),
    ]


class _IoStatus(c.Structure):
    # The first field is the pointer-sized Status/Pointer union.
    _fields_ = [("Status", c.c_void_p), ("Information", c.c_size_t)]


class _FileInformation(c.Structure):
    _fields_ = [
        ("attributes", w.DWORD),
        ("creation", w.FILETIME),
        ("access", w.FILETIME),
        ("write", w.FILETIME),
        ("volume", w.DWORD),
        ("size_high", w.DWORD),
        ("size_low", w.DWORD),
        ("links", w.DWORD),
        ("index_high", w.DWORD),
        ("index_low", w.DWORD),
    ]


class _RenameInformation(c.Structure):
    _fields_ = [
        ("replace", w.BOOLEAN),
        ("directory", w.HANDLE),
        ("length", w.DWORD),
        ("name", w.WCHAR * 1),
    ]


if (
    c.sizeof(_UnicodeString) != 16
    or c.sizeof(_ObjectAttributes) != 48
    or c.sizeof(_IoStatus) != 16
    or c.sizeof(_FileInformation) != 52
    or _RenameInformation.name.offset != 20
):
    raise WorkspaceError("unsupported_platform")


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
_kernel.GetFileType.argtypes = [w.HANDLE]
_kernel.GetFileType.restype = w.DWORD
_kernel.GetFileInformationByHandle.argtypes = [w.HANDLE, c.POINTER(_FileInformation)]
_kernel.GetFileInformationByHandle.restype = w.BOOL
_kernel.GetFileInformationByHandleEx.argtypes = [w.HANDLE, c.c_int, c.c_void_p, w.DWORD]
_kernel.GetFileInformationByHandleEx.restype = w.BOOL
_kernel.SetFileInformationByHandle.argtypes = [w.HANDLE, c.c_int, c.c_void_p, w.DWORD]
_kernel.SetFileInformationByHandle.restype = w.BOOL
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
_kernel.GetDriveTypeW.argtypes = [w.LPCWSTR]
_kernel.GetDriveTypeW.restype = w.UINT
_kernel.ReadFile.argtypes = [w.HANDLE, c.c_void_p, w.DWORD, c.POINTER(w.DWORD), c.c_void_p]
_kernel.ReadFile.restype = w.BOOL
_kernel.WriteFile.argtypes = [w.HANDLE, c.c_void_p, w.DWORD, c.POINTER(w.DWORD), c.c_void_p]
_kernel.WriteFile.restype = w.BOOL
_kernel.FlushFileBuffers.argtypes = [w.HANDLE]
_kernel.FlushFileBuffers.restype = w.BOOL
_nt.NtCreateFile.argtypes = [
    c.POINTER(w.HANDLE),
    w.DWORD,
    c.POINTER(_ObjectAttributes),
    c.POINTER(_IoStatus),
    c.c_void_p,
    w.ULONG,
    w.ULONG,
    w.ULONG,
    w.ULONG,
    c.c_void_p,
    w.ULONG,
]
_nt.NtCreateFile.restype = w.LONG
_nt.NtQueryDirectoryFile.argtypes = [
    w.HANDLE,
    w.HANDLE,
    c.c_void_p,
    c.c_void_p,
    c.POINTER(_IoStatus),
    c.c_void_p,
    w.ULONG,
    c.c_int,
    c.c_ubyte,
    c.c_void_p,
    c.c_ubyte,
]
_nt.NtQueryDirectoryFile.restype = w.LONG
_nt.NtSetInformationFile.argtypes = [
    w.HANDLE,
    c.POINTER(_IoStatus),
    c.c_void_p,
    w.ULONG,
    c.c_int,
]
_nt.NtSetInformationFile.restype = w.LONG


def _check(ok: int) -> None:
    if not ok:
        raise WorkspaceError("filesystem_unavailable")


@dataclass
class Handle:
    """Owned, non-inheritable native handle; explicit lifetime only."""

    value: int

    def close(self) -> None:
        if self.value:
            value, self.value = self.value, 0
            _check(int(_kernel.CloseHandle(value)))

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


@dataclass(frozen=True)
class FileInfo:
    directory: bool
    size: int
    identity: tuple[int, int, int]


def inspect_handle(handle: Handle, *, expected_name: str | None = None) -> FileInfo:
    """Check the opened object itself, never a pathname inspected earlier."""
    if int(_kernel.GetFileType(handle.value)) != 1:  # FILE_TYPE_DISK
        raise WorkspaceError("unsafe_entry")
    info = _FileInformation()
    _check(int(_kernel.GetFileInformationByHandle(handle.value, c.byref(info))))
    if info.attributes & _REPARSE:
        raise WorkspaceError("unsafe_entry")
    directory = bool(info.attributes & _DIRECTORY)
    if not directory and info.links != 1:
        raise WorkspaceError("unsafe_entry")
    if directory:
        flags = w.DWORD()
        _check(
            int(
                _kernel.GetFileInformationByHandleEx(
                    handle.value, 23, c.byref(flags), c.sizeof(flags)
                )
            )
        )  # FileCaseSensitiveInfo: do not accept per-directory case-sensitive mode.
        if flags.value:
            raise WorkspaceError("unsafe_entry")
    if expected_name is not None:
        buffer = c.create_string_buffer(65536)
        _check(
            int(_kernel.GetFileInformationByHandleEx(handle.value, 2, buffer, len(buffer)))
        )  # FileNameInfo
        length = struct.unpack_from("<I", buffer.raw)[0]
        if length == 0 or length % 2 or length > len(buffer) - 4:
            raise WorkspaceError("unsafe_entry")
        actual = buffer.raw[4 : 4 + length].decode("utf-16-le")
        if actual.rsplit("\\", 1)[-1] != expected_name:
            raise WorkspaceError("unsafe_entry")
    return FileInfo(
        directory=directory,
        size=(int(info.size_high) << 32) | int(info.size_low),
        identity=(int(info.volume), int(info.index_high), int(info.index_low)),
    )


def open_volume(anchor: str) -> Handle:
    """Open a trusted local drive root; all later opens are handle-relative."""
    if len(anchor) != 3 or anchor[1:] != ":\\" or not anchor[0].isascii():
        raise WorkspaceError("invalid_path")
    if int(_kernel.GetDriveTypeW(anchor)) != 3:  # DRIVE_FIXED
        raise WorkspaceError("unsupported_platform")
    value = _kernel.CreateFileW(
        "\\\\?\\" + anchor,
        _READ_DATA | _READ_ATTRIBUTES | _SYNCHRONIZE,
        _SHARE_READ | _SHARE_WRITE,
        None,
        3,
        0x02000000 | _OPEN_REPARSE,
        None,
    )  # OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT
    if value is None or value == c.c_void_p(-1).value:
        raise WorkspaceError("filesystem_unavailable")
    handle = Handle(int(value))
    try:
        inspect_handle(handle)
        filesystem = c.create_unicode_buffer(64)
        _check(
            int(
                _kernel.GetVolumeInformationByHandleW(
                    handle.value, None, 0, None, None, None, filesystem, len(filesystem)
                )
            )
        )
        if filesystem.value != "NTFS":
            raise WorkspaceError("unsupported_platform")
        return handle
    except BaseException:
        handle.close()
        raise


def open_child(
    parent: Handle,
    name: str,
    *,
    directory: bool | None = None,
    write: bool = False,
    create: bool = False,
    missing_ok: bool = False,
) -> Handle | None:
    """Open exactly one child without following reparses or truncating data.

    FILE_CREATE never replaces an existing object. FILE_OPEN never modifies it.
    Directories exclude delete sharing; data file handles exclude all sharing.
    Windows hard-link creation is NOT prevented by exclusive file sharing.
    """
    if not name or name in (".", "..") or any(char in name for char in "\\/:\x00"):
        raise WorkspaceError("invalid_path")
    text = c.create_unicode_buffer(name)
    encoded_length = len(name.encode("utf-16-le"))
    if encoded_length > 510:
        raise WorkspaceError("invalid_path")
    string = _UnicodeString(encoded_length, encoded_length + 2, c.cast(text, c.c_void_p))
    attributes = _ObjectAttributes(
        c.sizeof(_ObjectAttributes),
        parent.value,
        c.pointer(string),
        0x40,
        None,
        None,
    )  # OBJ_CASE_INSENSITIVE, followed by exact stored-name validation.
    access = _READ_ATTRIBUTES | _SYNCHRONIZE
    # 0x0001 is FILE_READ_DATA on files and FILE_LIST_DIRECTORY on directories —
    # one bit with type-appropriate meaning. Untyped opens (directory=None) must
    # request it too: the recovery staging scan inspects first and can only
    # enumerate a child that turns out to be a directory when the handle was
    # opened with list access. Without it every workspace containing an ordinary
    # subdirectory made startup recovery fail closed forever (M4.7.2 defect).
    access |= _READ_DATA
    if write:
        access |= _WRITE_DATA | _DELETE
    options = _OPEN_REPARSE | _SYNC_IO
    if directory is True:
        options |= 0x0001  # FILE_DIRECTORY_FILE
    elif directory is False:
        options |= 0x0040  # FILE_NON_DIRECTORY_FILE
    sharing = (_SHARE_READ | _SHARE_WRITE) if directory else 0
    result = w.HANDLE()
    status_block = _IoStatus()
    status = (
        int(
            _nt.NtCreateFile(
                c.byref(result),
                access,
                c.byref(attributes),
                c.byref(status_block),
                None,
                0x80,
                sharing,
                2 if create else 1,
                options,
                None,
                0,
            )
        )
        & 0xFFFFFFFF
    )  # FILE_CREATE / FILE_OPEN
    if status == _STATUS_NOT_FOUND and missing_ok and not create:
        return None
    if status != 0 or result.value is None:
        raise WorkspaceError("filesystem_unavailable")
    return Handle(int(result.value))


def directory_names(handle: Handle, limit: int) -> list[str]:
    """Enumerate by handle, with bounded allocation and strict buffer validation."""
    names: list[str] = []
    restart = True
    while True:
        buffer = c.create_string_buffer(65536)
        status_block = _IoStatus()
        status = (
            int(
                _nt.NtQueryDirectoryFile(
                    handle.value,
                    None,
                    None,
                    None,
                    c.byref(status_block),
                    buffer,
                    len(buffer),
                    12,
                    False,
                    None,
                    restart,
                )
            )
            & 0xFFFFFFFF
        )  # FileNamesInformation
        restart = False
        if status == _STATUS_NO_MORE_FILES:
            return names
        used = int(status_block.Information)
        if status != 0 or not 12 <= used <= len(buffer):
            raise WorkspaceError("filesystem_unavailable")
        raw = buffer.raw[:used]
        offset = 0
        while True:
            if offset + 12 > used:
                raise WorkspaceError("unsafe_entry")
            following, _, length = struct.unpack_from("<III", raw, offset)
            end = offset + 12 + length
            if length == 0 or length % 2 or end > used:
                raise WorkspaceError("unsafe_entry")
            name = raw[offset + 12 : end].decode("utf-16-le")
            if name not in (".", ".."):
                names.append(name)
                if len(names) > limit:
                    raise WorkspaceError("limit_exceeded")
            if following == 0:
                break
            if following % 4 or following < 12 + length or offset + following >= used:
                raise WorkspaceError("unsafe_entry")
            offset += following


def read_bytes(handle: Handle, limit: int) -> bytes:
    """Read only the previously inspected exclusive handle, bounded by limit+1."""
    buffer = c.create_string_buffer(limit + 1)
    count = w.DWORD()
    _check(int(_kernel.ReadFile(handle.value, buffer, len(buffer), c.byref(count), None)))
    if count.value > limit:
        raise WorkspaceError("limit_exceeded")
    return buffer.raw[: count.value]


def write_bytes(handle: Handle, content: bytes) -> None:
    """Write only a private staging handle; never overwrite a requested target."""
    offset = 0
    while offset < len(content):
        chunk = content[offset:]
        buffer = c.create_string_buffer(chunk)
        count = w.DWORD()
        _check(int(_kernel.WriteFile(handle.value, buffer, len(chunk), c.byref(count), None)))
        if not 0 < count.value <= len(chunk):
            raise WorkspaceError("filesystem_unavailable")
        offset += count.value
    end = c.c_longlong(len(content))
    _check(
        int(_kernel.SetFileInformationByHandle(handle.value, 6, c.byref(end), c.sizeof(end)))
    )  # FileEndOfFileInfo
    _check(int(_kernel.FlushFileBuffers(handle.value)))


def discard_created(handle: Handle) -> None:
    """Mark a newly created file for deletion by handle, never by its pathname."""
    delete = c.c_ubyte(1)
    _check(
        int(_kernel.SetFileInformationByHandle(handle.value, 4, c.byref(delete), c.sizeof(delete)))
    )  # FileDispositionInfo


def rename_created(handle: Handle, parent: Handle, name: str, *, replace: bool) -> None:
    """Commit a staging file by handle and a single relative destination name.

    The rename acts on the directory entry; it never opens a destination link
    for data writes. Do not substitute os.replace with a reconstructed path.
    """
    if not name or name in (".", "..") or any(char in name for char in "\\/:\x00"):
        raise WorkspaceError("invalid_path")
    encoded = name.encode("utf-16-le")
    if len(encoded) > 510:
        raise WorkspaceError("invalid_path")
    offset = _RenameInformation.name.offset
    buffer = c.create_string_buffer(max(c.sizeof(_RenameInformation), offset + len(encoded) + 2))
    information = _RenameInformation.from_buffer(buffer)
    information.replace = replace
    information.directory = parent.value
    information.length = len(encoded)
    c.memmove(c.addressof(buffer) + offset, encoded, len(encoded))
    status_block = _IoStatus()
    status = int(
        _nt.NtSetInformationFile(handle.value, c.byref(status_block), buffer, len(buffer), 10)
    )  # FileRenameInformation, relative to the still-held destination directory.
    if status != 0:
        raise WorkspaceError("filesystem_unavailable")
