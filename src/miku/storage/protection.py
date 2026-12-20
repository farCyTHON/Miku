"""DPAPI user-scope protection for pending write content at rest (D-6).

Security-sensitive (M4.1). Protection uses the current Windows user's keys through
``CryptProtectData``/``CryptUnprotectData`` with caller-supplied entropy. This
protects pending content against other users and offline disk access; it does
**not** protect against processes running as the same user, which is the accepted
residual risk recorded in the specification. There is no fallback to plaintext:
if DPAPI is unavailable, the operation fails closed.
"""

import ctypes as c
import sys
from ctypes import wintypes as w

from miku.storage.errors import StoreError, StoreFailure

if sys.platform != "win32" or c.sizeof(c.c_void_p) != 8:
    raise StoreError(StoreFailure.UNSUPPORTED_PLATFORM)

_crypt = c.WinDLL("crypt32", use_last_error=True)
_kernel = c.WinDLL("kernel32", use_last_error=True)

_CRYPTPROTECT_UI_FORBIDDEN = 0x1


class _DataBlob(c.Structure):
    _fields_ = [("cbData", w.DWORD), ("pbData", c.c_void_p)]


_crypt.CryptProtectData.argtypes = [
    c.POINTER(_DataBlob),
    w.LPCWSTR,
    c.POINTER(_DataBlob),
    c.c_void_p,
    c.c_void_p,
    w.DWORD,
    c.POINTER(_DataBlob),
]
_crypt.CryptProtectData.restype = w.BOOL
_crypt.CryptUnprotectData.argtypes = [
    c.POINTER(_DataBlob),
    c.c_void_p,
    c.POINTER(_DataBlob),
    c.c_void_p,
    c.c_void_p,
    w.DWORD,
    c.POINTER(_DataBlob),
]
_crypt.CryptUnprotectData.restype = w.BOOL
_kernel.LocalFree.argtypes = [c.c_void_p]
_kernel.LocalFree.restype = c.c_void_p

_MAX_PROTECTED_BYTES = 8 * 1024 * 1024


def _blob(data: bytes) -> tuple[_DataBlob, c.Array[c.c_char]]:
    buffer = c.create_string_buffer(data, len(data)) if data else c.create_string_buffer(1)
    return _DataBlob(len(data), c.cast(buffer, c.c_void_p)), buffer


def protect(data: bytes, entropy: bytes) -> bytes:
    """Return the DPAPI user-scope protected form of ``data`` bound to ``entropy``.

    The entropy ties a blob to its context (for example one approval row), so a
    blob copied from another row cannot be unprotected. Empty input is rejected:
    pending content rows always have a digest and zero-length content is still
    non-empty input only in form, never required here.
    """
    if type(data) is not bytes or type(entropy) is not bytes or len(entropy) < 32:
        raise StoreError(StoreFailure.INVALID_INPUT)
    if len(data) > _MAX_PROTECTED_BYTES or len(entropy) > 1024:
        raise StoreError(StoreFailure.INVALID_INPUT)
    source, _keep1 = _blob(data)
    key, _keep2 = _blob(entropy)
    output = _DataBlob()
    if not _crypt.CryptProtectData(
        c.byref(source), None, c.byref(key), None, None, _CRYPTPROTECT_UI_FORBIDDEN, c.byref(output)
    ):
        raise StoreError(StoreFailure.STORE_UNAVAILABLE)
    try:
        return c.string_at(output.pbData, output.cbData)
    finally:
        _kernel.LocalFree(c.c_void_p(output.pbData))


def unprotect(blob: bytes, entropy: bytes) -> bytes:
    """Reverse ``protect`` for exactly the same entropy; any failure is closed."""
    if type(blob) is not bytes or type(entropy) is not bytes or not blob or len(entropy) < 32:
        raise StoreError(StoreFailure.INVALID_INPUT)
    source, _keep1 = _blob(blob)
    key, _keep2 = _blob(entropy)
    output = _DataBlob()
    if not _crypt.CryptUnprotectData(
        c.byref(source), None, c.byref(key), None, None, _CRYPTPROTECT_UI_FORBIDDEN, c.byref(output)
    ):
        raise StoreError(StoreFailure.STORE_UNAVAILABLE)
    try:
        return c.string_at(output.pbData, output.cbData)
    finally:
        _kernel.LocalFree(c.c_void_p(output.pbData))
