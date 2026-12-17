"""Opt-in API key persistence using Windows DPAPI (per Windows user, per machine).

Passwords are never stored. Keys are stored only when the operator asks, encrypted by the
operating system; on platforms without DPAPI keys remain in memory for the session.
"""
from __future__ import annotations

import base64
import ctypes
import sys

_ENTROPY = b"PANOS-EVALUATOR/api-key/v1"


class CredentialStoreError(RuntimeError):
    pass


class MemoryOnlyStore:
    available = False
    description = "memory only (DPAPI unavailable on this platform)"

    def protect(self, secret: str) -> str:
        raise CredentialStoreError("Saved keys require Windows DPAPI; the key stays in memory for this session")

    def unprotect(self, blob: str) -> str:
        raise CredentialStoreError("Saved keys require Windows DPAPI")


class DPAPIStore:
    available = True
    description = "Windows DPAPI (current user)"

    def __init__(self):
        from ctypes import wintypes

        class Blob(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

        self._Blob = Blob
        self._crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        signature = [ctypes.POINTER(Blob), wintypes.LPCWSTR, ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p,
                     wintypes.DWORD, ctypes.POINTER(Blob)]
        self._crypt32.CryptProtectData.argtypes = signature
        self._crypt32.CryptProtectData.restype = wintypes.BOOL
        self._crypt32.CryptUnprotectData.argtypes = [ctypes.POINTER(Blob), ctypes.POINTER(wintypes.LPWSTR),
                                                     ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p,
                                                     wintypes.DWORD, ctypes.POINTER(Blob)]
        self._crypt32.CryptUnprotectData.restype = wintypes.BOOL
        self._kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        self._kernel32.LocalFree.restype = ctypes.c_void_p

    def _blob(self, data: bytes):
        buffer = ctypes.create_string_buffer(data, len(data))
        return self._Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char))), buffer

    def _take(self, blob) -> bytes:
        try:
            return ctypes.string_at(blob.pbData, blob.cbData)
        finally:
            self._kernel32.LocalFree(ctypes.cast(blob.pbData, ctypes.c_void_p))

    def protect(self, secret: str) -> str:
        data_in, _keep = self._blob(secret.encode("utf-8"))
        entropy, _keep_entropy = self._blob(_ENTROPY)
        out = self._Blob()
        if not self._crypt32.CryptProtectData(ctypes.byref(data_in), "PAN-OS Evaluator API key", ctypes.byref(entropy),
                                              None, None, 0x1, ctypes.byref(out)):
            raise CredentialStoreError(f"DPAPI encryption failed (error {ctypes.get_last_error()})")
        return base64.b64encode(self._take(out)).decode("ascii")

    def unprotect(self, blob: str) -> str:
        try:
            raw = base64.b64decode(blob.encode("ascii"), validate=True)
        except (ValueError, UnicodeEncodeError):
            raise CredentialStoreError("Saved key is corrupt") from None
        data_in, _keep = self._blob(raw)
        entropy, _keep_entropy = self._blob(_ENTROPY)
        out = self._Blob()
        if not self._crypt32.CryptUnprotectData(ctypes.byref(data_in), None, ctypes.byref(entropy), None, None, 0x1,
                                                ctypes.byref(out)):
            raise CredentialStoreError("Saved key cannot be decrypted by this Windows user; enter or generate the key again")
        return self._take(out).decode("utf-8")


def default_store():
    if sys.platform == "win32":
        try:
            return DPAPIStore()
        except (OSError, AttributeError):
            pass
    return MemoryOnlyStore()
