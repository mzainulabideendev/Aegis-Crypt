from __future__ import annotations

import ctypes
import os
from enum import IntEnum
from pathlib import Path


class Status(IntEnum):
    SUCCESS = 0
    INVALID_ARGUMENT = 1
    IO_FAILURE = 2
    OUTPUT_EXISTS = 3
    AUTHENTICATION_FAILURE = 4
    RESOURCE_LIMIT = 5
    UNSUPPORTED_PROFILE = 6
    CRYPTO_FAILURE = 7
    PUBLICATION_DURABILITY_FAILURE = 8
    INTERNAL_FAILURE = 255


class AegisError(RuntimeError):
    def __init__(self, status: Status):
        self.status = status
        super().__init__(f"AegisCrypt operation failed ({status.name})")


def _path_bytes(path: os.PathLike[str] | str) -> bytes:
    value = os.fsencode(path)
    if not value or b"\0" in value or len(value) > 32768:
        raise ValueError("path must be a non-empty UTF-8 path no longer than 32768 bytes")
    value.decode("utf-8")
    return value


class AegisLibrary:
    """Loaded native AegisCrypt library with version-checked file methods."""

    def __init__(self, library_path: os.PathLike[str] | str | None = None):
        path = library_path or os.environ.get("AEGISCRYPT_LIBRARY")
        if not path:
            raise RuntimeError("pass library_path or set AEGISCRYPT_LIBRARY")
        self._lib = ctypes.CDLL(os.fspath(path))
        self._lib.aegis_api_version.restype = ctypes.c_uint32
        byte_pointer = ctypes.c_char_p
        size = ctypes.c_size_t
        version = self._lib.aegis_api_version()
        if version >> 16 != 1:
            raise RuntimeError(f"unsupported AegisCrypt ABI major version: {version >> 16}")
        self._lib.aegis_encrypt_file_password.argtypes = [
            byte_pointer, size, byte_pointer, size, byte_pointer, size, ctypes.c_uint32,
        ]
        self._lib.aegis_encrypt_file_password.restype = ctypes.c_int32
        self._lib.aegis_decrypt_file_password.argtypes = [
            byte_pointer, size, byte_pointer, size, byte_pointer, size,
        ]
        self._lib.aegis_decrypt_file_password.restype = ctypes.c_int32
        self._lib.aegis_encrypt_file_recipient.argtypes = [
            byte_pointer, size, byte_pointer, size, byte_pointer, byte_pointer,
            byte_pointer, ctypes.c_uint32,
        ]
        self._lib.aegis_encrypt_file_recipient.restype = ctypes.c_int32
        self._lib.aegis_decrypt_file_recipient.argtypes = [
            byte_pointer, size, byte_pointer, size, byte_pointer, byte_pointer, byte_pointer,
        ]
        self._lib.aegis_decrypt_file_recipient.restype = ctypes.c_int32

    @staticmethod
    def _check(status: int) -> None:
        if status != Status.SUCCESS:
            try:
                status_value = Status(status)
            except ValueError:
                status_value = Status.INTERNAL_FAILURE
            raise AegisError(status_value)

    def encrypt_file_password(
        self, source: os.PathLike[str] | str, destination: os.PathLike[str] | str,
        password: bytes, chunk_size: int = 0,
    ) -> None:
        if not isinstance(password, bytes) or not 1 <= len(password) <= 1024:
            raise ValueError("password must be bytes with length from 1 to 1024")
        source_b, destination_b = _path_bytes(source), _path_bytes(destination)
        status = self._lib.aegis_encrypt_file_password(
            source_b, len(source_b), destination_b, len(destination_b),
            password, len(password), chunk_size,
        )
        self._check(status)

    def decrypt_file_password(
        self, source: os.PathLike[str] | str, destination: os.PathLike[str] | str,
        password: bytes,
    ) -> None:
        if not isinstance(password, bytes) or not 1 <= len(password) <= 1024:
            raise ValueError("password must be bytes with length from 1 to 1024")
        source_b, destination_b = _path_bytes(source), _path_bytes(destination)
        status = self._lib.aegis_decrypt_file_password(
            source_b, len(source_b), destination_b, len(destination_b),
            password, len(password),
        )
        self._check(status)

    def encrypt_file_recipient(
        self, source: os.PathLike[str] | str, destination: os.PathLike[str] | str,
        recipient_id: bytes, mlkem_public_key: bytes, x25519_public_key: bytes,
        chunk_size: int = 0,
    ) -> None:
        _validate_recipient(recipient_id, mlkem_public_key, x25519_public_key, True)
        source_b, destination_b = _path_bytes(source), _path_bytes(destination)
        status = self._lib.aegis_encrypt_file_recipient(
            source_b, len(source_b), destination_b, len(destination_b),
            recipient_id, mlkem_public_key, x25519_public_key, chunk_size,
        )
        self._check(status)

    def decrypt_file_recipient(
        self, source: os.PathLike[str] | str, destination: os.PathLike[str] | str,
        recipient_id: bytes, mlkem_private_key: bytes, x25519_private_key: bytes,
    ) -> None:
        _validate_recipient(recipient_id, mlkem_private_key, x25519_private_key, False)
        source_b, destination_b = _path_bytes(source), _path_bytes(destination)
        status = self._lib.aegis_decrypt_file_recipient(
            source_b, len(source_b), destination_b, len(destination_b),
            recipient_id, mlkem_private_key, x25519_private_key,
        )
        self._check(status)


def _validate_recipient(identifier: bytes, mlkem: bytes, x25519: bytes, public: bool) -> None:
    expected_mlkem = 1184 if public else 2400
    if len(identifier) != 16 or len(mlkem) != expected_mlkem or len(x25519) != 32:
        raise ValueError("recipient key lengths do not match ML-KEM-768/X25519 v1")
