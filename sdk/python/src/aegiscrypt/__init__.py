"""Thin Python bindings for the versioned AegisCrypt C ABI.

Set AEGISCRYPT_LIBRARY to a locally built shared library. This SDK is not
published and the underlying cryptographic profile is not independently
reviewed.
"""

from .api import AegisError, AegisLibrary, Status

__all__ = ["AegisError", "AegisLibrary", "Status"]
