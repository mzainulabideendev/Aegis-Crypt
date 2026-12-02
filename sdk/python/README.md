# Python binding (unreleased)

This Python 3.9+ source package wraps `aegis-ffi` through `ctypes`. It is not
published and is not production-ready. Build the matching native library from
the repository and set `AEGISCRYPT_LIBRARY` to its absolute path.

```powershell
python -m pip install -e sdk/python
$env:AEGISCRYPT_LIBRARY = "D:\Encryption\target\debug\aegis_ffi.dll"
python -c "from aegiscrypt import AegisLibrary; AegisLibrary().encrypt_file_password('plain.txt', 'plain.agc', b'password')"
```

The API exposes password and single-recipient file encryption/decryption.
Passwords are bytes. File format, error codes, platform limitations, secret
handling, and release gates are specified in
[`DEVELOPER_PLATFORM.md`](../../docs/DEVELOPER_PLATFORM.md).

Run the shared-vector probe after building the library:

```powershell
$env:PYTHONPATH = "sdk\python\src"
python -m unittest discover -s sdk\python\tests
```

No PyPI package has been published.
