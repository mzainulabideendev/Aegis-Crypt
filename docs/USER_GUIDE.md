# User guide (development build)

**This is not a production-ready encryption application. Do not protect
important or irreplaceable data with AegisCrypt.** Use only disposable test
files and keep independent backups.

## Current available workflow

The development desktop app and CLI expose local password-based single-file
encryption and decryption through the Rust core. The desktop app also exposes
recursive folder operations. The cryptographic construction and file format
have not received independent security review.

For folder operations, each file is staged and published after its own
authentication succeeds. A cancelled or failed folder run may leave earlier
completed outputs in the destination. Treat that destination as incomplete;
do not retry over it or assume it is a complete backup.

## Password hygiene

- Use disposable test passwords only with this unreleased build.
- Do not put passwords in shell history, screenshots, issue reports, crash
  logs, or shared environment variables.
- Do not send passwords, keys, plaintext, or encrypted personal files to
  maintainers. A freshly generated synthetic sample is sufficient for reports.
- Losing the password can make encrypted data unrecoverable. Do not rely on an
  unreviewed recovery workflow.

## Unsupported features

Recipient management, mobile encryption, secure messaging, persistent key
storage, automatic background recovery, and published SDK integrations are not
supported. Disabled or informational screens are not evidence that these
features work.

For feature and platform status see [limitations](LIMITATIONS.md) and the
[support matrix](SUPPORT_MATRIX.md).
