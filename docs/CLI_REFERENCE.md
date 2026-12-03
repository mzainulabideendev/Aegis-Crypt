# CLI reference

**Development-only, unsupported CLI.** The CLI is not a production distribution
and should be used only with disposable test data.

```text
aegis --help
aegis --version
AEGIS_PASSWORD=<password> aegis encrypt <input> <new-output>
AEGIS_PASSWORD=<password> aegis decrypt <input> <new-output>
```

Current commands perform password-based single-file encryption or decryption.
The output path must not already exist. Decryption publishes output only after
the Rust file engine has authenticated the complete container. The CLI does not
provide recipient operations, folder recursion, batch processing, or messaging.

The password is read from the process environment. This may expose it through
process inspection or diagnostics and can place it in shell history if set
inline. There is no secure password prompt in this CLI draft. Do not pass real
secrets or use it for important data.
