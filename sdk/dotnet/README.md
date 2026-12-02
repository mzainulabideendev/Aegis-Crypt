# .NET binding (unreleased)

The .NET 8 project wraps the versioned C ABI with P/Invoke. Build
`aegis-ffi` from the same checkout and ensure the OS can locate `aegis_ffi`
before the first call.

```csharp
using AegisCrypt;
using System.Text;

Aegis.EncryptFile("plain.txt", "plain.agc", Encoding.UTF8.GetBytes(password));
```

`AegisException.Status` returns the stable numeric error category. The wrapper
zeroes its temporary password byte array after each call. Callers remain
responsible for their original password buffer and recipient private key
storage.

Run the shared-vector probe:

```powershell
dotnet run --project sdk\dotnet\tests\InteropProbe -- D:\Encryption
```

Native platform setup, supported calls, security status, migration, and package
release gates are in
[`DEVELOPER_PLATFORM.md`](../../docs/DEVELOPER_PLATFORM.md). No NuGet package
has been published.
