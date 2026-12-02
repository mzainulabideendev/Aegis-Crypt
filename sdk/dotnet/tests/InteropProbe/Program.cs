using System.Security.Cryptography;
using System.Text;
using AegisCrypt;

if (args.Length != 1)
    throw new ArgumentException("Pass the repository root directory.");

var vectorPath = Path.Combine(args[0], "tests", "vectors", "aegis-file-v1-password-empty.hex");
var root = Path.Combine(Path.GetTempPath(), $"aegis-dotnet-{Guid.NewGuid():N}");
Directory.CreateDirectory(root);
var input = Path.Combine(root, "fixture.agc");
var output = Path.Combine(root, "plain.bin");
var password = Encoding.UTF8.GetBytes("vector password");
try
{
    var vectors = new[]
    {
        ("aegis-file-v1-password-empty.hex", Array.Empty<byte>()),
        ("aegis-file-v1-password-one-byte.hex", new byte[] { 0x41 }),
    };
    byte[] encoded = [];
    foreach (var (name, expected) in vectors)
    {
        var path = Path.Combine(args[0], "tests", "vectors", name);
        var text = await File.ReadAllTextAsync(path);
        encoded = Convert.FromHexString(new string(text.Where(Uri.IsHexDigit).ToArray()));
        await File.WriteAllBytesAsync(input, encoded);
        Aegis.DecryptFile(input, output, password);
        if (!(await File.ReadAllBytesAsync(output)).SequenceEqual(expected))
            throw new InvalidOperationException($"Shared vector {name} decrypted incorrectly.");
        File.Delete(output);
    }

    var emptyVector = await File.ReadAllTextAsync(vectorPath);
    encoded = Convert.FromHexString(new string(emptyVector.Where(Uri.IsHexDigit).ToArray()));
    encoded[^1] ^= 1;
    await File.WriteAllBytesAsync(input, encoded);
    try
    {
        Aegis.DecryptFile(input, output, password);
        throw new InvalidOperationException("Tampered data was accepted.");
    }
    catch (AegisException error) when (error.Status == AegisStatus.AuthenticationFailure)
    {
        if (File.Exists(output))
            throw new InvalidOperationException("Unauthenticated plaintext was published.");
    }
}
finally
{
    CryptographicOperations.ZeroMemory(password);
    Directory.Delete(root, recursive: true);
}
