using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace AegisCrypt;

public enum AegisStatus
{
    Success = 0,
    InvalidArgument = 1,
    IoFailure = 2,
    OutputExists = 3,
    AuthenticationFailure = 4,
    ResourceLimit = 5,
    UnsupportedProfile = 6,
    CryptoFailure = 7,
    PublicationDurabilityFailure = 8,
    InternalFailure = 255,
}

public sealed class AegisException(AegisStatus status)
    : Exception($"AegisCrypt operation failed ({status})")
{
    public AegisStatus Status { get; } = status;
}

/// <summary>High-level file encryption methods over the versioned native ABI.</summary>
public static class Aegis
{
    public const uint DefaultChunkSize = 1_048_576;
    private const int ApiMajor = 1;

    static Aegis()
    {
        var version = Native.ApiVersion();
        if ((version >> 16) != ApiMajor)
            throw new NotSupportedException($"Unsupported AegisCrypt ABI major: {version >> 16}");
    }

    public static void EncryptFile(
        string input, string output, ReadOnlySpan<byte> password, uint chunkSize = 0)
    {
        ValidatePassword(password);
        var inputBytes = Utf8Path(input);
        var outputBytes = Utf8Path(output);
        var passwordBytes = password.ToArray();
        try
        {
            Check(Native.EncryptPassword(
                inputBytes, (nuint)inputBytes.Length, outputBytes, (nuint)outputBytes.Length,
                passwordBytes, (nuint)passwordBytes.Length, chunkSize));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    public static void DecryptFile(
        string input, string output, ReadOnlySpan<byte> password)
    {
        ValidatePassword(password);
        var inputBytes = Utf8Path(input);
        var outputBytes = Utf8Path(output);
        var passwordBytes = password.ToArray();
        try
        {
            Check(Native.DecryptPassword(
                inputBytes, (nuint)inputBytes.Length, outputBytes, (nuint)outputBytes.Length,
                passwordBytes, (nuint)passwordBytes.Length));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    public static void EncryptFileForRecipient(
        string input, string output, ReadOnlySpan<byte> recipientId,
        ReadOnlySpan<byte> mlkemPublicKey, ReadOnlySpan<byte> x25519PublicKey,
        uint chunkSize = 0)
    {
        ValidateRecipient(recipientId, mlkemPublicKey, x25519PublicKey, 1184);
        var inputBytes = Utf8Path(input);
        var outputBytes = Utf8Path(output);
        Check(Native.EncryptRecipient(
            inputBytes, (nuint)inputBytes.Length, outputBytes, (nuint)outputBytes.Length,
            recipientId.ToArray(), mlkemPublicKey.ToArray(), x25519PublicKey.ToArray(), chunkSize));
    }

    public static void DecryptFileForRecipient(
        string input, string output, ReadOnlySpan<byte> recipientId,
        ReadOnlySpan<byte> mlkemPrivateKey, ReadOnlySpan<byte> x25519PrivateKey)
    {
        ValidateRecipient(recipientId, mlkemPrivateKey, x25519PrivateKey, 2400);
        var inputBytes = Utf8Path(input);
        var outputBytes = Utf8Path(output);
        var mlkem = mlkemPrivateKey.ToArray();
        var x25519 = x25519PrivateKey.ToArray();
        try
        {
            Check(Native.DecryptRecipient(
                inputBytes, (nuint)inputBytes.Length, outputBytes, (nuint)outputBytes.Length,
                recipientId.ToArray(), mlkem, x25519));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mlkem);
            CryptographicOperations.ZeroMemory(x25519);
        }
    }

    private static void Check(int code)
    {
        if (code != 0)
            throw new AegisException(Enum.IsDefined(typeof(AegisStatus), code)
                ? (AegisStatus)code
                : AegisStatus.InternalFailure);
    }

    private static byte[] Utf8Path(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        var bytes = Encoding.UTF8.GetBytes(path);
        if (bytes.Length > 32768 || bytes.Contains((byte)0))
            throw new ArgumentException("Path is invalid or exceeds 32768 UTF-8 bytes.", nameof(path));
        return bytes;
    }

    private static void ValidatePassword(ReadOnlySpan<byte> password)
    {
        if (password.Length is < 1 or > 1024)
            throw new ArgumentException("Password length must be 1 through 1024 bytes.", nameof(password));
    }

    private static void ValidateRecipient(
        ReadOnlySpan<byte> id, ReadOnlySpan<byte> mlkem,
        ReadOnlySpan<byte> x25519, int expectedMlkem)
    {
        if (id.Length != 16 || mlkem.Length != expectedMlkem || x25519.Length != 32)
            throw new ArgumentException("Recipient keys must use the fixed ML-KEM-768/X25519 v1 lengths.");
    }

    private static class Native
    {
        private const string Library = "aegis_ffi";

        [DllImport(Library, EntryPoint = "aegis_api_version", CallingConvention = CallingConvention.Cdecl)]
        internal static extern uint ApiVersion();

        [DllImport(Library, EntryPoint = "aegis_encrypt_file_password", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int EncryptPassword(
            byte[] input, nuint inputLength, byte[] output, nuint outputLength,
            byte[] password, nuint passwordLength, uint chunkSize);

        [DllImport(Library, EntryPoint = "aegis_decrypt_file_password", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int DecryptPassword(
            byte[] input, nuint inputLength, byte[] output, nuint outputLength,
            byte[] password, nuint passwordLength);

        [DllImport(Library, EntryPoint = "aegis_encrypt_file_recipient", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int EncryptRecipient(
            byte[] input, nuint inputLength, byte[] output, nuint outputLength,
            byte[] recipientId, byte[] mlkemPublicKey, byte[] x25519PublicKey, uint chunkSize);

        [DllImport(Library, EntryPoint = "aegis_decrypt_file_recipient", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int DecryptRecipient(
            byte[] input, nuint inputLength, byte[] output, nuint outputLength,
            byte[] recipientId, byte[] mlkemPrivateKey, byte[] x25519PrivateKey);
    }
}
