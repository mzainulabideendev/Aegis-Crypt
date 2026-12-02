using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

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
    OperationCancelled = 9,
    InternalFailure = 255,
}

public readonly record struct AegisProgress(ulong BytesProcessed, ulong? TotalBytes);
public readonly record struct AegisFolderProgress(
    ulong FilesCompleted, ulong FilesTotal, ulong BytesProcessed, ulong? TotalBytes);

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
    private static readonly object ConfigurationLock = new();
    private static string? _configuredNativeLibraryPath;
    private static int _apiValidated;

    /// <summary>
    /// Configures the native library path before the first Aegis operation.
    /// Keep the native library from the same source revision as this binding.
    /// </summary>
    public static void ConfigureNativeLibrary(string absolutePath)
    {
        ArgumentException.ThrowIfNullOrEmpty(absolutePath);
        var fullPath = Path.GetFullPath(absolutePath);
        lock (ConfigurationLock)
        {
            if (_apiValidated != 0)
                throw new InvalidOperationException("The AegisCrypt native library is already initialized.");
            if (_configuredNativeLibraryPath is not null)
            {
                var comparison = OperatingSystem.IsWindows()
                    ? StringComparison.OrdinalIgnoreCase
                    : StringComparison.Ordinal;
                if (string.Equals(_configuredNativeLibraryPath, fullPath, comparison))
                    return;
                throw new InvalidOperationException("A different AegisCrypt native library is already configured.");
            }

            NativeLibrary.SetDllImportResolver(typeof(Aegis).Assembly, (name, _, _) =>
                name == "aegis_ffi" ? NativeLibrary.Load(fullPath) : IntPtr.Zero);
            _configuredNativeLibraryPath = fullPath;
        }
    }

    private static void EnsureApiCompatible()
    {
        if (Volatile.Read(ref _apiValidated) != 0)
            return;
        lock (ConfigurationLock)
        {
            if (_apiValidated != 0)
                return;
            var version = Native.ApiVersion();
            if ((version >> 16) != ApiMajor)
                throw new NotSupportedException($"Unsupported AegisCrypt ABI major: {version >> 16}");
            Volatile.Write(ref _apiValidated, 1);
        }
    }

    public static void EncryptFolderWithProgress(
        string inputDirectory, string outputDirectory, ReadOnlySpan<byte> password,
        IProgress<AegisFolderProgress>? progress, CancellationToken cancellationToken,
        uint chunkSize = 0)
    {
        EnsureApiCompatible();
        ValidatePassword(password);
        var inputBytes = Utf8Path(inputDirectory);
        var outputBytes = Utf8Path(outputDirectory);
        var passwordBytes = password.ToArray();
        var state = new ProgressState(null, cancellationToken, progress);
        var handle = GCHandle.Alloc(state);
        try
        {
            Check(Native.EncryptFolderPasswordWithProgress(
                inputBytes, (nuint)inputBytes.Length, outputBytes, (nuint)outputBytes.Length,
                passwordBytes, (nuint)passwordBytes.Length, chunkSize,
                FolderProgressCallback, GCHandle.ToIntPtr(handle)));
        }
        finally
        {
            handle.Free();
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    public static void DecryptFolderWithProgress(
        string inputDirectory, string outputDirectory, ReadOnlySpan<byte> password,
        IProgress<AegisFolderProgress>? progress, CancellationToken cancellationToken)
    {
        EnsureApiCompatible();
        ValidatePassword(password);
        var inputBytes = Utf8Path(inputDirectory);
        var outputBytes = Utf8Path(outputDirectory);
        var passwordBytes = password.ToArray();
        var state = new ProgressState(null, cancellationToken, progress);
        var handle = GCHandle.Alloc(state);
        try
        {
            Check(Native.DecryptFolderPasswordWithProgress(
                inputBytes, (nuint)inputBytes.Length, outputBytes, (nuint)outputBytes.Length,
                passwordBytes, (nuint)passwordBytes.Length,
                FolderProgressCallback, GCHandle.ToIntPtr(handle)));
        }
        finally
        {
            handle.Free();
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    public static void EncryptFile(
        string input, string output, ReadOnlySpan<byte> password, uint chunkSize = 0)
        => EncryptFileWithProgress(input, output, password, null, default, chunkSize);

    public static void EncryptFileWithProgress(
        string input, string output, ReadOnlySpan<byte> password,
        IProgress<AegisProgress>? progress, CancellationToken cancellationToken,
        uint chunkSize = 0)
    {
        EnsureApiCompatible();
        ValidatePassword(password);
        var inputBytes = Utf8Path(input);
        var outputBytes = Utf8Path(output);
        var passwordBytes = password.ToArray();
        var state = new ProgressState(progress, cancellationToken);
        var handle = GCHandle.Alloc(state);
        try
        {
            Check(Native.EncryptPasswordWithProgress(
                inputBytes, (nuint)inputBytes.Length, outputBytes, (nuint)outputBytes.Length,
                passwordBytes, (nuint)passwordBytes.Length, chunkSize,
                ProgressCallback, GCHandle.ToIntPtr(handle)));
        }
        finally
        {
            handle.Free();
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    private static byte ReportFolderProgress(
        ulong filesCompleted, ulong filesTotal, ulong bytesProcessed, ulong totalBytes, nint context)
    {
        try
        {
            var handle = GCHandle.FromIntPtr(context);
            var state = (ProgressState)handle.Target!;
            if (state.CancellationToken.IsCancellationRequested)
                return 0;
            state.FolderProgress?.Report(new AegisFolderProgress(
                filesCompleted, filesTotal, bytesProcessed,
                totalBytes == ulong.MaxValue ? null : totalBytes));
            return 1;
        }
        catch
        {
            return 0;
        }
    }

    public static void DecryptFile(
        string input, string output, ReadOnlySpan<byte> password)
        => DecryptFileWithProgress(input, output, password, null, default);

    public static void DecryptFileWithProgress(
        string input, string output, ReadOnlySpan<byte> password,
        IProgress<AegisProgress>? progress, CancellationToken cancellationToken)
    {
        EnsureApiCompatible();
        ValidatePassword(password);
        var inputBytes = Utf8Path(input);
        var outputBytes = Utf8Path(output);
        var passwordBytes = password.ToArray();
        var state = new ProgressState(progress, cancellationToken);
        var handle = GCHandle.Alloc(state);
        try
        {
            Check(Native.DecryptPasswordWithProgress(
                inputBytes, (nuint)inputBytes.Length, outputBytes, (nuint)outputBytes.Length,
                passwordBytes, (nuint)passwordBytes.Length,
                ProgressCallback, GCHandle.ToIntPtr(handle)));
        }
        finally
        {
            handle.Free();
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    public static void EncryptFileForRecipient(
        string input, string output, ReadOnlySpan<byte> recipientId,
        ReadOnlySpan<byte> mlkemPublicKey, ReadOnlySpan<byte> x25519PublicKey,
        uint chunkSize = 0)
    {
        EnsureApiCompatible();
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
        EnsureApiCompatible();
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

    private sealed record ProgressState(
        IProgress<AegisProgress>? Progress,
        CancellationToken CancellationToken,
        IProgress<AegisFolderProgress>? FolderProgress = null);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate byte ProgressCallbackDelegate(ulong processed, ulong total, nint context);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate byte FolderProgressCallbackDelegate(
        ulong filesCompleted, ulong filesTotal, ulong bytesProcessed, ulong totalBytes, nint context);

    private static readonly ProgressCallbackDelegate ProgressCallback = ReportProgress;
    private static readonly FolderProgressCallbackDelegate FolderProgressCallback = ReportFolderProgress;

    private static byte ReportProgress(ulong processed, ulong total, nint context)
    {
        try
        {
            var handle = GCHandle.FromIntPtr(context);
            var state = (ProgressState)handle.Target!;
            if (state.CancellationToken.IsCancellationRequested)
                return 0;
            state.Progress?.Report(new AegisProgress(
                processed, total == ulong.MaxValue ? null : total));
            return 1;
        }
        catch
        {
            return 0;
        }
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

        [DllImport(Library, EntryPoint = "aegis_encrypt_file_password_with_progress", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int EncryptPasswordWithProgress(
            byte[] input, nuint inputLength, byte[] output, nuint outputLength,
            byte[] password, nuint passwordLength, uint chunkSize,
            ProgressCallbackDelegate progress, nint context);

        [DllImport(Library, EntryPoint = "aegis_decrypt_file_password_with_progress", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int DecryptPasswordWithProgress(
            byte[] input, nuint inputLength, byte[] output, nuint outputLength,
            byte[] password, nuint passwordLength,
            ProgressCallbackDelegate progress, nint context);

        [DllImport(Library, EntryPoint = "aegis_encrypt_folder_password_with_progress", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int EncryptFolderPasswordWithProgress(
            byte[] input, nuint inputLength, byte[] output, nuint outputLength,
            byte[] password, nuint passwordLength, uint chunkSize,
            FolderProgressCallbackDelegate progress, nint context);

        [DllImport(Library, EntryPoint = "aegis_decrypt_folder_password_with_progress", CallingConvention = CallingConvention.Cdecl)]
        internal static extern int DecryptFolderPasswordWithProgress(
            byte[] input, nuint inputLength, byte[] output, nuint outputLength,
            byte[] password, nuint passwordLength,
            FolderProgressCallbackDelegate progress, nint context);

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
