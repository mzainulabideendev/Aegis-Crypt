using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using AegisCrypt;
using AegisCrypt.Desktop;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Headless.XUnit;
using Avalonia.VisualTree;

namespace AegisCrypt.Desktop.Tests;

public class MainWindowTests
{
    [AvaloniaFact]
    public void FileScreen_UsesMaskedPasswordAndAccessibleOperationControls()
    {
        var window = new MainWindow();
        window.Show();

        var password = FindVisual<TextBox>(window, "Password");
        var inputPath = FindVisual<TextBox>(window, "InputFilePath");
        var outputPath = FindVisual<TextBox>(window, "OutputFilePath");
        var runButton = FindVisual<Button>(window, "StartOperation");

        Assert.NotNull(password);
        Assert.NotNull(inputPath);
        Assert.NotNull(outputPath);
        Assert.NotNull(runButton);
        Assert.NotEqual('\0', password.PasswordChar);
        Assert.Null(password.ContextMenu);
        Assert.Equal("File encryption password", AutomationProperties.GetName(password));
        Assert.True(inputPath.IsReadOnly);
        Assert.True(DragDrop.GetAllowDrop(inputPath));
        Assert.True(outputPath.IsReadOnly);
        Assert.Equal("Start real file encryption or decryption", AutomationProperties.GetName(runButton));

        window.Close();
    }

    [AvaloniaFact]
    public void PasswordField_ConsumesCopyAndCutShortcuts()
    {
        var window = new MainWindow();
        window.Show();
        var password = FindVisual<TextBox>(window, "Password");
        password.Text = "secret";
        password.Focus();

        window.KeyPress(Key.C, RawInputModifiers.Control, PhysicalKey.C, "c");
        window.KeyRelease(Key.C, RawInputModifiers.Control, PhysicalKey.C, "c");
        window.KeyPress(Key.X, RawInputModifiers.Control, PhysicalKey.X, "x");
        window.KeyRelease(Key.X, RawInputModifiers.Control, PhysicalKey.X, "x");

        Assert.Equal("secret", password.Text);
        window.Close();
    }

    [AvaloniaFact]
    public void FolderScreen_ExposesRealRecursiveOperationsAndRecoveryWarning()
    {
        var window = new MainWindow();
        window.Show();
        var folderNavigation = FindVisual<Button>(window, "FolderNavButton");
        folderNavigation.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));

        var operation = FindVisual<ComboBox>(window, "FolderOperation");
        var password = FindVisual<TextBox>(window, "Password");
        var outputName = FindVisual<TextBox>(window, "FolderOutputName");
        var start = FindVisual<Button>(window, "StartFolderOperation");

        Assert.Equal(2, operation.ItemCount);
        Assert.NotEqual('\0', password.PasswordChar);
        Assert.Equal("Folder encryption password", AutomationProperties.GetName(password));
        Assert.Equal("New destination folder name", AutomationProperties.GetName(outputName));
        Assert.Equal("Start real folder encryption or decryption", AutomationProperties.GetName(start));
        Assert.Contains(window.GetVisualDescendants().OfType<TextBlock>(),
            block => block.Text?.Contains("partial destination", StringComparison.OrdinalIgnoreCase) == true);

        window.Close();
    }

    [AvaloniaFact]
    public async Task NativeFolderBinding_CancelsSafelyAndRestoresOnlyPublishedFiles()
    {
        var nativeLibrary = Environment.GetEnvironmentVariable("AEGISCRYPT_LIBRARY");
        Assert.SkipUnless(
            !string.IsNullOrWhiteSpace(nativeLibrary) && File.Exists(nativeLibrary),
            "Set AEGISCRYPT_LIBRARY and build aegis-ffi to run the native integration test.");

        var root = Path.Combine(Path.GetTempPath(), $"aegis-ui-{Guid.NewGuid():N}");
        var source = Path.Combine(root, "source");
        var encrypted = Path.Combine(root, "encrypted");
        var restored = Path.Combine(root, "restored");
        Directory.CreateDirectory(source);
        File.WriteAllText(Path.Combine(source, "a.txt"), "first");
        File.WriteAllText(Path.Combine(source, "b.txt"), "second");
        var password = Encoding.UTF8.GetBytes("desktop folder integration password");
        using var cancellation = new CancellationTokenSource();

        try
        {
            var updates = new CapturingProgress<AegisFolderProgress>(state =>
            {
                if (state.FilesCompleted == 1)
                    cancellation.Cancel();
            });
            var error = await Assert.ThrowsAsync<AegisException>(() =>
                Task.Run(() => Aegis.EncryptFolderWithProgress(
                    source, encrypted, password, updates, cancellation.Token)));

            Assert.Equal(AegisStatus.OperationCancelled, error.Status);
            Assert.Equal(1UL, updates.Reports.Last().FilesCompleted);
            var containerFiles = Directory.GetFiles(encrypted, "*.agc");
            Assert.Single(containerFiles);

            await Task.Run(() => Aegis.DecryptFolderWithProgress(
                encrypted, restored, password,
                new CapturingProgress<AegisFolderProgress>(), CancellationToken.None));

            Assert.Equal("first", File.ReadAllText(Path.Combine(restored, "a.txt")));
            Assert.False(File.Exists(Path.Combine(restored, "b.txt")));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            Directory.Delete(root, recursive: true);
        }
    }

    private static T FindVisual<T>(MainWindow window, string name) where T : Control =>
        window.GetVisualDescendants().OfType<T>().Single(control => control.Name == name);

    private sealed class CapturingProgress<T>(Action<T>? onReport = null) : IProgress<T>
    {
        public ConcurrentQueue<T> Reports { get; } = new();

        public void Report(T value)
        {
            Reports.Enqueue(value);
            onReport?.Invoke(value);
        }
    }
}
