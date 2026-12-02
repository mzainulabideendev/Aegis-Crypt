using System.Security.Cryptography;
using System.Text;
using AegisCrypt;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Interactivity;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Platform.Storage;

namespace AegisCrypt.App;

public partial class MainContent : UserControl
{
    private static bool IsMobilePlatform =>
        OperatingSystem.IsAndroid() || OperatingSystem.IsIOS();

    private readonly List<HistoryEntry> _history = [];
    private TextBox _inputPath = null!;
    private TextBox _outputPath = null!;
    private TextBox _password = null!;
    private ComboBox _operation = null!;
    private TextBox _folderInputPath = null!;
    private TextBox _folderParentPath = null!;
    private TextBox _folderOutputName = null!;
    private ComboBox _folderOperation = null!;
    private Button _runButton = null!;
    private Button _cancelButton = null!;
    private ProgressBar _progressBar = null!;
    private TextBlock _progressText = null!;
    private TextBlock _statusText = null!;
    private CancellationTokenSource? _operationCancellation;
    private ulong _lastProcessed;
    private ulong _lastFolderFilesCompleted;
    private ulong _lastFolderFilesTotal;
    private string _folderSuggestedOutputName = string.Empty;

    public MainContent()
    {
        InitializeComponent();
        FilesNavButton.Click += (_, _) => ShowFiles();
        FolderNavButton.Click += (_, _) => ShowFolders();
        KeysNavButton.Click += (_, _) => ShowUnavailable(
            "Keys & recipients",
            "Persistent recipient management is not connected to the native OS key store in this application. No private keys are imported or stored by this screen.");
        MessagesNavButton.Click += (_, _) => ShowUnavailable(
            "Secure messaging",
            "Messaging is not exposed by the file-encryption API. The Phase 7 messaging profile remains an unreviewed draft, so this application does not enable messaging.");
        HistoryNavButton.Click += (_, _) => ShowHistory();
        SettingsNavButton.Click += (_, _) => ShowSettings();
        ShowFiles();
    }

    private void ShowFiles()
    {
        PageHost.Children.Clear();
        PageHost.Children.Add(Heading("Protect a file", "Authenticated file encryption using the local AegisCrypt Rust core."));
        PageHost.Children.Add(Warning(
            "Development build — the format and cryptographic composition have not received independent security review. Do not use for important data."));
        if (IsMobilePlatform)
        {
            PageHost.Children.Add(Warning(
                "Mobile encryption is disabled in this build. Platform-native Rust libraries and safe scoped-storage support are not yet integrated."));
        }

        var card = Card();
        var fields = new StackPanel { Spacing = 16 };
        card.Child = fields;

        fields.Children.Add(FieldLabel("Operation"));
        _operation = new ComboBox
        {
            ItemsSource = new[] { "Encrypt with password", "Decrypt and verify" },
            SelectedIndex = 0,
            MinHeight = 42,
            HorizontalAlignment = Avalonia.Layout.HorizontalAlignment.Stretch,
        };
        AutomationProperties.SetName(_operation, "Choose encryption or decryption");
        fields.Children.Add(_operation);

        fields.Children.Add(FieldLabel("Input file"));
        var inputRow = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 10 };
        _inputPath = PathField("Select a file or drop it here", "InputFilePath");
        DragDrop.SetAllowDrop(_inputPath, true);
        _inputPath.AddHandler(DragDrop.DropEvent, InputPathDrop);
        var inputButton = ActionButton("Choose file");
        AutomationProperties.SetName(inputButton, "Choose input file");
        inputButton.Click += ChooseInput;
        inputRow.Children.Add(_inputPath);
        Grid.SetColumn(inputButton, 1);
        inputRow.Children.Add(inputButton);
        fields.Children.Add(inputRow);

        fields.Children.Add(FieldLabel("Output file"));
        var outputRow = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 10 };
        _outputPath = PathField("Choose a new output path; existing files are never overwritten", "OutputFilePath");
        var outputButton = ActionButton("Choose output");
        AutomationProperties.SetName(outputButton, "Choose output file");
        outputButton.Click += ChooseOutput;
        outputRow.Children.Add(_outputPath);
        Grid.SetColumn(outputButton, 1);
        outputRow.Children.Add(outputButton);
        fields.Children.Add(outputRow);

        fields.Children.Add(FieldLabel("Password"));
        _password = CreatePasswordField("File encryption password");
        fields.Children.Add(_password);
        fields.Children.Add(new TextBlock
        {
            Text = "Used only for this operation. It is not saved or added to operation history.",
            FontSize = 12,
            Foreground = Brush.Parse("#64748B"),
            TextWrapping = TextWrapping.Wrap,
        });

        var buttons = new StackPanel { Orientation = Avalonia.Layout.Orientation.Horizontal, Spacing = 10 };
        _runButton = PrimaryButton("Start operation");
        _runButton.IsEnabled = !IsMobilePlatform;
        _runButton.Name = "StartOperation";
        AutomationProperties.SetName(_runButton, "Start real file encryption or decryption");
        _runButton.Click += RunOperation;
        _cancelButton = ActionButton("Cancel safely");
        _cancelButton.IsVisible = false;
        _cancelButton.Click += (_, _) => _operationCancellation?.Cancel();
        buttons.Children.Add(_runButton);
        buttons.Children.Add(_cancelButton);
        fields.Children.Add(buttons);

        _progressBar = new ProgressBar
        {
            Minimum = 0,
            Maximum = 100,
            Height = 8,
            IsVisible = false,
        };
        AutomationProperties.SetName(_progressBar, "Authenticated file operation progress");
        fields.Children.Add(_progressBar);
        _progressText = new TextBlock { FontSize = 12, Foreground = Brush.Parse("#475569") };
        fields.Children.Add(_progressText);
        _statusText = new TextBlock
        {
            FontSize = 13,
            FontWeight = FontWeight.SemiBold,
            TextWrapping = TextWrapping.Wrap,
        };
        AutomationProperties.SetName(_statusText, "Operation status");
        AutomationProperties.SetLiveSetting(_statusText, AutomationLiveSetting.Polite);
        fields.Children.Add(_statusText);
        PageHost.Children.Add(card);

        PageHost.Children.Add(InfoCard(
            "What happens during decryption",
            "The Rust core authenticates every chunk and the final manifest in a private temporary file. The destination is created only after complete verification. Cancellation or authentication failure discards staged plaintext."));
    }

    private async void ChooseInput(object? sender, RoutedEventArgs args)
    {
        if (RejectMobileOperations())
            return;

        var storage = TopLevel.GetTopLevel(this)?.StorageProvider;
        if (storage is null)
        {
            SetStatus("A platform file picker is unavailable.", isError: true);
            return;
        }
        var result = await storage.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            AllowMultiple = false,
            Title = "Choose a file to protect or decrypt",
        });
        var selectedFile = result.FirstOrDefault();
        if (selectedFile is null)
            return;

        var path = selectedFile.TryGetLocalPath();
        if (string.IsNullOrEmpty(path))
        {
            SetStatus(
                "This file provider does not expose a local path. Processing this storage location is not supported by the current native file API.",
                isError: true);
            return;
        }

        _inputPath.Text = path;
    }

    private void ShowFolders()
    {
        PageHost.Children.Clear();
        PageHost.Children.Add(Heading(
            "Protect a folder",
            "Recursive password-based processing through the Rust folder engine. Every file remains independently authenticated."));
        PageHost.Children.Add(Warning(
            "Development build — no independent security review. A cancelled or failed folder may contain earlier completed files. Never treat a partial destination as a complete folder."));
        if (IsMobilePlatform)
        {
            PageHost.Children.Add(Warning(
                "Mobile folder encryption is disabled in this build. Platform-native Rust libraries and safe scoped-storage support are not yet integrated."));
        }

        var card = Card();
        var fields = new StackPanel { Spacing = 16 };
        card.Child = fields;

        fields.Children.Add(FieldLabel("Operation"));
        _folderOperation = new ComboBox
        {
            Name = "FolderOperation",
            ItemsSource = new[] { "Encrypt folder", "Decrypt folder and verify" },
            SelectedIndex = 0,
            MinHeight = 42,
            HorizontalAlignment = Avalonia.Layout.HorizontalAlignment.Stretch,
        };
        AutomationProperties.SetName(_folderOperation, "Choose folder encryption or decryption");
        _folderOperation.SelectionChanged += (_, _) => UpdateFolderOutputSuggestion();
        fields.Children.Add(_folderOperation);

        fields.Children.Add(FieldLabel("Input folder"));
        var inputRow = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 10 };
        _folderInputPath = PathField("Choose a folder to process", "FolderInputPath");
        var inputButton = ActionButton("Choose folder");
        AutomationProperties.SetName(inputButton, "Choose input folder");
        inputButton.Click += ChooseInputFolder;
        inputRow.Children.Add(_folderInputPath);
        Grid.SetColumn(inputButton, 1);
        inputRow.Children.Add(inputButton);
        fields.Children.Add(inputRow);

        fields.Children.Add(FieldLabel("Destination parent folder"));
        var parentRow = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), ColumnSpacing = 10 };
        _folderParentPath = PathField("Choose an existing parent folder", "FolderParentPath");
        var parentButton = ActionButton("Choose destination");
        AutomationProperties.SetName(parentButton, "Choose destination parent folder");
        parentButton.Click += ChooseFolderDestination;
        parentRow.Children.Add(_folderParentPath);
        Grid.SetColumn(parentButton, 1);
        parentRow.Children.Add(parentButton);
        fields.Children.Add(parentRow);

        fields.Children.Add(FieldLabel("New destination folder name"));
        _folderOutputName = new TextBox
        {
            Name = "FolderOutputName",
            PlaceholderText = "protected-folder",
            MinHeight = 42,
            VerticalContentAlignment = Avalonia.Layout.VerticalAlignment.Center,
        };
        AutomationProperties.SetName(_folderOutputName, "New destination folder name");
        fields.Children.Add(_folderOutputName);

        fields.Children.Add(FieldLabel("Password"));
        var password = CreatePasswordField("Folder encryption password");
        _password = password;
        fields.Children.Add(password);
        fields.Children.Add(new TextBlock
        {
            Text = "Used only for this operation. It is not saved or added to operation history.",
            FontSize = 12,
            Foreground = Brush.Parse("#64748B"),
            TextWrapping = TextWrapping.Wrap,
        });

        var buttons = new StackPanel { Orientation = Avalonia.Layout.Orientation.Horizontal, Spacing = 10 };
        _runButton = PrimaryButton("Start folder operation");
        _runButton.IsEnabled = !IsMobilePlatform;
        _runButton.Name = "StartFolderOperation";
        AutomationProperties.SetName(_runButton, "Start real folder encryption or decryption");
        _runButton.Click += RunFolderOperation;
        _cancelButton = ActionButton("Cancel safely");
        _cancelButton.IsVisible = false;
        _cancelButton.Click += (_, _) => _operationCancellation?.Cancel();
        buttons.Children.Add(_runButton);
        buttons.Children.Add(_cancelButton);
        fields.Children.Add(buttons);

        _progressBar = new ProgressBar
        {
            Minimum = 0,
            Maximum = 100,
            Height = 8,
            IsVisible = false,
        };
        AutomationProperties.SetName(_progressBar, "Authenticated folder operation progress");
        fields.Children.Add(_progressBar);
        _progressText = new TextBlock { FontSize = 12, Foreground = Brush.Parse("#475569") };
        fields.Children.Add(_progressText);
        _statusText = new TextBlock
        {
            FontSize = 13,
            FontWeight = FontWeight.SemiBold,
            TextWrapping = TextWrapping.Wrap,
        };
        AutomationProperties.SetName(_statusText, "Folder operation status");
        AutomationProperties.SetLiveSetting(_statusText, AutomationLiveSetting.Polite);
        fields.Children.Add(_statusText);
        PageHost.Children.Add(card);
        PageHost.Children.Add(InfoCard(
            "Interruption and corruption behavior",
            "Each output file is staged privately and published only after its complete file authentication succeeds. If the operation is cancelled or a later file is damaged, earlier authenticated files remain; the folder is incomplete. Keep the destination for recovery and choose a new destination before retrying."));
        UpdateFolderOutputSuggestion();
    }

    private async void ChooseInputFolder(object? sender, RoutedEventArgs args)
    {
        if (RejectMobileOperations())
            return;

        var storage = TopLevel.GetTopLevel(this)?.StorageProvider;
        if (storage is null)
        {
            SetStatus("A platform folder picker is unavailable.", isError: true);
            return;
        }
        var result = await storage.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            AllowMultiple = false,
            Title = "Choose a folder to encrypt or decrypt",
        });
        var selectedFolder = result.FirstOrDefault();
        if (selectedFolder is null)
            return;

        var path = selectedFolder.TryGetLocalPath();
        if (string.IsNullOrEmpty(path))
        {
            SetStatus(
                "This folder provider does not expose a local path. Processing this storage location is not supported by the current native folder API.",
                isError: true);
            return;
        }

        _folderInputPath.Text = path;
    }

    private async void ChooseFolderDestination(object? sender, RoutedEventArgs args)
    {
        if (RejectMobileOperations())
            return;

        var storage = TopLevel.GetTopLevel(this)?.StorageProvider;
        if (storage is null)
        {
            SetStatus("A platform folder picker is unavailable.", isError: true);
            return;
        }
        var result = await storage.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            AllowMultiple = false,
            Title = "Choose the parent for a new output folder",
        });
        var selectedFolder = result.FirstOrDefault();
        if (selectedFolder is null)
            return;

        var path = selectedFolder.TryGetLocalPath();
        if (string.IsNullOrEmpty(path))
        {
            SetStatus(
                "This folder provider does not expose a local path. Output to this location is not supported by the current native folder API.",
                isError: true);
            return;
        }

        _folderParentPath.Text = path;
    }

    private void UpdateFolderOutputSuggestion()
    {
        if (_folderOutputName is null)
            return;

        var suggested = _folderOperation?.SelectedIndex == 1
            ? "restored-folder"
            : "protected-folder";
        if (string.IsNullOrWhiteSpace(_folderOutputName.Text)
            || _folderOutputName.Text == _folderSuggestedOutputName)
        {
            _folderOutputName.Text = suggested;
        }
        _folderSuggestedOutputName = suggested;
    }

    private void UpdateFolderProgress(AegisFolderProgress progress)
    {
        if (progress.FilesCompleted < _lastFolderFilesCompleted
            || progress.BytesProcessed < _lastProcessed)
        {
            return;
        }
        _lastProcessed = progress.BytesProcessed;
        _lastFolderFilesCompleted = progress.FilesCompleted;
        _lastFolderFilesTotal = progress.FilesTotal;
        _progressText.Text =
            $"Completed {progress.FilesCompleted} of {progress.FilesTotal} files. " +
            $"{FormatBytes(progress.BytesProcessed)} processed; the current file is not published until complete.";
        _progressBar.IsIndeterminate = false;
        _progressBar.Value = progress.FilesTotal == 0
            ? 0
            : Math.Clamp((double)progress.FilesCompleted / progress.FilesTotal * 100, 0, 100);
    }

    private void InputPathDrop(object? sender, DragEventArgs args)
    {
        if (RejectMobileOperations())
            return;

        var files = args.DataTransfer.TryGetFiles();
        var path = files?.FirstOrDefault()?.TryGetLocalPath();
        if (string.IsNullOrEmpty(path) || !File.Exists(path))
        {
            SetStatus("Drop one existing local file.", isError: true);
            return;
        }

        _inputPath.Text = path;
    }

    private async void ChooseOutput(object? sender, RoutedEventArgs args)
    {
        if (RejectMobileOperations())
            return;

        var input = _inputPath.Text;
        var decrypt = _operation.SelectedIndex == 1;
        var name = string.IsNullOrWhiteSpace(input)
            ? decrypt ? "restored-file" : "protected-file.agc"
            : decrypt
                ? Path.GetFileNameWithoutExtension(input)
                : Path.GetFileName(input) + ".agc";
        var storage = TopLevel.GetTopLevel(this)?.StorageProvider;
        if (storage is null)
        {
            SetStatus("A platform save picker is unavailable.", isError: true);
            return;
        }
        var result = await storage.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            SuggestedFileName = name,
            Title = "Choose a new output file",
            DefaultExtension = decrypt ? null : "agc",
        });
        if (result is null)
            return;

        var path = result.TryGetLocalPath();
        if (string.IsNullOrEmpty(path))
        {
            SetStatus(
                "This file provider does not expose a local path. Output to this storage location is not supported by the current native file API.",
                isError: true);
            return;
        }

        _outputPath.Text = path;
    }

    private async void RunFolderOperation(object? sender, RoutedEventArgs args)
    {
        if (RejectMobileOperations())
            return;

        if (!TryGetFolderPaths(out var input, out var output))
            return;

        byte[] password;
        try
        {
            password = Encoding.UTF8.GetBytes(_password.Text ?? string.Empty);
        }
        catch (EncoderFallbackException)
        {
            SetStatus("Password contains invalid text encoding.", isError: true);
            return;
        }
        if (password.Length is < 1 or > 1024)
        {
            CryptographicOperations.ZeroMemory(password);
            SetStatus("Password must contain 1–1024 UTF-8 bytes.", isError: true);
            return;
        }

        var isDecrypt = _folderOperation.SelectedIndex == 1;
        var operation = isDecrypt ? "Folder decryption" : "Folder encryption";
        _lastProcessed = 0;
        _lastFolderFilesCompleted = 0;
        _lastFolderFilesTotal = 0;
        _operationCancellation = new CancellationTokenSource();
        SetNavigationEnabled(false);
        _runButton.IsEnabled = false;
        _cancelButton.IsVisible = true;
        _progressBar.IsVisible = true;
        _progressBar.IsIndeterminate = true;
        _progressBar.Value = 0;
        _progressText.Text = "Starting local folder operation…";
        SetStatus(string.Empty, isError: false);
        _password.Text = string.Empty;
        var progress = new UiProgress<AegisFolderProgress>(UpdateFolderProgress);

        try
        {
            await Task.Run(() =>
            {
                if (isDecrypt)
                    Aegis.DecryptFolderWithProgress(input, output, password, progress, _operationCancellation.Token);
                else
                    Aegis.EncryptFolderWithProgress(input, output, password, progress, _operationCancellation.Token);
            });
            if (_lastFolderFilesTotal == 0)
            {
                SetStatus("No regular files or containers were found; no content was processed.", isError: true);
                AddHistory(operation, "Empty", 0);
            }
            else
            {
                SetStatus(
                    $"{operation} completed. {_lastFolderFilesCompleted} of {_lastFolderFilesTotal} files were published.",
                    isError: false);
                AddHistory(operation, "Completed", _lastProcessed);
            }
        }
        catch (AegisException error) when (error.Status == AegisStatus.OperationCancelled)
        {
            SetStatus(
                $"Cancelled. {_lastFolderFilesCompleted} of {_lastFolderFilesTotal} files completed; " +
                "any current staged file was discarded. The destination is incomplete and was not removed.",
                isError: false);
            AddHistory(operation, "Cancelled", _lastProcessed);
        }
        catch (AegisException error)
        {
            SetStatus(
                $"{operation} failed ({UserMessage(error.Status)}). " +
                $"{_lastFolderFilesCompleted} of {_lastFolderFilesTotal} files completed; " +
                "the destination may be partial. Each published file has passed its own authentication checks.",
                isError: true);
            AddHistory(operation, "Failed", _lastProcessed);
        }
        catch (Exception)
        {
            SetStatus(
                "Folder operation failed. The destination may contain earlier completed files; " +
                "do not treat it as a complete folder. No diagnostic details were logged.",
                isError: true);
            AddHistory(operation, "Failed", _lastProcessed);
        }
        finally
        {
            if (progress.TryGetLatest(out var lastProgress))
                UpdateFolderProgress(lastProgress);
            CryptographicOperations.ZeroMemory(password);
            _operationCancellation.Dispose();
            _operationCancellation = null;
            SetNavigationEnabled(true);
            _runButton.IsEnabled = true;
            _cancelButton.IsVisible = false;
            _progressBar.IsIndeterminate = false;
            _progressBar.IsVisible = false;
        }
    }

    private async void RunOperation(object? sender, RoutedEventArgs args)
    {
        if (RejectMobileOperations())
            return;

        if (!TryGetPaths(out var input, out var output))
            return;

        byte[] password;
        try
        {
            password = Encoding.UTF8.GetBytes(_password.Text ?? string.Empty);
        }
        catch (EncoderFallbackException)
        {
            SetStatus("Password contains invalid text encoding.", isError: true);
            return;
        }
        if (password.Length is < 1 or > 1024)
        {
            CryptographicOperations.ZeroMemory(password);
            SetStatus("Password must contain 1–1024 UTF-8 bytes.", isError: true);
            return;
        }

        var isDecrypt = _operation.SelectedIndex == 1;
        var operation = isDecrypt ? "Decryption" : "Encryption";
        _lastProcessed = 0;
        _operationCancellation = new CancellationTokenSource();
        SetNavigationEnabled(false);
        _runButton.IsEnabled = false;
        _cancelButton.IsVisible = true;
        _progressBar.IsVisible = true;
        _progressBar.IsIndeterminate = false;
        _progressBar.Value = 0;
        _progressText.Text = "Starting local cryptographic operation…";
        SetStatus(string.Empty, isError: false);
        _password.Text = string.Empty;
        var progress = new UiProgress<AegisProgress>(UpdateProgress);

        try
        {
            await Task.Run(() =>
            {
                if (isDecrypt)
                    Aegis.DecryptFileWithProgress(input, output, password, progress, _operationCancellation.Token);
                else
                    Aegis.EncryptFileWithProgress(input, output, password, progress, _operationCancellation.Token);
            });
            SetStatus(isDecrypt
                ? "Decryption completed. All authentication checks passed and output was published."
                : "Encryption completed. The authenticated container was published.", isError: false);
            AddHistory(operation, "Completed", _lastProcessed);
        }
        catch (AegisException error) when (error.Status == AegisStatus.OperationCancelled)
        {
            SetStatus("Cancelled safely. No output was published.", isError: false);
            AddHistory(operation, "Cancelled", _lastProcessed);
        }
        catch (AegisException error)
        {
            SetStatus(UserMessage(error.Status), isError: true);
            AddHistory(operation, "Failed", _lastProcessed);
        }
        catch (Exception)
        {
            SetStatus("Operation failed. No diagnostic details were logged by this application.", isError: true);
            AddHistory(operation, "Failed", _lastProcessed);
        }
        finally
        {
            if (progress.TryGetLatest(out var lastProgress))
                UpdateProgress(lastProgress);
            CryptographicOperations.ZeroMemory(password);
            _operationCancellation.Dispose();
            _operationCancellation = null;
            SetNavigationEnabled(true);
            _runButton.IsEnabled = true;
            _cancelButton.IsVisible = false;
            _progressBar.IsIndeterminate = false;
            _progressBar.IsVisible = false;
        }
    }

    private void UpdateProgress(AegisProgress progress)
    {
        if (progress.BytesProcessed < _lastProcessed)
            return;
        _lastProcessed = progress.BytesProcessed;
        _progressText.Text = progress.TotalBytes is ulong total
            ? $"Processed {FormatBytes(progress.BytesProcessed)} of {FormatBytes(total)}"
            : $"Authenticated {FormatBytes(progress.BytesProcessed)}; verifying manifest…";
        if (progress.TotalBytes is > 0)
        {
            _progressBar.IsIndeterminate = false;
            _progressBar.Value = Math.Clamp(
                (double)progress.BytesProcessed / progress.TotalBytes.Value * 100, 0, 100);
        }
        else
        {
            _progressBar.IsIndeterminate = true;
        }
    }

    private static void BlockPasswordClipboard(object? sender, KeyEventArgs args)
    {
        if (args.KeyModifiers.HasFlag(KeyModifiers.Control)
            && args.Key is Key.C or Key.X or Key.Insert)
        {
            args.Handled = true;
        }
    }

    private bool TryGetPaths(out string input, out string output)
    {
        input = _inputPath.Text?.Trim() ?? string.Empty;
        output = _outputPath.Text?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(input) || !File.Exists(input))
        {
            SetStatus("Choose an existing input file.", isError: true);
            return false;
        }
        if (string.IsNullOrWhiteSpace(output))
        {
            SetStatus("Choose a new output path.", isError: true);
            return false;
        }
        if (string.Equals(Path.GetFullPath(input), Path.GetFullPath(output),
                OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
        {
            SetStatus("Input and output must be different files.", isError: true);
            return false;
        }
        return true;
    }

    private bool TryGetFolderPaths(out string input, out string output)
    {
        input = _folderInputPath.Text?.Trim() ?? string.Empty;
        output = string.Empty;
        var parent = _folderParentPath.Text?.Trim() ?? string.Empty;
        var name = _folderOutputName.Text?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(input) || !Directory.Exists(input))
        {
            SetStatus("Choose an existing input folder.", isError: true);
            return false;
        }
        if (string.IsNullOrWhiteSpace(parent) || !Directory.Exists(parent))
        {
            SetStatus("Choose an existing destination parent folder.", isError: true);
            return false;
        }
        if (string.IsNullOrWhiteSpace(name)
            || name is "." or ".."
            || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0
            || name.Contains(Path.DirectorySeparatorChar)
            || name.Contains(Path.AltDirectorySeparatorChar))
        {
            SetStatus("Enter a valid single folder name, not a path.", isError: true);
            return false;
        }

        input = Path.GetFullPath(input);
        output = Path.GetFullPath(Path.Combine(parent, name));
        if (File.Exists(output) || Directory.Exists(output))
        {
            SetStatus("The destination already exists. Choose a new name; existing data is not merged or overwritten.", isError: true);
            return false;
        }
        if (IsSameOrDescendant(input, output) || IsSameOrDescendant(output, input))
        {
            SetStatus("Input and output folder trees must not overlap.", isError: true);
            return false;
        }
        return true;
    }

    private static bool IsSameOrDescendant(string parent, string candidate)
    {
        var relative = Path.GetRelativePath(parent, candidate);
        return relative == "."
            || (!Path.IsPathRooted(relative)
                && relative != ".."
                && !relative.StartsWith($"..{Path.DirectorySeparatorChar}", StringComparison.Ordinal));
    }

    private static string UserMessage(AegisStatus status) => status switch
    {
        AegisStatus.InvalidArgument => "Invalid input. Check the selected file and password length.",
        AegisStatus.IoFailure => "The file could not be read or written.",
        AegisStatus.OutputExists => "The output already exists. Choose a new destination; it was not overwritten.",
        AegisStatus.AuthenticationFailure => "Authentication failed. No plaintext output was published.",
        AegisStatus.ResourceLimit => "The operation exceeds a supported resource limit.",
        AegisStatus.UnsupportedProfile => "This file profile is not supported by the selected operation.",
        AegisStatus.CryptoFailure => "The file is malformed or a cryptographic operation failed.",
        AegisStatus.PublicationDurabilityFailure => "Output may already be published, but final durability checks failed. Verify the destination before retrying.",
        _ => "The operation failed. No diagnostic details were logged by this application.",
    };

    private void ShowHistory()
    {
        PageHost.Children.Clear();
        PageHost.Children.Add(Heading("Operation history", "This list stays in memory and contains no file names, paths, passwords, or key material."));
        if (_history.Count == 0)
        {
            PageHost.Children.Add(InfoCard("No operations yet", "Completed actions will appear here for this app session only."));
            return;
        }

        var list = Card();
        var rows = new StackPanel { Spacing = 0 };
        foreach (var item in _history.AsEnumerable().Reverse())
        {
            rows.Children.Add(new Border
            {
                Padding = new Thickness(4, 12),
                BorderBrush = Brush.Parse("#E5EAF1"),
                BorderThickness = new Thickness(0, 0, 0, 1),
                Child = new Grid
                {
                    ColumnDefinitions = new ColumnDefinitions("*,Auto,Auto"),
                    Children =
                    {
                        new TextBlock { Text = item.Operation, FontWeight = FontWeight.SemiBold },
                        MakeHistoryStatus(item.Status, 1),
                        new TextBlock { Text = $"{item.When:t} · {FormatBytes(item.Bytes)}", Foreground = Brush.Parse("#64748B"), FontSize = 12, VerticalAlignment = Avalonia.Layout.VerticalAlignment.Center, [Grid.ColumnProperty] = 2 },
                    },
                },
            });
        }
        list.Child = rows;
        PageHost.Children.Add(list);
    }

    private void ShowSettings()
    {
        PageHost.Children.Clear();
        PageHost.Children.Add(Heading("Settings", "Security choices for this app instance."));
        PageHost.Children.Add(InfoCard(
            "Secret handling",
            "Passwords are requested per operation, masked on screen, never persisted, and omitted from history. Use an operating-system password manager to create and retain passwords. This application does not read or write the clipboard."));
        PageHost.Children.Add(InfoCard(
            "Platform storage",
            "This build does not persist recipient keys or passwords. OS-backed key management is not integrated into this application yet; no software-only fallback is used."));
        PageHost.Children.Add(InfoCard(
            "Language and accessibility",
            "Keyboard navigation and labeled controls are enabled. This development build currently provides English UI only; translations and platform accessibility audits remain pending."));
    }

    private void ShowUnavailable(string title, string explanation)
    {
        PageHost.Children.Clear();
        PageHost.Children.Add(Heading(title, "Unavailable in this application build"));
        PageHost.Children.Add(Warning(explanation));
        PageHost.Children.Add(InfoCard("No simulated operation", "No controls are provided here that could imply encryption, key storage, or messaging succeeded."));
    }

    private void AddHistory(string operation, string status, ulong bytes)
    {
        _history.Add(new HistoryEntry(operation, status, bytes, DateTimeOffset.Now));
        if (_history.Count > 100)
            _history.RemoveAt(0);
    }

    private static Control MakeHistoryStatus(string text, int column) =>
        new TextBlock
        {
            Text = text,
            Foreground = Brush.Parse(text switch
            {
                "Completed" => "#15803D",
                "Cancelled" => "#A16207",
                _ => "#B91C1C",
            }),
            FontSize = 12,
            VerticalAlignment = Avalonia.Layout.VerticalAlignment.Center,
            Margin = new Thickness(12, 0),
            [Grid.ColumnProperty] = column,
        };

    private static Control Heading(string title, string subtitle) =>
        new StackPanel
        {
            Spacing = 6,
            Children =
            {
                new TextBlock { Text = title, FontSize = 28, FontWeight = FontWeight.Bold, Foreground = Brush.Parse("#172033") },
                new TextBlock { Text = subtitle, FontSize = 14, Foreground = Brush.Parse("#64748B"), TextWrapping = TextWrapping.Wrap },
            },
        };

    private static Control Warning(string message) =>
        new Border
        {
            Background = Brush.Parse("#FFF7E6"),
            BorderBrush = Brush.Parse("#F5D79C"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(15, 12),
            Child = new TextBlock
            {
                Text = message,
                Foreground = Brush.Parse("#854D0E"),
                FontSize = 13,
                TextWrapping = TextWrapping.Wrap,
            },
        };

    private static Border InfoCard(string title, string message)
    {
        var content = new StackPanel { Spacing = 7 };
        content.Children.Add(new TextBlock { Text = title, FontSize = 15, FontWeight = FontWeight.SemiBold, Foreground = Brush.Parse("#172033") });
        content.Children.Add(new TextBlock { Text = message, FontSize = 13, Foreground = Brush.Parse("#64748B"), TextWrapping = TextWrapping.Wrap });
        return Card(content);
    }

    private static Border Card(Control? content = null) =>
        new()
        {
            Background = Brushes.White,
            BorderBrush = Brush.Parse("#E3E8F0"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(14),
            Padding = new Thickness(22),
            Child = content,
        };

    private static TextBlock FieldLabel(string label) =>
        new() { Text = label, FontSize = 13, FontWeight = FontWeight.SemiBold, Foreground = Brush.Parse("#334155") };

    private static TextBox CreatePasswordField(string automationName)
    {
        var password = new TextBox
        {
            Name = "Password",
            PlaceholderText = "Enter 1–1024 bytes",
            MinHeight = 42,
            PasswordChar = '●',
            ContextMenu = null,
        };
        password.AddHandler(InputElement.KeyDownEvent, BlockPasswordClipboard, RoutingStrategies.Tunnel);
        AutomationProperties.SetName(password, automationName);
        return password;
    }

    private static TextBox PathField(string placeholder, string name) =>
        new()
        {
            Name = name,
            PlaceholderText = placeholder,
            MinHeight = 42,
            VerticalContentAlignment = Avalonia.Layout.VerticalAlignment.Center,
            IsReadOnly = true,
        };

    private static Button ActionButton(string label) =>
        new()
        {
            Content = label,
            MinHeight = 42,
            Padding = new Thickness(16, 8),
            Background = Brush.Parse("#F1F5F9"),
            Foreground = Brush.Parse("#263247"),
            CornerRadius = new CornerRadius(8),
        };

    private static Button PrimaryButton(string label) =>
        new()
        {
            Content = label,
            MinHeight = 44,
            Padding = new Thickness(20, 9),
            Background = Brush.Parse("#2563EB"),
            Foreground = Brushes.White,
            CornerRadius = new CornerRadius(8),
            FontWeight = FontWeight.SemiBold,
        };

    private bool RejectMobileOperations()
    {
        if (!IsMobilePlatform)
            return false;

        SetStatus(
            "Mobile file access and cryptographic operations are disabled until native Rust libraries and safe scoped-storage support are integrated.",
            isError: true);
        return true;
    }

    private void SetStatus(string message, bool isError)
    {
        _statusText.Text = message;
        _statusText.Foreground = Brush.Parse(isError ? "#B91C1C" : "#166534");
    }

    private void SetNavigationEnabled(bool enabled)
    {
        FilesNavButton.IsEnabled = enabled;
        FolderNavButton.IsEnabled = enabled;
        KeysNavButton.IsEnabled = enabled;
        MessagesNavButton.IsEnabled = enabled;
        HistoryNavButton.IsEnabled = enabled;
        SettingsNavButton.IsEnabled = enabled;
    }

    private static string FormatBytes(ulong bytes)
    {
        string[] units = ["B", "KiB", "MiB", "GiB", "TiB"];
        var value = (double)bytes;
        var unit = 0;
        while (value >= 1024 && unit < units.Length - 1)
        {
            value /= 1024;
            unit++;
        }
        return $"{value:0.##} {units[unit]}";
    }

    private sealed class UiProgress<T>(Action<T> update) : IProgress<T>
    {
        private readonly object _gate = new();
        private readonly SynchronizationContext? _context = SynchronizationContext.Current;
        private bool _hasLatest;
        private T _latest = default!;

        public void Report(T value)
        {
            lock (_gate)
            {
                _latest = value;
                _hasLatest = true;
            }

            if (_context is null || ReferenceEquals(SynchronizationContext.Current, _context))
                update(value);
            else
                _context.Post(state => update((T)state!), value);
        }

        public bool TryGetLatest(out T value)
        {
            lock (_gate)
            {
                value = _latest;
                return _hasLatest;
            }
        }
    }

    private sealed record HistoryEntry(string Operation, string Status, ulong Bytes, DateTimeOffset When);
}
