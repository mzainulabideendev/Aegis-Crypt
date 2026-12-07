import 'package:flutter/material.dart';

import '../../core/engine/aegis_engine.dart';
import '../../core/engine/engine_controller.dart';
import '../../core/engine/native_file_dialog.dart';
import '../../core/engine/operation_models.dart';
import '../../widgets/page_frame.dart';
import '../../widgets/status_badge.dart';

/// Which native operation a [FileOperationScreen] performs.
enum FileOperationMode {
  encryptFile,
  decryptFile,
  encryptFolder,
  decryptFolder;

  bool get isFolder =>
      this == FileOperationMode.encryptFolder ||
      this == FileOperationMode.decryptFolder;

  bool get isEncrypt =>
      this == FileOperationMode.encryptFile ||
      this == FileOperationMode.encryptFolder;

  String get pageKey => switch (this) {
    FileOperationMode.encryptFile => 'encrypt-files',
    FileOperationMode.decryptFile => 'decrypt-files',
    FileOperationMode.encryptFolder => 'encrypt-folders',
    FileOperationMode.decryptFolder => 'decrypt-folders',
  };

  String get eyebrow => isFolder ? 'Folders' : 'Files';

  String get title => switch (this) {
    FileOperationMode.encryptFile => 'Encrypt Files',
    FileOperationMode.decryptFile => 'Decrypt Files',
    FileOperationMode.encryptFolder => 'Encrypt Folders',
    FileOperationMode.decryptFolder => 'Decrypt Folders',
  };

  String get actionLabel => switch (this) {
    FileOperationMode.encryptFile => 'Encrypt file',
    FileOperationMode.decryptFile => 'Decrypt file',
    FileOperationMode.encryptFolder => 'Encrypt folder',
    FileOperationMode.decryptFolder => 'Decrypt folder',
  };

  String get inputLabel => isFolder
      ? 'Source folder'
      : (isEncrypt ? 'Source file' : 'Container file');

  String get outputLabel => isFolder
      ? 'Destination folder'
      : (isEncrypt ? 'Container output' : 'Plaintext output');

  String get description => switch (this) {
    FileOperationMode.encryptFile =>
      'Encrypt one file with the linked Rust engine. Each container receives '
          'a fresh random data key, Argon2id password wrapping, and '
          'authenticated chunk encryption.',
    FileOperationMode.decryptFile =>
      'Recover plaintext only after every record, the encrypted manifest, and '
          'the exact end of file authenticate. Wrong passwords and modified '
          'containers fail closed.',
    FileOperationMode.encryptFolder =>
      'Recursively encrypt every regular file into an independent container. '
          'Relative paths are stored inside each authenticated manifest.',
    FileOperationMode.decryptFolder =>
      'Rebuild a directory tree from independently authenticated containers. '
          'Unsafe relative paths are rejected before any file is created.',
  };

  String get iconName => switch (this) {
    FileOperationMode.encryptFile => 'lock',
    FileOperationMode.decryptFile => 'unlock',
    FileOperationMode.encryptFolder => 'folder-lock',
    FileOperationMode.decryptFolder => 'folder-open',
  };
}

/// Real, engine-backed operation screen shared by the four file/folder pages.
///
/// The screen never pretends an operation succeeded: every result comes from
/// the native C ABI, and the destination is only reported after the engine
/// publishes an authenticated output.
class FileOperationScreen extends StatefulWidget {
  const FileOperationScreen({
    super.key,
    required this.mode,
    required this.engineController,
    this.initialInputPath,
  });

  final FileOperationMode mode;
  final EngineController engineController;
  final String? initialInputPath;

  @override
  State<FileOperationScreen> createState() => _FileOperationScreenState();
}

class _FileOperationScreenState extends State<FileOperationScreen> {
  final TextEditingController _input = TextEditingController();
  final TextEditingController _output = TextEditingController();
  final TextEditingController _password = TextEditingController();
  final TextEditingController _confirm = TextEditingController();

  OperationCancellation? _cancellation;
  OperationProgress? _progress;
  EngineResult? _result;
  bool _busy = false;
  bool _cancelling = false;
  String? _validationError;
  bool _obscurePassword = true;

  FileOperationMode get _mode => widget.mode;

  @override
  void initState() {
    super.initState();
    if (widget.initialInputPath != null) {
      _input.text = widget.initialInputPath!;
      _suggestOutput();
    }
  }

  @override
  void dispose() {
    _input.dispose();
    _output.dispose();
    _password.dispose();
    _confirm.dispose();
    super.dispose();
  }

  void _suggestOutput() {
    final String input = _input.text.trim();
    if (input.isEmpty || _output.text.trim().isNotEmpty) {
      return;
    }
    if (_mode.isEncrypt) {
      _output.text = '$input.agc';
    } else if (input.toLowerCase().endsWith('.agc')) {
      _output.text = input.substring(0, input.length - 4);
    } else if (_mode.isFolder) {
      _output.text = '$input.restored';
    } else {
      _output.text = '$input.restored';
    }
  }

  Future<void> _pickInput() async {
    try {
      final String? selected = _mode.isFolder
          ? await NativeFileDialog.pickDirectory(title: 'Select a folder')
          : await NativeFileDialog.pickFile(
              title: _mode.isEncrypt
                  ? 'Select a file to encrypt'
                  : 'Select a container',
            );
      if (selected == null || !mounted) {
        return;
      }
      setState(() {
        _input.text = selected;
        _suggestOutput();
      });
    } on Object catch (error) {
      if (mounted) {
        setState(() => _validationError = '$error');
      }
    }
  }

  Future<void> _pickOutput() async {
    try {
      final String? selected = _mode.isFolder
          ? await NativeFileDialog.pickDirectory(
              title: _mode.isEncrypt
                  ? 'Select a new destination folder'
                  : 'Select a destination folder',
            )
          : await NativeFileDialog.pickFile(
              title: _mode.isEncrypt
                  ? 'Choose the container path'
                  : 'Choose the output path',
              save: true,
              suggestedName: _output.text.trim().isEmpty
                  ? null
                  : _output.text.trim(),
            );
      if (selected == null || !mounted) {
        return;
      }
      setState(() => _output.text = selected);
    } on Object catch (error) {
      if (mounted) {
        setState(() => _validationError = '$error');
      }
    }
  }

  String? _validate(AegisEngine? engine) {
    if (engine == null) {
      return 'The Rust engine is not available. See the engine status above.';
    }
    if (_input.text.trim().isEmpty) {
      return 'Choose a ${_mode.isFolder ? 'source folder' : 'source file'}.';
    }
    if (_output.text.trim().isEmpty) {
      return 'Choose a destination.';
    }
    if (_input.text.trim() == _output.text.trim()) {
      return 'The source and destination must be different.';
    }
    if (_password.text.isEmpty) {
      return 'Enter the password for this operation.';
    }
    if (_mode.isEncrypt && _password.text != _confirm.text) {
      return 'The password confirmation does not match.';
    }
    return null;
  }

  Future<void> _run() async {
    if (_busy) {
      return;
    }
    final AegisEngine? engine = widget.engineController.engine;
    final String? validation = _validate(engine);
    if (validation != null) {
      setState(() {
        _validationError = validation;
        _result = null;
      });
      return;
    }

    final OperationCancellation cancellation = OperationCancellation();
    setState(() {
      _busy = true;
      _cancelling = false;
      _validationError = null;
      _result = null;
      _progress = null;
      _cancellation = cancellation;
    });

    EngineResult result;
    try {
      result = switch (_mode) {
        FileOperationMode.encryptFile => await engine!.encryptFile(
          inputPath: _input.text.trim(),
          outputPath: _output.text.trim(),
          password: _password.text,
          cancellation: cancellation,
          onProgress: _onProgress,
        ),
        FileOperationMode.decryptFile => await engine!.decryptFile(
          inputPath: _input.text.trim(),
          outputPath: _output.text.trim(),
          password: _password.text,
          cancellation: cancellation,
          onProgress: _onProgress,
        ),
        FileOperationMode.encryptFolder => await engine!.encryptFolder(
          inputPath: _input.text.trim(),
          outputPath: _output.text.trim(),
          password: _password.text,
          cancellation: cancellation,
          onProgress: _onProgress,
        ),
        FileOperationMode.decryptFolder => await engine!.decryptFolder(
          inputPath: _input.text.trim(),
          outputPath: _output.text.trim(),
          password: _password.text,
          cancellation: cancellation,
          onProgress: _onProgress,
        ),
      };
    } on Object catch (error) {
      result = EngineResult(
        failure: EngineFailure.internalFailure,
        detail: '$error',
      );
    } finally {
      _password.clear();
      _confirm.clear();
    }

    if (!mounted) {
      return;
    }
    setState(() {
      _busy = false;
      _cancelling = false;
      _cancellation = null;
      _result = result;
      if (result.isSuccess && _progress != null) {
        _progress = OperationProgress(
          bytesProcessed: _progress!.bytesProcessed,
          totalBytes: _progress!.totalBytes,
          filesCompleted: _progress!.filesCompleted,
          filesTotal: _progress!.filesTotal,
        );
      }
    });
  }

  void _onProgress(OperationProgress progress) {
    if (!mounted) {
      return;
    }
    setState(() => _progress = progress);
  }

  void _cancel() {
    if (!_busy || _cancelling) {
      return;
    }
    setState(() => _cancelling = true);
    _cancellation?.cancel();
  }

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return AnimatedBuilder(
      animation: widget.engineController,
      builder: (BuildContext context, Widget? child) {
        final EngineInfo info = widget.engineController.info;
        return PageFrame(
          children: <Widget>[
            PageHeader(
              eyebrow: _mode.eyebrow,
              title: _mode.title,
              titleKey: Key('page-title-${_mode.pageKey}'),
              description: _mode.description,
              actions: <Widget>[
                StatusBadge(
                  label: info.label,
                  tone: info.isReady ? BadgeTone.success : BadgeTone.warning,
                  icon: info.isReady
                      ? Icons.check_circle_outline_rounded
                      : Icons.link_off_rounded,
                ),
                StatusBadge(
                  label: info.abiLabel,
                  tone: BadgeTone.info,
                  dense: true,
                ),
              ],
            ),
            const SizedBox(height: 22),
            if (!info.isReady) ...<Widget>[
              StatusBanner(
                title: 'Engine unavailable — no operation can run',
                message: info.message,
                tone: BadgeTone.warning,
                icon: Icons.extension_off_outlined,
                action: Align(
                  alignment: Alignment.centerLeft,
                  child: OutlinedButton.icon(
                    onPressed: widget.engineController.refresh,
                    icon: const Icon(Icons.refresh_rounded, size: 18),
                    label: const Text('Re-check engine'),
                  ),
                ),
              ),
              const SizedBox(height: 18),
            ] else ...<Widget>[
              StatusBanner(
                title: 'Native Rust engine linked',
                message:
                    'Operations run through the versioned ${info.abiLabel} '
                    'interface and are executed on a worker isolate with '
                    'chunk-level '
                    'cancellation. The source is never deleted or modified.',
                tone: BadgeTone.success,
                icon: Icons.memory_rounded,
              ),
              const SizedBox(height: 18),
            ],
            _buildForm(context, info),
            const SizedBox(height: 18),
            _buildContract(theme),
          ],
        );
      },
    );
  }

  Widget _buildForm(BuildContext context, EngineInfo info) {
    final ThemeData theme = Theme.of(context);
    final bool enabled = info.isReady && !_busy;
    return SurfaceCard(
      padding: const EdgeInsets.all(24),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Text(
            'Operation',
            style: theme.textTheme.titleMedium?.copyWith(
              fontWeight: FontWeight.w700,
            ),
          ),
          const SizedBox(height: 16),
          _PathField(
            key: const Key('input-field'),
            controller: _input,
            label: _mode.inputLabel,
            hint: _mode.isFolder ? r'C:\path\to\folder' : r'C:\path\to\file',
            enabled: enabled,
            icon: _mode.isFolder
                ? Icons.folder_outlined
                : Icons.description_outlined,
            fieldKey: const Key('input-path'),
            onBrowse: enabled ? _pickInput : null,
            onChanged: (_) => _suggestOutput(),
          ),
          const SizedBox(height: 14),
          _PathField(
            key: const Key('output-field'),
            controller: _output,
            label: _mode.outputLabel,
            hint: _mode.isFolder
                ? r'C:\path\to\new-folder'
                : r'C:\path\to\output',
            enabled: enabled,
            icon: Icons.save_outlined,
            fieldKey: const Key('output-path'),
            onBrowse: enabled ? _pickOutput : null,
          ),
          const SizedBox(height: 14),
          TextField(
            key: const Key('password'),
            controller: _password,
            enabled: enabled,
            obscureText: _obscurePassword,
            autocorrect: false,
            enableSuggestions: false,
            decoration: InputDecoration(
              labelText: 'Password',
              helperText: _mode.isEncrypt
                  ? 'Used only to wrap this container’s key. Cleared after the run.'
                  : 'The password is passed to the native engine and cleared after the run.',
              suffixIcon: IconButton(
                tooltip: _obscurePassword ? 'Show password' : 'Hide password',
                onPressed: () =>
                    setState(() => _obscurePassword = !_obscurePassword),
                icon: Icon(
                  _obscurePassword
                      ? Icons.visibility_outlined
                      : Icons.visibility_off_outlined,
                ),
              ),
            ),
          ),
          if (_mode.isEncrypt) ...<Widget>[
            const SizedBox(height: 14),
            TextField(
              key: const Key('confirm-password'),
              controller: _confirm,
              enabled: enabled,
              obscureText: _obscurePassword,
              autocorrect: false,
              enableSuggestions: false,
              decoration: const InputDecoration(labelText: 'Confirm password'),
            ),
          ],
          if (_validationError != null) ...<Widget>[
            const SizedBox(height: 14),
            Text(
              _validationError!,
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.error,
                fontWeight: FontWeight.w600,
              ),
            ),
          ],
          const SizedBox(height: 18),
          if (_busy) ...<Widget>[
            LinearProgressIndicator(
              value: _progress?.fraction,
              minHeight: 6,
              borderRadius: BorderRadius.circular(999),
            ),
            const SizedBox(height: 8),
            Text(
              _cancelling
                  ? 'Cancelling after the current chunk…'
                  : '${_progress?.byteLabel ?? 'Starting…'}'
                        '${_mode.isFolder ? ' · ${_progress?.fileLabel ?? 'scanning'}' : ''}',
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
            const SizedBox(height: 14),
          ],
          Wrap(
            spacing: 12,
            runSpacing: 12,
            children: <Widget>[
              FilledButton.icon(
                key: const Key('run-operation'),
                onPressed: enabled ? _run : null,
                icon: Icon(
                  _mode.isEncrypt
                      ? Icons.lock_outline_rounded
                      : Icons.lock_open_rounded,
                  size: 18,
                ),
                label: Text(_mode.actionLabel),
              ),
              if (_busy)
                OutlinedButton.icon(
                  key: const Key('cancel-operation'),
                  onPressed: _cancelling ? null : _cancel,
                  icon: const Icon(Icons.stop_circle_outlined, size: 18),
                  label: Text(_cancelling ? 'Cancelling…' : 'Cancel'),
                ),
            ],
          ),
          if (_result != null) ...<Widget>[
            const SizedBox(height: 18),
            _ResultBanner(
              result: _result!,
              outputPath: _output.text.trim(),
              progress: _progress,
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildContract(ThemeData theme) {
    final List<String> notes = switch (_mode) {
      FileOperationMode.encryptFile => <String>[
        'Fresh random data key for each container.',
        'Argon2id v19 at 64 MiB, 3 passes, 1 lane for the v1 profile.',
        'XChaCha20-Poly1305 with authenticated headers and chunk indices.',
        'The output is published atomically and never overwrites an existing file.',
        'The source file is left untouched.',
      ],
      FileOperationMode.decryptFile => <String>[
        'Every chunk and the encrypted manifest must authenticate.',
        'Wrong passwords, tampering, truncation, reordering, and trailing bytes fail closed.',
        'Plaintext is staged privately and published only after full authentication.',
        'An existing destination is never silently replaced.',
      ],
      FileOperationMode.encryptFolder => <String>[
        'Each regular file becomes an independent authenticated container.',
        'Relative paths are encrypted inside each manifest.',
        'Symbolic links and special files are rejected by the engine.',
        'Cancellation leaves completed containers valid; the folder is partial.',
        'The source tree is never deleted automatically.',
      ],
      FileOperationMode.decryptFolder => <String>[
        'Relative paths are validated before creating any destination path.',
        'Each file is committed independently after authentication.',
        'A later failure leaves earlier files published; this is a partial recovery.',
        'Existing destination files are never silently replaced.',
      ],
    };
    return SurfaceCard(
      tint: theme.colorScheme.surfaceContainer,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(
                Icons.verified_user_outlined,
                size: 19,
                color: theme.colorScheme.primary,
              ),
              const SizedBox(width: 9),
              Text(
                'Security contract',
                style: theme.textTheme.titleSmall?.copyWith(
                  fontWeight: FontWeight.w700,
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          for (final String note in notes)
            Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Padding(
                    padding: const EdgeInsets.only(top: 5),
                    child: Icon(
                      Icons.check_rounded,
                      size: 15,
                      color: theme.colorScheme.primary,
                    ),
                  ),
                  const SizedBox(width: 9),
                  Expanded(
                    child: Text(
                      note,
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: theme.colorScheme.onSurfaceVariant,
                        height: 1.45,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          const SizedBox(height: 4),
          Text(
            'This build is an unaudited pre-release. Do not use it for '
            'irreplaceable data.',
            style: theme.textTheme.bodySmall?.copyWith(
              color: theme.colorScheme.tertiary,
              fontWeight: FontWeight.w600,
            ),
          ),
        ],
      ),
    );
  }
}

class _PathField extends StatelessWidget {
  const _PathField({
    super.key,
    required this.controller,
    required this.label,
    required this.hint,
    required this.enabled,
    required this.icon,
    required this.fieldKey,
    this.onBrowse,
    this.onChanged,
  });

  final TextEditingController controller;
  final String label;
  final String hint;
  final bool enabled;
  final IconData icon;
  final Key fieldKey;
  final VoidCallback? onBrowse;
  final ValueChanged<String>? onChanged;

  @override
  Widget build(BuildContext context) {
    return TextField(
      key: fieldKey,
      controller: controller,
      enabled: enabled,
      onChanged: onChanged,
      autocorrect: false,
      enableSuggestions: false,
      decoration: InputDecoration(
        labelText: label,
        hintText: hint,
        prefixIcon: Icon(icon),
        suffixIcon: onBrowse == null
            ? null
            : IconButton(
                tooltip: 'Browse…',
                onPressed: onBrowse,
                icon: const Icon(Icons.folder_open_rounded),
              ),
      ),
    );
  }
}

class _ResultBanner extends StatelessWidget {
  const _ResultBanner({
    required this.result,
    required this.outputPath,
    required this.progress,
  });

  final EngineResult result;
  final String outputPath;
  final OperationProgress? progress;

  @override
  Widget build(BuildContext context) {
    if (result.isSuccess) {
      final String processed = progress == null
          ? ''
          : ' ${formatBytes(progress!.bytesProcessed)} processed.';
      return StatusBanner(
        title: 'Operation completed',
        message:
            'The engine published an authenticated result at $outputPath.'
            '$processed Source files were not deleted.',
        tone: BadgeTone.success,
        icon: Icons.task_alt_rounded,
      );
    }
    final bool cancelled = result.failure == EngineFailure.cancelled;
    return StatusBanner(
      title: cancelled ? 'Operation cancelled' : 'Operation failed',
      message: cancelled
          ? 'The engine stopped after the current chunk. Any fully published '
                'files remain valid; incomplete outputs were discarded.'
          : result.message,
      tone: cancelled ? BadgeTone.warning : BadgeTone.danger,
      icon: cancelled
          ? Icons.stop_circle_outlined
          : Icons.error_outline_rounded,
    );
  }
}
