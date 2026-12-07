/// Result and progress types shared by the native engine adapter and the UI.
library;

/// Outcome of a native operation, mapped from the stable C ABI status codes.
enum EngineFailure {
  none(0, 'Success'),
  invalidArgument(1, 'Invalid path, password, or key material.'),
  ioFailure(2, 'The operating system rejected a file operation.'),
  outputExists(3, 'The destination already exists. Choose a new name.'),
  authenticationFailure(
    4,
    'Authentication failed. The password is wrong, or the container was '
    'modified, truncated, or reordered.',
  ),
  resourceLimit(5, 'A configured safety limit was exceeded.'),
  unsupportedProfile(6, 'This container uses an unsupported profile.'),
  cryptoFailure(7, 'The cryptographic operation failed.'),
  publicationDurabilityFailure(
    8,
    'The output was written but could not be durably published.',
  ),
  cancelled(9, 'The operation was cancelled.'),
  internalFailure(255, 'The native engine reported an internal failure.');

  const EngineFailure(this.code, this.message);

  final int code;
  final String message;

  bool get isSuccess => this == EngineFailure.none;

  static EngineFailure fromCode(int code) {
    for (final EngineFailure value in EngineFailure.values) {
      if (value.code == code) {
        return value;
      }
    }
    return EngineFailure.internalFailure;
  }
}

/// Progress reported after a complete chunk or committed file.
final class OperationProgress {
  const OperationProgress({
    required this.bytesProcessed,
    required this.totalBytes,
    this.filesCompleted = 0,
    this.filesTotal = 0,
  });

  final int bytesProcessed;

  /// `-1` means the engine has not authenticated the total yet.
  final int totalBytes;
  final int filesCompleted;
  final int filesTotal;

  bool get hasTotal => totalBytes > 0;

  double? get fraction {
    if (!hasTotal) {
      return null;
    }
    final double value = bytesProcessed / totalBytes;
    return value.clamp(0.0, 1.0);
  }

  String get byteLabel {
    final String processed = formatBytes(bytesProcessed);
    if (!hasTotal) {
      return processed;
    }
    return '$processed of ${formatBytes(totalBytes)}';
  }

  String get fileLabel => filesTotal > 0
      ? '$filesCompleted of $filesTotal files'
      : '$filesCompleted files';
}

String formatBytes(int bytes) {
  const List<String> units = <String>['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  double value = bytes.toDouble();
  int unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return unit == 0
      ? '${value.toStringAsFixed(0)} ${units[unit]}'
      : '${value.toStringAsFixed(1)} ${units[unit]}';
}

/// Result of one native operation.
final class EngineResult {
  const EngineResult({
    required this.failure,
    this.detail,
    this.bytesProcessed = 0,
    this.filesCompleted = 0,
  });

  const EngineResult.success()
    : failure = EngineFailure.none,
      detail = null,
      bytesProcessed = 0,
      filesCompleted = 0;

  final EngineFailure failure;
  final String? detail;
  final int bytesProcessed;
  final int filesCompleted;

  bool get isSuccess => failure.isSuccess;

  String get message => detail ?? failure.message;
}

/// Cooperative cancellation token. Calling [cancel] asks the native engine to
/// stop after the current chunk; already published files remain valid.
final class OperationCancellation {
  void Function()? _onCancel;
  bool _requested = false;

  bool get isCancelled => _requested;

  void cancel() {
    if (_requested) {
      return;
    }
    _requested = true;
    _onCancel?.call();
  }

  void attach(void Function() onCancel) {
    _onCancel = onCancel;
    if (_requested) {
      onCancel();
    }
  }

  void detach() {
    _onCancel = null;
  }
}
