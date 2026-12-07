import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:isolate';
import 'dart:typed_data';

import 'native_allocator.dart';
import 'native_library.dart';
import 'operation_models.dart';

/// ABI version exported by the Rust crate (`1.1`).
const int aegisAbiVersion = 0x00010001;
const int _abiMajor = 1;
const int _abiMinor = 1;
const int _maxPasswordLength = 1024;

typedef _ApiVersionC = Uint32 Function();
typedef _ApiVersionDart = int Function();

typedef _ProgressC = Uint8 Function(Uint64, Uint64, Pointer<Void>);
typedef _FolderProgressC = Uint8 Function(
  Uint64,
  Uint64,
  Uint64,
  Uint64,
  Pointer<Void>,
);

typedef _EncryptFileC = Int32 Function(
  Pointer<Uint8>,
  Size,
  Pointer<Uint8>,
  Size,
  Pointer<Uint8>,
  Size,
  Uint32,
  Pointer<NativeFunction<_ProgressC>>,
  Pointer<Void>,
);
typedef _EncryptFileDart = int Function(
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  int,
  Pointer<NativeFunction<_ProgressC>>,
  Pointer<Void>,
);

typedef _DecryptFileC = Int32 Function(
  Pointer<Uint8>,
  Size,
  Pointer<Uint8>,
  Size,
  Pointer<Uint8>,
  Size,
  Pointer<NativeFunction<_ProgressC>>,
  Pointer<Void>,
);
typedef _DecryptFileDart = int Function(
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<NativeFunction<_ProgressC>>,
  Pointer<Void>,
);

typedef _EncryptFolderC = Int32 Function(
  Pointer<Uint8>,
  Size,
  Pointer<Uint8>,
  Size,
  Pointer<Uint8>,
  Size,
  Uint32,
  Pointer<NativeFunction<_FolderProgressC>>,
  Pointer<Void>,
);
typedef _EncryptFolderDart = int Function(
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  int,
  Pointer<NativeFunction<_FolderProgressC>>,
  Pointer<Void>,
);

typedef _DecryptFolderC = Int32 Function(
  Pointer<Uint8>,
  Size,
  Pointer<Uint8>,
  Size,
  Pointer<Uint8>,
  Size,
  Pointer<NativeFunction<_FolderProgressC>>,
  Pointer<Void>,
);
typedef _DecryptFolderDart = int Function(
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<Uint8>,
  int,
  Pointer<NativeFunction<_FolderProgressC>>,
  Pointer<Void>,
);

final class _Bindings {
  _Bindings(DynamicLibrary library)
    : apiVersion = library.lookupFunction<_ApiVersionC, _ApiVersionDart>(
        'aegis_api_version',
      ),
      encryptFile = library.lookupFunction<_EncryptFileC, _EncryptFileDart>(
        'aegis_encrypt_file_password_with_progress',
      ),
      decryptFile = library.lookupFunction<_DecryptFileC, _DecryptFileDart>(
        'aegis_decrypt_file_password_with_progress',
      ),
      encryptFolder = library
          .lookupFunction<_EncryptFolderC, _EncryptFolderDart>(
            'aegis_encrypt_folder_password_with_progress',
          ),
      decryptFolder = library
          .lookupFunction<_DecryptFolderC, _DecryptFolderDart>(
            'aegis_decrypt_folder_password_with_progress',
          );

  final _ApiVersionDart apiVersion;
  final _EncryptFileDart encryptFile;
  final _DecryptFileDart decryptFile;
  final _EncryptFolderDart encryptFolder;
  final _DecryptFolderDart decryptFolder;
}

/// Whether the native engine can be used in this process.
enum EngineAvailability {
  loading,
  ready,
  libraryMissing,
  abiMismatch,
  unsupportedPlatform,
}

/// Human-readable engine state used by the shell and the operation screens.
final class EngineInfo {
  const EngineInfo({
    required this.availability,
    required this.message,
    this.libraryPath,
    this.abiVersion,
    this.searchedPaths = const <String>[],
  });

  const EngineInfo.loading()
    : availability = EngineAvailability.loading,
      message = 'Loading the AegisCrypt Rust engineâ€¦',
      libraryPath = null,
      abiVersion = null,
      searchedPaths = const <String>[];

  final EngineAvailability availability;
  final String message;
  final String? libraryPath;
  final int? abiVersion;
  final List<String> searchedPaths;

  bool get isReady => availability == EngineAvailability.ready;

  String get label => switch (availability) {
    EngineAvailability.loading => 'Checking engine',
    EngineAvailability.ready => 'Engine ready',
    EngineAvailability.libraryMissing => 'Engine not found',
    EngineAvailability.abiMismatch => 'ABI mismatch',
    EngineAvailability.unsupportedPlatform => 'Platform unsupported',
  };

  String get abiLabel {
    final int? version = abiVersion;
    if (version == null) {
      return 'C ABI $_abiMajor.$_abiMinor (expected)';
    }
    return 'C ABI ${version >> 16}.${version & 0xFFFF}';
  }
}

/// Result of a load attempt. [engine] is non-null only when the ABI matches.
final class EngineLoadResult {
  const EngineLoadResult({required this.info, this.engine});

  final EngineInfo info;
  final AegisEngine? engine;
}

/// Thin, safe wrapper around the versioned `aegis-ffi` C ABI.
///
/// Every operation runs on a worker isolate so large files do not block the
/// Flutter UI. Progress is forwarded over a port and cancellation flips a
/// shared native word that the Rust callback checks after each chunk.
final class AegisEngine {
  AegisEngine._(this._info);

  final EngineInfo _info;

  EngineInfo get info => _info;

  static EngineLoadResult load({String? libraryPath}) {
    final String? resolved = libraryPath ?? NativeLibraryLocator.find();
    final List<String> searched = NativeLibraryLocator.candidates();
    if (resolved == null) {
      return EngineLoadResult(
        info: EngineInfo(
          availability: EngineAvailability.libraryMissing,
          message:
              'The native engine library (${NativeLibraryLocator.fileName}) was '
              'not found. Build it with tool/build_native and place it next to '
              'the executable.',
          searchedPaths: searched,
        ),
      );
    }

    try {
      final DynamicLibrary library = DynamicLibrary.open(resolved);
      final _Bindings bindings = _Bindings(library);
      final int version = bindings.apiVersion();
      final int major = version >> 16;
      final int minor = version & 0xFFFF;
      if (major != _abiMajor || minor < _abiMinor) {
        return EngineLoadResult(
          info: EngineInfo(
            availability: EngineAvailability.abiMismatch,
            message:
                'The native engine exports ABI $major.$minor but this build '
                'requires $_abiMajor.$_abiMinor.',
            libraryPath: resolved,
            abiVersion: version,
            searchedPaths: searched,
          ),
        );
      }
      final EngineInfo info = EngineInfo(
        availability: EngineAvailability.ready,
        message: 'Native Rust engine loaded and ABI verified.',
        libraryPath: resolved,
        abiVersion: version,
        searchedPaths: searched,
      );
      return EngineLoadResult(info: info, engine: AegisEngine._(info));
    } on Object catch (error) {
      return EngineLoadResult(
        info: EngineInfo(
          availability: EngineAvailability.libraryMissing,
          message: 'Could not load the native engine at $resolved: $error',
          libraryPath: resolved,
          searchedPaths: searched,
        ),
      );
    }
  }

  Future<EngineResult> encryptFile({
    required String inputPath,
    required String outputPath,
    required String password,
    int chunkSize = 0,
    OperationCancellation? cancellation,
    void Function(OperationProgress)? onProgress,
  }) {
    return _run(
      kind: _OperationKind.fileEncrypt,
      inputPath: inputPath,
      outputPath: outputPath,
      password: password,
      chunkSize: chunkSize,
      cancellation: cancellation,
      onProgress: onProgress,
    );
  }

  Future<EngineResult> decryptFile({
    required String inputPath,
    required String outputPath,
    required String password,
    OperationCancellation? cancellation,
    void Function(OperationProgress)? onProgress,
  }) {
    return _run(
      kind: _OperationKind.fileDecrypt,
      inputPath: inputPath,
      outputPath: outputPath,
      password: password,
      cancellation: cancellation,
      onProgress: onProgress,
    );
  }

  Future<EngineResult> encryptFolder({
    required String inputPath,
    required String outputPath,
    required String password,
    int chunkSize = 0,
    OperationCancellation? cancellation,
    void Function(OperationProgress)? onProgress,
  }) {
    return _run(
      kind: _OperationKind.folderEncrypt,
      inputPath: inputPath,
      outputPath: outputPath,
      password: password,
      chunkSize: chunkSize,
      cancellation: cancellation,
      onProgress: onProgress,
    );
  }

  Future<EngineResult> decryptFolder({
    required String inputPath,
    required String outputPath,
    required String password,
    OperationCancellation? cancellation,
    void Function(OperationProgress)? onProgress,
  }) {
    return _run(
      kind: _OperationKind.folderDecrypt,
      inputPath: inputPath,
      outputPath: outputPath,
      password: password,
      cancellation: cancellation,
      onProgress: onProgress,
    );
  }

  Future<EngineResult> _run({
    required _OperationKind kind,
    required String inputPath,
    required String outputPath,
    required String password,
    int chunkSize = 0,
    OperationCancellation? cancellation,
    void Function(OperationProgress)? onProgress,
  }) async {
    if (!kind.isFolder && chunkSize < 0) {
      return const EngineResult(
        failure: EngineFailure.invalidArgument,
        detail: 'The chunk size must not be negative.',
      );
    }
    final Uint8List passwordBytes = Uint8List.fromList(utf8.encode(password));
    if (passwordBytes.isEmpty) {
      return const EngineResult(
        failure: EngineFailure.invalidArgument,
        detail: 'Enter a password before starting the operation.',
      );
    }
    if (passwordBytes.length > _maxPasswordLength) {
      return const EngineResult(
        failure: EngineFailure.invalidArgument,
        detail: 'The password exceeds the 1024-byte v1 limit.',
      );
    }

    final _CancelFlag flag = _CancelFlag.allocate();
    cancellation?.attach(flag.raise);
    final ReceivePort progressPort = ReceivePort();
    final ReceivePort resultPort = ReceivePort();
    final Completer<EngineResult> completer = Completer<EngineResult>();

    final StreamSubscription<dynamic> progressSubscription = progressPort
        .listen((dynamic message) {
          if (onProgress == null || message is! List<dynamic>) {
            return;
          }
          onProgress(
            OperationProgress(
              bytesProcessed: message[0] as int,
              totalBytes: message[1] as int,
              filesCompleted: message.length > 2 ? message[2] as int : 0,
              filesTotal: message.length > 3 ? message[3] as int : 0,
            ),
          );
        });

    final StreamSubscription<dynamic> resultSubscription = resultPort.listen((
      dynamic message,
    ) {
      if (completer.isCompleted) {
        return;
      }
      completer.complete(_decodeWorkerResult(message));
    });

    final _WorkerRequest request = _WorkerRequest(
      libraryPath: _info.libraryPath!,
      kind: kind.index,
      inputPath: inputPath,
      outputPath: outputPath,
      password: passwordBytes,
      chunkSize: chunkSize,
      cancelAddress: flag.address,
      progressPort: progressPort.sendPort,
      resultPort: resultPort.sendPort,
    );

    Isolate? isolate;
    try {
      isolate = await Isolate.spawn(
        _workerEntry,
        request,
        debugName: 'aegis-engine-${kind.name}',
      );
      return await completer.future;
    } on Object catch (error) {
      return EngineResult(
        failure: EngineFailure.internalFailure,
        detail: 'Could not start the native engine worker: $error',
      );
    } finally {
      cancellation?.detach();
      passwordBytes.fillRange(0, passwordBytes.length, 0);
      flag.dispose();
      isolate?.kill(priority: Isolate.immediate);
      await progressSubscription.cancel();
      await resultSubscription.cancel();
      progressPort.close();
      resultPort.close();
    }
  }
}

final class _CancelFlag {
  _CancelFlag(this._pointer);

  final Pointer<Uint32> _pointer;

  static _CancelFlag allocate() {
    final Pointer<Uint32> pointer = NativeAllocator.allocate(sizeOf<Uint32>())
        .cast<Uint32>();
    pointer.value = 0;
    return _CancelFlag(pointer);
  }

  int get address => _pointer.address;

  void raise() => _pointer.value = 1;

  void dispose() => NativeAllocator.free(_pointer.cast<Void>());
}

enum _OperationKind {
  fileEncrypt,
  fileDecrypt,
  folderEncrypt,
  folderDecrypt;

  bool get isFolder =>
      this == _OperationKind.folderEncrypt ||
      this == _OperationKind.folderDecrypt;
}

final class _WorkerRequest {
  const _WorkerRequest({
    required this.libraryPath,
    required this.kind,
    required this.inputPath,
    required this.outputPath,
    required this.password,
    required this.chunkSize,
    required this.cancelAddress,
    required this.progressPort,
    required this.resultPort,
  });

  final String libraryPath;
  final int kind;
  final String inputPath;
  final String outputPath;
  final Uint8List password;
  final int chunkSize;
  final int cancelAddress;
  final SendPort progressPort;
  final SendPort resultPort;
}

void _workerEntry(_WorkerRequest request) {
  try {
    final DynamicLibrary library = DynamicLibrary.open(request.libraryPath);
    final _Bindings bindings = _Bindings(library);
    request.resultPort.send(_perform(bindings, request));
  } on Object catch (error) {
    request.resultPort.send(<Object?>[
      EngineFailure.internalFailure.code,
      'Native worker failed: $error',
    ]);
  }
}

List<Object?> _perform(_Bindings bindings, _WorkerRequest request) {
  final Pointer<Uint32> cancel = Pointer<Uint32>.fromAddress(
    request.cancelAddress,
  );
  Pointer<Uint8> input = nullptr;
  Pointer<Uint8> output = nullptr;
  Pointer<Uint8> password = nullptr;
  NativeCallable<_ProgressC>? fileProgress;
  NativeCallable<_FolderProgressC>? folderProgress;
  int inputLength = 0;
  int outputLength = 0;
  int passwordLength = 0;

  try {
    final Uint8List inputBytes = Uint8List.fromList(
      utf8.encode(request.inputPath),
    );
    final Uint8List outputBytes = Uint8List.fromList(
      utf8.encode(request.outputPath),
    );
    inputLength = inputBytes.length;
    outputLength = outputBytes.length;
    passwordLength = request.password.length;
    input = NativeAllocator.copyBytes(inputBytes);
    output = NativeAllocator.copyBytes(outputBytes);
    password = NativeAllocator.copyBytes(request.password);

    final _OperationKind kind = _OperationKind.values[request.kind];
    final int status;
    switch (kind) {
      case _OperationKind.fileEncrypt:
        fileProgress = NativeCallable<_ProgressC>.isolateLocal((
          int processed,
          int total,
          Pointer<Void> context,
        ) {
          request.progressPort.send(<int>[processed, _normalizeTotal(total)]);
          return cancel.value != 0 ? 0 : 1;
        }, exceptionalReturn: 1);
        status = bindings.encryptFile(
          input,
          inputLength,
          output,
          outputLength,
          password,
          passwordLength,
          request.chunkSize,
          fileProgress.nativeFunction,
          nullptr,
        );
      case _OperationKind.fileDecrypt:
        fileProgress = NativeCallable<_ProgressC>.isolateLocal((
          int processed,
          int total,
          Pointer<Void> context,
        ) {
          request.progressPort.send(<int>[processed, _normalizeTotal(total)]);
          return cancel.value != 0 ? 0 : 1;
        }, exceptionalReturn: 1);
        status = bindings.decryptFile(
          input,
          inputLength,
          output,
          outputLength,
          password,
          passwordLength,
          fileProgress.nativeFunction,
          nullptr,
        );
      case _OperationKind.folderEncrypt:
        folderProgress = NativeCallable<_FolderProgressC>.isolateLocal((
          int filesCompleted,
          int filesTotal,
          int processed,
          int total,
          Pointer<Void> context,
        ) {
          request.progressPort.send(<int>[
            processed,
            _normalizeTotal(total),
            filesCompleted,
            filesTotal,
          ]);
          return cancel.value != 0 ? 0 : 1;
        }, exceptionalReturn: 1);
        status = bindings.encryptFolder(
          input,
          inputLength,
          output,
          outputLength,
          password,
          passwordLength,
          request.chunkSize,
          folderProgress.nativeFunction,
          nullptr,
        );
      case _OperationKind.folderDecrypt:
        folderProgress = NativeCallable<_FolderProgressC>.isolateLocal((
          int filesCompleted,
          int filesTotal,
          int processed,
          int total,
          Pointer<Void> context,
        ) {
          request.progressPort.send(<int>[
            processed,
            _normalizeTotal(total),
            filesCompleted,
            filesTotal,
          ]);
          return cancel.value != 0 ? 0 : 1;
        }, exceptionalReturn: 1);
        status = bindings.decryptFolder(
          input,
          inputLength,
          output,
          outputLength,
          password,
          passwordLength,
          folderProgress.nativeFunction,
          nullptr,
        );
    }

    final EngineFailure failure = EngineFailure.fromCode(status);
    return <Object?>[failure.code, failure.isSuccess ? null : failure.message];
  } finally {
    fileProgress?.close();
    folderProgress?.close();
    NativeAllocator.zeroAndFree(input, inputLength);
    NativeAllocator.zeroAndFree(output, outputLength);
    NativeAllocator.zeroAndFree(password, passwordLength);
    if (request.password.isNotEmpty) {
      request.password.fillRange(0, request.password.length, 0);
    }
  }
}

/// `u64::MAX` arrives as a signed value on some platforms; treat it as unknown.
int _normalizeTotal(int total) => total < 0 ? -1 : total;

EngineResult _decodeWorkerResult(dynamic message) {
  if (message is! List<Object?> || message.length < 2) {
    return const EngineResult(
      failure: EngineFailure.internalFailure,
      detail: 'The native worker returned an unexpected response.',
    );
  }
  final int code = message[0] as int;
  final EngineFailure failure = EngineFailure.fromCode(code);
  final Object? detail = message[1];
  return EngineResult(
    failure: failure,
    detail: detail is String ? detail : null,
  );
}
