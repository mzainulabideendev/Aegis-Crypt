import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:aegiscrypt/core/engine/aegis_engine.dart';
import 'package:aegiscrypt/core/engine/operation_models.dart';
import 'package:flutter_test/flutter_test.dart';

const String _password = 'correct horse battery staple';

Uint8List _randomBytes(int length) {
  final Random random = Random.secure();
  return Uint8List.fromList(
    List<int>.generate(length, (_) => random.nextInt(256)),
  );
}

Future<void> _write(String path, Uint8List bytes) async {
  await File(path).writeAsBytes(bytes, flush: true);
}

void main() {
  late Directory directory;
  late AegisEngine engine;

  setUpAll(() {
    final EngineLoadResult result = AegisEngine.load();
    final AegisEngine? loaded = result.engine;
    if (loaded == null) {
      fail(
        'Native engine could not be loaded: ${result.info.message}\n'
        'Searched:\n${result.info.searchedPaths.join('\n')}',
      );
    }
    engine = loaded;
  });

  setUp(() async {
    directory = await Directory.systemTemp.createTemp('aegiscrypt-engine-');
  });

  tearDown(() async {
    if (await directory.exists()) {
      await directory.delete(recursive: true);
    }
  });

  String path(String name) => '${directory.path}${Platform.pathSeparator}$name';

  test('engine reports the expected ABI version', () {
    expect(engine.info.availability, EngineAvailability.ready);
    expect(engine.info.abiVersion, aegisAbiVersion);
    expect(engine.info.libraryPath, isNotNull);
  });

  test(
    'file password round-trip publishes only authenticated plaintext',
    () async {
      final Uint8List plaintext = _randomBytes(300 * 1024);
      final String input = path('sample.bin');
      final String container = path('sample.bin.agc');
      final String restored = path('sample.restored');
      await _write(input, plaintext);

      final List<OperationProgress> progress = <OperationProgress>[];
      final EngineResult encrypted = await engine.encryptFile(
        inputPath: input,
        outputPath: container,
        password: _password,
        chunkSize: 64 * 1024,
        onProgress: progress.add,
      );
      expect(encrypted.isSuccess, isTrue, reason: encrypted.message);
      expect(await File(container).exists(), isTrue);
      expect(await File(container).length(), greaterThan(plaintext.length));
      expect(progress, isNotEmpty);
      expect(progress.last.bytesProcessed, plaintext.length);
      expect(progress.last.totalBytes, plaintext.length);

      final EngineResult decrypted = await engine.decryptFile(
        inputPath: container,
        outputPath: restored,
        password: _password,
      );
      expect(decrypted.isSuccess, isTrue, reason: decrypted.message);
      expect(await File(restored).readAsBytes(), plaintext);
    },
  );

  test('wrong password fails closed and publishes nothing', () async {
    final String input = path('secret.txt');
    final String container = path('secret.txt.agc');
    final String restored = path('secret.out');
    await _write(input, _randomBytes(128 * 1024));

    expect(
      (await engine.encryptFile(
        inputPath: input,
        outputPath: container,
        password: _password,
      )).isSuccess,
      isTrue,
    );

    final EngineResult result = await engine.decryptFile(
      inputPath: container,
      outputPath: restored,
      password: 'wrong password',
    );
    expect(result.failure, EngineFailure.authenticationFailure);
    expect(await File(restored).exists(), isFalse);
  });

  test('tampered container is rejected', () async {
    final String input = path('tamper.bin');
    final String container = path('tamper.bin.agc');
    final String restored = path('tamper.out');
    await _write(input, _randomBytes(96 * 1024));
    expect(
      (await engine.encryptFile(
        inputPath: input,
        outputPath: container,
        password: _password,
      )).isSuccess,
      isTrue,
    );

    final Uint8List bytes = await File(container).readAsBytes();
    bytes[bytes.length ~/ 2] ^= 0x01;
    await _write(container, bytes);

    final EngineResult result = await engine.decryptFile(
      inputPath: container,
      outputPath: restored,
      password: _password,
    );
    expect(result.isSuccess, isFalse);
    expect(await File(restored).exists(), isFalse);
  });

  test('existing destination is never clobbered', () async {
    final String input = path('source.bin');
    final String container = path('source.bin.agc');
    await _write(input, _randomBytes(8 * 1024));
    await _write(container, Uint8List.fromList(<int>[1, 2, 3]));

    final EngineResult result = await engine.encryptFile(
      inputPath: input,
      outputPath: container,
      password: _password,
    );
    expect(result.failure, EngineFailure.outputExists);
    expect(await File(container).readAsBytes(), <int>[1, 2, 3]);
  });

  test('cancellation stops after a chunk and leaves no output', () async {
    final Uint8List plaintext = _randomBytes(4 * 1024 * 1024);
    final String input = path('cancel.bin');
    final String container = path('cancel.bin.agc');
    await _write(input, plaintext);

    final OperationCancellation cancellation = OperationCancellation();
    final EngineResult result = await engine.encryptFile(
      inputPath: input,
      outputPath: container,
      password: _password,
      chunkSize: 64 * 1024,
      cancellation: cancellation,
      onProgress: (OperationProgress _) => cancellation.cancel(),
    );
    expect(result.failure, EngineFailure.cancelled);
    expect(await File(container).exists(), isFalse);
  });

  test('folder round-trip preserves relative paths', () async {
    final String source = path('tree');
    final String destination = path('tree.agc');
    final String restored = path('tree.restored');
    final Directory nested = Directory(
      '$source${Platform.pathSeparator}nested',
    );
    await nested.create(recursive: true);
    final Uint8List alpha = _randomBytes(20 * 1024);
    final Uint8List beta = _randomBytes(35 * 1024);
    await _write('$source${Platform.pathSeparator}alpha.txt', alpha);
    await _write('${nested.path}${Platform.pathSeparator}beta.bin', beta);

    final EngineResult encrypted = await engine.encryptFolder(
      inputPath: source,
      outputPath: destination,
      password: _password,
    );
    expect(encrypted.isSuccess, isTrue, reason: encrypted.message);

    final EngineResult decrypted = await engine.decryptFolder(
      inputPath: destination,
      outputPath: restored,
      password: _password,
    );
    expect(decrypted.isSuccess, isTrue, reason: decrypted.message);
    expect(
      await File('$restored${Platform.pathSeparator}alpha.txt').readAsBytes(),
      alpha,
    );
    expect(
      await File(
        '$restored${Platform.pathSeparator}nested'
        '${Platform.pathSeparator}beta.bin',
      ).readAsBytes(),
      beta,
    );
  });
}
