import 'dart:io';

import 'package:aegiscrypt/app.dart';
import 'package:aegiscrypt/core/app_section.dart';
import 'package:aegiscrypt/core/engine/engine_controller.dart';
import 'package:aegiscrypt/core/settings_store.dart';
import 'package:aegiscrypt/core/theme_controller.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

/// Waits for a finder to match while giving the real event loop (and the
/// engine worker isolate) time to make progress.
Future<void> _waitFor(
  WidgetTester tester,
  Finder finder, {
  Duration timeout = const Duration(seconds: 60),
}) async {
  final DateTime deadline = DateTime.now().add(timeout);
  while (finder.evaluate().isEmpty) {
    if (DateTime.now().isAfter(deadline)) {
      fail('Timed out waiting for the expected widget.');
    }
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 50)),
    );
    await tester.pump();
  }
}

Future<void> _pumpApp(WidgetTester tester, EngineController engine) async {
  tester.view.physicalSize = const Size(1440, 1400);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);

  final ThemeController theme = ThemeController(store: MemorySettingsStore());
  addTearDown(theme.dispose);
  await tester.pumpWidget(
    AegisCryptApp(themeController: theme, engineController: engine),
  );
  await tester.pump();
  final DateTime deadline = DateTime.now().add(const Duration(seconds: 10));
  while (!engine.info.isReady && DateTime.now().isBefore(deadline)) {
    await tester.pump(const Duration(milliseconds: 50));
  }
  expect(engine.info.isReady, isTrue, reason: engine.info.message);
}

Future<void> _open(WidgetTester tester, AppSection section) async {
  final Finder nav = find.byKey(Key('nav-${section.slug}'));
  await tester.ensureVisible(nav);
  await tester.pumpAndSettle();
  await tester.tap(nav);
  await tester.pumpAndSettle();
}

Future<void> _submit(
  WidgetTester tester, {
  required String input,
  required String output,
  required String password,
  String? confirm,
}) async {
  await tester.enterText(find.byKey(const Key('input-path')), input);
  await tester.enterText(find.byKey(const Key('output-path')), output);
  await tester.enterText(find.byKey(const Key('password')), password);
  if (confirm != null) {
    await tester.enterText(find.byKey(const Key('confirm-password')), confirm);
  }
  await tester.pump();
  final Finder run = find.byKey(const Key('run-operation'));
  await tester.ensureVisible(run);
  await tester.pump();
  await tester.tap(run);
  await tester.pump();
}

void main() {
  testWidgets('encrypts and decrypts a real file through the UI', (
    WidgetTester tester,
  ) async {
    final EngineController engine = EngineController();
    addTearDown(engine.dispose);
    await _pumpApp(tester, engine);

    final Directory dir = (await tester.runAsync(
      () => Directory.systemTemp.createTemp('aegiscrypt-ui-'),
    ))!;
    addTearDown(() => dir.delete(recursive: true));

    final String sep = Platform.pathSeparator;
    final File source = File('${dir.path}${sep}message.txt');
    await tester.runAsync(
      () => source.writeAsString('AegisCrypt end-to-end UI test.\n'),
    );
    final String container = '${source.path}.agc';

    await _open(tester, AppSection.encryptFiles);
    await _submit(
      tester,
      input: source.path,
      output: container,
      password: 'correct horse battery staple',
      confirm: 'correct horse battery staple',
    );
    await _waitFor(tester, find.text('Operation completed'));

    expect(File(container).existsSync(), isTrue);
    expect(File(container).lengthSync(), greaterThan(0));
    expect(source.existsSync(), isTrue, reason: 'source must be preserved');

    await _open(tester, AppSection.decryptFiles);
    final String restored = '${dir.path}${sep}restored.txt';
    await _submit(
      tester,
      input: container,
      output: restored,
      password: 'correct horse battery staple',
    );
    await _waitFor(tester, find.text('Operation completed'));

    final String roundTripped = (await tester.runAsync(
      () => File(restored).readAsString(),
    ))!;
    expect(roundTripped, 'AegisCrypt end-to-end UI test.\n');
  });

  testWidgets('wrong password fails closed through the UI', (
    WidgetTester tester,
  ) async {
    final EngineController engine = EngineController();
    addTearDown(engine.dispose);
    await _pumpApp(tester, engine);

    final Directory dir = (await tester.runAsync(
      () => Directory.systemTemp.createTemp('aegiscrypt-ui-bad-'),
    ))!;
    addTearDown(() => dir.delete(recursive: true));

    final String sep = Platform.pathSeparator;
    final File source = File('${dir.path}${sep}secret.bin');
    await tester.runAsync(() => source.writeAsBytes(List<int>.filled(64, 7)));
    final String container = '${source.path}.agc';

    await _open(tester, AppSection.encryptFiles);
    await _submit(
      tester,
      input: source.path,
      output: container,
      password: 'the right password',
      confirm: 'the right password',
    );
    await _waitFor(tester, find.text('Operation completed'));

    final String restored = '${dir.path}${sep}should-not-exist.bin';
    await _open(tester, AppSection.decryptFiles);
    await _submit(
      tester,
      input: container,
      output: restored,
      password: 'the wrong password',
    );
    await _waitFor(tester, find.text('Operation failed'));

    expect(
      File(restored).existsSync(),
      isFalse,
      reason: 'no plaintext may be published for a wrong password',
    );
    expect(source.existsSync(), isTrue);
  });
}
