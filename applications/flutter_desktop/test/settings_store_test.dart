import 'dart:io';

import 'package:aegiscrypt/core/settings_store.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  late Directory directory;

  setUp(() async {
    directory = await Directory.systemTemp.createTemp('aegiscrypt-settings-');
  });

  tearDown(() async {
    if (await directory.exists()) {
      await directory.delete(recursive: true);
    }
  });

  test('missing settings file falls back to the system theme', () async {
    final FileSettingsStore store = FileSettingsStore(
      configDirectory: directory.path,
    );
    expect(await store.loadThemeMode(), ThemeMode.system);
  });

  test('theme mode persists as non-secret JSON', () async {
    final FileSettingsStore store = FileSettingsStore(
      configDirectory: directory.path,
    );
    await store.saveThemeMode(ThemeMode.dark);

    final File file = File(
      '${directory.path}${Platform.pathSeparator}'
      'settings.json',
    );
    expect(await file.exists(), isTrue);
    expect(await file.readAsString(), contains('"themeMode": "dark"'));

    expect(await store.loadThemeMode(), ThemeMode.dark);
  });

  test('malformed preferences fail safe to the system theme', () async {
    final File file = File(
      '${directory.path}${Platform.pathSeparator}'
      'settings.json',
    );
    await file.writeAsString('{not json');

    final FileSettingsStore store = FileSettingsStore(
      configDirectory: directory.path,
    );
    expect(await store.loadThemeMode(), ThemeMode.system);
  });

  test('unknown theme values fail safe to the system theme', () async {
    final File file = File(
      '${directory.path}${Platform.pathSeparator}'
      'settings.json',
    );
    await file.writeAsString('{"themeMode": "ultraviolet"}');

    final FileSettingsStore store = FileSettingsStore(
      configDirectory: directory.path,
    );
    expect(await store.loadThemeMode(), ThemeMode.system);
  });
}
