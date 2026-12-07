import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart' show ThemeMode;

/// Non-secret desktop preferences.
///
/// This store must never be used for passwords, private keys, or plaintext.
/// Only ordinary UI preferences belong here.
abstract interface class SettingsStore {
  Future<ThemeMode> loadThemeMode();

  Future<void> saveThemeMode(ThemeMode mode);
}

/// Stores preferences as a small JSON document in the per-user configuration
/// directory.
///
/// - Windows: `%APPDATA%\AegisCrypt\settings.json`
/// - Linux: `$XDG_CONFIG_HOME/aegiscrypt/settings.json` (or `~/.config/...`)
///
/// A missing, unreadable, or malformed file falls back to [ThemeMode.system].
/// The file contains no secrets.
final class FileSettingsStore implements SettingsStore {
  const FileSettingsStore({String? configDirectory})
    // Named for the public API; the override is intentionally private.
    // ignore: prefer_initializing_formals
    : _configDirectory = configDirectory;

  final String? _configDirectory;

  static const String _fileName = 'settings.json';
  static const String _themeKey = 'themeMode';

  File _settingsFile() {
    final String? override = _configDirectory;
    if (override != null && override.isNotEmpty) {
      return File('$override${Platform.pathSeparator}$_fileName');
    }
    final Map<String, String> env = Platform.environment;
    final String? base;
    if (Platform.isWindows) {
      base = env['APPDATA'] ?? env['LOCALAPPDATA'];
    } else {
      final String? home = env['HOME'];
      base =
          env['XDG_CONFIG_HOME'] ??
          (home == null || home.isEmpty ? null : '$home/.config');
    }
    if (base == null || base.isEmpty) {
      throw const FileSystemException('No per-user configuration directory');
    }
    final String folder = Platform.isWindows ? 'AegisCrypt' : 'aegiscrypt';
    return File(
      '$base${Platform.pathSeparator}$folder'
      '${Platform.pathSeparator}$_fileName',
    );
  }

  @override
  Future<ThemeMode> loadThemeMode() async {
    try {
      final File file = _settingsFile();
      if (!await file.exists()) {
        return ThemeMode.system;
      }
      final Object? decoded = jsonDecode(await file.readAsString());
      if (decoded is! Map<String, dynamic>) {
        return ThemeMode.system;
      }
      final Object? value = decoded[_themeKey];
      if (value is! String) {
        return ThemeMode.system;
      }
      return ThemeMode.values.firstWhere(
        (ThemeMode mode) => mode.name == value,
        orElse: () => ThemeMode.system,
      );
    } on Object {
      return ThemeMode.system;
    }
  }

  @override
  Future<void> saveThemeMode(ThemeMode mode) async {
    try {
      final File file = _settingsFile();
      await file.parent.create(recursive: true);
      final String payload = const JsonEncoder.withIndent('  ')
          .convert(<String, String>{_themeKey: mode.name});
      await file.writeAsString(payload, flush: true);
    } on Object {
      // Preferences are non-critical. A failed write must not interrupt the
      // session or produce a security-relevant failure.
    }
  }
}

/// In-memory settings store used by tests and previews.
final class MemorySettingsStore implements SettingsStore {
  MemorySettingsStore({ThemeMode initial = ThemeMode.system}) : _mode = initial;

  ThemeMode _mode;

  @override
  Future<ThemeMode> loadThemeMode() async => _mode;

  @override
  Future<void> saveThemeMode(ThemeMode mode) async {
    _mode = mode;
  }
}
