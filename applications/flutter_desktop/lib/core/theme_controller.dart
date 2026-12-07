import 'dart:async';

import 'package:flutter/material.dart';

import 'settings_store.dart';

/// Owns the active theme mode and persists the non-secret preference.
final class ThemeController extends ChangeNotifier {
  ThemeController({SettingsStore store = const FileSettingsStore()})
    // The field is private so callers cannot read or replace the store.
    // ignore: prefer_initializing_formals
    : _store = store;

  final SettingsStore _store;
  ThemeMode _mode = ThemeMode.system;
  bool _disposed = false;

  ThemeMode get mode => _mode;

  /// Applies the persisted preference, if one exists.
  Future<void> initialize() async {
    final ThemeMode loaded = await _store.loadThemeMode();
    if (_disposed || loaded == _mode) {
      return;
    }
    _mode = loaded;
    notifyListeners();
  }

  void setMode(ThemeMode mode) {
    if (_mode == mode) {
      return;
    }
    _mode = mode;
    notifyListeners();
    unawaited(_store.saveThemeMode(mode));
  }

  /// Cycles system -> light -> dark -> system.
  void cycleMode() {
    setMode(switch (_mode) {
      ThemeMode.system => ThemeMode.light,
      ThemeMode.light => ThemeMode.dark,
      ThemeMode.dark => ThemeMode.system,
    });
  }

  @override
  void dispose() {
    _disposed = true;
    super.dispose();
  }
}
