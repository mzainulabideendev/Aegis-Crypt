import 'dart:async';

import 'package:flutter/foundation.dart';

import 'aegis_engine.dart';

/// Owns the single native engine instance and exposes its readiness to the UI.
final class EngineController extends ChangeNotifier {
  EngineController({this.libraryPath});

  final String? libraryPath;
  EngineInfo _info = const EngineInfo.loading();
  AegisEngine? _engine;
  Future<void>? _initialization;

  EngineInfo get info => _info;
  AegisEngine? get engine => _engine;
  bool get isReady => _engine != null;

  /// Loads the engine once. Repeated calls share the same future.
  Future<void> initialize() {
    return _initialization ??= _load();
  }

  Future<void> _load() async {
    _info = const EngineInfo.loading();
    notifyListeners();
    // The load itself is cheap, but yielding keeps launch responsive and lets
    // the shell paint its "checking" state before a failure is reported.
    await Future<void>.delayed(Duration.zero);
    final EngineLoadResult result = AegisEngine.load(libraryPath: libraryPath);
    _engine = result.engine;
    _info = result.info;
    notifyListeners();
  }

  /// Re-checks the library, for example after an operator installs it.
  Future<void> refresh() async {
    _initialization = null;
    await initialize();
  }
}
