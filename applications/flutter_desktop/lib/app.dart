import 'dart:async';

import 'package:flutter/material.dart';

import 'core/engine/engine_controller.dart';
import 'core/theme.dart';
import 'core/theme_controller.dart';
import 'features/shell/app_shell.dart';

/// Root widget. Owns the theme and engine controllers unless injected by a
/// test or embedding host.
class AegisCryptApp extends StatefulWidget {
  const AegisCryptApp({super.key, this.themeController, this.engineController});

  final ThemeController? themeController;
  final EngineController? engineController;

  @override
  State<AegisCryptApp> createState() => _AegisCryptAppState();
}

class _AegisCryptAppState extends State<AegisCryptApp> {
  late final ThemeController _themeController;
  late final EngineController _engineController;
  late final bool _ownsTheme;
  late final bool _ownsEngine;

  @override
  void initState() {
    super.initState();
    _ownsTheme = widget.themeController == null;
    _ownsEngine = widget.engineController == null;
    _themeController = widget.themeController ?? ThemeController();
    _engineController = widget.engineController ?? EngineController();
    unawaited(_themeController.initialize());
    unawaited(_engineController.initialize());
  }

  @override
  void dispose() {
    if (_ownsTheme) {
      _themeController.dispose();
    }
    if (_ownsEngine) {
      _engineController.dispose();
    }
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: _themeController,
      builder: (BuildContext context, Widget? child) {
        return MaterialApp(
          title: 'AegisCrypt',
          debugShowCheckedModeBanner: false,
          theme: buildAegisTheme(Brightness.light),
          darkTheme: buildAegisTheme(Brightness.dark),
          themeMode: _themeController.mode,
          home: AppShell(
            themeController: _themeController,
            engineController: _engineController,
          ),
        );
      },
    );
  }
}
