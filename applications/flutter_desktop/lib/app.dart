import 'dart:async';

import 'package:flutter/material.dart';

import 'core/theme.dart';
import 'core/theme_controller.dart';
import 'features/shell/app_shell.dart';

/// Root widget. Owns the theme controller unless one is injected by a test.
class AegisCryptApp extends StatefulWidget {
  const AegisCryptApp({super.key, this.themeController});

  final ThemeController? themeController;

  @override
  State<AegisCryptApp> createState() => _AegisCryptAppState();
}

class _AegisCryptAppState extends State<AegisCryptApp> {
  late final ThemeController _themeController;
  late final bool _ownsController;

  @override
  void initState() {
    super.initState();
    _ownsController = widget.themeController == null;
    _themeController = widget.themeController ?? ThemeController();
    unawaited(_themeController.initialize());
  }

  @override
  void dispose() {
    if (_ownsController) {
      _themeController.dispose();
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
          home: AppShell(themeController: _themeController),
        );
      },
    );
  }
}
