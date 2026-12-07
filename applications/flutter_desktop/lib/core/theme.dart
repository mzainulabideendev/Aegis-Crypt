import 'package:flutter/material.dart';

/// AegisCrypt brand seed. Mirrors the blue used by the project logo.
const Color aegisBrandBlue = Color(0xFF1F6BFF);

ThemeData buildAegisTheme(Brightness brightness) {
  final bool dark = brightness == Brightness.dark;
  final ColorScheme scheme =
      ColorScheme.fromSeed(
        seedColor: aegisBrandBlue,
        brightness: brightness,
      ).copyWith(
        surface: dark ? const Color(0xFF0B1220) : const Color(0xFFF6F8FC),
        surfaceContainerLowest: dark ? const Color(0xFF070C16) : Colors.white,
        surfaceContainerLow: dark ? const Color(0xFF111A2C) : Colors.white,
        surfaceContainer: dark
            ? const Color(0xFF162135)
            : const Color(0xFFF0F4FB),
        surfaceContainerHigh: dark
            ? const Color(0xFF1C2940)
            : const Color(0xFFE9EFF8),
        outlineVariant: dark
            ? const Color(0xFF2A3853)
            : const Color(0xFFDCE4F0),
      );

  return ThemeData(
    useMaterial3: true,
    brightness: brightness,
    colorScheme: scheme,
    scaffoldBackgroundColor: scheme.surface,
    canvasColor: scheme.surface,
    visualDensity: VisualDensity.standard,
    splashFactory: InkSparkle.splashFactory,
    dividerTheme: DividerThemeData(
      color: scheme.outlineVariant,
      thickness: 1,
      space: 1,
    ),
    tooltipTheme: TooltipThemeData(
      waitDuration: const Duration(milliseconds: 500),
      decoration: BoxDecoration(
        color: dark ? const Color(0xFF24324A) : const Color(0xFF1D2738),
        borderRadius: BorderRadius.circular(6),
      ),
      textStyle: const TextStyle(color: Colors.white, fontSize: 12),
    ),
    textSelectionTheme: TextSelectionThemeData(
      cursorColor: scheme.primary,
      selectionColor: scheme.primary.withValues(alpha: 0.28),
      selectionHandleColor: scheme.primary,
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 16),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 16),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
      ),
    ),
    listTileTheme: const ListTileThemeData(
      contentPadding: EdgeInsets.symmetric(horizontal: 12, vertical: 2),
      minVerticalPadding: 8,
    ),
  );
}
