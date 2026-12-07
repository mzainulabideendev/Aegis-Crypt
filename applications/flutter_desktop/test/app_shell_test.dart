import 'package:aegiscrypt/app.dart';
import 'package:aegiscrypt/core/app_section.dart';
import 'package:aegiscrypt/core/engine/engine_controller.dart';
import 'package:aegiscrypt/core/settings_store.dart';
import 'package:aegiscrypt/core/theme_controller.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

const Size _wide = Size(1440, 1100);
const Size _narrow = Size(700, 900);

ThemeController _controller({MemorySettingsStore? store}) {
  return ThemeController(store: store ?? MemorySettingsStore());
}

/// A controller whose library path is guaranteed to be missing, so shell
/// behaviour is identical on machines with or without a built DLL.
EngineController _unavailableEngine() {
  return EngineController(libraryPath: 'missing-aegis-ffi-library.dll');
}

Future<ThemeController> _pumpApp(
  WidgetTester tester, {
  Size size = _wide,
  MemorySettingsStore? store,
  EngineController? engine,
}) async {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);

  final ThemeController controller = _controller(store: store);
  addTearDown(controller.dispose);
  final EngineController engineController = engine ?? _unavailableEngine();
  addTearDown(engineController.dispose);
  await tester.pumpWidget(
    AegisCryptApp(
      themeController: controller,
      engineController: engineController,
    ),
  );
  await tester.pumpAndSettle();
  return controller;
}

Future<void> _openSection(WidgetTester tester, AppSection section) async {
  final Finder nav = find.byKey(Key('nav-${section.slug}'));
  await tester.ensureVisible(nav);
  await tester.pumpAndSettle();
  await tester.tap(nav);
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('desktop shell renders every required destination', (
    WidgetTester tester,
  ) async {
    await _pumpApp(tester);

    expect(find.byKey(const Key('page-title-dashboard')), findsOneWidget);
    expect(find.text('AegisCrypt'), findsWidgets);
    expect(find.textContaining('1.0.0-rc.1'), findsWidgets);
    expect(
      find.text('Evaluation build — the native engine is unavailable'),
      findsOneWidget,
    );
    expect(find.text('Engine not found'), findsWidgets);

    for (final AppSection section in AppSection.values) {
      expect(
        find.byKey(Key('nav-${section.slug}')),
        findsOneWidget,
        reason: 'Missing navigation entry for ${section.label}',
      );
    }
  });

  testWidgets('every screen opens and shows its own page title', (
    WidgetTester tester,
  ) async {
    await _pumpApp(tester);

    for (final AppSection section in AppSection.values) {
      await _openSection(tester, section);
      expect(
        find.byKey(Key('page-title-${section.slug}')),
        findsOneWidget,
        reason: 'Page title for ${section.label} was not visible',
      );
    }
  });

  testWidgets('theme menu applies and reports the selected mode', (
    WidgetTester tester,
  ) async {
    final ThemeController controller = await _pumpApp(tester);
    expect(controller.mode, ThemeMode.system);

    await tester.tap(find.byKey(const Key('theme-menu')));
    await tester.pumpAndSettle();
    await tester.tap(
      find.widgetWithText(CheckedPopupMenuItem<ThemeMode>, 'Dark theme'),
    );
    await tester.pumpAndSettle();

    expect(controller.mode, ThemeMode.dark);
    final BuildContext context = tester.element(
      find.byKey(const Key('page-title-dashboard')),
    );
    expect(Theme.of(context).brightness, Brightness.dark);
  });

  testWidgets('narrow window uses a drawer and closes it after navigation', (
    WidgetTester tester,
  ) async {
    await _pumpApp(tester, size: _narrow);

    expect(find.byType(Drawer), findsNothing);
    await tester.tap(find.byIcon(Icons.menu_rounded));
    await tester.pumpAndSettle();
    expect(find.byType(Drawer), findsOneWidget);

    final Finder about = find.byKey(const Key('nav-about'));
    await tester.ensureVisible(about);
    await tester.pumpAndSettle();
    await tester.tap(about);
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('page-title-about')), findsOneWidget);
    expect(find.byType(Drawer), findsNothing);
  });

  testWidgets('keyboard shortcuts navigate between workflows', (
    WidgetTester tester,
  ) async {
    await _pumpApp(tester);
    expect(find.byKey(const Key('page-title-dashboard')), findsOneWidget);

    await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
    await tester.sendKeyEvent(LogicalKeyboardKey.keyE);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
    await tester.pumpAndSettle();

    expect(find.byKey(const Key('page-title-encrypt-files')), findsOneWidget);

    await tester.sendKeyEvent(LogicalKeyboardKey.f1);
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('page-title-about')), findsOneWidget);
  });

  testWidgets('missing engine disables native operations honestly', (
    WidgetTester tester,
  ) async {
    await _pumpApp(tester);
    await _openSection(tester, AppSection.encryptFiles);

    expect(find.byKey(const Key('page-title-encrypt-files')), findsOneWidget);
    expect(
      find.text('Engine unavailable — no operation can run'),
      findsOneWidget,
    );
    expect(
      find.textContaining('Could not load the native engine'),
      findsWidgets,
    );

    final TextField input = tester.widget<TextField>(
      find.byKey(const Key('input-path')),
    );
    expect(input.enabled, isFalse);
    final FilledButton run = tester.widget<FilledButton>(
      find.byKey(const Key('run-operation')),
    );
    expect(run.onPressed, isNull);
  });

  testWidgets('settings screen changes theme through a real control', (
    WidgetTester tester,
  ) async {
    final ThemeController controller = await _pumpApp(tester);
    await _openSection(tester, AppSection.appSettings);

    expect(find.byKey(const Key('page-title-app-settings')), findsOneWidget);
    final Finder lightChoice = find.widgetWithText(ChoiceChip, 'Light');
    expect(lightChoice, findsOneWidget);

    await tester.tap(lightChoice);
    await tester.pumpAndSettle();
    expect(controller.mode, ThemeMode.light);
  });

  testWidgets('theme preference round-trips through the settings store', (
    WidgetTester tester,
  ) async {
    final MemorySettingsStore store = MemorySettingsStore();
    final ThemeController first = await _pumpApp(tester, store: store);
    first.setMode(ThemeMode.dark);
    await tester.pumpAndSettle();
    expect(await store.loadThemeMode(), ThemeMode.dark);

    final ThemeController second = ThemeController(store: store);
    addTearDown(second.dispose);
    await second.initialize();
    expect(second.mode, ThemeMode.dark);
  });

  testWidgets('linked engine enables real controls and validates input', (
    WidgetTester tester,
  ) async {
    final EngineController engine = EngineController();
    await _pumpApp(tester, engine: engine);

    expect(engine.info.isReady, isTrue, reason: engine.info.message);
    expect(find.text('Engine linked'), findsWidgets);

    await _openSection(tester, AppSection.encryptFiles);
    expect(find.byKey(const Key('page-title-encrypt-files')), findsOneWidget);
    expect(find.byKey(const Key('input-path')), findsOneWidget);
    expect(find.byKey(const Key('output-path')), findsOneWidget);
    expect(find.byKey(const Key('password')), findsOneWidget);

    const String inputPath = 'example-data.bin';

    await tester.enterText(find.byKey(const Key('input-path')), inputPath);
    await tester.pumpAndSettle();
    final TextField output = tester.widget<TextField>(
      find.byKey(const Key('output-path')),
    );
    expect(output.controller!.text, '$inputPath.agc');

    await tester.enterText(find.byKey(const Key('password')), 'one password');
    await tester.enterText(
      find.byKey(const Key('confirm-password')),
      'different password',
    );
    final Finder run = find.byKey(const Key('run-operation'));
    await tester.ensureVisible(run);
    await tester.pumpAndSettle();
    await tester.tap(run);
    await tester.pumpAndSettle();

    expect(
      find.text('The password confirmation does not match.'),
      findsOneWidget,
    );
  });
}
