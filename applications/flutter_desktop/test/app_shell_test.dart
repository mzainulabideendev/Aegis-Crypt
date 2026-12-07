import 'package:aegiscrypt/app.dart';
import 'package:aegiscrypt/core/app_section.dart';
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

Future<ThemeController> _pumpApp(
  WidgetTester tester, {
  Size size = _wide,
  MemorySettingsStore? store,
}) async {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);

  final ThemeController controller = _controller(store: store);
  addTearDown(controller.dispose);
  await tester.pumpWidget(AegisCryptApp(themeController: controller));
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
      find.text('Evaluation build — do not protect irreplaceable data'),
      findsOneWidget,
    );
    expect(find.text('Engine not linked'), findsOneWidget);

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

  testWidgets('unfinished workflows expose no fake encryption controls', (
    WidgetTester tester,
  ) async {
    await _pumpApp(tester);
    await _openSection(tester, AppSection.encryptFiles);

    expect(find.byKey(const Key('page-title-encrypt-files')), findsOneWidget);
    expect(
      find.text('Shell only — no cryptographic operation is performed here'),
      findsOneWidget,
    );
    expect(find.text('Not available in this build'), findsWidgets);
    expect(find.byType(TextField), findsNothing);
    expect(find.byType(TextFormField), findsNothing);
    expect(find.widgetWithText(FilledButton, 'Encrypt'), findsNothing);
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
}
