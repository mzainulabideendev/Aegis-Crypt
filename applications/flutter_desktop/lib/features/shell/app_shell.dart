import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../core/app_info.dart';
import '../../core/app_section.dart';
import '../../core/engine/aegis_engine.dart';
import '../../core/engine/engine_controller.dart';
import '../../core/theme_controller.dart';
import '../../widgets/aegis_mark.dart';
import '../../widgets/status_badge.dart';
import '../about/about_screen.dart';
import '../dashboard/dashboard_screen.dart';
import '../files/decrypt_files_screen.dart';
import '../files/decrypt_folders_screen.dart';
import '../files/encrypt_files_screen.dart';
import '../files/encrypt_folders_screen.dart';
import '../protection/key_management_screen.dart';
import '../protection/password_protection_screen.dart';
import '../protection/recipients_screen.dart';
import '../protection/vault_screen.dart';
import '../records/history_screen.dart';
import '../settings/application_settings_screen.dart';
import '../settings/security_settings_screen.dart';

/// Main desktop window: navigation rail/drawer, top bar, and screen host.
class AppShell extends StatefulWidget {
  const AppShell({
    super.key,
    required this.themeController,
    required this.engineController,
    this.initialSection = AppSection.dashboard,
  });

  final ThemeController themeController;
  final EngineController engineController;
  final AppSection initialSection;

  @override
  State<AppShell> createState() => _AppShellState();
}

class _AppShellState extends State<AppShell> {
  final GlobalKey<ScaffoldState> _scaffoldKey = GlobalKey<ScaffoldState>();
  late AppSection _section = widget.initialSection;

  void _select(AppSection section) {
    if (_scaffoldKey.currentState?.isDrawerOpen ?? false) {
      _scaffoldKey.currentState?.closeDrawer();
    }
    if (section == _section) {
      return;
    }
    setState(() => _section = section);
  }

  Map<ShortcutActivator, VoidCallback> get _shortcuts {
    return <ShortcutActivator, VoidCallback>{
      const SingleActivator(LogicalKeyboardKey.keyE, control: true): () =>
          _select(AppSection.encryptFiles),
      const SingleActivator(
        LogicalKeyboardKey.keyE,
        control: true,
        shift: true,
      ): () =>
          _select(AppSection.encryptFolders),
      const SingleActivator(LogicalKeyboardKey.keyD, control: true): () =>
          _select(AppSection.decryptFiles),
      const SingleActivator(
        LogicalKeyboardKey.keyD,
        control: true,
        shift: true,
      ): () =>
          _select(AppSection.decryptFolders),
      const SingleActivator(LogicalKeyboardKey.comma, control: true): () =>
          _select(AppSection.appSettings),
      const SingleActivator(LogicalKeyboardKey.f1): () =>
          _select(AppSection.about),
      const SingleActivator(LogicalKeyboardKey.digit1, control: true): () =>
          _select(AppSection.dashboard),
      const SingleActivator(LogicalKeyboardKey.digit2, control: true): () =>
          _select(AppSection.encryptFiles),
      const SingleActivator(LogicalKeyboardKey.digit3, control: true): () =>
          _select(AppSection.decryptFiles),
      const SingleActivator(LogicalKeyboardKey.digit4, control: true): () =>
          _select(AppSection.keys),
      const SingleActivator(LogicalKeyboardKey.digit5, control: true): () =>
          _select(AppSection.history),
      const SingleActivator(LogicalKeyboardKey.keyE, meta: true): () =>
          _select(AppSection.encryptFiles),
      const SingleActivator(LogicalKeyboardKey.keyD, meta: true): () =>
          _select(AppSection.decryptFiles),
    };
  }

  Widget _screenFor(AppSection section) {
    return switch (section) {
      AppSection.dashboard => DashboardScreen(
        onNavigate: _select,
        engineController: widget.engineController,
      ),
      AppSection.encryptFiles => EncryptFilesScreen(
        engineController: widget.engineController,
      ),
      AppSection.decryptFiles => DecryptFilesScreen(
        engineController: widget.engineController,
      ),
      AppSection.encryptFolders => EncryptFoldersScreen(
        engineController: widget.engineController,
      ),
      AppSection.decryptFolders => DecryptFoldersScreen(
        engineController: widget.engineController,
      ),
      AppSection.vault => const VaultScreen(),
      AppSection.keys => const KeyManagementScreen(),
      AppSection.passwords => const PasswordProtectionScreen(),
      AppSection.recipients => const RecipientsScreen(),
      AppSection.history => const HistoryScreen(),
      AppSection.securitySettings => const SecuritySettingsScreen(),
      AppSection.appSettings => ApplicationSettingsScreen(
        themeController: widget.themeController,
      ),
      AppSection.about => AboutScreen(
        engineController: widget.engineController,
      ),
    };
  }

  @override
  Widget build(BuildContext context) {
    return CallbackShortcuts(
      bindings: _shortcuts,
      child: Focus(
        autofocus: true,
        child: LayoutBuilder(
          builder: (BuildContext context, BoxConstraints constraints) {
            final bool expandedRail = constraints.maxWidth >= 1080;
            final bool compactRail = constraints.maxWidth >= 840;
            final Widget? rail = compactRail
                ? _Sidebar(
                    expanded: expandedRail,
                    selected: _section,
                    onNavigate: _select,
                  )
                : null;

            return Scaffold(
              key: _scaffoldKey,
              drawer: rail == null
                  ? Drawer(
                      width: 300,
                      child: SafeArea(
                        child: _Sidebar(
                          expanded: true,
                          selected: _section,
                          onNavigate: _select,
                          onClose: () =>
                              _scaffoldKey.currentState?.closeDrawer(),
                        ),
                      ),
                    )
                  : null,
              body: Row(
                children: <Widget>[
                  if (rail != null) ...<Widget>[
                    rail,
                    const VerticalDivider(width: 1),
                  ],
                  Expanded(
                    child: Column(
                      children: <Widget>[
                        _TopBar(
                          section: _section,
                          showMenuButton: rail == null,
                          onOpenMenu: () =>
                              _scaffoldKey.currentState?.openDrawer(),
                          themeController: widget.themeController,
                          engineController: widget.engineController,
                          compact: !expandedRail,
                        ),
                        const Divider(height: 1),
                        Expanded(
                          child: IndexedStack(
                            index: _section.index,
                            children: AppSection.values
                                .map(_screenFor)
                                .toList(growable: false),
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            );
          },
        ),
      ),
    );
  }
}

class _TopBar extends StatelessWidget {
  const _TopBar({
    required this.section,
    required this.showMenuButton,
    required this.onOpenMenu,
    required this.themeController,
    required this.engineController,
    required this.compact,
  });

  final AppSection section;
  final bool showMenuButton;
  final VoidCallback onOpenMenu;
  final ThemeController themeController;
  final EngineController engineController;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return Container(
      height: 72,
      padding: const EdgeInsets.symmetric(horizontal: 16),
      color: theme.colorScheme.surfaceContainerLow,
      child: Row(
        children: <Widget>[
          if (showMenuButton)
            IconButton(
              onPressed: onOpenMenu,
              icon: const Icon(Icons.menu_rounded),
              tooltip: 'Open navigation',
            ),
          const SizedBox(width: 6),
          Expanded(
            child: Column(
              mainAxisAlignment: MainAxisAlignment.center,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  section.label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: theme.textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.w700,
                    letterSpacing: -0.2,
                  ),
                ),
                if (!compact)
                  Text(
                    section.description,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                  ),
              ],
            ),
          ),
          const SizedBox(width: 12),
          AnimatedBuilder(
            animation: engineController,
            builder: (BuildContext context, Widget? child) {
              final info = engineController.info;
              return Tooltip(
                message: info.message,
                child: StatusBadge(
                  label: info.label,
                  tone: switch (info.availability) {
                    EngineAvailability.ready => BadgeTone.success,
                    EngineAvailability.loading => BadgeTone.info,
                    EngineAvailability.abiMismatch => BadgeTone.danger,
                    _ => BadgeTone.warning,
                  },
                  icon: info.isReady
                      ? Icons.memory_rounded
                      : Icons.link_off_rounded,
                ),
              );
            },
          ),
          const SizedBox(width: 8),
          _ThemeMenu(controller: themeController),
        ],
      ),
    );
  }
}

class _ThemeMenu extends StatelessWidget {
  const _ThemeMenu({required this.controller});

  final ThemeController controller;

  static String _label(ThemeMode mode) => switch (mode) {
    ThemeMode.system => 'System theme',
    ThemeMode.light => 'Light theme',
    ThemeMode.dark => 'Dark theme',
  };

  static IconData _icon(ThemeMode mode) => switch (mode) {
    ThemeMode.system => Icons.brightness_auto_outlined,
    ThemeMode.light => Icons.light_mode_outlined,
    ThemeMode.dark => Icons.dark_mode_outlined,
  };

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: controller,
      builder: (BuildContext context, Widget? child) {
        return PopupMenuButton<ThemeMode>(
          key: const Key('theme-menu'),
          tooltip: _label(controller.mode),
          icon: Icon(_icon(controller.mode)),
          onSelected: controller.setMode,
          itemBuilder: (BuildContext context) {
            return ThemeMode.values
                .map((ThemeMode mode) {
                  return CheckedPopupMenuItem<ThemeMode>(
                    value: mode,
                    checked: controller.mode == mode,
                    child: Text(_label(mode)),
                  );
                })
                .toList(growable: false);
          },
        );
      },
    );
  }
}

class _Sidebar extends StatelessWidget {
  const _Sidebar({
    required this.expanded,
    required this.selected,
    required this.onNavigate,
    this.onClose,
  });

  final bool expanded;
  final AppSection selected;
  final ValueChanged<AppSection> onNavigate;
  final VoidCallback? onClose;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return Container(
      width: expanded ? 272 : 78,
      color: theme.colorScheme.surfaceContainerLow,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          SizedBox(
            height: 72,
            child: Padding(
              padding: EdgeInsets.symmetric(horizontal: expanded ? 18 : 0),
              child: expanded
                  ? Row(
                      children: <Widget>[
                        const AegisMark(size: 36),
                        const SizedBox(width: 12),
                        Expanded(
                          child: Column(
                            mainAxisAlignment: MainAxisAlignment.center,
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: <Widget>[
                              Text(
                                AppInfo.name,
                                style: theme.textTheme.titleMedium?.copyWith(
                                  fontWeight: FontWeight.w800,
                                  letterSpacing: -0.3,
                                ),
                              ),
                              Text(
                                'Desktop ${AppInfo.version}',
                                style: theme.textTheme.labelSmall?.copyWith(
                                  color: theme.colorScheme.onSurfaceVariant,
                                ),
                              ),
                            ],
                          ),
                        ),
                        if (onClose != null)
                          IconButton(
                            onPressed: onClose,
                            icon: const Icon(Icons.close_rounded),
                            tooltip: 'Close navigation',
                          ),
                      ],
                    )
                  : const Center(child: AegisMark(size: 38)),
            ),
          ),
          const Divider(height: 1),
          Expanded(
            child: Scrollbar(
              child: ListView(
                padding: const EdgeInsets.fromLTRB(10, 14, 10, 14),
                children: <Widget>[
                  for (final SectionGroup group
                      in SectionGroup.values) ...<Widget>[
                    if (expanded)
                      Padding(
                        padding: const EdgeInsets.fromLTRB(12, 10, 12, 6),
                        child: Text(
                          group.label.toUpperCase(),
                          style: theme.textTheme.labelSmall?.copyWith(
                            color: theme.colorScheme.onSurfaceVariant
                                .withValues(alpha: 0.8),
                            fontWeight: FontWeight.w700,
                            letterSpacing: 1.1,
                          ),
                        ),
                      )
                    else if (group != SectionGroup.values.first)
                      const Padding(
                        padding: EdgeInsets.symmetric(
                          horizontal: 14,
                          vertical: 8,
                        ),
                        child: Divider(height: 1),
                      ),
                    for (final AppSection section in AppSection.values.where(
                      (AppSection item) => item.group == group,
                    ))
                      _NavItem(
                        section: section,
                        expanded: expanded,
                        selected: section == selected,
                        onTap: () => onNavigate(section),
                      ),
                  ],
                ],
              ),
            ),
          ),
          const Divider(height: 1),
          if (expanded)
            Padding(
              padding: const EdgeInsets.all(14),
              child: Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: theme.colorScheme.surfaceContainer,
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(color: theme.colorScheme.outlineVariant),
                ),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Icon(
                      Icons.science_outlined,
                      size: 17,
                      color: theme.colorScheme.tertiary,
                    ),
                    const SizedBox(width: 9),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Text(
                            'Evaluation build',
                            style: theme.textTheme.labelMedium?.copyWith(
                              fontWeight: FontWeight.w700,
                            ),
                          ),
                          const SizedBox(height: 3),
                          Text(
                            'Not audited. Do not protect irreplaceable data.',
                            style: theme.textTheme.labelSmall?.copyWith(
                              color: theme.colorScheme.onSurfaceVariant,
                              height: 1.35,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
            )
          else
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 14),
              child: Tooltip(
                message:
                    'Evaluation build. Not independently audited. '
                    'Do not protect irreplaceable data.',
                child: Icon(
                  Icons.science_outlined,
                  size: 20,
                  color: theme.colorScheme.tertiary,
                ),
              ),
            ),
        ],
      ),
    );
  }
}

class _NavItem extends StatelessWidget {
  const _NavItem({
    required this.section,
    required this.expanded,
    required this.selected,
    required this.onTap,
  });

  final AppSection section;
  final bool expanded;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    final Color foreground = selected
        ? theme.colorScheme.primary
        : theme.colorScheme.onSurfaceVariant;

    final Widget content = AnimatedContainer(
      duration: const Duration(milliseconds: 140),
      curve: Curves.easeOut,
      height: 42,
      padding: EdgeInsets.symmetric(horizontal: expanded ? 12 : 0),
      decoration: BoxDecoration(
        color: selected
            ? theme.colorScheme.primary.withValues(alpha: 0.11)
            : Colors.transparent,
        borderRadius: BorderRadius.circular(10),
      ),
      child: Row(
        mainAxisAlignment: expanded
            ? MainAxisAlignment.start
            : MainAxisAlignment.center,
        children: <Widget>[
          Icon(
            selected ? section.selectedIcon : section.icon,
            size: 20,
            color: foreground,
          ),
          if (expanded) ...<Widget>[
            const SizedBox(width: 12),
            Expanded(
              child: Text(
                section.label,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: theme.textTheme.bodyMedium?.copyWith(
                  color: selected
                      ? theme.colorScheme.primary
                      : theme.colorScheme.onSurface,
                  fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
                ),
              ),
            ),
          ],
        ],
      ),
    );

    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 1),
      child: Semantics(
        button: true,
        selected: selected,
        label: section.label,
        child: expanded
            ? _interactiveSurface(theme, content)
            : Tooltip(
                message: section.label,
                child: _interactiveSurface(theme, content),
              ),
      ),
    );
  }

  Widget _interactiveSurface(ThemeData theme, Widget content) {
    return Material(
      color: Colors.transparent,
      child: InkWell(
        key: Key('nav-${section.slug}'),
        onTap: onTap,
        borderRadius: BorderRadius.circular(10),
        hoverColor: theme.colorScheme.primary.withValues(alpha: 0.06),
        focusColor: theme.colorScheme.primary.withValues(alpha: 0.10),
        child: content,
      ),
    );
  }
}
