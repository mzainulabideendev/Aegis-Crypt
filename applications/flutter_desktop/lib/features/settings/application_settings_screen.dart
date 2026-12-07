import 'package:flutter/material.dart';

import '../../core/app_info.dart';
import '../../core/theme_controller.dart';
import '../../widgets/page_frame.dart';
import '../../widgets/status_badge.dart';

class ApplicationSettingsScreen extends StatelessWidget {
  const ApplicationSettingsScreen({super.key, required this.themeController});

  final ThemeController themeController;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return PageFrame(
      children: <Widget>[
        const PageHeader(
          eyebrow: 'System',
          title: 'Application Settings',
          titleKey: Key('page-title-app-settings'),
          description:
              'Desktop appearance and local preferences. Only non-secret '
              'settings are stored, in a small JSON file in your per-user '
              'configuration directory.',
          actions: <Widget>[
            StatusBadge(
              label: 'Local only',
              tone: BadgeTone.success,
              icon: Icons.computer_rounded,
            ),
          ],
        ),
        const SizedBox(height: 24),
        SurfaceCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Row(
                children: <Widget>[
                  Icon(
                    Icons.palette_outlined,
                    size: 20,
                    color: theme.colorScheme.primary,
                  ),
                  const SizedBox(width: 10),
                  Text(
                    'Appearance',
                    style: theme.textTheme.titleMedium?.copyWith(
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 6),
              Text(
                'Choose how AegisCrypt looks. The preference is applied '
                'immediately and restored on the next launch.',
                style: theme.textTheme.bodySmall?.copyWith(
                  color: theme.colorScheme.onSurfaceVariant,
                ),
              ),
              const SizedBox(height: 16),
              AnimatedBuilder(
                animation: themeController,
                builder: (BuildContext context, Widget? child) {
                  return Wrap(
                    spacing: 10,
                    runSpacing: 10,
                    children: <Widget>[
                      _ThemeChoice(
                        label: 'System',
                        icon: Icons.brightness_auto_outlined,
                        mode: ThemeMode.system,
                        controller: themeController,
                      ),
                      _ThemeChoice(
                        label: 'Light',
                        icon: Icons.light_mode_outlined,
                        mode: ThemeMode.light,
                        controller: themeController,
                      ),
                      _ThemeChoice(
                        label: 'Dark',
                        icon: Icons.dark_mode_outlined,
                        mode: ThemeMode.dark,
                        controller: themeController,
                      ),
                    ],
                  );
                },
              ),
              const SizedBox(height: 8),
              Align(
                alignment: Alignment.centerLeft,
                child: TextButton.icon(
                  onPressed: () => themeController.setMode(ThemeMode.system),
                  icon: const Icon(Icons.restart_alt_rounded, size: 18),
                  label: const Text('Reset to system theme'),
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 18),
        SurfaceCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                'Preferences',
                style: theme.textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.w700,
                ),
              ),
              const SizedBox(height: 4),
              Text(
                'Items marked “Later” are visible so the intended contract is '
                'clear. They are not stored or simulated in this build.',
                style: theme.textTheme.bodySmall?.copyWith(
                  color: theme.colorScheme.onSurfaceVariant,
                ),
              ),
              const SizedBox(height: 8),
              const _PreferenceRow(
                icon: Icons.output_outlined,
                title: 'Default output directory',
                detail:
                    'Ask for a destination on every operation until directory '
                    'selection is integrated.',
                badge: StatusBadge(
                  label: 'Ask every time',
                  tone: BadgeTone.neutral,
                ),
              ),
              const _PreferenceRow(
                icon: Icons.file_copy_outlined,
                title: 'Overwrite protection',
                detail:
                    'Existing files and folders are never replaced silently. '
                    'This is an engine invariant, not a user preference.',
                badge: StatusBadge(
                  label: 'Locked on',
                  tone: BadgeTone.success,
                  icon: Icons.lock_rounded,
                ),
              ),
              const _PreferenceRow(
                icon: Icons.notifications_outlined,
                title: 'Notifications',
                detail:
                    'Completion and failure notifications through the native '
                    'desktop service.',
                badge: StatusBadge(label: 'Later', tone: BadgeTone.neutral),
              ),
              const _PreferenceRow(
                icon: Icons.history_toggle_off_outlined,
                title: 'Recent activity',
                detail:
                    'Metadata-only local history with an optional path-free '
                    'display mode.',
                badge: StatusBadge(label: 'Later', tone: BadgeTone.neutral),
              ),
              const _PreferenceRow(
                icon: Icons.update_outlined,
                title: 'Automatic updates',
                detail:
                    'Updates will require signed metadata and checksum '
                    'verification before installation.',
                badge: StatusBadge(label: 'Later', tone: BadgeTone.neutral),
              ),
              const _PreferenceRow(
                icon: Icons.translate_rounded,
                title: 'Language',
                detail:
                    'The UI is prepared for localization; only English copy is '
                    'included in this pre-release.',
                badge: StatusBadge(label: 'English', tone: BadgeTone.neutral),
                showDivider: false,
              ),
            ],
          ),
        ),
        const SizedBox(height: 18),
        SurfaceCard(
          tint: theme.colorScheme.surfaceContainer,
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Icon(
                Icons.privacy_tip_outlined,
                size: 20,
                color: theme.colorScheme.primary,
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      'Privacy and diagnostics',
                      style: theme.textTheme.titleSmall?.copyWith(
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    const SizedBox(height: 5),
                    Text(
                      '${AppInfo.name} collects no telemetry, runs no '
                      'background service, and makes no network requests in '
                      'this build. Diagnostics, when added, will report only '
                      'versions, platform, error categories, and timing — never '
                      'passwords, keys, paths, or file contents.',
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: theme.colorScheme.onSurfaceVariant,
                        height: 1.5,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }
}

class _ThemeChoice extends StatelessWidget {
  const _ThemeChoice({
    required this.label,
    required this.icon,
    required this.mode,
    required this.controller,
  });

  final String label;
  final IconData icon;
  final ThemeMode mode;
  final ThemeController controller;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    final bool selected = controller.mode == mode;
    return Semantics(
      selected: selected,
      button: true,
      label: '$label theme',
      child: ChoiceChip(
        selected: selected,
        onSelected: (_) => controller.setMode(mode),
        avatar: Icon(
          icon,
          size: 18,
          color: selected
              ? theme.colorScheme.onSecondaryContainer
              : theme.colorScheme.onSurfaceVariant,
        ),
        label: Text(label),
        showCheckmark: false,
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 7),
      ),
    );
  }
}

class _PreferenceRow extends StatelessWidget {
  const _PreferenceRow({
    required this.icon,
    required this.title,
    required this.detail,
    required this.badge,
    this.showDivider = true,
  });

  final IconData icon;
  final String title;
  final String detail;
  final Widget badge;
  final bool showDivider;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return Column(
      children: <Widget>[
        Padding(
          padding: const EdgeInsets.symmetric(vertical: 14),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Icon(icon, size: 19, color: theme.colorScheme.onSurfaceVariant),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      title,
                      style: theme.textTheme.bodyMedium?.copyWith(
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    const SizedBox(height: 3),
                    Text(
                      detail,
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: theme.colorScheme.onSurfaceVariant,
                        height: 1.4,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 12),
              badge,
            ],
          ),
        ),
        if (showDivider) const Divider(height: 1),
      ],
    );
  }
}
