import 'package:flutter/material.dart';

import '../../core/app_info.dart';
import '../../core/engine/aegis_engine.dart';
import '../../core/engine/engine_controller.dart';
import '../../widgets/aegis_mark.dart';
import '../../widgets/page_frame.dart';
import '../../widgets/status_badge.dart';

class AboutScreen extends StatelessWidget {
  const AboutScreen({super.key, required this.engineController});

  final EngineController engineController;

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: engineController,
      builder: (BuildContext context, Widget? child) =>
          _buildPage(context, engineController.info),
    );
  }

  Widget _buildPage(BuildContext context, EngineInfo info) {
    final ThemeData theme = Theme.of(context);
    return PageFrame(
      children: <Widget>[
        const PageHeader(
          eyebrow: 'System',
          title: 'About AegisCrypt',
          titleKey: Key('page-title-about'),
          description:
              'Version information, component status, keyboard shortcuts, and '
              'the release limitations of this desktop build.',
        ),
        const SizedBox(height: 24),
        SurfaceCard(
          padding: const EdgeInsets.all(26),
          child: LayoutBuilder(
            builder: (BuildContext context, BoxConstraints constraints) {
              final Widget identity = Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  const AegisMark(size: 76),
                  const SizedBox(width: 20),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: <Widget>[
                        Text(
                          AppInfo.productName,
                          style: theme.textTheme.headlineSmall?.copyWith(
                            fontWeight: FontWeight.w800,
                            letterSpacing: -0.5,
                          ),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          AppInfo.tagline,
                          style: theme.textTheme.bodyMedium?.copyWith(
                            color: theme.colorScheme.onSurfaceVariant,
                          ),
                        ),
                        const SizedBox(height: 12),
                        Wrap(
                          spacing: 8,
                          runSpacing: 8,
                          children: const <Widget>[
                            StatusBadge(
                              label: 'Version ${AppInfo.version}',
                              tone: BadgeTone.info,
                              icon: Icons.tag_rounded,
                            ),
                            StatusBadge(
                              label: 'Build ${AppInfo.buildNumber}',
                              tone: BadgeTone.neutral,
                            ),
                            StatusBadge(
                              label: 'Pre-release',
                              tone: BadgeTone.warning,
                              icon: Icons.science_outlined,
                            ),
                          ],
                        ),
                      ],
                    ),
                  ),
                ],
              );
              if (constraints.maxWidth < 620) {
                return identity;
              }
              return identity;
            },
          ),
        ),
        const SizedBox(height: 18),
        const StatusBanner(
          title: 'Not audited and not production-ready',
          message:
              'AegisCrypt 1.0.0-rc.1 is a public pre-release. The format, '
              'hybrid KEM composition, dependency set, and desktop integration '
              'have not received an independent security review. Do not use '
              'this build to protect irreplaceable data.',
          tone: BadgeTone.danger,
          icon: Icons.gpp_bad_outlined,
        ),
        const SizedBox(height: 18),
        LayoutBuilder(
          builder: (BuildContext context, BoxConstraints constraints) {
            final Widget components = _ComponentCard(info: info);
            final Widget shortcuts = const _ShortcutCard();
            if (constraints.maxWidth < 900) {
              return Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  components,
                  const SizedBox(height: 16),
                  shortcuts,
                ],
              );
            }
            return Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Expanded(flex: 3, child: components),
                const SizedBox(width: 16),
                Expanded(flex: 2, child: shortcuts),
              ],
            );
          },
        ),
        const SizedBox(height: 18),
        SurfaceCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                'Source and license',
                style: theme.textTheme.titleSmall?.copyWith(
                  fontWeight: FontWeight.w700,
                ),
              ),
              const SizedBox(height: 8),
              SelectableText(
                AppInfo.repositoryUrl,
                style: theme.textTheme.bodySmall?.copyWith(
                  color: theme.colorScheme.primary,
                  height: 1.5,
                ),
              ),
              const SizedBox(height: 6),
              Text(
                'License: ${AppInfo.license}. '
                'No packages or SDK artifacts are published by this build.',
                style: theme.textTheme.bodySmall?.copyWith(
                  color: theme.colorScheme.onSurfaceVariant,
                  height: 1.5,
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }
}

class _ComponentCard extends StatelessWidget {
  const _ComponentCard({required this.info});

  final EngineInfo info;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return SurfaceCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            'Components',
            style: theme.textTheme.titleMedium?.copyWith(
              fontWeight: FontWeight.w700,
            ),
          ),
          const SizedBox(height: 14),
          const _ComponentRow(
            name: 'Desktop UI',
            value: 'Flutter / Dart',
            badge: StatusBadge(label: 'Active', tone: BadgeTone.success),
          ),
          _ComponentRow(
            name: 'Cryptographic engine',
            value: 'Rust (aegis-file, aegis-format)',
            badge: StatusBadge(
              label: info.isReady ? 'Linked' : 'Not loaded',
              tone: info.isReady ? BadgeTone.success : BadgeTone.warning,
            ),
          ),
          _ComponentRow(
            name: 'Native bridge',
            value: info.abiLabel,
            badge: StatusBadge(
              label: info.isReady ? 'Verified' : 'Unavailable',
              tone: info.isReady ? BadgeTone.success : BadgeTone.warning,
            ),
          ),
          const _ComponentRow(
            name: 'File format',
            value: AppInfo.fileFormat,
            badge: StatusBadge(label: 'v1 draft', tone: BadgeTone.neutral),
          ),
          const _ComponentRow(
            name: 'Secure key storage',
            value: 'DPAPI / Secret Service',
            badge: StatusBadge(
              label: 'Not configured',
              tone: BadgeTone.neutral,
            ),
          ),
          const _ComponentRow(
            name: 'Metadata database',
            value: 'SQLite',
            badge: StatusBadge(
              label: 'Not integrated',
              tone: BadgeTone.neutral,
            ),
            showDivider: false,
          ),
        ],
      ),
    );
  }
}

class _ComponentRow extends StatelessWidget {
  const _ComponentRow({
    required this.name,
    required this.value,
    required this.badge,
    this.showDivider = true,
  });

  final String name;
  final String value;
  final Widget badge;
  final bool showDivider;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return Column(
      children: <Widget>[
        Padding(
          padding: const EdgeInsets.symmetric(vertical: 11),
          child: Row(
            children: <Widget>[
              SizedBox(
                width: 150,
                child: Text(
                  name,
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                ),
              ),
              Expanded(
                child: Text(
                  value,
                  style: theme.textTheme.bodySmall?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
              const SizedBox(width: 10),
              badge,
            ],
          ),
        ),
        if (showDivider) const Divider(height: 1),
      ],
    );
  }
}

class _ShortcutCard extends StatelessWidget {
  const _ShortcutCard();

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return SurfaceCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            'Keyboard shortcuts',
            style: theme.textTheme.titleMedium?.copyWith(
              fontWeight: FontWeight.w700,
            ),
          ),
          const SizedBox(height: 12),
          const _ShortcutRow(label: 'Encrypt files', keys: 'Ctrl + E'),
          const _ShortcutRow(label: 'Decrypt files', keys: 'Ctrl + D'),
          const _ShortcutRow(
            label: 'Encrypt folders',
            keys: 'Ctrl + Shift + E',
          ),
          const _ShortcutRow(
            label: 'Decrypt folders',
            keys: 'Ctrl + Shift + D',
          ),
          const _ShortcutRow(label: 'Settings', keys: 'Ctrl + ,'),
          const _ShortcutRow(label: 'About', keys: 'F1', showDivider: false),
          const SizedBox(height: 10),
          Text(
            'Navigation also works with Tab, Shift+Tab, Enter, and Space. '
            'The mouse and keyboard expose the same actions.',
            style: theme.textTheme.bodySmall?.copyWith(
              color: theme.colorScheme.onSurfaceVariant,
              height: 1.45,
            ),
          ),
        ],
      ),
    );
  }
}

class _ShortcutRow extends StatelessWidget {
  const _ShortcutRow({
    required this.label,
    required this.keys,
    this.showDivider = true,
  });

  final String label;
  final String keys;
  final bool showDivider;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return Column(
      children: <Widget>[
        Padding(
          padding: const EdgeInsets.symmetric(vertical: 8),
          child: Row(
            children: <Widget>[
              Expanded(child: Text(label, style: theme.textTheme.bodySmall)),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                decoration: BoxDecoration(
                  color: theme.colorScheme.surfaceContainer,
                  borderRadius: BorderRadius.circular(6),
                  border: Border.all(color: theme.colorScheme.outlineVariant),
                ),
                child: Text(
                  keys,
                  style: theme.textTheme.labelSmall?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
            ],
          ),
        ),
        if (showDivider) const Divider(height: 1),
      ],
    );
  }
}
