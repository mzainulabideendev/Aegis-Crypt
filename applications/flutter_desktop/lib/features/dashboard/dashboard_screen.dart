import 'package:flutter/material.dart';

import '../../core/app_info.dart';
import '../../core/app_section.dart';
import '../../core/engine/aegis_engine.dart';
import '../../core/engine/engine_controller.dart';
import '../../widgets/aegis_mark.dart';
import '../../widgets/page_frame.dart';
import '../../widgets/status_badge.dart';

class DashboardScreen extends StatelessWidget {
  const DashboardScreen({
    super.key,
    required this.onNavigate,
    required this.engineController,
  });

  final ValueChanged<AppSection> onNavigate;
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
        PageHeader(
          eyebrow: 'Overview',
          title: 'Dashboard',
          titleKey: const Key('page-title-dashboard'),
          description:
              'Your AegisCrypt desktop workspace. File operations run through '
              'the linked Rust engine when its ABI check succeeds.',
          actions: <Widget>[
            StatusBadge(
              label: info.isReady ? 'Engine linked' : info.label,
              tone: info.isReady ? BadgeTone.success : BadgeTone.warning,
              icon: info.isReady
                  ? Icons.memory_rounded
                  : Icons.link_off_rounded,
            ),
          ],
        ),
        const SizedBox(height: 24),
        _HeroCard(onNavigate: onNavigate, engineReady: info.isReady),
        const SizedBox(height: 18),
        StatusBanner(
          title: info.isReady
              ? 'Evaluation build — do not protect irreplaceable data'
              : 'Evaluation build — the native engine is unavailable',
          message: info.isReady
              ? '${AppInfo.releaseStatus} The Rust engine is linked and its '
                    'ABI is verified. Encryption and decryption are real, but '
                    'the software and format are not independently audited.'
              : '${AppInfo.releaseStatus} ${info.message}',
          tone: info.isReady ? BadgeTone.danger : BadgeTone.warning,
          icon: Icons.gpp_bad_outlined,
          action: Align(
            alignment: Alignment.centerLeft,
            child: TextButton.icon(
              onPressed: () => onNavigate(AppSection.securitySettings),
              icon: const Icon(Icons.policy_outlined, size: 18),
              label: const Text('Review security policy'),
            ),
          ),
        ),
        const SizedBox(height: 24),
        _SectionLabel(
          title: 'Quick actions',
          subtitle: info.isReady
              ? 'File and folder workflows are connected to the native engine.'
              : 'Unavailable actions explain their state instead of pretending to run.',
        ),
        const SizedBox(height: 12),
        Wrap(
          spacing: 14,
          runSpacing: 14,
          children: <Widget>[
            _QuickActionCard(
              icon: Icons.lock_outline_rounded,
              title: 'Encrypt files',
              subtitle: 'Single or multiple files',
              onTap: () => onNavigate(AppSection.encryptFiles),
              accent: theme.colorScheme.primary,
            ),
            _QuickActionCard(
              icon: Icons.lock_open_outlined,
              title: 'Decrypt files',
              subtitle: 'Authenticate before publishing',
              onTap: () => onNavigate(AppSection.decryptFiles),
              accent: theme.colorScheme.primary,
            ),
            _QuickActionCard(
              icon: Icons.folder_copy_outlined,
              title: 'Encrypt a folder',
              subtitle: 'Recursive, path-hiding containers',
              onTap: () => onNavigate(AppSection.encryptFolders),
              accent: theme.colorScheme.tertiary,
            ),
            _QuickActionCard(
              icon: Icons.vpn_key_outlined,
              title: 'Manage keys',
              subtitle: 'Recipient identities and backups',
              onTap: () => onNavigate(AppSection.keys),
              accent: theme.colorScheme.tertiary,
            ),
          ],
        ),
        const SizedBox(height: 26),
        LayoutBuilder(
          builder: (BuildContext context, BoxConstraints constraints) {
            final Widget recent = _RecentOperationsCard(
              onOpenHistory: () => onNavigate(AppSection.history),
            );
            final Widget status = _SystemStatusCard(info: info);
            if (constraints.maxWidth < 980) {
              return Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[recent, const SizedBox(height: 16), status],
              );
            }
            return Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Expanded(flex: 3, child: recent),
                const SizedBox(width: 16),
                Expanded(flex: 2, child: status),
              ],
            );
          },
        ),
        const SizedBox(height: 26),
        const _SectionLabel(
          title: 'Cryptographic profile',
          subtitle:
              'Algorithm identifiers are fixed by the AegisCrypt v1 container '
              'format. Headers cannot select a provider or trigger fallback.',
        ),
        const SizedBox(height: 12),
        LayoutBuilder(
          builder: (BuildContext context, BoxConstraints constraints) {
            final bool twoColumns = constraints.maxWidth >= 980;
            final double width = twoColumns
                ? (constraints.maxWidth - 14) / 2
                : constraints.maxWidth;
            return Wrap(
              spacing: 14,
              runSpacing: 14,
              children: <Widget>[
                for (final AlgorithmInfo algorithm in AppInfo.algorithms)
                  SizedBox(
                    width: width,
                    child: _AlgorithmCard(algorithm: algorithm),
                  ),
              ],
            );
          },
        ),
        const SizedBox(height: 20),
        SurfaceCard(
          tint: theme.colorScheme.surfaceContainer,
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Icon(
                Icons.info_outline_rounded,
                size: 20,
                color: theme.colorScheme.primary,
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Text(
                  'About these algorithms: the repository contains the '
                  'implementation draft, not an independent audit. The hybrid '
                  'recipient composition is AegisCrypt-specific and unreviewed. '
                  'No claim of being unbreakable, quantum-proof, or the most '
                  'secure encryption software is made.',
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                    height: 1.5,
                  ),
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }
}

class _HeroCard extends StatelessWidget {
  const _HeroCard({required this.onNavigate, required this.engineReady});

  final ValueChanged<AppSection> onNavigate;
  final bool engineReady;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    final bool dark = theme.brightness == Brightness.dark;
    return Container(
      padding: const EdgeInsets.all(26),
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: <Color>[
            theme.colorScheme.primary.withValues(alpha: dark ? 0.20 : 0.10),
            theme.colorScheme.tertiary.withValues(alpha: dark ? 0.12 : 0.05),
            theme.colorScheme.surfaceContainerLow,
          ],
        ),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(
          color: theme.colorScheme.primary.withValues(alpha: 0.22),
        ),
      ),
      child: LayoutBuilder(
        builder: (BuildContext context, BoxConstraints constraints) {
          final Widget copy = Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Text(
                'Protection workspace',
                style: theme.textTheme.headlineSmall?.copyWith(
                  fontWeight: FontWeight.w800,
                  letterSpacing: -0.6,
                ),
              ),
              const SizedBox(height: 8),
              ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 560),
                child: Text(
                  engineReady
                      ? 'AegisCrypt protects files with authenticated chunked '
                            'encryption and fresh per-file keys. The native Rust '
                            'engine is linked and ready for real file operations.'
                      : 'AegisCrypt protects files with authenticated chunked '
                            'encryption and fresh per-file keys. The native '
                            'engine is not available, so operations stay '
                            'disabled until the library is installed.',
                  style: theme.textTheme.bodyMedium?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                    height: 1.55,
                  ),
                ),
              ),
              const SizedBox(height: 18),
              Wrap(
                spacing: 10,
                runSpacing: 10,
                children: <Widget>[
                  FilledButton.icon(
                    onPressed: () => onNavigate(AppSection.encryptFiles),
                    icon: const Icon(Icons.lock_outline_rounded, size: 18),
                    label: const Text('Encrypt files'),
                  ),
                  OutlinedButton.icon(
                    onPressed: () => onNavigate(AppSection.encryptFolders),
                    icon: const Icon(Icons.folder_copy_outlined, size: 18),
                    label: const Text('Encrypt a folder'),
                  ),
                ],
              ),
            ],
          );

          if (constraints.maxWidth < 760) {
            return Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                const AegisMark(size: 52),
                const SizedBox(height: 18),
                copy,
              ],
            );
          }
          return Row(
            children: <Widget>[
              Expanded(child: copy),
              const SizedBox(width: 28),
              _MarkHalo(),
            ],
          );
        },
      ),
    );
  }
}

class _MarkHalo extends StatelessWidget {
  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return Container(
      width: 132,
      height: 132,
      alignment: Alignment.center,
      decoration: BoxDecoration(
        shape: BoxShape.circle,
        color: theme.colorScheme.primary.withValues(alpha: 0.08),
        border: Border.all(
          color: theme.colorScheme.primary.withValues(alpha: 0.16),
        ),
      ),
      child: const AegisMark(size: 92),
    );
  }
}

class _SectionLabel extends StatelessWidget {
  const _SectionLabel({required this.title, required this.subtitle});

  final String title;
  final String subtitle;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(
          title,
          style: theme.textTheme.titleMedium?.copyWith(
            fontWeight: FontWeight.w700,
          ),
        ),
        const SizedBox(height: 3),
        Text(
          subtitle,
          style: theme.textTheme.bodySmall?.copyWith(
            color: theme.colorScheme.onSurfaceVariant,
            height: 1.4,
          ),
        ),
      ],
    );
  }
}

class _QuickActionCard extends StatelessWidget {
  const _QuickActionCard({
    required this.icon,
    required this.title,
    required this.subtitle,
    required this.onTap,
    required this.accent,
  });

  final IconData icon;
  final String title;
  final String subtitle;
  final VoidCallback onTap;
  final Color accent;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return SizedBox(
      width: 268,
      child: Material(
        color: Colors.transparent,
        child: InkWell(
          onTap: onTap,
          borderRadius: BorderRadius.circular(14),
          hoverColor: accent.withValues(alpha: 0.05),
          child: Container(
            padding: const EdgeInsets.all(18),
            decoration: BoxDecoration(
              color: theme.colorScheme.surfaceContainerLow,
              borderRadius: BorderRadius.circular(14),
              border: Border.all(color: theme.colorScheme.outlineVariant),
            ),
            child: Row(
              children: <Widget>[
                Container(
                  width: 40,
                  height: 40,
                  decoration: BoxDecoration(
                    color: accent.withValues(alpha: 0.10),
                    borderRadius: BorderRadius.circular(10),
                  ),
                  child: Icon(icon, size: 20, color: accent),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        title,
                        style: theme.textTheme.bodyMedium?.copyWith(
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        subtitle,
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                        style: theme.textTheme.labelSmall?.copyWith(
                          color: theme.colorScheme.onSurfaceVariant,
                          height: 1.3,
                        ),
                      ),
                    ],
                  ),
                ),
                Icon(
                  Icons.chevron_right_rounded,
                  size: 19,
                  color: theme.colorScheme.onSurfaceVariant,
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _RecentOperationsCard extends StatelessWidget {
  const _RecentOperationsCard({required this.onOpenHistory});

  final VoidCallback onOpenHistory;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return SurfaceCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Expanded(
                child: Text(
                  'Recent operations',
                  style: theme.textTheme.titleSmall?.copyWith(
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ),
              TextButton(
                onPressed: onOpenHistory,
                child: const Text('View history'),
              ),
            ],
          ),
          const SizedBox(height: 4),
          Container(
            width: double.infinity,
            padding: const EdgeInsets.symmetric(vertical: 26, horizontal: 18),
            decoration: BoxDecoration(
              color: theme.colorScheme.surfaceContainer,
              borderRadius: BorderRadius.circular(12),
            ),
            child: Column(
              children: <Widget>[
                Icon(
                  Icons.playlist_remove_rounded,
                  size: 28,
                  color: theme.colorScheme.onSurfaceVariant,
                ),
                const SizedBox(height: 10),
                Text(
                  'No operations yet',
                  style: theme.textTheme.bodyMedium?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 3),
                Text(
                  'Real runs will appear here. No sample entries are shown.',
                  textAlign: TextAlign.center,
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _SystemStatusCard extends StatelessWidget {
  const _SystemStatusCard({required this.info});

  final EngineInfo info;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return SurfaceCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            'System status',
            style: theme.textTheme.titleSmall?.copyWith(
              fontWeight: FontWeight.w700,
            ),
          ),
          const SizedBox(height: 14),
          const _StatusLine(label: 'Application', value: AppInfo.version),
          _StatusLine(
            label: 'Rust engine',
            value: info.isReady ? 'Linked & verified' : info.label,
            tone: info.isReady ? BadgeTone.success : BadgeTone.warning,
          ),
          _StatusLine(label: 'Native ABI', value: info.abiLabel),
          const _StatusLine(
            label: 'File format',
            value: 'v1 draft',
            tone: BadgeTone.neutral,
          ),
          const _StatusLine(
            label: 'Key storage',
            value: 'Not configured',
            tone: BadgeTone.neutral,
          ),
          const _StatusLine(
            label: 'Metadata DB',
            value: 'Not integrated',
            tone: BadgeTone.neutral,
            showDivider: false,
          ),
        ],
      ),
    );
  }
}

class _StatusLine extends StatelessWidget {
  const _StatusLine({
    required this.label,
    required this.value,
    this.tone,
    this.showDivider = true,
  });

  final String label;
  final String value;
  final BadgeTone? tone;
  final bool showDivider;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return Column(
      children: <Widget>[
        Padding(
          padding: const EdgeInsets.symmetric(vertical: 9),
          child: Row(
            children: <Widget>[
              Expanded(
                child: Text(
                  label,
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                  ),
                ),
              ),
              if (tone == null)
                Text(
                  value,
                  style: theme.textTheme.bodySmall?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                )
              else
                StatusBadge(label: value, tone: tone!, dense: true),
            ],
          ),
        ),
        if (showDivider) const Divider(height: 1),
      ],
    );
  }
}

class _AlgorithmCard extends StatelessWidget {
  const _AlgorithmCard({required this.algorithm});

  final AlgorithmInfo algorithm;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return SurfaceCard(
      padding: const EdgeInsets.all(18),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Expanded(
                child: Text(
                  algorithm.name,
                  style: theme.textTheme.bodyMedium?.copyWith(
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ),
              StatusBadge(
                label: algorithm.role,
                tone: BadgeTone.info,
                dense: true,
              ),
            ],
          ),
          const SizedBox(height: 8),
          Text(
            algorithm.detail,
            style: theme.textTheme.bodySmall?.copyWith(
              color: theme.colorScheme.onSurfaceVariant,
              height: 1.48,
            ),
          ),
        ],
      ),
    );
  }
}
