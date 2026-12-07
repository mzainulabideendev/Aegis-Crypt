import 'package:flutter/material.dart';

import '../../widgets/page_frame.dart';
import '../../widgets/status_badge.dart';

class HistoryScreen extends StatelessWidget {
  const HistoryScreen({super.key});

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return PageFrame(
      children: <Widget>[
        const PageHeader(
          eyebrow: 'Records',
          title: 'Operation History',
          titleKey: Key('page-title-history'),
          description:
              'A local, metadata-only record of completed and failed desktop '
              'operations. It will never contain passwords, keys, file '
              'contents, or decrypted paths.',
        ),
        const SizedBox(height: 24),
        const StatusBanner(
          title: 'No operations recorded',
          message:
              'This build has no connected cryptographic engine, so there is '
              'nothing to record. History is populated by real operations only '
              '— never by sample or placeholder entries.',
          tone: BadgeTone.info,
          icon: Icons.info_outline_rounded,
        ),
        const SizedBox(height: 22),
        SurfaceCard(
          padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 38),
          child: Column(
            children: <Widget>[
              Container(
                width: 64,
                height: 64,
                decoration: BoxDecoration(
                  color: theme.colorScheme.primary.withValues(alpha: 0.08),
                  shape: BoxShape.circle,
                ),
                child: Icon(
                  Icons.history_rounded,
                  size: 30,
                  color: theme.colorScheme.primary,
                ),
              ),
              const SizedBox(height: 18),
              Text(
                'Your history is empty',
                style: theme.textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.w700,
                ),
              ),
              const SizedBox(height: 6),
              ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 480),
                child: Text(
                  'Once file and folder operations are connected, completed, '
                  'cancelled, and failed runs will appear here with byte counts '
                  'and timestamps.',
                  textAlign: TextAlign.center,
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: theme.colorScheme.onSurfaceVariant,
                    height: 1.5,
                  ),
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 18),
        LayoutBuilder(
          builder: (BuildContext context, BoxConstraints constraints) {
            final Widget recorded = _PolicyCard(
              title: 'What will be recorded',
              icon: Icons.checklist_rounded,
              accent: theme.colorScheme.primary,
              items: const <String>[
                'Operation type and completion result',
                'File count and plaintext byte count',
                'Start and finish timestamps',
                'Format and engine version',
                'A user-visible error category, never a secret',
              ],
            );
            final Widget excluded = _PolicyCard(
              title: 'What will never be recorded',
              icon: Icons.shield_outlined,
              accent: theme.colorScheme.tertiary,
              items: const <String>[
                'Passwords or password-derived keys',
                'Data-encryption keys or private keys',
                'Plaintext file contents or previews',
                'File paths by default; optional labels only with consent',
                'Anything sent to a remote service',
              ],
            );
            if (constraints.maxWidth < 840) {
              return Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  recorded,
                  const SizedBox(height: 16),
                  excluded,
                ],
              );
            }
            return Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Expanded(child: recorded),
                const SizedBox(width: 16),
                Expanded(child: excluded),
              ],
            );
          },
        ),
      ],
    );
  }
}

class _PolicyCard extends StatelessWidget {
  const _PolicyCard({
    required this.title,
    required this.icon,
    required this.accent,
    required this.items,
  });

  final String title;
  final IconData icon;
  final Color accent;
  final List<String> items;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return SurfaceCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(icon, size: 18, color: accent),
              const SizedBox(width: 8),
              Text(
                title,
                style: theme.textTheme.titleSmall?.copyWith(
                  fontWeight: FontWeight.w700,
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          for (final String item in items)
            Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Padding(
                    padding: const EdgeInsets.only(top: 6),
                    child: Container(
                      width: 4,
                      height: 4,
                      decoration: BoxDecoration(
                        color: theme.colorScheme.onSurfaceVariant,
                        shape: BoxShape.circle,
                      ),
                    ),
                  ),
                  const SizedBox(width: 9),
                  Expanded(
                    child: Text(
                      item,
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: theme.colorScheme.onSurfaceVariant,
                        height: 1.45,
                      ),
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
