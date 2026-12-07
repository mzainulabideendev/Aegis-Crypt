import 'dart:io';

import 'package:flutter/material.dart';

import '../../core/app_info.dart';
import '../../widgets/page_frame.dart';
import '../../widgets/status_badge.dart';

class SecuritySettingsScreen extends StatelessWidget {
  const SecuritySettingsScreen({super.key});

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    final (String platform, String mechanism, String note) = _storageInfo();

    return PageFrame(
      children: <Widget>[
        const PageHeader(
          eyebrow: 'System',
          title: 'Security Settings',
          titleKey: Key('page-title-security-settings'),
          description:
              'Inspect the platform key store, safe-operation policy, and '
              'security limitations of this build. Security invariants are '
              'shown as locked policy rather than cosmetic toggles.',
        ),
        const SizedBox(height: 24),
        const StatusBanner(
          title: 'Key storage is not configured in this build',
          message:
              'File encryption is linked to the native engine, but no key '
              'manager, recipient store, or OS keyring is connected yet. This '
              'screen describes the required policy; it does not claim that a '
              'keyring has been tested on this machine.',
          tone: BadgeTone.warning,
          icon: Icons.key_off_outlined,
        ),
        const SizedBox(height: 20),
        SurfaceCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Row(
                children: <Widget>[
                  Icon(
                    Icons.storage_outlined,
                    size: 20,
                    color: theme.colorScheme.primary,
                  ),
                  const SizedBox(width: 10),
                  Text(
                    'Secure key storage',
                    style: theme.textTheme.titleMedium?.copyWith(
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 16),
              _InfoRow(label: 'Current platform', value: platform),
              _InfoRow(label: 'Planned mechanism', value: mechanism),
              _InfoRow(
                label: 'Status',
                value: 'Not configured',
                badge: const StatusBadge(
                  label: 'Milestone 5',
                  tone: BadgeTone.info,
                ),
              ),
              const SizedBox(height: 10),
              Text(
                note,
                style: theme.textTheme.bodySmall?.copyWith(
                  color: theme.colorScheme.onSurfaceVariant,
                  height: 1.5,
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
                'Locked security policy',
                style: theme.textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.w700,
                ),
              ),
              const SizedBox(height: 4),
              Text(
                'These are application invariants. They are not optional '
                'preferences and cannot weaken the engine for convenience.',
                style: theme.textTheme.bodySmall?.copyWith(
                  color: theme.colorScheme.onSurfaceVariant,
                ),
              ),
              const SizedBox(height: 8),
              const _PolicyRow(
                title: 'Authenticated encryption only',
                detail:
                    'XChaCha20-Poly1305 with header, chunk index, and structure '
                    'as associated data. No unauthenticated mode exists.',
              ),
              const _PolicyRow(
                title: 'No-clobber publication',
                detail:
                    'Destinations are published atomically and never silently '
                    'replaced. Unsupported filesystems fail explicitly.',
              ),
              const _PolicyRow(
                title: 'Private staging',
                detail:
                    'Temporary plaintext is written to a private file beside '
                    'the destination and discarded on failure or cancellation.',
              ),
              const _PolicyRow(
                title: 'Secrets never persisted',
                detail:
                    'Passwords and keys are excluded from SQLite, ordinary '
                    'configuration, history, diagnostics, and logs.',
              ),
              const _PolicyRow(
                title: 'No network surface',
                detail:
                    'This build makes no outbound connections and runs no '
                    'background service or telemetry.',
                showDivider: false,
              ),
            ],
          ),
        ),
        const SizedBox(height: 18),
        SurfaceCard(
          tint: theme.colorScheme.surfaceContainer,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Row(
                children: <Widget>[
                  Icon(
                    Icons.gpp_maybe_outlined,
                    size: 20,
                    color: theme.colorScheme.tertiary,
                  ),
                  const SizedBox(width: 10),
                  Text(
                    'Known limitations',
                    style: theme.textTheme.titleSmall?.copyWith(
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              Text(
                '${AppInfo.releaseStatus} ${AppInfo.dataWarning} '
                'A compromised operating system, memory inspection, or screen '
                'capture is outside the protection of the file format. '
                'Cross-platform and keyring-unavailable behaviour still '
                'requires validated tests.',
                style: theme.textTheme.bodySmall?.copyWith(
                  color: theme.colorScheme.onSurfaceVariant,
                  height: 1.55,
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }

  static (String, String, String) _storageInfo() {
    if (Platform.isWindows) {
      return (
        'Windows 10/11',
        'Windows DPAPI, user scope',
        'Private key material will be sealed with the current Windows user '
            'profile. If sealing fails, the operation will fail visibly; '
            'plaintext keys will not be written as a fallback.',
      );
    }
    if (Platform.isLinux) {
      return (
        'Linux',
        'Freedesktop Secret Service',
        'A compatible desktop keyring (GNOME Keyring, KWallet, or equivalent) '
            'will be required. If the service is unavailable, the application '
            'must report it and use an explicitly documented fallback — never '
            'a silent plaintext key file.',
      );
    }
    return (
      Platform.operatingSystem,
      'Unsupported target',
      'This pre-release targets Windows and Linux desktop. Secure storage on '
          'other platforms is not claimed.',
    );
  }
}

class _InfoRow extends StatelessWidget {
  const _InfoRow({required this.label, required this.value, this.badge});

  final String label;
  final String value;
  final Widget? badge;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.center,
        children: <Widget>[
          SizedBox(
            width: 160,
            child: Text(
              label,
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
          ),
          Expanded(
            child: Wrap(
              spacing: 10,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: <Widget>[
                Text(
                  value,
                  style: theme.textTheme.bodySmall?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
                if (badge != null) ?badge,
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _PolicyRow extends StatelessWidget {
  const _PolicyRow({
    required this.title,
    required this.detail,
    this.showDivider = true,
  });

  final String title;
  final String detail;
  final bool showDivider;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return Column(
      children: <Widget>[
        Padding(
          padding: const EdgeInsets.symmetric(vertical: 13),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Icon(
                Icons.lock_outline_rounded,
                size: 17,
                color: theme.colorScheme.primary,
              ),
              const SizedBox(width: 11),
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
                        height: 1.45,
                      ),
                    ),
                  ],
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
