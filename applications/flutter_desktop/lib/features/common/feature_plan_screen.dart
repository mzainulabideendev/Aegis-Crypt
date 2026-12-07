import 'package:flutter/material.dart';

import '../../core/app_info.dart';
import '../../widgets/page_frame.dart';
import '../../widgets/status_badge.dart';

/// One numbered step in a planned workflow.
final class PlanStep {
  const PlanStep({required this.title, required this.detail});

  final String title;
  final String detail;
}

/// Honest, non-interactive shell for a workflow whose Rust engine wiring is
/// scheduled for a later milestone.
///
/// This widget deliberately renders no file pickers, password fields, or
/// action buttons that could imply a cryptographic operation is available.
class FeaturePlanScreen extends StatelessWidget {
  const FeaturePlanScreen({
    super.key,
    required this.pageKey,
    required this.eyebrow,
    required this.title,
    required this.description,
    required this.milestone,
    required this.icon,
    required this.steps,
    required this.guardrails,
    required this.notIncluded,
    this.footnote,
  });

  final String pageKey;
  final String eyebrow;
  final String title;
  final String description;
  final String milestone;
  final IconData icon;
  final List<PlanStep> steps;
  final List<String> guardrails;
  final List<String> notIncluded;
  final String? footnote;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return PageFrame(
      children: <Widget>[
        PageHeader(
          eyebrow: eyebrow,
          title: title,
          titleKey: Key('page-title-$pageKey'),
          description: description,
          actions: <Widget>[
            StatusBadge(label: 'Planned: $milestone', tone: BadgeTone.info),
            const StatusBadge(
              label: 'Not available in this build',
              tone: BadgeTone.warning,
            ),
          ],
        ),
        const SizedBox(height: 24),
        StatusBanner(
          title: 'Shell only — no cryptographic operation is performed here',
          message:
              'This screen documents the intended workflow and its security '
              'contract. The Rust engine is not connected yet, so there is no '
              'file picker, password field, or encrypt/decrypt action to invoke.',
          tone: BadgeTone.warning,
          icon: Icons.construction_rounded,
        ),
        const SizedBox(height: 22),
        LayoutBuilder(
          builder: (BuildContext context, BoxConstraints constraints) {
            final Widget workflow = _WorkflowCard(steps: steps, icon: icon);
            final Widget contracts = Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                _BulletCard(
                  title: 'Security contract',
                  icon: Icons.verified_user_outlined,
                  items: guardrails,
                  positive: true,
                ),
                const SizedBox(height: 18),
                _BulletCard(
                  title: 'Explicitly not included',
                  icon: Icons.block_outlined,
                  items: notIncluded,
                  positive: false,
                ),
              ],
            );

            if (constraints.maxWidth < 940) {
              return Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  workflow,
                  const SizedBox(height: 18),
                  contracts,
                ],
              );
            }
            return Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Expanded(flex: 3, child: workflow),
                const SizedBox(width: 18),
                Expanded(flex: 2, child: contracts),
              ],
            );
          },
        ),
        const SizedBox(height: 18),
        SurfaceCard(
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Icon(
                Icons.architecture_outlined,
                size: 20,
                color: theme.colorScheme.primary,
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Text(
                  footnote ??
                      'Scheduled for $milestone. The desktop shell, navigation, '
                          'theming, and accessibility foundation are present; '
                          'the native core will be connected through the '
                          'versioned ${AppInfo.ffiAbi} and verified with real '
                          'cross-platform tests before this screen is enabled.',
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

class _WorkflowCard extends StatelessWidget {
  const _WorkflowCard({required this.steps, required this.icon});

  final List<PlanStep> steps;
  final IconData icon;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return SurfaceCard(
      padding: const EdgeInsets.all(24),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Container(
                width: 38,
                height: 38,
                decoration: BoxDecoration(
                  color: theme.colorScheme.primary.withValues(alpha: 0.10),
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Icon(icon, size: 21, color: theme.colorScheme.primary),
              ),
              const SizedBox(width: 12),
              Text(
                'Planned workflow',
                style: theme.textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.w700,
                ),
              ),
            ],
          ),
          const SizedBox(height: 22),
          for (int index = 0; index < steps.length; index++)
            _StepRow(
              number: index + 1,
              step: steps[index],
              isLast: index == steps.length - 1,
            ),
        ],
      ),
    );
  }
}

class _StepRow extends StatelessWidget {
  const _StepRow({
    required this.number,
    required this.step,
    required this.isLast,
  });

  final int number;
  final PlanStep step;
  final bool isLast;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    return IntrinsicHeight(
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Column(
            children: <Widget>[
              Container(
                width: 28,
                height: 28,
                alignment: Alignment.center,
                decoration: BoxDecoration(
                  color: theme.colorScheme.primary.withValues(alpha: 0.10),
                  shape: BoxShape.circle,
                  border: Border.all(
                    color: theme.colorScheme.primary.withValues(alpha: 0.35),
                  ),
                ),
                child: Text(
                  '$number',
                  style: theme.textTheme.labelMedium?.copyWith(
                    color: theme.colorScheme.primary,
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ),
              if (!isLast)
                Expanded(
                  child: Container(
                    width: 1,
                    margin: const EdgeInsets.symmetric(vertical: 6),
                    color: theme.colorScheme.outlineVariant,
                  ),
                ),
            ],
          ),
          const SizedBox(width: 14),
          Expanded(
            child: Padding(
              padding: EdgeInsets.only(bottom: isLast ? 0 : 20),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(
                    step.title,
                    style: theme.textTheme.titleSmall?.copyWith(
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                  const SizedBox(height: 4),
                  Text(
                    step.detail,
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                      height: 1.5,
                    ),
                  ),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _BulletCard extends StatelessWidget {
  const _BulletCard({
    required this.title,
    required this.icon,
    required this.items,
    required this.positive,
  });

  final String title;
  final IconData icon;
  final List<String> items;
  final bool positive;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    final Color accent = positive
        ? theme.colorScheme.primary
        : theme.colorScheme.tertiary;
    return SurfaceCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(icon, size: 19, color: accent),
              const SizedBox(width: 9),
              Expanded(
                child: Text(
                  title,
                  style: theme.textTheme.titleSmall?.copyWith(
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 14),
          for (final String item in items)
            Padding(
              padding: const EdgeInsets.only(bottom: 10),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Padding(
                    padding: const EdgeInsets.only(top: 5),
                    child: Icon(
                      positive ? Icons.check_rounded : Icons.remove_rounded,
                      size: 15,
                      color: accent,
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
