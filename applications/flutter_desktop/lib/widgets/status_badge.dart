import 'package:flutter/material.dart';

enum BadgeTone { neutral, info, warning, success, danger }

/// Compact status label used for build state and security notices.
class StatusBadge extends StatelessWidget {
  const StatusBadge({
    super.key,
    required this.label,
    this.tone = BadgeTone.neutral,
    this.icon,
    this.dense = false,
  });

  final String label;
  final BadgeTone tone;
  final IconData? icon;
  final bool dense;

  @override
  Widget build(BuildContext context) {
    final ThemeData theme = Theme.of(context);
    final bool dark = theme.brightness == Brightness.dark;
    final (Color foreground, Color background) = switch (tone) {
      BadgeTone.neutral => (
        dark ? const Color(0xFFC3CEDF) : const Color(0xFF4B5B70),
        dark ? const Color(0xFF1E2A3E) : const Color(0xFFEDF1F7),
      ),
      BadgeTone.info => (
        dark ? const Color(0xFF9CC4FF) : const Color(0xFF1455B8),
        dark ? const Color(0xFF142A4D) : const Color(0xFFE7F0FF),
      ),
      BadgeTone.warning => (
        dark ? const Color(0xFFFFCF7A) : const Color(0xFF8A5300),
        dark ? const Color(0xFF33270F) : const Color(0xFFFFF3DC),
      ),
      BadgeTone.success => (
        dark ? const Color(0xFF8FE0B4) : const Color(0xFF146B42),
        dark ? const Color(0xFF122E22) : const Color(0xFFE4F7EC),
      ),
      BadgeTone.danger => (
        dark ? const Color(0xFFFFA9A9) : const Color(0xFF9B2121),
        dark ? const Color(0xFF361A1D) : const Color(0xFFFFE9E9),
      ),
    };

    return Semantics(
      label: label,
      child: Container(
        padding: EdgeInsets.symmetric(
          horizontal: dense ? 8 : 10,
          vertical: dense ? 3 : 5,
        ),
        decoration: BoxDecoration(
          color: background,
          borderRadius: BorderRadius.circular(999),
          border: Border.all(color: foreground.withValues(alpha: 0.22)),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            if (icon != null) ...<Widget>[
              Icon(icon, size: dense ? 12 : 14, color: foreground),
              const SizedBox(width: 5),
            ],
            Flexible(
              child: Text(
                label,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: theme.textTheme.labelSmall?.copyWith(
                  color: foreground,
                  fontWeight: FontWeight.w600,
                  letterSpacing: 0.2,
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
