import 'package:flutter/material.dart';

/// The AegisCrypt shield mark rendered from the repository logo.
class AegisMark extends StatelessWidget {
  const AegisMark({
    super.key,
    this.size = 40,
    this.semanticLabel = 'AegisCrypt logo',
  });

  final double size;
  final String? semanticLabel;

  @override
  Widget build(BuildContext context) {
    return SizedBox.square(
      dimension: size,
      child: Image.asset(
        'assets/logo_256.png',
        fit: BoxFit.contain,
        semanticLabel: semanticLabel,
        filterQuality: FilterQuality.high,
      ),
    );
  }
}
