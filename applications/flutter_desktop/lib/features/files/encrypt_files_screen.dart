import 'package:flutter/material.dart';

import '../common/feature_plan_screen.dart';

class EncryptFilesScreen extends StatelessWidget {
  const EncryptFilesScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return const FeaturePlanScreen(
      pageKey: 'encrypt-files',
      eyebrow: 'Files',
      title: 'Encrypt Files',
      description:
          'Protect one or more files with authenticated, chunked encryption. '
          'Large files stream through the Rust engine; plaintext is never '
          'released as a trusted result unless authentication succeeds.',
      milestone: 'Milestone 3',
      icon: Icons.lock_outline_rounded,
      steps: <PlanStep>[
        PlanStep(
          title: 'Select one or more files',
          detail:
              'Use the native Windows or Linux file dialog, or drop regular '
              'files onto the window. Symbolic links and non-regular files '
              'are rejected.',
        ),
        PlanStep(
          title: 'Choose an output directory and confirm free space',
          detail:
              'Destinations are checked before work starts. An existing file '
              'is never replaced automatically.',
        ),
        PlanStep(
          title: 'Enter a password',
          detail:
              'The password is masked, passed to the native core, cleared '
              'from the field, and never written to settings, history, or '
              'logs. Argon2id wraps a fresh data-encryption key.',
        ),
        PlanStep(
          title: 'Encrypt with progress and safe cancellation',
          detail:
              'A fresh random DEK protects each container. Chunks are '
              'authenticated with the encoded header, record index, and exact '
              'length as associated data.',
        ),
        PlanStep(
          title: 'Verify and publish without clobbering',
          detail:
              'The authenticated manifest is written last and the container '
              'is published atomically. The source file is left untouched.',
        ),
      ],
      guardrails: <String>[
        'Fresh OS-CSPRNG data-encryption key for every container.',
        'XChaCha20-Poly1305 with authenticated header, chunk index, and structure.',
        'Argon2id v19 at 64 MiB, 3 passes, 1 lane for the fixed v1 profile.',
        'No-clobber publication; existing destinations fail explicitly.',
        'Source files are never deleted automatically.',
        'Temporary outputs are private and never treated as completed results.',
      ],
      notIncluded: <String>[
        'Mock or placeholder encryption of any kind.',
        'Storing, logging, or transmitting passwords or plaintext.',
        'Silent overwrite of an existing file.',
        'A weaker fallback when atomic publication is unavailable.',
      ],
    );
  }
}
