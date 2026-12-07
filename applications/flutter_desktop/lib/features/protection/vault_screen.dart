import 'package:flutter/material.dart';

import '../common/feature_plan_screen.dart';

class VaultScreen extends StatelessWidget {
  const VaultScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return const FeaturePlanScreen(
      pageKey: 'vault',
      eyebrow: 'Protection',
      title: 'Secure File Vault',
      description:
          'A local workspace for organizing protected files and their '
          'metadata. The vault will never hold plaintext secrets in the '
          'application database.',
      milestone: 'Milestone 5',
      icon: Icons.shield_outlined,
      steps: <PlanStep>[
        PlanStep(
          title: 'Unlock the vault for the current session',
          detail:
              'Vault access will be gated by an authenticated key held in '
              'OS-native secure storage or unwrapped from a password.',
        ),
        PlanStep(
          title: 'Import encrypted containers',
          detail:
              'Containers remain encrypted at rest. The vault stores only '
              'non-secret catalog metadata such as labels and timestamps.',
        ),
        PlanStep(
          title: 'Browse and verify an item',
          detail:
              'Selecting an item shows its format, size, and integrity state '
              'without displaying decrypted content in the catalog.',
        ),
        PlanStep(
          title: 'Export or decrypt deliberately',
          detail:
              'Plaintext is produced only by the normal decrypt workflow, '
              'with authentication and no-clobber publication.',
        ),
        PlanStep(
          title: 'Lock on demand and on session end',
          detail:
              'Keys are cleared from memory when the vault locks. The catalog '
              'does not become a plaintext key store.',
        ),
      ],
      guardrails: <String>[
        'SQLite stores non-secret metadata only.',
        'Keys live in DPAPI or Secret Service, never in SQLite or config files.',
        'Vault locking clears in-memory key material.',
        'Imported containers remain encrypted on disk.',
        'No background upload, sync, or telemetry.',
      ],
      notIncluded: <String>[
        'Storing plaintext files or passwords in the vault database.',
        'A cloud service or hidden remote backup.',
        'Automatic decryption of catalog items.',
        'A weaker key store when the platform keyring is unavailable.',
      ],
    );
  }
}
