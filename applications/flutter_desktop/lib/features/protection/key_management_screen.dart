import 'package:flutter/material.dart';

import '../common/feature_plan_screen.dart';

class KeyManagementScreen extends StatelessWidget {
  const KeyManagementScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return const FeaturePlanScreen(
      pageKey: 'keys',
      eyebrow: 'Protection',
      title: 'Key Management',
      description:
          'Generate, identify, wrap, rotate, back up, and recover recipient '
          'keys. Private material is sealed with the operating system key '
          'store and never written to ordinary configuration.',
      milestone: 'Milestone 5',
      icon: Icons.vpn_key_outlined,
      steps: <PlanStep>[
        PlanStep(
          title: 'Generate a versioned identity key pair',
          detail:
              'ML-KEM-768 and X25519 key material is generated from the OS '
              'CSPRNG with an opaque 16-byte recipient identifier.',
        ),
        PlanStep(
          title: 'Seal private material with the OS key store',
          detail:
              'Windows uses DPAPI. Linux uses the Secret Service through a '
              'compatible desktop keyring, with an explicit documented '
              'fallback if unavailable.',
        ),
        PlanStep(
          title: 'Export an encrypted backup',
          detail:
              'Backups are password-wrapped with Argon2id and authenticated '
              'encryption. They do not rely on the local keyring.',
        ),
        PlanStep(
          title: 'Rotate and retire keys',
          detail:
              'New versions are created without silently invalidating old '
              'containers. Rotation status is visible to the user.',
        ),
        PlanStep(
          title: 'Recover with a documented procedure',
          detail:
              'Recovery requires the user-supplied backup and passphrase. '
              'There is no vendor escrow or hidden recovery key.',
        ),
      ],
      guardrails: <String>[
        'Private keys are never stored in SQLite, logs, or plain config.',
        'Key identifiers are opaque and versioned.',
        'Backups are authenticated and password-wrapped.',
        'Key rotation preserves access to older containers.',
        'Unavailable keyring services produce a visible error.',
      ],
      notIncluded: <String>[
        'Silent plaintext key storage as a fallback.',
        'A cloud key escrow or vendor recovery key.',
        'Pretending an unavailable keyring is working.',
        'Storing private keys in operation history.',
      ],
    );
  }
}
