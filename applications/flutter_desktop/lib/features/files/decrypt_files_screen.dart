import 'package:flutter/material.dart';

import '../common/feature_plan_screen.dart';

class DecryptFilesScreen extends StatelessWidget {
  const DecryptFilesScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return const FeaturePlanScreen(
      pageKey: 'decrypt-files',
      eyebrow: 'Files',
      title: 'Decrypt Files',
      description:
          'Recover plaintext from an AegisCrypt v1 container only after every '
          'record, the encrypted manifest, and exact end-of-file authenticate.',
      milestone: 'Milestone 3',
      icon: Icons.lock_open_outlined,
      steps: <PlanStep>[
        PlanStep(
          title: 'Select an AegisCrypt container',
          detail:
              'The header magic, version, profile, algorithm, chunk size, and '
              'reserved fields are validated before expensive work begins.',
        ),
        PlanStep(
          title: 'Choose a destination',
          detail:
              'The output path must not already exist. Plaintext is written '
              'to a private temporary file beside the destination.',
        ),
        PlanStep(
          title: 'Unlock the file data key',
          detail:
              'A password is stretched with Argon2id and used only to unwrap '
              'the per-container DEK. The key commitment is verified before '
              'records are opened.',
        ),
        PlanStep(
          title: 'Authenticate each chunk and the manifest',
          detail:
              'Wrong passwords, modified headers, truncated records, bad '
              'tags, reordered chunks, and trailing bytes all fail closed.',
        ),
        PlanStep(
          title: 'Publish the verified output',
          detail:
              'Only a fully authenticated file is atomically published. The '
              'temporary file is never presented as a successful decrypt.',
        ),
      ],
      guardrails: <String>[
        'No unauthenticated plaintext is released as a trusted output.',
        'Missing, modified, reordered, or truncated records are detected.',
        'A missing or mismatched manifest is an error, not a partial success.',
        'Destination files are never silently overwritten.',
        'Incomplete operations clean up their private temporary file.',
        'Errors do not reveal passwords or decrypted content.',
      ],
      notIncluded: <String>[
        'Recovery of unauthenticated partial plaintext.',
        'Password hints or a password-recovery backdoor.',
        'Automatic deletion or replacement of an existing destination.',
        'Pretending a corrupted container decrypted successfully.',
      ],
    );
  }
}
