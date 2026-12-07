import 'package:flutter/material.dart';

import '../common/feature_plan_screen.dart';

class PasswordProtectionScreen extends StatelessWidget {
  const PasswordProtectionScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return const FeaturePlanScreen(
      pageKey: 'passwords',
      eyebrow: 'Protection',
      title: 'Password Protection',
      description:
          'Explains how the fixed v1 password profile protects file data and '
          'what the application does with your password. AegisCrypt never '
          'stores the password and cannot recover it for you.',
      milestone: 'Milestone 3',
      icon: Icons.password_outlined,
      steps: <PlanStep>[
        PlanStep(
          title: 'Choose a strong, unique passphrase',
          detail:
              'The UI will show guidance and a local strength estimate, but '
              'it will not send the password anywhere or claim a strength '
              'guarantee.',
        ),
        PlanStep(
          title: 'Derive a wrapping key with Argon2id',
          detail:
              'The v1 profile fixes Argon2id v19 at 65,536 KiB, 3 passes, '
              '1 lane, a 16-byte random salt, and a 32-byte output.',
        ),
        PlanStep(
          title: 'Wrap the per-container data key',
          detail:
              'HKDF-SHA-256 separates purposes. XChaCha20-Poly1305 wraps the '
              'fresh random DEK with an all-zero, single-use wrapping nonce.',
        ),
        PlanStep(
          title: 'Verify by authenticated decryption',
          detail:
              'There is no password hash check. A wrong password fails the '
              'authenticated unwrap and key commitment verification.',
        ),
        PlanStep(
          title: 'Clear password material',
          detail:
              'The field is cleared before work begins and buffers are zeroed '
              'after the native call. Passwords never enter history or logs.',
        ),
      ],
      guardrails: <String>[
        'Passwords protect wrapping keys, never file data directly.',
        'Fixed, reviewed KDF parameters cannot be lowered by file input.',
        'Wrong-password detection uses authenticated decryption.',
        'Passwords are never written to disk, SQLite, or logs.',
        'Losing the password means losing access; no backdoor exists.',
      ],
      notIncluded: <String>[
        'A password hint or recovery question stored with the file.',
        'Uploading passwords for strength checking.',
        'Reusing the password as a data-encryption key.',
        'Claiming a passphrase is unbreakable.',
      ],
    );
  }
}
