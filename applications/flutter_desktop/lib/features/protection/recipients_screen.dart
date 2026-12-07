import 'package:flutter/material.dart';

import '../common/feature_plan_screen.dart';

class RecipientsScreen extends StatelessWidget {
  const RecipientsScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return const FeaturePlanScreen(
      pageKey: 'recipients',
      eyebrow: 'Protection',
      title: 'Recipient Management',
      description:
          'Manage public identities for the v1 single-recipient profile. '
          'Recipient containers combine ML-KEM-768 with X25519 to wrap the '
          'per-file data key.',
      milestone: 'Milestone 5',
      icon: Icons.group_outlined,
      steps: <PlanStep>[
        PlanStep(
          title: 'Create or import a recipient identity',
          detail:
              'An identity contains an ML-KEM-768 key pair, an X25519 key '
              'pair, and an opaque 16-byte identifier. Private keys stay in '
              'secure storage.',
        ),
        PlanStep(
          title: 'Share only the public key bundle',
          detail:
              'The public bundle contains the recipient identifier and both '
              'public keys. It is safe to share and can be verified by '
              'fingerprint in a later milestone.',
        ),
        PlanStep(
          title: 'Encrypt a file for a recipient',
          detail:
              'A hybrid shared secret wraps the fresh DEK. The recipient '
              'identifier is clear metadata and should be non-identifying.',
        ),
        PlanStep(
          title: 'Decrypt with the matching private identity',
          detail:
              'The recipient identifier must match and the KEM ciphertext '
              'must be well formed before the wrapping key is derived.',
        ),
        PlanStep(
          title: 'Rotate and revoke local identities',
          detail:
              'New versions can be created while older private keys remain '
              'available for existing containers.',
        ),
      ],
      guardrails: <String>[
        'Private keys never leave OS secure storage in plaintext.',
        'The hybrid KEM composition remains an implementation draft.',
        'Recipient identifiers are treated as clear, non-secret metadata.',
        'Wrong recipients and modified KEM ciphertexts fail closed.',
        'No automatic key discovery over the network.',
      ],
      notIncluded: <String>[
        'Multiple recipients in one v1 container.',
        'A directory service or automatic public-key lookup.',
        'Key escrow controlled by the application vendor.',
        'Claiming the hybrid composition is independently audited.',
      ],
      footnote:
          'The v1 recipient profile supports exactly one recipient per '
          'container and treats the KEM composition as an unreviewed '
          'AegisCrypt-specific design. It must not be presented as an audited '
          'post-quantum guarantee.',
    );
  }
}
