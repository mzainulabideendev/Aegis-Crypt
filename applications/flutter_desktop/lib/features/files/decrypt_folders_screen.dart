import 'package:flutter/material.dart';

import '../common/feature_plan_screen.dart';

class DecryptFoldersScreen extends StatelessWidget {
  const DecryptFoldersScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return const FeaturePlanScreen(
      pageKey: 'decrypt-folders',
      eyebrow: 'Folders',
      title: 'Decrypt Folders',
      description:
          'Rebuild a directory tree from independently authenticated '
          'containers. Relative paths come from encrypted manifests and are '
          'validated before any destination is created.',
      milestone: 'Milestone 4',
      icon: Icons.folder_open_outlined,
      steps: <PlanStep>[
        PlanStep(
          title: 'Select a folder of AegisCrypt containers',
          detail:
              'Containers are discovered recursively with the same bounded '
              'traversal limits used during encryption.',
        ),
        PlanStep(
          title: 'Choose a destination tree',
          detail:
              'The destination may not overwrite existing files. Parents are '
              'created only for paths that pass validation.',
        ),
        PlanStep(
          title: 'Unlock and authenticate each container',
          detail:
              'Paths, permission bits, plaintext length, chunk count, and '
              'metadata are authenticated by the final manifest.',
        ),
        PlanStep(
          title: 'Reject unsafe or corrupted paths',
          detail:
              'Traversal components, absolute paths, reserved device names, '
              'separators, and over-deep trees are rejected.',
        ),
        PlanStep(
          title: 'Publish files and report partial results',
          detail:
              'Each file is committed separately. If a container fails, the '
              'UI says the folder is incomplete and lists what was recovered.',
        ),
      ],
      guardrails: <String>[
        'Relative paths are validated before creating directories or files.',
        'Special and executable permission bits are never restored.',
        'Wrong passwords and modified containers fail closed.',
        'Existing destination files are never silently replaced.',
        'Staging files are private, unique, and cleaned up on error.',
        'The UI distinguishes a complete tree from a partial recovery.',
      ],
      notIncluded: <String>[
        'Trusting an unauthenticated path from a damaged container.',
        'Restoring ownership, ACLs, timestamps, or symlinks.',
        'Continuing silently after the first corrupt container.',
        'Reporting a partial tree as fully decrypted.',
      ],
      footnote:
          'A folder operation is not a whole-tree transaction. Completed files '
          'remain published if a later container fails; choose a new '
          'destination to retry and do not treat a partial tree as complete.',
    );
  }
}
