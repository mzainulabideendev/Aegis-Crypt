import 'package:flutter/material.dart';

import '../common/feature_plan_screen.dart';

class EncryptFoldersScreen extends StatelessWidget {
  const EncryptFoldersScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return const FeaturePlanScreen(
      pageKey: 'encrypt-folders',
      eyebrow: 'Folders',
      title: 'Encrypt Folders',
      description:
          'Recursively protect a directory tree. Each regular file becomes an '
          'independently authenticated container whose encrypted manifest '
          'preserves its safe relative path.',
      milestone: 'Milestone 4',
      icon: Icons.folder_copy_outlined,
      steps: <PlanStep>[
        PlanStep(
          title: 'Select a source folder and a new output folder',
          detail:
              'The output folder must not already contain conflicting data. '
              'The source is never modified or deleted.',
        ),
        PlanStep(
          title: 'Scan with explicit file policies',
          detail:
              'Symbolic links are not followed outside the selected tree; '
              'special files are rejected. Depth and entry-count limits are '
              'enforced before processing.',
        ),
        PlanStep(
          title: 'Enter a password once for the operation',
          detail:
              'Each file still receives its own random data key. The password '
              'only wraps those keys and is cleared before work starts.',
        ),
        PlanStep(
          title: 'Encrypt files with visible progress',
          detail:
              'Output names are random `.agc` containers so source names are '
              'not exposed by the destination listing. Cancellation leaves '
              'completed containers valid.',
        ),
        PlanStep(
          title: 'Report a per-file commit result',
          detail:
              'Every container is committed only after its complete manifest '
              'authenticates. A later failure does not roll back earlier files.',
        ),
      ],
      guardrails: <String>[
        'No symbolic-link traversal outside the selected directory by default.',
        'Relative paths are encrypted and authenticated inside each manifest.',
        'Independent DEKs per file; one corrupted file does not expose others.',
        'Bounded traversal: 64 levels, 100,000 entries, 100,000 files.',
        'Partial results are reported honestly, never as a complete tree.',
        'The source tree is never deleted automatically.',
      ],
      notIncluded: <String>[
        'Preserving symlinks, timestamps, ACLs, or extended attributes.',
        'A single atomic transaction across the whole tree.',
        'Deleting or rewriting the source folder after encryption.',
        'Hiding the user-selected output folder name itself.',
      ],
      footnote:
          'Folder encryption commits one file at a time. If a later file '
          'fails or the operation is cancelled, previously published '
          'containers remain and the destination must be treated as partial. '
          'The v1 format does not define a single opaque archive; it uses '
          'independent, authenticated per-file containers.',
    );
  }
}
