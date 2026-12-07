import 'package:flutter/material.dart';

/// Navigation groups shown in the desktop sidebar.
enum SectionGroup {
  overview('Overview'),
  files('Files'),
  protection('Protection'),
  records('Records'),
  system('System');

  const SectionGroup(this.label);

  final String label;
}

/// Every top-level destination required by the desktop specification.
///
/// A section describes navigation and copy only. It does not imply that the
/// underlying cryptographic workflow is implemented in this build.
enum AppSection {
  dashboard(
    label: 'Dashboard',
    group: SectionGroup.overview,
    icon: Icons.dashboard_outlined,
    selectedIcon: Icons.dashboard_rounded,
    description: 'Your protection workspace at a glance.',
  ),
  encryptFiles(
    label: 'Encrypt Files',
    group: SectionGroup.files,
    icon: Icons.lock_outline_rounded,
    selectedIcon: Icons.lock_rounded,
    description: 'Protect one or more files with authenticated encryption.',
  ),
  decryptFiles(
    label: 'Decrypt Files',
    group: SectionGroup.files,
    icon: Icons.lock_open_outlined,
    selectedIcon: Icons.lock_open_rounded,
    description: 'Recover authenticated plaintext or fail closed.',
  ),
  encryptFolders(
    label: 'Encrypt Folders',
    group: SectionGroup.files,
    icon: Icons.folder_copy_outlined,
    selectedIcon: Icons.folder_copy_rounded,
    description: 'Protect a directory tree and hide relative paths.',
  ),
  decryptFolders(
    label: 'Decrypt Folders',
    group: SectionGroup.files,
    icon: Icons.folder_open_outlined,
    selectedIcon: Icons.folder_open_rounded,
    description: 'Rebuild a tree from authenticated containers.',
  ),
  vault(
    label: 'Secure File Vault',
    group: SectionGroup.protection,
    icon: Icons.shield_outlined,
    selectedIcon: Icons.shield_rounded,
    description: 'Keep protected files organized over time.',
  ),
  keys(
    label: 'Key Management',
    group: SectionGroup.protection,
    icon: Icons.vpn_key_outlined,
    selectedIcon: Icons.vpn_key_rounded,
    description: 'Generate, wrap, rotate, back up, and recover keys.',
  ),
  passwords(
    label: 'Password Protection',
    group: SectionGroup.protection,
    icon: Icons.password_outlined,
    selectedIcon: Icons.password_rounded,
    description: 'Understand the fixed Argon2id password profile.',
  ),
  recipients(
    label: 'Recipient Management',
    group: SectionGroup.protection,
    icon: Icons.group_outlined,
    selectedIcon: Icons.group_rounded,
    description: 'Manage hybrid ML-KEM-768 and X25519 recipients.',
  ),
  history(
    label: 'Operation History',
    group: SectionGroup.records,
    icon: Icons.history_outlined,
    selectedIcon: Icons.history_rounded,
    description: 'Review local, metadata-only operation records.',
  ),
  securitySettings(
    label: 'Security Settings',
    group: SectionGroup.system,
    icon: Icons.security_outlined,
    selectedIcon: Icons.security_rounded,
    description: 'Platform key storage and safe-operation policy.',
  ),
  appSettings(
    label: 'Application Settings',
    group: SectionGroup.system,
    icon: Icons.settings_outlined,
    selectedIcon: Icons.settings_rounded,
    description: 'Theme, output defaults, privacy, and diagnostics.',
  ),
  about(
    label: 'About AegisCrypt',
    group: SectionGroup.system,
    icon: Icons.info_outline_rounded,
    selectedIcon: Icons.info_rounded,
    description: 'Version, components, and release status.',
  );

  const AppSection({
    required this.label,
    required this.group,
    required this.icon,
    required this.selectedIcon,
    required this.description,
  });

  final String label;
  final SectionGroup group;
  final IconData icon;
  final IconData selectedIcon;
  final String description;

  /// Stable identifier used by tests and navigation keys.
  String get slug => switch (this) {
    AppSection.encryptFiles => 'encrypt-files',
    AppSection.decryptFiles => 'decrypt-files',
    AppSection.encryptFolders => 'encrypt-folders',
    AppSection.decryptFolders => 'decrypt-folders',
    AppSection.vault => 'vault',
    AppSection.keys => 'keys',
    AppSection.passwords => 'passwords',
    AppSection.recipients => 'recipients',
    AppSection.history => 'history',
    AppSection.securitySettings => 'security-settings',
    AppSection.appSettings => 'app-settings',
    AppSection.about => 'about',
    AppSection.dashboard => 'dashboard',
  };
}
