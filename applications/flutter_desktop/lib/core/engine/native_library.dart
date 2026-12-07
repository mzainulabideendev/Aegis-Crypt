import 'dart:io';

/// Locates the native `aegis-ffi` shared library for the current platform.
///
/// Release builds place the library next to the executable. Development and
/// test runs also look in the Cargo `target` directory and in a package-local
/// `native/` folder.
abstract final class NativeLibraryLocator {
  static const String _overrideVariable = 'AEGIS_FFI_LIBRARY';

  static String get fileName {
    if (Platform.isWindows) {
      return 'aegis_ffi.dll';
    }
    if (Platform.isMacOS) {
      return 'libaegis_ffi.dylib';
    }
    return 'libaegis_ffi.so';
  }

  static String? get platformDirectory {
    if (Platform.isWindows) {
      return 'windows/x86_64';
    }
    if (Platform.isMacOS) {
      return 'macos';
    }
    if (Platform.isLinux) {
      return Platform.version.contains('arm64')
          ? 'linux/arm64'
          : 'linux/x86_64';
    }
    return null;
  }

  static String _join(String left, String right) {
    final String separator = Platform.pathSeparator;
    if (left.endsWith(separator)) {
      return '$left$right';
    }
    return '$left$separator$right';
  }

  /// Returns every path that is checked, in priority order.
  static List<String> candidates() {
    final List<String> paths = <String>[];

    final String? override = Platform.environment[_overrideVariable];
    if (override != null && override.trim().isNotEmpty) {
      paths.add(override.trim());
    }

    final String executableDirectory = File(Platform.resolvedExecutable)
        .parent
        .path;
    paths.add(_join(executableDirectory, fileName));
    paths.add(_join(_join(executableDirectory, 'lib'), fileName));

    final String current = Directory.current.path;
    final String? platformDir = platformDirectory;
    if (platformDir != null) {
      paths.add(_join(_join(_join(current, 'native'), platformDir), fileName));
    }
    paths.add(_join(_join(current, 'native'), fileName));

    // `flutter test` runs from the package root; `../../target` is the
    // repository Cargo target directory.
    final String workspaceTarget = _join(_join(current, '..'), '..');
    final String targetRoot = _join(workspaceTarget, 'target');
    if (Platform.isWindows) {
      paths.add(
        _join(
          _join(_join(targetRoot, 'x86_64-pc-windows-msvc'), 'release'),
          fileName,
        ),
      );
    }
    paths.add(_join(_join(targetRoot, 'release'), fileName));

    paths.add(
      _join(
        _join(_join(current, 'build'), 'windows/x64/runner/Release'),
        fileName,
      ),
    );
    paths.add(
      _join(
        _join(_join(current, 'build'), 'windows/x64/runner/Debug'),
        fileName,
      ),
    );
    paths.add(
      _join(
        _join(_join(current, 'build'), 'linux/x64/release/bundle/lib'),
        fileName,
      ),
    );

    return paths;
  }

  static String? find() {
    for (final String candidate in candidates()) {
      if (File(candidate).existsSync()) {
        return candidate;
      }
    }
    return null;
  }
}
