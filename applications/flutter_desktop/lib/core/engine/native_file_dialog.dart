import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'native_allocator.dart';

/// Native file and folder pickers.
///
/// Windows uses the common dialogs directly through `dart:ffi`, so the app
/// needs no plugin. Linux uses `zenity` or `kdialog` when one is installed.
abstract final class NativeFileDialog {
  static Future<String?> pickFile({
    String title = 'Select a file',
    bool save = false,
    String? suggestedName,
  }) async {
    if (Platform.isWindows) {
      return _pickWindows(
        title: title,
        save: save,
        suggestedName: suggestedName,
        folder: false,
      );
    }
    if (Platform.isLinux) {
      return _pickLinux(
        title: title,
        save: save,
        suggestedName: suggestedName,
        folder: false,
      );
    }
    if (Platform.isMacOS) {
      return _pickMacOS(
        title: title,
        save: save,
        suggestedName: suggestedName,
        folder: false,
      );
    }
    throw UnsupportedError(
      'A native file picker is not available on this platform.',
    );
  }

  static Future<String?> pickDirectory({
    String title = 'Select a folder',
  }) async {
    if (Platform.isWindows) {
      return _pickWindows(title: title, folder: true);
    }
    if (Platform.isLinux) {
      return _pickLinux(title: title, folder: true);
    }
    if (Platform.isMacOS) {
      return _pickMacOS(title: title, folder: true);
    }
    throw UnsupportedError(
      'A native folder picker is not available on this platform.',
    );
  }

  // ---------------------------------------------------------------------------
  // macOS
  // ---------------------------------------------------------------------------

  static String _appleScriptString(String value) {
    final String escaped = value
        .replaceAll('\\', '\\\\')
        .replaceAll('"', '\\"');
    return '"$escaped"';
  }

  /// Uses the built-in `osascript` bridge so the app needs no extra plugin.
  static Future<String?> _pickMacOS({
    required String title,
    bool save = false,
    String? suggestedName,
    required bool folder,
  }) async {
    final String prompt = _appleScriptString(title);
    final String script;
    if (folder) {
      script = 'POSIX path of (choose folder with prompt $prompt)';
    } else if (save) {
      final String name = _appleScriptString(suggestedName ?? 'container.agc');
      script =
          'POSIX path of (choose file name with prompt $prompt '
          'default name $name)';
    } else {
      script = 'POSIX path of (choose file with prompt $prompt)';
    }

    try {
      final ProcessResult result = await Process.run('osascript', <String>[
        '-e',
        script,
      ]);
      if (result.exitCode == 0) {
        final String value = (result.stdout as String).trim();
        if (value.isNotEmpty) {
          return value;
        }
      }
      // A non-zero exit is the normal "user canceled" signal.
      return null;
    } on ProcessException {
      throw UnsupportedError(
        'The macOS file picker bridge (osascript) is unavailable.',
      );
    }
  }

  // ---------------------------------------------------------------------------
  // Linux
  // ---------------------------------------------------------------------------

  static Future<String?> _pickLinux({
    required String title,
    bool save = false,
    String? suggestedName,
    required bool folder,
  }) async {
    final List<List<String>> commands = <List<String>>[];
    if (folder) {
      commands
        ..add(<String>[
          'zenity',
          '--file-selection',
          '--directory',
          '--title=$title',
        ])
        ..add(<String>[
          'kdialog',
          '--getexistingdirectory',
          Directory.current.path,
          '--title',
          title,
        ]);
    } else if (save) {
      commands
        ..add(<String>[
          'zenity',
          '--file-selection',
          '--save',
          '--title=$title',
          if (suggestedName != null) '--filename=$suggestedName',
        ])
        ..add(<String>[
          'kdialog',
          '--getsavefilename',
          suggestedName ?? Directory.current.path,
          '--title',
          title,
        ]);
    } else {
      commands
        ..add(<String>[
          'zenity',
          '--file-selection',
          '--title=$title',
          '--file-filter=AegisCrypt containers (*.agc) | *.agc',
          '--file-filter=All files | *',
        ])
        ..add(<String>[
          'kdialog',
          '--getopenfilename',
          Directory.current.path,
          '--title',
          title,
        ]);
    }

    for (final List<String> command in commands) {
      try {
        final ProcessResult result = await Process.run(
          command.first,
          command.sublist(1),
        );
        if (result.exitCode == 0) {
          final String value = (result.stdout as String).trim();
          if (value.isNotEmpty) {
            return value;
          }
        }
        return null;
      } on ProcessException {
        continue;
      }
    }
    throw UnsupportedError(
      'Install zenity or kdialog to use the native file picker on Linux.',
    );
  }

  // ---------------------------------------------------------------------------
  // Windows
  // ---------------------------------------------------------------------------

  static String? _pickWindows({
    required String title,
    bool save = false,
    String? suggestedName,
    required bool folder,
  }) {
    if (folder) {
      return _browseFolder(title);
    }
    return _openFileName(
      title: title,
      save: save,
      suggestedName: suggestedName,
    );
  }

  static DynamicLibrary? _comdlg32;
  static DynamicLibrary? _shell32;
  static DynamicLibrary? _ole32;

  static String? _openFileName({
    required String title,
    required bool save,
    String? suggestedName,
  }) {
    _comdlg32 ??= DynamicLibrary.open('comdlg32.dll');
    final _GetOpenFileNameDart open = _comdlg32!
        .lookupFunction<_GetOpenFileNameNative, _GetOpenFileNameDart>(
          'GetOpenFileNameW',
        );
    final _GetSaveFileNameDart saveDialog = _comdlg32!
        .lookupFunction<_GetSaveFileNameNative, _GetSaveFileNameDart>(
          'GetSaveFileNameW',
        );

    final int bufferLength = 32768;
    final Pointer<Uint16> fileBuffer = NativeAllocator.allocate(
      bufferLength * 2,
    ).cast<Uint16>();
    final Pointer<Uint16> filter = _utf16(
      'AegisCrypt containers (*.agc)\u0000*.agc\u0000'
      'All files (*.*)\u0000*.*\u0000\u0000',
      extraNull: true,
    );
    final Pointer<Uint16> titlePointer = _utf16(title);
    final Pointer<Uint16> defaultExtension = _utf16('agc');
    final Pointer<_OpenFileNameW> dialog = NativeAllocator.allocate(
      sizeOf<_OpenFileNameW>(),
    ).cast<_OpenFileNameW>();

    try {
      fileBuffer.asTypedList(bufferLength).fillRange(0, bufferLength, 0);
      if (suggestedName != null) {
        _writeUtf16(fileBuffer, suggestedName, bufferLength);
      }

      const int ofnExplorer = 0x00080000;
      const int ofnFileMustExist = 0x00001000;
      const int ofnPathMustExist = 0x00000800;
      const int ofnNoChangeDir = 0x00000008;
      const int ofnHideReadOnly = 0x00000004;

      dialog.ref
        ..lStructSize = sizeOf<_OpenFileNameW>()
        ..hwndOwner = 0
        ..hInstance = 0
        ..lpstrFilter = filter
        ..lpstrCustomFilter = nullptr
        ..nMaxCustFilter = 0
        ..nFilterIndex = 1
        ..lpstrFile = fileBuffer
        ..nMaxFile = bufferLength
        ..lpstrFileTitle = nullptr
        ..nMaxFileTitle = 0
        ..lpstrInitialDir = nullptr
        ..lpstrTitle = titlePointer
        ..flags =
            ofnExplorer |
            ofnPathMustExist |
            ofnNoChangeDir |
            ofnHideReadOnly |
            (save ? 0 : ofnFileMustExist)
        ..nFileOffset = 0
        ..nFileExtension = 0
        ..lpstrDefExt = save ? defaultExtension : nullptr
        ..lCustData = 0
        ..lpfnHook = nullptr
        ..lpTemplateName = nullptr
        ..pvReserved = nullptr
        ..dwReserved = 0
        ..flagsEx = 0;

      final int result = save ? saveDialog(dialog) : open(dialog);
      if (result == 0) {
        return null;
      }
      return _readUtf16(fileBuffer, bufferLength);
    } finally {
      NativeAllocator.free(dialog.cast<Void>());
      NativeAllocator.free(fileBuffer.cast<Void>());
      NativeAllocator.free(filter.cast<Void>());
      NativeAllocator.free(titlePointer.cast<Void>());
      NativeAllocator.free(defaultExtension.cast<Void>());
    }
  }

  static String? _browseFolder(String title) {
    _shell32 ??= DynamicLibrary.open('shell32.dll');
    _ole32 ??= DynamicLibrary.open('ole32.dll');
    final _SHBrowseForFolderDart browse = _shell32!
        .lookupFunction<_SHBrowseForFolderNative, _SHBrowseForFolderDart>(
          'SHBrowseForFolderW',
        );
    final _SHGetPathFromIDListDart getPath = _shell32!
        .lookupFunction<_SHGetPathFromIDListNative, _SHGetPathFromIDListDart>(
          'SHGetPathFromIDListW',
        );
    final _CoTaskMemFreeDart free = _ole32!
        .lookupFunction<_CoTaskMemFreeNative, _CoTaskMemFreeDart>(
          'CoTaskMemFree',
        );

    const int maxPath = 260;
    final Pointer<Uint16> displayName = NativeAllocator.allocate(maxPath * 2)
        .cast<Uint16>();
    final Pointer<Uint16> titlePointer = _utf16(title);
    final Pointer<_BrowseInfoW> info = NativeAllocator.allocate(
      sizeOf<_BrowseInfoW>(),
    ).cast<_BrowseInfoW>();

    try {
      displayName.asTypedList(maxPath).fillRange(0, maxPath, 0);
      info.ref
        ..hwndOwner = 0
        ..pidlRoot = nullptr
        ..pszDisplayName = displayName
        ..lpszTitle = titlePointer
        ..ulFlags =
            0x0001 |
            0x0010 |
            0x0040 // dirs, edit box, new style
        ..lpfn = nullptr
        ..lParam = 0
        ..iImage = 0;

      final Pointer<Void> itemList = browse(info);
      if (itemList == nullptr) {
        return null;
      }
      try {
        final Pointer<Uint16> pathBuffer = NativeAllocator.allocate(maxPath * 2)
            .cast<Uint16>();
        try {
          pathBuffer.asTypedList(maxPath).fillRange(0, maxPath, 0);
          if (getPath(itemList, pathBuffer) == 0) {
            return null;
          }
          return _readUtf16(pathBuffer, maxPath);
        } finally {
          NativeAllocator.free(pathBuffer.cast<Void>());
        }
      } finally {
        free(itemList);
      }
    } finally {
      NativeAllocator.free(info.cast<Void>());
      NativeAllocator.free(displayName.cast<Void>());
      NativeAllocator.free(titlePointer.cast<Void>());
    }
  }

  static Pointer<Uint16> _utf16(String value, {bool extraNull = false}) {
    final int length = value.length + (extraNull ? 2 : 1);
    final Pointer<Uint16> pointer = NativeAllocator.allocate(length * 2)
        .cast<Uint16>();
    final Uint16List view = pointer.asTypedList(length);
    view.fillRange(0, length, 0);
    view.setRange(0, value.length, value.codeUnits);
    return pointer;
  }

  static void _writeUtf16(Pointer<Uint16> pointer, String value, int capacity) {
    final Uint16List view = pointer.asTypedList(capacity);
    view.fillRange(0, capacity, 0);
    final int length = value.length < capacity - 1
        ? value.length
        : capacity - 1;
    view.setRange(0, length, value.codeUnits.take(length));
  }

  static String _readUtf16(Pointer<Uint16> pointer, int capacity) {
    final Uint16List view = pointer.asTypedList(capacity);
    int length = 0;
    while (length < capacity && view[length] != 0) {
      length++;
    }
    return String.fromCharCodes(view.take(length));
  }
}

typedef _GetOpenFileNameNative = Int32 Function(Pointer<_OpenFileNameW>);
typedef _GetOpenFileNameDart = int Function(Pointer<_OpenFileNameW>);
typedef _GetSaveFileNameNative = Int32 Function(Pointer<_OpenFileNameW>);
typedef _GetSaveFileNameDart = int Function(Pointer<_OpenFileNameW>);

typedef _SHBrowseForFolderNative = Pointer<Void> Function(
  Pointer<_BrowseInfoW>,
);
typedef _SHBrowseForFolderDart = Pointer<Void> Function(Pointer<_BrowseInfoW>);
typedef _SHGetPathFromIDListNative = Int32 Function(
  Pointer<Void>,
  Pointer<Uint16>,
);
typedef _SHGetPathFromIDListDart = int Function(Pointer<Void>, Pointer<Uint16>);
typedef _CoTaskMemFreeNative = Void Function(Pointer<Void>);
typedef _CoTaskMemFreeDart = void Function(Pointer<Void>);

final class _OpenFileNameW extends Struct {
  @Uint32()
  external int lStructSize;
  @IntPtr()
  external int hwndOwner;
  @IntPtr()
  external int hInstance;
  external Pointer<Uint16> lpstrFilter;
  external Pointer<Uint16> lpstrCustomFilter;
  @Uint32()
  external int nMaxCustFilter;
  @Uint32()
  external int nFilterIndex;
  external Pointer<Uint16> lpstrFile;
  @Uint32()
  external int nMaxFile;
  external Pointer<Uint16> lpstrFileTitle;
  @Uint32()
  external int nMaxFileTitle;
  external Pointer<Uint16> lpstrInitialDir;
  external Pointer<Uint16> lpstrTitle;
  @Uint32()
  external int flags;
  @Uint16()
  external int nFileOffset;
  @Uint16()
  external int nFileExtension;
  external Pointer<Uint16> lpstrDefExt;
  @IntPtr()
  external int lCustData;
  external Pointer<Void> lpfnHook;
  external Pointer<Uint16> lpTemplateName;
  external Pointer<Void> pvReserved;
  @Uint32()
  external int dwReserved;
  @Uint32()
  external int flagsEx;
}

final class _BrowseInfoW extends Struct {
  @IntPtr()
  external int hwndOwner;
  external Pointer<Void> pidlRoot;
  external Pointer<Uint16> pszDisplayName;
  external Pointer<Uint16> lpszTitle;
  @Uint32()
  external int ulFlags;
  external Pointer<Void> lpfn;
  @IntPtr()
  external int lParam;
  @Int32()
  external int iImage;
}
