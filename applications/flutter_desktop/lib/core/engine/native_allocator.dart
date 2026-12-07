import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

/// Minimal native allocator built directly on the platform C runtime.
///
/// The project deliberately avoids third-party Dart packages, so the tiny
/// amount of allocation glue needed by the FFI bridge lives here.
typedef _MallocNative = Pointer<Void> Function(Size);
typedef _MallocDart = Pointer<Void> Function(int);
typedef _FreeNative = Void Function(Pointer<Void>);
typedef _FreeDart = void Function(Pointer<Void>);

final class NativeAllocator {
  NativeAllocator._();

  static final _MallocDart _malloc = _loadMalloc();
  static final _FreeDart _free = _loadFree();

  static DynamicLibrary _runtime() {
    if (Platform.isWindows) {
      return DynamicLibrary.open('ucrtbase.dll');
    }
    if (Platform.isLinux) {
      try {
        return DynamicLibrary.open('libc.so.6');
      } on ArgumentError {
        return DynamicLibrary.process();
      }
    }
    return DynamicLibrary.process();
  }

  static _MallocDart _loadMalloc() {
    return _runtime().lookupFunction<_MallocNative, _MallocDart>('malloc');
  }

  static _FreeDart _loadFree() {
    return _runtime().lookupFunction<_FreeNative, _FreeDart>('free');
  }

  /// Allocates [length] bytes. The engine never calls this with zero.
  static Pointer<Uint8> allocate(int length) {
    if (length <= 0) {
      throw ArgumentError.value(length, 'length', 'must be positive');
    }
    final Pointer<Void> raw = _malloc(length);
    if (raw == nullptr) {
      throw StateError('Native allocation of $length bytes failed');
    }
    return raw.cast<Uint8>();
  }

  /// Copies [bytes] into native memory.
  static Pointer<Uint8> copyBytes(List<int> bytes) {
    final Pointer<Uint8> pointer = allocate(bytes.length);
    pointer.asTypedList(bytes.length).setAll(0, bytes);
    return pointer;
  }

  /// Overwrites then releases a native byte buffer.
  static void zeroAndFree(Pointer<Uint8> pointer, int length) {
    if (pointer == nullptr) {
      return;
    }
    if (length > 0) {
      pointer.asTypedList(length).fillRange(0, length, 0);
    }
    free(pointer.cast<Void>());
  }

  static void free(Pointer<Void> pointer) {
    if (pointer != nullptr) {
      _free(pointer);
    }
  }
}

/// Frees a native pointer from any isolate.
void engineFree(Pointer<Void> pointer) => NativeAllocator.free(pointer);

/// Copies a Dart byte list into native memory.
Pointer<Uint8> nativeBytes(Uint8List bytes) => NativeAllocator.copyBytes(bytes);
