# C++17 binding (unreleased)

Include `aegis.hpp` and `aegis.h`, link the native `aegis_ffi` library built
from the same source revision, and use the `aegiscrypt` namespace:

```cpp
std::vector<std::uint8_t> password{/* obtain from a protected secret source */};
aegiscrypt::encrypt_file("plain.txt", "plain.agc", password);
```

The wrapper throws `aegiscrypt::Error` containing a stable ABI status for
operation failures. Protect caller-owned password and recipient private key
buffers. Do not select algorithms from file headers.

The CMake compatibility probe consumes the shared password vector:

```powershell
cargo build -p aegis-ffi
cmake -S sdk\cpp -B build\sdk-cpp -DAEGISCRYPT_LIBRARY=<path-to-aegis_ffi>
cmake --build build\sdk-cpp
ctest --test-dir build\sdk-cpp --output-on-failure
```

See [`DEVELOPER_PLATFORM.md`](../../docs/DEVELOPER_PLATFORM.md) for API
versioning, error codes, support limits, migration, and publication gates. No
C++ package has been published.
