# GhidraClangPoweredParse

A [Ghidra](https://ghidra-sre.org/) extension that parses C/C++ headers using **libclang** and imports the extracted types into Ghidra's data type manager. Built on Java's foreign function and memory API (Panama FFI), with no JNA and no jextract.

## Features

- Parse C/C++ source and header files with a real compiler frontend (libclang)
- Import structs, unions, enums, typedefs, and function signatures
- Bit-field and `__attribute__((packed))` support
- 24 target architectures (x86, ARM, MIPS, PowerPC, SPARC, RISC-V, M68K, AVR, LoongArch, S390, and more)
- Bundled statically-linked libclang 22.1.0 for Linux, macOS, and Windows (x86_64 + ARM64), together with clang's own headers (`stddef.h`, `stdarg.h`, `stdint.h`, ...), so no system LLVM is required
- Save/load parse profiles (`.prf`), compatible with Ghidra's built-in C parser
- Commit types to the current program or export to a standalone `.gdt` archive

## Requirements

Each release ZIP is built for one exact Ghidra version (the version is in the file name). Use the ZIP matching your Ghidra: Ghidra warns about a version mismatch, and a build for 12.1.x cannot run on 12.2 or the other way round, because they target different Java versions.

| Ghidra | Java running Ghidra | Extra JVM options |
| --- | --- | --- |
| 12.1.x | exactly 21 | `--enable-preview` |
| 12.2 and newer | 25 or newer | none |

On Ghidra 12.1.x the FFI API is still a preview feature of Java 21, so the extension's classes only load when the JVM runs with `--enable-preview`. Without it, parsing fails with `UnsupportedClassVersionError: Preview features are not enabled for ...`. Preview classes are also tied to the exact Java release they were compiled for, so a 12.1.x build only loads on Java 21, even though Ghidra 12.1.x itself also runs on newer Java versions. Ghidra 12.2 uses Java 25, where the API is final, so nothing extra is needed. Both lines already enable native access (`--enable-native-access=ALL-UNNAMED`) in their default `launch.properties`.

To add the option on 12.1.x, append it to `<ghidra_install>/support/launch.properties`:

```properties
VMARGS=--enable-preview
```

For the Flathub Ghidra package (`org.ghidra_sre.Ghidra`), the installation is read-only; add the same line to `~/.var/app/org.ghidra_sre.Ghidra/config/ghidra.properties` instead, which the package uses as its `launch.properties`.

The extension sets `LIBCLANG_DISABLE_CRASH_RECOVERY=1` for itself on Linux and macOS before libclang is first used. Without it, libclang's crash handler replaces the JVM's signal handlers and the JVM eventually crashes. On glibc older than 2.41, changing the environment while other threads read it is not fully thread-safe. To avoid that small window, you can set the variable in the environment Ghidra is started from instead, for example `LIBCLANG_DISABLE_CRASH_RECOVERY=1 ./ghidraRun`, or `flatpak override --user --env=LIBCLANG_DISABLE_CRASH_RECOVERY=1 org.ghidra_sre.Ghidra` for the Flathub package.

## Installation

1. Download the release ZIP for your Ghidra version (or [build from source](#building-from-source))
2. On Ghidra 12.1.x, add the JVM options from [Requirements](#requirements)
3. In Ghidra: **File > Install Extensions...** > click the **+** icon > select the ZIP
4. Restart Ghidra
5. Open a tool (e.g. CodeBrowser). If Ghidra does not offer to enable the new plugin, go to **File > Configure**, click **Configure** under **Ghidra Core**, and enable **GCPPPlugin** (Clang C/C++ Parser)

## Usage

1. Open a program in the CodeBrowser
2. Go to **File > Parse C/C++ Source (Clang Powered)...**
3. Add source/header files and include paths
4. Configure parse options and select the target architecture
5. Click **Parse to Program** to import types directly, or **Parse to File...** to export to a `.gdt` archive

### How types are resolved

A type that the parsed headers define takes precedence over a built-in Ghidra type or a type from an open archive with the same name, as long as its definition can be built. If it cannot be built (for example because it depends on something nothing defines), the built-in or archive type of that name is used instead. Types the headers only use, or only forward-declare, come from built-in types, open archives and system headers (see below).

A struct or union that cannot be built and is not available as a built-in or archive type is reported as unresolved. Pointers to it (and typedefs of it) still refer to an empty placeholder of that name, but types that contain it by value are not imported, since their layout would be wrong. The same applies to a struct or union that is only forward-declared, and to one from a system header that cannot be built (pointers to it get the placeholder, by-value uses are not imported).

Only the types that could be built are imported, together with the types they refer to. Types that were looked up only for declarations that could not be built are left out.

Types from system headers (`size_t`, `uint32_t`, `FILE`, `struct timespec`, ...) are imported only as far as the imported types need them. Such a type is used only when no parsed, built-in or archive type has the name, so for example Ghidra 12.2's built-in `uint32_t` is used rather than the C library's typedef, while on 12.1 the C library's `uint32_t` is imported. Including a large system header therefore adds just the types that the parsed headers actually use, along with whatever those types refer to. Functions declared in system headers are not imported.

## Known Issues

- Types are tracked by name only, so two types with the same name (in different namespaces or headers) overwrite each other and one of them is lost.
- A struct or union whose dependencies cannot be resolved is not imported; pointers to it point to an empty placeholder (see [How types are resolved](#how-types-are-resolved)).
- C11 anonymous members (`struct { int m, n; };` inside a struct, with no field name) are missing from the enclosing struct, and are imported as separate types named after their absolute source location instead. Named fields of an unnamed struct or union type (`struct { ... } s;`) are imported as types named `Owner::field`.
- Functions with a C++ reference (`&`) parameter or return type are not imported.
- Namespace-qualified type uses (`std::size_t`, `ns::T`) are not resolved, so C++ classes and functions that use them are not imported; their methods can still show up, with `this` pointing to an empty placeholder of the class.
- `#pragma pack` and `__attribute__((aligned))` are ignored; only `__attribute__((packed))` is honoured.
- Types are resolved from their spelling. Some spellings Ghidra cannot parse are skipped, for example `va_list` (`__builtin_va_list`), `_Complex`, `__float128`, vector types (`__attribute__((vector_size(...)))`) and function types (`typedef int fn_t(int);`). Function pointers become untyped pointers.
- C++ support is basic: a class's vtable only lists the virtual methods the class declares itself, not inherited ones.
- The bundled clang headers do not include the ARM and RISC-V vector intrinsic headers (`arm_neon.h`, `arm_sve.h`, `riscv_vector.h`, ...).

## Building from Source

### Prerequisites

| Variable | Required | Description |
| --- | --- | --- |
| `GHIDRA_INSTALL_DIR` | Yes | Path to the Ghidra installation to build for |
| `JAVA_HOME` | Maybe | JDK used to run Gradle (17 or newer) |

The build reads `application.java.compiler` from the Ghidra installation and compiles with a JDK of exactly that version through a Gradle toolchain: JDK 21 with `--enable-preview` for Ghidra 12.1.x, JDK 25 for Ghidra 12.2. The JDK running Gradle does not have to match. Gradle finds toolchains in the JDK it runs on and in common install locations (`/usr/lib/jvm`, `~/.jdks`, SDKMAN, ...). If it cannot find one, point it at the JDK explicitly:

```bash
./gradlew -Porg.gradle.java.installations.paths=/path/to/jdk-21
```

For the Flathub Ghidra package, the installation to build against is `/var/lib/flatpak/app/org.ghidra_sre.Ghidra/current/active/files/lib/ghidra` (or the same path under `~/.local/share/flatpak` for a user install), and its bundled JDK is in `files/jdk` next to `files/lib`.

### Build

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.2_PUBLIC
./gradlew                                   # build universal ZIP (all platforms)
./gradlew createDistribution_linux_x86_64   # platform-specific (smaller)
```

Output goes to `dist/`.

Platform-specific tasks: `linux_x86_64`, `linux_arm_64`, `mac_x86_64`, `mac_arm_64`, `win_x86_64`, `win_arm_64`.

## Acknowledgements

Heavily inspired by [GhidraClangTypes](https://github.com/Adubbz/GhidraClangTypes) by [@Adubbz](https://github.com/Adubbz) — the original libclang-based type parser for Ghidra that got this idea rolling.

## License

[Apache License 2.0](LICENSE)

The bundled libclang binaries in `os/` and the clang headers in `data/clang` are part of the LLVM Project and are licensed under the Apache License v2.0 with LLVM Exceptions; see `data/clang/LICENSE.TXT`.
