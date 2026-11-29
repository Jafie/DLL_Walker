# dllchecker

[![Unit tests](https://github.com/Jafie/DLL_Walker/actions/workflows/ci.yml/badge.svg)](https://github.com/Jafie/DLL_Walker/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Language: Rust](https://img.shields.io/badge/language-Rust-orange.svg?logo=rust)](https://www.rust-lang.org)

Finds the DLLs that a Windows application needs but cannot load.

`dllchecker` reads the PE headers of a Windows `.exe` or `.dll` and looks up every DLL
it imports, the way the Windows loader does. It repeats this for the dependencies of each DLL it
finds, then reports the missing ones, and optionally the whole dependency tree. Use it to check
that a C++ (or any native) application ships with everything it needs before you launch or
deploy it.

## Requirements

- Rust 1.88 or later, to build.
- Windows, to run: DLLs are looked up in the Windows system directories.

## Download

Each [release](https://github.com/Jafie/DLL_Walker/releases) comes with a ready-to-run 64-bit
Windows build: download `dllchecker-<version>-x86_64-pc-windows-msvc.zip` and extract
`dllchecker.exe`. The `.sha256` file next to it holds the checksum of the archive, which you can
compare with the output of `Get-FileHash <archive>` in PowerShell.

## Build

```sh
cargo build --release
```

The binary is written to `target/release/dllchecker.exe`. On 64-bit Windows, keep the
default 64-bit build (see [Limitations](#limitations)).

The C runtime is linked statically (see `.cargo/config.toml`), so the binary needs no Visual C++
redistributable and imports only Windows system DLLs, which a copy in the current directory
cannot replace. Setting `RUSTFLAGS` overrides this configuration, so add
`-C target-feature=+crt-static` to it if you set it. As for any program, keep `dllchecker.exe`
in a directory that only you can write to, since Windows looks for DLLs there first.

## Usage

```sh
dllchecker [OPTIONS] <FILE>
```

| Option                    | Description                                              |
|---------------------------|----------------------------------------------------------|
| `-v`, `--verbose`         | Print the complete dependency tree                       |
| `-s`, `--showFound`       | Print every DLL that was found, directly or indirectly   |
| `-d`, `--showDirectFound` | Print the found DLLs that the file imports directly      |
| `-r`, `--runTime`         | Also include delay-loaded DLLs (loaded on first use)     |
| `--no-color`              | Disable colored output                                   |
| `-h`, `--help`            | Print help                                               |
| `-V`, `--version`         | Print version                                            |

Short options can be combined: `-vs` is the same as `-v -s`. Options can come before or after
the file.

By default, only the DLLs loaded at startup are checked. Delay-loaded DLLs, and every DLL that is
reachable only through them, are skipped unless you pass `-r`.

By default, only the DLLs that were not found are printed:

```
app.exe  C:\app\app.exe (64-bit)

Not found (2): baz.dll, foo.dll
DLLs are missing for this application
```

When every checked DLL is found, a green message is printed instead:

```
app.exe  C:\app\app.exe (64-bit)

All dependencies found, application can be launched
```

With `-d`, the found DLLs that the file imports directly are listed as well:

```
app.exe  C:\app\app.exe (64-bit)

Direct found (2): bar.dll, KERNEL32.dll
Not found (2): baz.dll, foo.dll
DLLs are missing for this application
```

With `-vsr`, the complete tree and every found DLL are printed, delay-loaded ones included:

```
app.exe  C:\app\app.exe (64-bit)
├── KERNEL32.dll  C:\Windows\System32\KERNEL32.dll
│   ├── api-ms-win-core-rtlsupport-l1-1-0.dll  [API set]
│   └── ntdll.dll  C:\Windows\System32\ntdll.dll
├── foo.dll  NOT FOUND
├── bar.dll  C:\app\bar.dll
│   ├── baz.dll  NOT FOUND
│   └── KERNEL32.dll  (see above)
└── winhttp.dll [delay]  C:\Windows\System32\winhttp.dll

Found (5): api-ms-win-core-rtlsupport-l1-1-0.dll, bar.dll, KERNEL32.dll, ntdll.dll, winhttp.dll
Not found (2): baz.dll, foo.dll
DLLs are missing for this application
```

- **White**: the DLL was found. **Red**: the DLL was not found. Paths and tree lines are gray.
- Each level of indentation is a dependency of the line above it.
- A DLL's dependencies are expanded only the first time it appears. Later appearances say `(see above)`.
- `[delay]`: the DLL is delay-loaded, meaning it is loaded on first use instead of at startup.
  These only appear with `-r`.
- `[API set]`: a virtual `api-ms-win-*` / `ext-ms-*` name that Windows maps to a real DLL. These count as found.
- The last lines list the found DLLs (`-s`: all of them, `-d`: direct imports only), then the result.
  If a DLL is missing, the result is the `Not found` list (indirect dependencies included) and a red
  `DLLs are missing for this application`. Otherwise it is a green
  `All dependencies found, application can be launched`. Missing delay-loaded DLLs only count with `-r`.
- A list with nothing in it is shown as `-`, for example `Found (0): -`.
- Characters that a terminal would act on instead of printing, such as control characters and
  bidirectional formatting characters, are shown as escapes, for example `\u{1b}`. DLL names
  come from the inspected file, so this keeps them from rewriting or disguising the output.

Colors are turned off automatically when the output is redirected, when `NO_COLOR` is set to a
non-empty value, or when you pass `--no-color`.

### Search order

Each DLL is looked up the way the Windows loader does it:

1. The directory of the inspected file
2. The system directory: `System32`, or `SysWOW64` for 32-bit files
3. `%WINDIR%\System`
4. `%WINDIR%`
5. The current directory, that is the directory you run `dllchecker` from
6. Each directory in `PATH`

A file with the right name is skipped when it has the wrong bitness (32-bit vs 64-bit) or is not
a valid PE image, and the search moves on to the next directory.

Only plain file names are looked up. A name that is a path (`C:\x.dll`, `..\x.dll`,
`\\server\share\x.dll`), contains a character that Windows does not allow in file names, or is a
device name (`NUL`, `COM1.dll`) is reported as not found, and nothing is opened for it. A
crafted file therefore cannot make the checker read outside the search directories or connect to
a remote share.

Dependencies at every depth are searched from the directory of the inspected file, as the loader
does for an application. When you inspect a DLL, its directory stands in for the directory of
the application that loads it.

### Exit codes

| Code | Meaning                                                                               |
|------|---------------------------------------------------------------------------------------|
| 0    | All dependencies were found, or `--help` / `--version` was printed                    |
| 1    | At least one DLL was not found                                                        |
| 2    | Invalid arguments, a file that cannot be read or is not a valid PE image, a dependency tree deeper than 256 levels, or an output error |

Only the DLLs that were checked count: startup DLLs by default, delay-loaded ones too with `-r`.

## Limitations

The check is static: it predicts what the loader will do from the files on disk.

- Only the import and delay-load import tables are read. DLLs that the application loads by name
  at run time (`LoadLibrary`, plugins, COM servers) are not listed.
- API sets always count as found. They are not mapped to the DLL that implements them, so a
  Windows version that lacks an API set is not detected.
- Side-by-side assemblies are not supported. A DLL located through a manifest, such as the
  Visual C++ 2005 and 2008 runtimes (`msvcr80.dll`, `msvcr90.dll`), is reported as not found.
- Search paths that the application changes itself (`SetDllDirectory`, `AddDllDirectory`) are
  ignored, and `PATH` is the one of the shell running the checker.
- A 32-bit build of the checker cannot check 64-bit files: on 64-bit Windows, its access to
  `System32` is redirected to `SysWOW64`, so the 64-bit system DLLs appear as not found.
- The dependency tree is limited to 256 levels, to keep a crafted chain of DLLs from exhausting
  the stack. Real applications stay far below it: `explorer.exe` and every DLL it can load,
  delay-loaded ones included, form a tree of about 45 levels.
- Symbolic links are followed, as the loader does. A link planted in the application directory
  can therefore point the checker at another file, or at a network share if your system's
  symbolic link evaluation settings allow it (`fsutil behavior query SymlinkEvaluation`).

## Development

```sh
cargo test
```

The tests build small PE images in memory and in the temporary directory, so they need no
setup. A few also read the real `kernel32.dll` and run only on Windows. The output examples in
this README are checked by the tests, so update them together with the output format.

| Module            | Role                                                                  |
|-------------------|-----------------------------------------------------------------------|
| `src/main.rs`     | Entry point: runs the check and turns the result into an exit code    |
| `src/cli.rs`      | Command-line parsing and help text                                    |
| `src/pe.rs`       | PE reader: bitness, import table, and delay-load import table         |
| `src/resolver.rs` | Search order and DLL lookup on disk                                   |
| `src/walker.rs`   | Recursive walk building the dependency tree and the found/missing lists |
| `src/render.rs`   | Colored tree and summary output                                       |

### Continuous integration and releases

Two GitHub Actions workflows run on Windows:

- [`ci.yml`](.github/workflows/ci.yml) runs the unit tests on every push to a branch and on every
  pull request. The badge at the top of this README shows the result for the default branch.
- [`release.yml`](.github/workflows/release.yml) runs when a tag is pushed. It runs the tests,
  builds the release binary, checks that it does not depend on the Visual C++ runtime, and
  publishes a GitHub release named after the tag, with the zip archive and its checksum attached.

To publish a release, set `version` in `Cargo.toml` first, since `dllchecker --version` prints it,
then push a tag for that commit:

```sh
git tag v0.1.0
git push origin v0.1.0
```

## License

MIT, see [LICENSE](LICENSE).
