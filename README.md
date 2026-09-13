# MFK-Header-Checker
A header checker dedicated for C++ code.

`mfk-header-checker` reads the PE headers of a Windows `.exe` or `.dll` and prints every DLL it
depends on, recursively, as a colored tree.

## Build

```sh
cargo build --release
```

The binary is written to `target/release/mfk-header-checker.exe`.

## Usage

```sh
mfk-header-checker [--no-color] <FILE>
```

Example output:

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
```

- **White**: the DLL was found. **Red**: the DLL was not found.
- Each level of indentation is a dependency of the line above it.
- A DLL's dependencies are expanded only the first time it appears. Later appearances say `(see above)`.
- `[delay]`: the DLL is delay-loaded, meaning it is loaded on first use instead of at startup.
- `[API set]`: a virtual `api-ms-win-*` / `ext-ms-*` name that Windows maps to a real DLL. These count as found.
- The last two lines list every DLL that was found and every DLL that was not found.

Colors are turned off automatically when the output is redirected, when `NO_COLOR` is set, or
when you pass `--no-color`.

### Search order

Each DLL is looked up the way the Windows loader does it:

1. The directory of the inspected file
2. The system directory: `System32`, or `SysWOW64` for 32-bit files
3. `%WINDIR%\System`
4. `%WINDIR%`
5. The current directory
6. Each directory in `PATH`

A DLL with the wrong bitness (32-bit vs 64-bit) is skipped, and the search moves on to the next directory.

### Exit codes

| Code | Meaning                         |
|------|---------------------------------|
| 0    | All dependencies were found     |
| 1    | At least one DLL was not found  |
| 2    | Invalid arguments or unreadable file |
