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
mfk-header-checker [OPTIONS] <FILE>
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

Short options can be combined: `-vs` is the same as `-v -s`.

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

- **White**: the DLL was found. **Red**: the DLL was not found.
- Each level of indentation is a dependency of the line above it.
- A DLL's dependencies are expanded only the first time it appears. Later appearances say `(see above)`.
- `[delay]`: the DLL is delay-loaded, meaning it is loaded on first use instead of at startup.
  These only appear with `-r`.
- `[API set]`: a virtual `api-ms-win-*` / `ext-ms-*` name that Windows maps to a real DLL. These count as found.
- The last lines list the found DLLs (`-s`: all of them, `-d`: direct imports only), then the result.
  If a DLL is missing, the result is the `Not found` list (indirect dependencies included) and a red
  `DLLs are missing for this application`. Otherwise it is a green
  `All dependencies found, application can be launched`. Missing delay-loaded DLLs only count with `-r`.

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

Only the DLLs that were checked count: startup DLLs by default, delay-loaded ones too with `-r`.
