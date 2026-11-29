//! Locates DLLs on disk following the Windows loader's standard search order.

use std::collections::HashSet;
use std::env;
use std::path::{Path, PathBuf};

use crate::pe::{self, PeInfo};

/// Outcome of looking up one DLL name.
#[derive(Debug, Clone)]
pub enum Resolution {
    /// A usable image exists at `path`; `info` holds its parsed headers.
    Found { path: PathBuf, info: PeInfo },
    /// No searched directory holds a usable image with that name.
    NotFound,
    /// Virtual `api-ms-win-*` / `ext-ms-*` name, mapped to a real DLL by the loader.
    ApiSet,
}

/// Looks DLLs up by name. [`Resolver`] searches the disk; tests substitute in-memory fakes.
pub trait Resolve {
    /// Locates the DLL called `name`.
    fn resolve(&self, name: &str) -> Resolution;
}

/// Resolves DLL names against the directories of the standard DLL search order.
pub struct Resolver {
    dirs: Vec<PathBuf>,
    is_64bit: bool,
}

impl Resolver {
    /// Builds the search order for a file in `app_dir`, reading `SystemRoot` (or `WINDIR`),
    /// the current directory, and `PATH` from the environment. `is_64bit` selects `System32`
    /// or `SysWOW64` and rejects DLLs of the other bitness.
    pub fn new(app_dir: &Path, is_64bit: bool) -> Self {
        let windir = env::var_os("SystemRoot")
            .or_else(|| env::var_os("WINDIR"))
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        let path = env::var_os("PATH").unwrap_or_default();
        let dirs = search_dirs(
            app_dir,
            &windir,
            is_64bit,
            env::current_dir().ok(),
            env::split_paths(&path),
        );
        Self { dirs, is_64bit }
    }
}

impl Resolve for Resolver {
    fn resolve(&self, name: &str) -> Resolution {
        if is_api_set(name) {
            return Resolution::ApiSet;
        }
        // The name comes from the inspected file, so it must not be able to point anywhere but
        // into the search directories: an absolute path, `..`, a device, or a UNC path, which
        // would connect to a remote server and send it the user's credentials.
        if !is_plain_file_name(name) {
            return Resolution::NotFound;
        }
        for dir in &self.dirs {
            let path = dir.join(name);
            if !path.is_file() {
                continue;
            }
            // Like the loader, skip images of the wrong bitness (or unreadable ones) and keep searching.
            if let Ok(info) = pe::parse_file(&path)
                && info.is_64bit == self.is_64bit
            {
                return Resolution::Found { path, info };
            }
        }
        Resolution::NotFound
    }
}

/// Lists the directories to search, in the loader's order: `app_dir`, the system directory,
/// `<windir>\System`, `<windir>`, `current_dir`, then each entry of `path`. Empty entries and
/// duplicates (compared case-insensitively, ignoring trailing separators) are dropped.
fn search_dirs(
    app_dir: &Path,
    windir: &Path,
    is_64bit: bool,
    current_dir: Option<PathBuf>,
    path: impl IntoIterator<Item = PathBuf>,
) -> Vec<PathBuf> {
    let wow64 = windir.join("SysWOW64");
    let system_dir = if !is_64bit && wow64.is_dir() {
        wow64
    } else {
        windir.join("System32")
    };

    let mut seen = HashSet::new();
    [
        app_dir.to_path_buf(),
        system_dir,
        windir.join("System"),
        windir.to_path_buf(),
    ]
    .into_iter()
    .chain(current_dir)
    .chain(path)
    .filter(|dir| !dir.as_os_str().is_empty())
    .filter(|dir| {
        let key = dir.to_string_lossy().to_lowercase();
        seen.insert(key.trim_end_matches(['\\', '/']).to_owned())
    })
    .collect()
}

/// Tells whether `name` is an API set, which the loader maps to a real DLL instead of searching for it.
pub fn is_api_set(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.starts_with("api-ms-win-") || name.starts_with("ext-ms-")
}

/// Tells whether `name` is a plain file name, which stays inside the directory it is joined to:
/// not empty, not `.` or `..`, without a path separator, a drive or stream colon, a wildcard,
/// another character that Windows forbids in file names, or a control character, and not a
/// device name.
fn is_plain_file_name(name: &str) -> bool {
    const FORBIDDEN: [char; 9] = ['\\', '/', ':', '<', '>', '"', '|', '?', '*'];
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name
            .chars()
            .any(|c| c.is_control() || FORBIDDEN.contains(&c))
        && !is_device_name(name)
}

/// Tells whether Windows opens a device rather than a file for `name`, as it does for `NUL`,
/// `COM1` or `CONOUT$`, even when an extension follows (`nul.dll`).
fn is_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    let stem = stem.trim_end_matches(' ').to_ascii_uppercase();
    match stem.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" => true,
        _ => ["COM", "LPT"].iter().any(|port| {
            stem.strip_prefix(port).is_some_and(|number| {
                matches!(number.as_bytes(), [b'0'..=b'9']) || matches!(number, "¹" | "²" | "³")
            })
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::test_support::{TempDir, pe_image};

    /// Resolver searching the given subdirectories of `temp`, in order.
    fn resolver(temp: &TempDir, dirs: &[&str], is_64bit: bool) -> Resolver {
        Resolver {
            dirs: dirs.iter().map(|dir| temp.path().join(dir)).collect(),
            is_64bit,
        }
    }

    #[test]
    fn detects_api_set_names() {
        assert!(is_api_set("api-ms-win-core-synch-l1-2-0.dll"));
        assert!(is_api_set("API-MS-WIN-CRT-RUNTIME-L1-1-0.DLL"));
        assert!(is_api_set("ext-ms-win-ntuser-window-l1-1-0.dll"));
        assert!(!is_api_set("kernel32.dll"));
        assert!(!is_api_set("my-api-ms-win.dll"));
    }

    #[test]
    fn api_sets_are_not_looked_up_on_disk() {
        let temp = TempDir::new("resolver-api-set");
        temp.write(
            "dlls/api-ms-win-core-file-l1-1-0.dll",
            &pe_image(true, &[], &[]),
        );
        let resolver = resolver(&temp, &["dlls"], true);
        assert!(matches!(
            resolver.resolve("api-ms-win-core-file-l1-1-0.dll"),
            Resolution::ApiSet
        ));
    }

    #[test]
    fn only_plain_file_names_are_accepted() {
        for name in [
            "kernel32.dll",
            "Qt6Core.dll",
            "my lib.v2.dll",
            "été.dll",
            "nullable.dll",
        ] {
            assert!(is_plain_file_name(name), "{name} should be accepted");
        }
        let rejected = [
            "",
            ".",
            "..",
            r"C:\Windows\System32\kernel32.dll",
            r"\\attacker\share\x.dll",
            r"\\?\C:\x.dll",
            r"..\x.dll",
            "../x.dll",
            r"\x.dll",
            "C:x.dll",
            "x.dll:stream",
            "x*.dll",
            "x\u{1b}.dll",
            "x\n.dll",
            "NUL",
            "nul.dll",
            "Con .dll",
            "COM1.dll",
            "lpt9",
            "COM¹.dll",
            "conout$",
        ];
        for name in rejected {
            assert!(!is_plain_file_name(name), "{name:?} should be rejected");
        }
        assert!(is_plain_file_name("COM10.dll") && is_plain_file_name("console.dll"));
    }

    #[test]
    fn names_that_are_not_plain_file_names_are_not_looked_up() {
        let temp = TempDir::new("resolver-traversal");
        let outside = temp.write("outside/foo.dll", &pe_image(true, &[], &[]));
        fs::create_dir_all(temp.path().join("dlls")).unwrap();
        let resolver = resolver(&temp, &["dlls"], true);

        // Each name leads to an existing, valid image, but outside the search directories.
        let absolute = outside.to_str().unwrap();
        for name in [absolute, r"..\outside\foo.dll", "../outside/foo.dll"] {
            assert!(
                matches!(resolver.resolve(name), Resolution::NotFound),
                "{name}"
            );
        }
    }

    #[test]
    fn first_directory_holding_the_dll_wins() {
        let temp = TempDir::new("resolver-order");
        let first = temp.write("first/foo.dll", &pe_image(true, &["bar.dll"], &[]));
        temp.write("second/foo.dll", &pe_image(true, &[], &[]));
        match resolver(&temp, &["missing", "first", "second"], true).resolve("foo.dll") {
            Resolution::Found { path, info } => {
                assert_eq!(path, first);
                assert_eq!(info.imports.len(), 1);
            }
            other => panic!("expected foo.dll to be found, got {other:?}"),
        }
    }

    #[test]
    fn unusable_candidates_are_skipped() {
        let temp = TempDir::new("resolver-skip");
        let wrong_bitness = temp.write("32-bit/foo.dll", &pe_image(false, &[], &[]));
        temp.write("invalid/foo.dll", b"not a PE image");
        fs::create_dir_all(temp.path().join("directory/foo.dll")).unwrap();
        let usable = temp.write("64-bit/foo.dll", &pe_image(true, &[], &[]));
        let unusable = ["32-bit", "invalid", "directory"];

        let resolution =
            resolver(&temp, &[&unusable[..], &["64-bit"]].concat(), true).resolve("foo.dll");
        assert!(
            matches!(resolution, Resolution::Found { ref path, .. } if *path == usable),
            "{resolution:?}"
        );
        assert!(matches!(
            resolver(&temp, &unusable, true).resolve("foo.dll"),
            Resolution::NotFound
        ));
        let resolution = resolver(&temp, &unusable, false).resolve("foo.dll");
        assert!(
            matches!(resolution, Resolution::Found { ref path, .. } if *path == wrong_bitness),
            "{resolution:?}"
        );
    }

    #[test]
    fn search_order_follows_the_loader() {
        let windir = PathBuf::from(r"X:\Windows");
        let [app, cwd, tools, bin] =
            [r"X:\app", r"X:\cwd", r"X:\tools", r"X:\bin"].map(PathBuf::from);
        let dirs = search_dirs(
            &app,
            &windir,
            true,
            Some(cwd.clone()),
            [tools.clone(), bin.clone()],
        );
        assert_eq!(
            dirs,
            [
                app,
                windir.join("System32"),
                windir.join("System"),
                windir,
                cwd,
                tools,
                bin
            ]
        );
    }

    #[test]
    fn thirty_two_bit_files_use_syswow64_when_present() {
        let temp = TempDir::new("resolver-wow64");
        let windir = temp.path();
        let system_dir =
            |is_64bit| search_dirs(Path::new("app"), windir, is_64bit, None, Vec::new())[1].clone();

        assert_eq!(system_dir(false), windir.join("System32"));
        fs::create_dir(windir.join("SysWOW64")).unwrap();
        assert_eq!(system_dir(false), windir.join("SysWOW64"));
        assert_eq!(system_dir(true), windir.join("System32"));
    }

    #[test]
    fn empty_and_duplicate_directories_are_dropped() {
        let windir = PathBuf::from(r"X:\Windows");
        let app = PathBuf::from(r"X:\app");
        let path = [
            PathBuf::from(r"x:\APP\"),
            PathBuf::new(),
            windir.join("SYSTEM32"),
            PathBuf::from(r"X:\tools"),
            PathBuf::from(r"X:\Tools/"),
        ];
        let dirs = search_dirs(&app, &windir, true, None, path);
        assert_eq!(
            dirs,
            [
                app,
                windir.join("System32"),
                windir.join("System"),
                windir,
                PathBuf::from(r"X:\tools")
            ]
        );
    }

    #[cfg(all(windows, target_pointer_width = "64"))]
    #[test]
    fn finds_kernel32_in_system_directory() {
        let resolver = Resolver::new(Path::new("."), true);
        match resolver.resolve("kernel32.dll") {
            Resolution::Found { path, info } => {
                assert!(path.to_string_lossy().to_lowercase().contains("system32"));
                assert!(info.is_64bit);
            }
            other => panic!("kernel32.dll should be found, got {other:?}"),
        }
    }
}
