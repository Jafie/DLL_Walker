//! Locates DLLs on disk following the Windows loader's standard search order.

use std::collections::HashSet;
use std::env;
use std::path::{Path, PathBuf};

use crate::pe::{self, PeInfo};

pub enum Resolution {
    Found { path: PathBuf, info: PeInfo },
    NotFound,
    /// Virtual `api-ms-win-*` / `ext-ms-*` name, mapped to a real DLL by the loader.
    ApiSet,
}

pub struct Resolver {
    dirs: Vec<PathBuf>,
    is_64bit: bool,
}

impl Resolver {
    /// `app_dir` is the directory of the inspected file; `is_64bit` selects System32 vs
    /// SysWOW64 and rejects DLLs of the other bitness.
    pub fn new(app_dir: &Path, is_64bit: bool) -> Self {
        let windir = env::var_os("SystemRoot")
            .or_else(|| env::var_os("WINDIR"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let system_dir = match windir.join("SysWOW64") {
            wow64 if !is_64bit && wow64.is_dir() => wow64,
            _ => windir.join("System32"),
        };

        let mut candidates = vec![
            app_dir.to_path_buf(),
            system_dir,
            windir.join("System"),
            windir,
        ];
        candidates.extend(env::current_dir());
        if let Some(path) = env::var_os("PATH") {
            candidates.extend(env::split_paths(&path));
        }

        let mut seen = HashSet::new();
        let dirs = candidates
            .into_iter()
            .filter(|dir| !dir.as_os_str().is_empty())
            .filter(|dir| {
                let key = dir.to_string_lossy().to_lowercase();
                seen.insert(key.trim_end_matches(['\\', '/']).to_owned())
            })
            .collect();

        Self { dirs, is_64bit }
    }

    pub fn resolve(&self, name: &str) -> Resolution {
        if is_api_set(name) {
            return Resolution::ApiSet;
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

pub fn is_api_set(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.starts_with("api-ms-win-") || name.starts_with("ext-ms-")
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let resolver = Resolver::new(Path::new("."), true);
        assert!(matches!(resolver.resolve("api-ms-win-core-file-l1-1-0.dll"), Resolution::ApiSet));
    }

    #[test]
    fn unknown_dll_is_not_found() {
        let resolver = Resolver::new(Path::new("."), true);
        assert!(matches!(
            resolver.resolve("definitely-not-a-real-library-5f3a.dll"),
            Resolution::NotFound
        ));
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
            _ => panic!("kernel32.dll should be found"),
        }
    }
}
