//! Recursively walks a PE file's DLL imports and builds the dependency tree.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::PathBuf;

use crate::pe::{Import, PeInfo};
use crate::resolver::{Resolution, Resolve};

/// How one occurrence of a DLL in the tree was resolved.
#[derive(Debug)]
pub enum Status {
    /// Found at this path; the node's children are its dependencies.
    Found(PathBuf),
    /// Found, and its dependencies were already expanded earlier in the tree.
    SeeAbove,
    /// Not found in any searched directory.
    NotFound,
    /// API set name: counts as found and has no children.
    ApiSet,
}

/// One imported DLL in the dependency tree.
#[derive(Debug)]
pub struct Node {
    /// DLL name as written in the importing file.
    pub name: String,
    /// Imported through the delay-load table.
    pub delay: bool,
    pub status: Status,
    /// Dependencies of this DLL; empty unless `status` is [`Status::Found`].
    pub children: Vec<Node>,
}

/// Result of a walk: the tree, plus every found and missing DLL listed once.
#[derive(Debug)]
pub struct Report {
    /// Direct imports of the root, each with its subtree.
    pub dependencies: Vec<Node>,
    /// Lowercase name -> name as first seen, for located DLLs (API sets included).
    pub found: BTreeMap<String, String>,
    /// Lowercase name -> name as first seen, for DLLs that could not be located.
    pub missing: BTreeMap<String, String>,
}

impl Report {
    /// Lowercase name -> name, for located DLLs imported directly by the root (API sets included).
    pub fn direct_found(&self) -> BTreeMap<String, String> {
        self.dependencies
            .iter()
            // A direct import can be `SeeAbove` when an earlier sibling's subtree reached it first.
            .filter(|node| !matches!(node.status, Status::NotFound))
            .map(|node| (node.name.to_ascii_lowercase(), node.name.clone()))
            .collect()
    }
}

/// Deepest dependency tree accepted, in levels below the inspected file. Real trees stay far
/// below it (about 45 levels for `explorer.exe` with its delay-loaded DLLs), while a crafted
/// chain of thousands of DLLs would otherwise overflow the stack of the recursive walk.
pub const MAX_DEPTH: usize = 256;

/// The dependency tree is deeper than [`MAX_DEPTH`].
#[derive(Debug, PartialEq, Eq)]
pub struct TooDeep;

impl fmt::Display for TooDeep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the dependency tree is deeper than {MAX_DEPTH} levels")
    }
}

impl std::error::Error for TooDeep {}

/// What the first visit of a DLL name concluded.
#[derive(Clone, Copy)]
enum Seen {
    Found,
    NotFound,
    ApiSet,
}

/// Builds the dependency tree of `root`, a file named `root_name`, looking each DLL name up
/// with `resolver` only once.
///
/// With `include_delay` false, delay-loaded imports are skipped at every level, along with
/// everything reachable only through them, so the report covers what loads at startup.
///
/// Fails when the tree would be deeper than [`MAX_DEPTH`].
pub fn walk(
    root_name: &str,
    root: &PeInfo,
    resolver: &impl Resolve,
    include_delay: bool,
) -> Result<Report, TooDeep> {
    let mut walker = Walker {
        resolver,
        include_delay,
        seen: HashMap::new(),
        found: BTreeMap::new(),
        missing: BTreeMap::new(),
    };
    // The root counts as already expanded, so an import cycle back to it prints "(see above)".
    walker
        .seen
        .insert(root_name.to_ascii_lowercase(), Seen::Found);
    let dependencies = walker.children(root, 1)?;
    Ok(Report {
        dependencies,
        found: walker.found,
        missing: walker.missing,
    })
}

struct Walker<'a, R> {
    resolver: &'a R,
    include_delay: bool,
    seen: HashMap<String, Seen>,
    found: BTreeMap<String, String>,
    missing: BTreeMap<String, String>,
}

impl<R: Resolve> Walker<'_, R> {
    /// Nodes for the imports of `info`, which sit `depth` levels below the inspected file.
    fn children(&mut self, info: &PeInfo, depth: usize) -> Result<Vec<Node>, TooDeep> {
        // A plain loop keeps the stack frame of each level small, also in debug builds.
        let mut nodes = Vec::new();
        for import in &info.imports {
            if import.delay && !self.include_delay {
                continue;
            }
            if depth > MAX_DEPTH {
                return Err(TooDeep);
            }
            nodes.push(self.visit(import, depth)?);
        }
        Ok(nodes)
    }

    fn visit(&mut self, import: &Import, depth: usize) -> Result<Node, TooDeep> {
        let key = import.name.to_ascii_lowercase();
        let (status, children) = match self.seen.get(&key).copied() {
            Some(Seen::Found) => (Status::SeeAbove, Vec::new()),
            Some(Seen::NotFound) => (Status::NotFound, Vec::new()),
            Some(Seen::ApiSet) => (Status::ApiSet, Vec::new()),
            None => match self.resolver.resolve(&import.name) {
                Resolution::ApiSet => {
                    self.record(key, Seen::ApiSet, &import.name);
                    (Status::ApiSet, Vec::new())
                }
                Resolution::NotFound => {
                    self.record(key, Seen::NotFound, &import.name);
                    (Status::NotFound, Vec::new())
                }
                Resolution::Found { path, info } => {
                    // Record before recursing so cycles terminate.
                    self.record(key, Seen::Found, &import.name);
                    (Status::Found(path), self.children(&info, depth + 1)?)
                }
            },
        };
        Ok(Node {
            name: import.name.clone(),
            delay: import.delay,
            status,
            children,
        })
    }

    fn record(&mut self, key: String, seen: Seen, name: &str) {
        self.seen.insert(key.clone(), seen);
        let list = match seen {
            Seen::Found | Seen::ApiSet => &mut self.found,
            Seen::NotFound => &mut self.missing,
        };
        list.insert(key, name.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::path::Path;

    use super::*;
    use crate::test_support::{FakeResolver, pe_info};

    /// One line per node, indented by two spaces per level, with its markers.
    fn outline(nodes: &[Node]) -> String {
        fn write(nodes: &[Node], depth: usize, out: &mut String) {
            for node in nodes {
                let delay = if node.delay { " [delay]" } else { "" };
                let status = match node.status {
                    Status::Found(_) => "",
                    Status::SeeAbove => " (see above)",
                    Status::NotFound => " NOT FOUND",
                    Status::ApiSet => " [API set]",
                };
                let indent = "  ".repeat(depth);
                writeln!(out, "{indent}{}{delay}{status}", node.name).unwrap();
                write(&node.children, depth + 1, out);
            }
        }
        let mut out = String::new();
        write(nodes, 0, &mut out);
        out
    }

    fn names(list: &BTreeMap<String, String>) -> Vec<&str> {
        list.values().map(String::as_str).collect()
    }

    #[test]
    fn each_dll_is_resolved_and_expanded_once() {
        let resolver = FakeResolver::default()
            .dll(r"C:\app\a.dll", &["c.dll"], &[])
            .dll(r"C:\app\b.dll", &["c.dll"], &[])
            .dll(r"C:\app\c.dll", &[], &[]);
        let report = walk(
            "app.exe",
            &pe_info(&["a.dll", "b.dll"], &[]),
            &resolver,
            false,
        )
        .unwrap();

        assert_eq!(
            outline(&report.dependencies),
            "a.dll\n  c.dll\nb.dll\n  c.dll (see above)\n"
        );
        assert!(
            matches!(&report.dependencies[0].status, Status::Found(path) if path == Path::new(r"C:\app\a.dll"))
        );
        assert_eq!(resolver.lookups(), ["a.dll", "c.dll", "b.dll"]);
        assert_eq!(names(&report.found), ["a.dll", "b.dll", "c.dll"]);
        assert!(report.missing.is_empty());
    }

    #[test]
    fn import_cycles_terminate() {
        let resolver = FakeResolver::default()
            .dll(r"C:\app\a.dll", &["b.dll"], &[])
            .dll(r"C:\app\b.dll", &["a.dll", "APP.EXE"], &[]);
        let report = walk("app.exe", &pe_info(&["a.dll"], &[]), &resolver, false).unwrap();

        assert_eq!(
            outline(&report.dependencies),
            "a.dll\n  b.dll\n    a.dll (see above)\n    APP.EXE (see above)\n"
        );
        assert_eq!(names(&report.found), ["a.dll", "b.dll"]);
    }

    #[test]
    fn missing_dll_is_listed_once_but_shown_everywhere() {
        let resolver = FakeResolver::default().dll(r"C:\app\a.dll", &["gone.dll"], &[]);
        let report = walk(
            "app.exe",
            &pe_info(&["gone.dll", "a.dll"], &[]),
            &resolver,
            false,
        )
        .unwrap();

        assert_eq!(
            outline(&report.dependencies),
            "gone.dll NOT FOUND\na.dll\n  gone.dll NOT FOUND\n"
        );
        assert_eq!(resolver.lookups(), ["gone.dll", "a.dll"]);
        assert_eq!(names(&report.missing), ["gone.dll"]);
    }

    #[test]
    fn delay_loaded_dlls_are_checked_only_on_request() {
        let resolver = FakeResolver::default()
            .dll(r"C:\app\a.dll", &[], &["lazy.dll"])
            .dll(r"C:\app\lazy.dll", &["only-via-lazy.dll"], &[]);
        let root = pe_info(&["a.dll"], &["gone.dll"]);

        let startup = walk("app.exe", &root, &resolver, false).unwrap();
        assert_eq!(outline(&startup.dependencies), "a.dll\n");
        assert_eq!(resolver.lookups(), ["a.dll"]);
        assert!(startup.missing.is_empty());

        let run_time = walk("app.exe", &root, &resolver, true).unwrap();
        assert_eq!(
            outline(&run_time.dependencies),
            "a.dll\n  lazy.dll [delay]\n    only-via-lazy.dll NOT FOUND\ngone.dll [delay] NOT FOUND\n"
        );
        assert_eq!(names(&run_time.missing), ["gone.dll", "only-via-lazy.dll"]);
    }

    #[test]
    fn names_match_case_insensitively_and_keep_the_first_spelling() {
        let resolver = FakeResolver::default()
            .dll(r"C:\Windows\System32\kernel32.dll", &[], &[])
            .dll(r"C:\app\a.dll", &["kernel32.dll"], &[]);
        let report = walk(
            "app.exe",
            &pe_info(&["KERNEL32.dll", "a.dll"], &[]),
            &resolver,
            false,
        )
        .unwrap();

        assert_eq!(
            outline(&report.dependencies),
            "KERNEL32.dll\na.dll\n  kernel32.dll (see above)\n"
        );
        assert_eq!(names(&report.found), ["a.dll", "KERNEL32.dll"]);
    }

    #[test]
    fn trees_deeper_than_the_limit_are_rejected() {
        // d0.dll imports d1.dll, which imports d2.dll, ... up to d{last}.dll, which is missing.
        let chain = |last: usize| {
            let resolver = (0..last).fold(FakeResolver::default(), |resolver, i| {
                let next = format!("d{}.dll", i + 1);
                resolver.dll(&format!(r"C:\app\d{i}.dll"), &[&next], &[])
            });
            (pe_info(&["d0.dll"], &[]), resolver)
        };

        // d0.dll sits at level 1, so the missing d256.dll would be at level 257.
        let (root, resolver) = chain(MAX_DEPTH);
        assert_eq!(
            walk("app.exe", &root, &resolver, false).unwrap_err(),
            TooDeep
        );

        // One DLL less, and the missing DLL sits exactly at the limit.
        let (root, resolver) = chain(MAX_DEPTH - 1);
        let report = walk("app.exe", &root, &resolver, false).unwrap();
        assert_eq!(names(&report.missing), [format!("d{}.dll", MAX_DEPTH - 1)]);

        // A found DLL at the limit is fine too, as long as it imports nothing.
        let leaf = format!(r"C:\app\d{}.dll", MAX_DEPTH - 1);
        let resolver = resolver.dll(&leaf, &[], &[]);
        let report = walk("app.exe", &root, &resolver, false).unwrap();
        assert!(report.missing.is_empty());
    }

    #[test]
    fn direct_found_lists_located_direct_imports_only() {
        let resolver = FakeResolver::default()
            .dll(r"C:\app\a.dll", &["b.dll", "indirect.dll"], &[])
            .dll(r"C:\app\b.dll", &[], &[])
            .dll(r"C:\app\indirect.dll", &[], &[]);
        let root = pe_info(
            &[
                "a.dll",
                "b.dll",
                "api-ms-win-core-file-l1-1-0.dll",
                "gone.dll",
            ],
            &[],
        );
        let report = walk("app.exe", &root, &resolver, false).unwrap();

        // b.dll is "(see above)" as a direct import, since a.dll reached it first.
        assert_eq!(
            outline(&report.dependencies),
            "a.dll\n  b.dll\n  indirect.dll\nb.dll (see above)\napi-ms-win-core-file-l1-1-0.dll [API set]\ngone.dll NOT FOUND\n"
        );
        assert_eq!(
            names(&report.direct_found()),
            ["a.dll", "api-ms-win-core-file-l1-1-0.dll", "b.dll"]
        );
        assert_eq!(
            names(&report.found),
            [
                "a.dll",
                "api-ms-win-core-file-l1-1-0.dll",
                "b.dll",
                "indirect.dll"
            ]
        );
    }
}
