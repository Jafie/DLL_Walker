//! Recursively walks a PE file's DLL imports and builds the dependency tree.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use crate::pe::{Import, PeInfo};
use crate::resolver::{Resolution, Resolver};

pub enum Status {
    Found(PathBuf),
    /// Found, and its dependencies were already expanded earlier in the tree.
    SeeAbove,
    NotFound,
    ApiSet,
}

pub struct Node {
    pub name: String,
    pub delay: bool,
    pub status: Status,
    pub children: Vec<Node>,
}

pub struct Report {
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

#[derive(Clone, Copy)]
enum Seen {
    Found,
    NotFound,
    ApiSet,
}

/// With `include_delay` false, delay-loaded imports are skipped at every level, along with
/// everything reachable only through them, so the report covers what loads at startup.
pub fn walk(root_name: &str, root: &PeInfo, resolver: &Resolver, include_delay: bool) -> Report {
    let mut walker = Walker {
        resolver,
        include_delay,
        seen: HashMap::new(),
        found: BTreeMap::new(),
        missing: BTreeMap::new(),
    };
    // The root counts as already expanded, so an import cycle back to it prints "(see above)".
    walker.seen.insert(root_name.to_ascii_lowercase(), Seen::Found);
    let dependencies = walker.children(root);
    Report {
        dependencies,
        found: walker.found,
        missing: walker.missing,
    }
}

struct Walker<'a> {
    resolver: &'a Resolver,
    include_delay: bool,
    seen: HashMap<String, Seen>,
    found: BTreeMap<String, String>,
    missing: BTreeMap<String, String>,
}

impl Walker<'_> {
    fn children(&mut self, info: &PeInfo) -> Vec<Node> {
        let include_delay = self.include_delay;
        info.imports
            .iter()
            .filter(|import| include_delay || !import.delay)
            .map(|import| self.visit(import))
            .collect()
    }

    fn visit(&mut self, import: &Import) -> Node {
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
                    (Status::Found(path), self.children(&info))
                }
            },
        };
        Node {
            name: import.name.clone(),
            delay: import.delay,
            status,
            children,
        }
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
