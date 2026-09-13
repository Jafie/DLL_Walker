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

#[derive(Clone, Copy)]
enum Seen {
    Found,
    NotFound,
    ApiSet,
}

pub fn walk(root_name: &str, root: &PeInfo, resolver: &Resolver) -> Report {
    let mut walker = Walker {
        resolver,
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
    seen: HashMap<String, Seen>,
    found: BTreeMap<String, String>,
    missing: BTreeMap<String, String>,
}

impl Walker<'_> {
    fn children(&mut self, info: &PeInfo) -> Vec<Node> {
        info.imports.iter().map(|import| self.visit(import)).collect()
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
