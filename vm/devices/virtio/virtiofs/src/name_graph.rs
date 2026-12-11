// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tracks observed names without querying host namespace or case policy.
//!
//! Callers order guest mutations and publication with the volume namespace lock.
//! Nodes retain parent identities, while child indexes are weak to avoid cycles.
//! The volume retains graph nodes across FUSE FORGET until share teardown.
//! Cached paths describe graph topology only; they never validate host metadata.
//! Unobserved host changes remain outside this bookkeeping's guarantees.

use parking_lot::RwLock;
use std::collections::HashMap;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Weak;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

#[derive(Default)]
struct ChildNames {
    entries: HashMap<OsString, Weak<NameNode>>,
    ascii: HashMap<Vec<u8>, HashSet<OsString>>,
    non_ascii: HashSet<OsString>,
}

impl ChildNames {
    fn get(&self, name: &OsStr) -> Option<&Weak<NameNode>> {
        self.entries.get(name)
    }

    fn insert(&mut self, name: OsString, node: Weak<NameNode>) -> Option<Weak<NameNode>> {
        if name.as_encoded_bytes().is_ascii() {
            self.ascii
                .entry(name.as_encoded_bytes().to_ascii_lowercase())
                .or_default()
                .insert(name.clone());
        } else {
            self.non_ascii.insert(name.clone());
        }
        self.entries.insert(name, node)
    }

    fn remove(&mut self, name: &OsStr) -> Option<Weak<NameNode>> {
        if name.as_encoded_bytes().is_ascii() {
            let key = name.as_encoded_bytes().to_ascii_lowercase();
            if let Some(bucket) = self.ascii.get_mut(&key) {
                bucket.remove(name);
                if bucket.is_empty() {
                    self.ascii.remove(&key);
                }
            }
        } else {
            self.non_ascii.remove(name);
        }
        self.entries.remove(name)
    }

    fn matching(&self, name: &OsStr) -> Vec<OsString> {
        if !cfg!(windows) {
            return self
                .entries
                .contains_key(name)
                .then(|| name.to_owned())
                .into_iter()
                .collect();
        }
        if !name.as_encoded_bytes().is_ascii() {
            return self.entries.keys().cloned().collect();
        }
        self.ascii
            .get(&name.as_encoded_bytes().to_ascii_lowercase())
            .into_iter()
            .flat_map(|bucket| bucket.iter())
            .chain(&self.non_ascii)
            .cloned()
            .collect()
    }
}

#[derive(Clone)]
struct Binding {
    parent: Arc<NameNode>,
    name: OsString,
}

struct Location {
    root: Option<PathBuf>,
    bindings: Vec<Binding>,
}

pub(crate) struct NameNode {
    directory: bool,
    location: RwLock<Location>,
    children: RwLock<ChildNames>,
    generation: Arc<AtomicU64>,
    published: AtomicBool,
    path_cache: RwLock<(u64, Option<PathBuf>)>,
}

impl NameNode {
    pub fn reset_root(&self, path: PathBuf) {
        let mut location = self.location.write();
        location.root = Some(path);
        location.bindings.clear();
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    pub fn root(path: PathBuf, directory: bool) -> Arc<Self> {
        Arc::new(Self {
            directory,
            location: RwLock::new(Location {
                root: Some(path.clone()),
                bindings: Vec::new(),
            }),
            children: RwLock::new(ChildNames::default()),
            generation: Arc::new(AtomicU64::new(0)),
            published: AtomicBool::new(true),
            path_cache: RwLock::new((0, Some(path))),
        })
    }

    pub fn child(parent: &Arc<Self>, name: &OsStr, directory: bool) -> Arc<Self> {
        Arc::new(Self {
            directory,
            location: RwLock::new(Location {
                root: None,
                bindings: vec![Binding {
                    parent: Arc::clone(parent),
                    name: name.to_owned(),
                }],
            }),
            children: RwLock::new(ChildNames::default()),
            generation: Arc::clone(&parent.generation),
            published: AtomicBool::new(false),
            path_cache: RwLock::new((0, None)),
        })
    }

    pub fn path(self: &Arc<Self>) -> lx::Result<PathBuf> {
        let generation = self.generation.load(Ordering::Acquire);
        {
            let cache = self.path_cache.read();
            if cache.0 == generation {
                if let Some(path) = &cache.1 {
                    return Ok(path.clone());
                }
            }
        }
        let mut pending = vec![(Arc::clone(self), Vec::<OsString>::new())];
        let mut visited = HashSet::new();
        while let Some((node, suffix)) = pending.pop() {
            if !visited.insert(Arc::as_ptr(&node)) {
                continue;
            }
            let location = node.location.read();
            if let Some(root) = &location.root {
                let mut path = root.clone();
                for name in suffix.iter().rev() {
                    path.push(name);
                }
                *self.path_cache.write() = (generation, Some(path.clone()));
                return Ok(path);
            }
            for binding in &location.bindings {
                let mut suffix = suffix.clone();
                suffix.push(binding.name.clone());
                pending.push((Arc::clone(&binding.parent), suffix));
            }
        }
        Err(lx::Error::ENOENT)
    }

    fn reaches(self: &Arc<Self>, target: &Arc<Self>) -> bool {
        let mut pending = vec![Arc::clone(self)];
        let mut visited = HashSet::new();
        while let Some(node) = pending.pop() {
            if Arc::ptr_eq(&node, target) {
                return true;
            }
            if visited.insert(Arc::as_ptr(&node)) {
                pending.extend(
                    node.location
                        .read()
                        .bindings
                        .iter()
                        .map(|b| Arc::clone(&b.parent)),
                );
            }
        }
        false
    }

    fn detach(&self, parent: &Arc<Self>, name: &OsStr) {
        self.location
            .write()
            .bindings
            .retain(|b| !Arc::ptr_eq(&b.parent, parent) || b.name != name);
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    pub fn attach(self: &Arc<Self>, parent: &Arc<Self>, name: &OsStr) -> lx::Result<()> {
        {
            let location = self.location.read();
            if location
                .bindings
                .last()
                .is_some_and(|b| Arc::ptr_eq(&b.parent, parent) && b.name == name)
                && parent
                    .children
                    .read()
                    .get(name)
                    .is_some_and(|n| n.as_ptr() == Arc::as_ptr(self))
            {
                return Ok(());
            }
        }
        if parent.reaches(self) {
            return Err(lx::Error::ELOOP);
        }
        let previous = {
            let mut location = self.location.write();
            location.root = None;
            let previous = if self.directory {
                std::mem::take(&mut location.bindings)
            } else {
                Vec::new()
            };
            location
                .bindings
                .retain(|b| !Arc::ptr_eq(&b.parent, parent) || b.name != name);
            location.bindings.push(Binding {
                parent: Arc::clone(parent),
                name: name.to_owned(),
            });
            previous
        };
        for binding in previous {
            let mut children = binding.parent.children.write();
            if children
                .get(&binding.name)
                .is_some_and(|old| old.as_ptr() == Arc::as_ptr(self))
            {
                children.remove(&binding.name);
            }
        }
        let old = parent
            .children
            .write()
            .insert(name.to_owned(), Arc::downgrade(self));
        if self.published.swap(true, Ordering::AcqRel) {
            self.generation.fetch_add(1, Ordering::AcqRel);
        }
        if let Some(old) = old.and_then(|old| old.upgrade()) {
            if !Arc::ptr_eq(&old, self) {
                old.detach(parent, name);
            }
        }
        Ok(())
    }

    pub fn publish(self: &Arc<Self>) -> lx::Result<()> {
        let bindings = self.location.read().bindings.clone();
        for binding in bindings {
            // A new child already carries this edge but has not entered the name index.
            self.location
                .write()
                .bindings
                .retain(|b| !Arc::ptr_eq(&b.parent, &binding.parent) || b.name != binding.name);
            self.attach(&binding.parent, &binding.name)?;
        }
        Ok(())
    }

    pub fn observe(self: &Arc<Self>, other: &Self) -> lx::Result<()> {
        let bindings = other.location.read().bindings.clone();
        for binding in bindings {
            self.attach(&binding.parent, &binding.name)?;
        }
        Ok(())
    }

    fn take_names(self: &Arc<Self>, name: &OsStr) -> Vec<Arc<Self>> {
        let names = self.children.read().matching(name);
        let mut nodes = Vec::new();
        for name in names {
            let node = self
                .children
                .write()
                .remove(&name)
                .and_then(|n| n.upgrade());
            if let Some(node) = node {
                node.detach(self, &name);
                if !nodes.iter().any(|old| Arc::ptr_eq(old, &node)) {
                    nodes.push(node);
                }
            }
        }
        nodes
    }

    pub fn remove(self: &Arc<Self>, name: &OsStr) {
        self.take_names(name);
    }

    pub fn rename(
        self: &Arc<Self>,
        name: &OsStr,
        destination: &Arc<Self>,
        new_name: &OsStr,
    ) -> lx::Result<()> {
        if Arc::ptr_eq(self, destination) && name == new_name {
            return Ok(());
        }
        let source = self.take_names(name);
        destination.take_names(new_name);
        // Multiple possible objects are invalidated instead of querying case policy.
        if source.len() == 1 {
            source[0].attach(destination, new_name)?;
        }
        Ok(())
    }
}
