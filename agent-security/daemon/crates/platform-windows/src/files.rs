//! Bounded correlation from Kernel-File object pointers to paths.
//!
//! Read and write events usually carry a FileKey or FileObject and no path.
//! NameCreate and Create events supply the path. When the map is full, the
//! oldest entry is dropped and later lookups are reported as unresolved.

use std::collections::{HashMap, VecDeque};

pub const FILE_MAP_CAP: usize = 65_536;

#[derive(Debug, Default)]
pub struct FileNames {
    by_key: HashMap<u64, String>,
    by_object: HashMap<u64, String>,
    order: VecDeque<(u8, u64)>,
}

impl FileNames {
    pub fn remember_key(&mut self, key: u64, path: String) {
        if key == 0 || path.is_empty() {
            return;
        }
        self.insert(0, key, path, true);
    }

    pub fn remember_object(&mut self, object: u64, path: String) {
        if object == 0 || path.is_empty() {
            return;
        }
        self.insert(1, object, path, false);
    }

    pub fn lookup(&self, key: u64, object: u64) -> Option<&str> {
        if key != 0
            && let Some(path) = self.by_key.get(&key)
        {
            return Some(path);
        }
        if object != 0 {
            return self.by_object.get(&object).map(String::as_str);
        }
        None
    }

    /// Copy a resolved path onto whichever identifier was missing.
    ///
    /// Create names a FileObject. A later Read carries that FileObject and a
    /// FileKey. Remembering the FileKey lets NameDelete and later reads match.
    pub fn remember_pair(&mut self, key: u64, object: u64, path: &str) {
        if path.is_empty() {
            return;
        }
        if key != 0 {
            self.remember_key(key, path.to_string());
        }
        if object != 0 {
            self.remember_object(object, path.to_string());
        }
    }

    pub fn forget_key(&mut self, key: u64) {
        self.by_key.remove(&key);
    }

    pub fn forget_object(&mut self, object: u64) {
        self.by_object.remove(&object);
    }

    pub fn len(&self) -> usize {
        self.by_key.len() + self.by_object.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn insert(&mut self, kind: u8, id: u64, path: String, key: bool) {
        let map = if key {
            &mut self.by_key
        } else {
            &mut self.by_object
        };
        if !map.contains_key(&id) {
            self.order.push_back((kind, id));
        }
        map.insert(id, path);
        while self.len() > FILE_MAP_CAP {
            let Some((old_kind, old_id)) = self.order.pop_front() else {
                break;
            };
            if old_kind == 0 {
                self.by_key.remove(&old_id);
            } else {
                self.by_object.remove(&old_id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_resolves_through_file_key() {
        let mut names = FileNames::default();
        names.remember_key(9, r"C:\Users\Ada\.ssh\id_rsa".into());
        assert_eq!(names.lookup(9, 0), Some(r"C:\Users\Ada\.ssh\id_rsa"));
        assert_eq!(names.lookup(0, 3), None);
    }

    #[test]
    fn object_lookup_is_used_when_key_is_missing() {
        let mut names = FileNames::default();
        names.remember_object(4, r"C:\Users\Ada\.env".into());
        assert_eq!(names.lookup(0, 4), Some(r"C:\Users\Ada\.env"));
    }

    #[test]
    fn read_learns_file_key_from_a_known_file_object() {
        let mut names = FileNames::default();
        names.remember_object(4, r"C:\Users\Ada\.env".into());
        let path = names.lookup(9, 4).expect("object").to_string();
        names.remember_pair(9, 4, &path);
        assert_eq!(names.lookup(9, 0), Some(r"C:\Users\Ada\.env"));
    }
}
