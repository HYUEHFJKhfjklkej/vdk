use std::collections::HashMap;
use std::path::Path;

use crate::error::RegistryError;
use crate::hive::{Hive, RegValue};
use crate::store::{JsonRegValue, RegistryKey};

/// An emulated Windows registry backed by an in-memory tree that can be
/// serialized to / deserialized from JSON.
#[derive(Debug, Clone)]
pub struct Registry {
    hives: HashMap<Hive, RegistryKey>,
}

// ── JSON persistence format ────────────────────────────────────────────────
// The on-disk format is a simple JSON object whose top-level keys are hive
// names (e.g. "HKLM") and whose values are `RegistryKey` trees.

impl Registry {
    // ── Construction ───────────────────────────────────────────────────

    /// Create an empty registry with no hives.
    pub fn new() -> Self {
        Registry {
            hives: HashMap::new(),
        }
    }

    // ── Persistence ────────────────────────────────────────────────────

    /// Load a registry from a JSON file.
    ///
    /// The expected format is:
    /// ```json
    /// {
    ///   "HKLM": { "values": {}, "subkeys": { ... } },
    ///   "HKCU": { ... }
    /// }
    /// ```
    pub fn load_from_file(path: &Path) -> Result<Self, RegistryError> {
        let data = std::fs::read_to_string(path)?;
        let raw: HashMap<String, RegistryKey> = serde_json::from_str(&data)?;

        let mut hives = HashMap::new();
        for (name, key) in raw {
            let hive = Hive::from_str(&name).ok_or_else(|| RegistryError::InvalidHive {
                name: name.clone(),
            })?;
            hives.insert(hive, key);
        }

        Ok(Registry { hives })
    }

    /// Save the registry to a JSON file.
    pub fn save_to_file(&self, path: &Path) -> Result<(), RegistryError> {
        let mut raw: HashMap<String, &RegistryKey> = HashMap::new();
        for (hive, key) in &self.hives {
            // Use the short name for compact output.
            let name = match hive {
                Hive::HKLM => "HKLM",
                Hive::HKCU => "HKCU",
                Hive::HKCR => "HKCR",
                Hive::HKU => "HKU",
                Hive::HKCC => "HKCC",
            };
            raw.insert(name.to_string(), key);
        }

        let json = serde_json::to_string_pretty(&raw)?;
        std::fs::write(path, json)?;
        Ok(())
    }

    // ── Key navigation ─────────────────────────────────────────────────

    /// Open an existing key at the given path under `hive`.
    ///
    /// The path uses backslash separators, e.g.
    /// `"SOFTWARE\\Microsoft\\Windows"`.  An empty path returns the hive
    /// root.
    pub fn open_key(&self, hive: Hive, path: &str) -> Result<&RegistryKey, RegistryError> {
        let root = self.hives.get(&hive).ok_or_else(|| RegistryError::KeyNotFound {
            path: format!("{}\\{}", hive.as_str(), path),
        })?;

        if path.is_empty() {
            return Ok(root);
        }

        let parts = split_path(path);
        let mut current = root;
        let mut walked = hive.as_str().to_string();

        for part in &parts {
            walked.push('\\');
            walked.push_str(part);
            // Windows registry is case-insensitive
            current = case_insensitive_get(&current.subkeys, part)
                .ok_or_else(|| RegistryError::KeyNotFound {
                    path: walked.clone(),
                })?;
        }

        Ok(current)
    }

    /// Create a key (and any missing intermediate keys) at the given path.
    ///
    /// Returns a mutable reference to the (possibly newly created) key.
    pub fn create_key(
        &mut self,
        hive: Hive,
        path: &str,
    ) -> Result<&mut RegistryKey, RegistryError> {
        // Ensure the hive root exists.
        let root = self.hives.entry(hive).or_insert_with(RegistryKey::default);

        if path.is_empty() {
            return Ok(root);
        }

        let parts = split_path(path);
        let mut current = root;

        for part in &parts {
            current = current
                .subkeys
                .entry(part.to_string())
                .or_insert_with(RegistryKey::default);
        }

        Ok(current)
    }

    // ── Value access ───────────────────────────────────────────────────

    /// Read a named value from the given key path.
    pub fn get_value(
        &self,
        hive: Hive,
        path: &str,
        name: &str,
    ) -> Result<RegValue, RegistryError> {
        let key = self.open_key(hive, path)?;
        let full_path = if path.is_empty() {
            hive.as_str().to_string()
        } else {
            format!("{}\\{}", hive.as_str(), path)
        };

        // Windows registry value names are case-insensitive
        let jv = case_insensitive_get(&key.values, name).ok_or_else(|| RegistryError::ValueNotFound {
            name: name.to_string(),
            path: full_path,
        })?;

        Ok(RegValue::from(jv))
    }

    /// Set (create or overwrite) a named value in the given key path.
    ///
    /// The key is created if it does not exist.
    pub fn set_value(
        &mut self,
        hive: Hive,
        path: &str,
        name: &str,
        value: RegValue,
    ) -> Result<(), RegistryError> {
        let key = self.create_key(hive, path)?;
        key.values.insert(name.to_string(), JsonRegValue::from(value));
        Ok(())
    }

    // ── Key deletion ───────────────────────────────────────────────────

    /// Delete a key (and all its subkeys/values) at the given path.
    ///
    /// The path must contain at least one component (i.e. you cannot delete
    /// a hive root with this method).
    pub fn delete_key(&mut self, hive: Hive, path: &str) -> Result<(), RegistryError> {
        let full_path = format!("{}\\{}", hive.as_str(), path);

        if path.is_empty() {
            return Err(RegistryError::KeyNotFound { path: full_path });
        }

        let parts = split_path(path);
        let root = self.hives.get_mut(&hive).ok_or_else(|| RegistryError::KeyNotFound {
            path: full_path.clone(),
        })?;

        // Walk to the parent of the target key.
        let (parent_parts, target_name) = parts.split_at(parts.len() - 1);
        let target_name = target_name[0];

        let mut current = root;
        let mut walked = hive.as_str().to_string();

        for part in parent_parts {
            walked.push('\\');
            walked.push_str(part);
            current = current.subkeys.get_mut(*part).ok_or_else(|| RegistryError::KeyNotFound {
                path: walked.clone(),
            })?;
        }

        current
            .subkeys
            .remove(target_name)
            .ok_or_else(|| RegistryError::KeyNotFound { path: full_path })?;

        Ok(())
    }

    // ── Enumeration ────────────────────────────────────────────────────

    /// List the names of all immediate subkeys under the given path.
    pub fn enum_subkeys(
        &self,
        hive: Hive,
        path: &str,
    ) -> Result<Vec<String>, RegistryError> {
        let key = self.open_key(hive, path)?;
        let mut names: Vec<String> = key.subkeys.keys().cloned().collect();
        names.sort();
        Ok(names)
    }

    /// List all named values under the given path, sorted by name.
    pub fn enum_values(
        &self,
        hive: Hive,
        path: &str,
    ) -> Result<Vec<(String, RegValue)>, RegistryError> {
        let key = self.open_key(hive, path)?;
        let mut result: Vec<(String, RegValue)> = key
            .values
            .iter()
            .map(|(name, jv)| (name.clone(), RegValue::from(jv)))
            .collect();
        result.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(result)
    }
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

// ── Helpers ────────────────────────────────────────────────────────────────

/// Split a registry path on `\` (handles both single and double backslashes)
/// and filter out empty segments.
fn split_path(path: &str) -> Vec<&str> {
    path.split('\\').filter(|s| !s.is_empty()).collect()
}

/// Case-insensitive lookup in a `HashMap<String, V>`, matching Windows registry
/// behaviour.  Tries an exact match first for speed, then falls back to a
/// linear scan comparing lowercased keys.
fn case_insensitive_get<'a, V>(map: &'a HashMap<String, V>, key: &str) -> Option<&'a V> {
    map.get(key).or_else(|| {
        let key_lower = key.to_lowercase();
        map.iter()
            .find(|(k, _)| k.to_lowercase() == key_lower)
            .map(|(_, v)| v)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_and_get_value() {
        let mut reg = Registry::new();
        reg.set_value(Hive::HKLM, "SOFTWARE\\Test", "Name", RegValue::Sz("Hello".into()))
            .unwrap();

        let val = reg.get_value(Hive::HKLM, "SOFTWARE\\Test", "Name").unwrap();
        assert_eq!(val, RegValue::Sz("Hello".into()));
    }

    #[test]
    fn create_and_get_dword() {
        let mut reg = Registry::new();
        reg.set_value(Hive::HKCU, "App\\Settings", "Count", RegValue::Dword(42))
            .unwrap();

        let val = reg.get_value(Hive::HKCU, "App\\Settings", "Count").unwrap();
        assert_eq!(val, RegValue::Dword(42));
    }

    #[test]
    fn open_nested_path() {
        let mut reg = Registry::new();
        reg.create_key(Hive::HKLM, "A\\B\\C\\D").unwrap();

        // Intermediate keys should exist.
        reg.open_key(Hive::HKLM, "A").unwrap();
        reg.open_key(Hive::HKLM, "A\\B").unwrap();
        reg.open_key(Hive::HKLM, "A\\B\\C").unwrap();
        reg.open_key(Hive::HKLM, "A\\B\\C\\D").unwrap();
    }

    #[test]
    fn error_on_missing_key() {
        let reg = Registry::new();
        let err = reg.open_key(Hive::HKLM, "NO\\SUCH\\KEY").unwrap_err();
        match err {
            RegistryError::KeyNotFound { path } => {
                assert!(path.contains("NO"), "path should mention the missing segment: {path}");
            }
            other => panic!("expected KeyNotFound, got: {other:?}"),
        }
    }

    #[test]
    fn error_on_missing_value() {
        let mut reg = Registry::new();
        reg.create_key(Hive::HKLM, "SOFTWARE").unwrap();

        let err = reg.get_value(Hive::HKLM, "SOFTWARE", "Missing").unwrap_err();
        match err {
            RegistryError::ValueNotFound { name, .. } => {
                assert_eq!(name, "Missing");
            }
            other => panic!("expected ValueNotFound, got: {other:?}"),
        }
    }

    #[test]
    fn delete_key_removes_subtree() {
        let mut reg = Registry::new();
        reg.set_value(
            Hive::HKLM,
            "SOFTWARE\\Vendor\\App",
            "Version",
            RegValue::Dword(1),
        )
        .unwrap();

        // Deleting "SOFTWARE\\Vendor" should remove "Vendor" and its children.
        reg.delete_key(Hive::HKLM, "SOFTWARE\\Vendor").unwrap();
        assert!(reg.open_key(Hive::HKLM, "SOFTWARE\\Vendor").is_err());
        // The parent "SOFTWARE" should still exist.
        reg.open_key(Hive::HKLM, "SOFTWARE").unwrap();
    }

    #[test]
    fn enum_subkeys_sorted() {
        let mut reg = Registry::new();
        reg.create_key(Hive::HKLM, "ROOT\\Zebra").unwrap();
        reg.create_key(Hive::HKLM, "ROOT\\Apple").unwrap();
        reg.create_key(Hive::HKLM, "ROOT\\Mango").unwrap();

        let names = reg.enum_subkeys(Hive::HKLM, "ROOT").unwrap();
        assert_eq!(names, vec!["Apple", "Mango", "Zebra"]);
    }

    #[test]
    fn serialize_and_load_roundtrip() {
        let mut reg = Registry::new();
        reg.set_value(Hive::HKLM, "SOFTWARE\\Test", "Greeting", RegValue::Sz("Hi".into()))
            .unwrap();
        reg.set_value(Hive::HKCU, "Config", "Count", RegValue::Dword(7)).unwrap();

        let dir = std::env::temp_dir().join("vdk_registry_test");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("test_registry.json");

        reg.save_to_file(&file).unwrap();
        let loaded = Registry::load_from_file(&file).unwrap();

        assert_eq!(
            loaded.get_value(Hive::HKLM, "SOFTWARE\\Test", "Greeting").unwrap(),
            RegValue::Sz("Hi".into()),
        );
        assert_eq!(
            loaded.get_value(Hive::HKCU, "Config", "Count").unwrap(),
            RegValue::Dword(7),
        );

        // Clean up.
        let _ = std::fs::remove_file(&file);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn open_empty_path_returns_hive_root() {
        let mut reg = Registry::new();
        reg.create_key(Hive::HKLM, "").unwrap();
        reg.open_key(Hive::HKLM, "").unwrap();
    }

    #[test]
    fn set_value_creates_intermediate_keys() {
        let mut reg = Registry::new();
        reg.set_value(Hive::HKLM, "A\\B\\C", "Val", RegValue::Qword(100))
            .unwrap();

        // Intermediate keys should have been created.
        reg.open_key(Hive::HKLM, "A").unwrap();
        reg.open_key(Hive::HKLM, "A\\B").unwrap();
        let val = reg.get_value(Hive::HKLM, "A\\B\\C", "Val").unwrap();
        assert_eq!(val, RegValue::Qword(100));
    }
}
