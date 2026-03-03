use std::collections::HashMap;
use std::path::PathBuf;

/// Maps Windows drive letters to host filesystem directories.
///
/// Drive letters are stored as uppercase ASCII characters (e.g. `'C'`).
pub struct DriveMap {
    drives: HashMap<char, PathBuf>,
}

impl DriveMap {
    /// Create an empty drive map.
    pub fn new() -> Self {
        Self {
            drives: HashMap::new(),
        }
    }

    /// Mount a drive letter to a host directory.
    ///
    /// The letter is normalized to uppercase.
    pub fn mount(&mut self, letter: char, host_path: PathBuf) {
        let letter = letter.to_ascii_uppercase();
        log::info!("mounting drive {}: -> {}", letter, host_path.display());
        self.drives.insert(letter, host_path);
    }

    /// Resolve a drive letter to its host directory, if mounted.
    ///
    /// The letter is normalized to uppercase before lookup.
    pub fn resolve(&self, drive: char) -> Option<&PathBuf> {
        self.drives.get(&drive.to_ascii_uppercase())
    }

    /// Unmount a drive letter.
    ///
    /// The letter is normalized to uppercase.
    pub fn unmount(&mut self, letter: char) {
        let letter = letter.to_ascii_uppercase();
        log::info!("unmounting drive {}:", letter);
        self.drives.remove(&letter);
    }
}

impl Default for DriveMap {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_and_resolve() {
        let mut dm = DriveMap::new();
        dm.mount('C', PathBuf::from("/tmp/sysroot"));
        assert_eq!(
            dm.resolve('C'),
            Some(&PathBuf::from("/tmp/sysroot"))
        );
    }

    #[test]
    fn resolve_case_insensitive() {
        let mut dm = DriveMap::new();
        dm.mount('c', PathBuf::from("/tmp/sysroot"));
        assert_eq!(
            dm.resolve('C'),
            Some(&PathBuf::from("/tmp/sysroot"))
        );
        assert_eq!(
            dm.resolve('c'),
            Some(&PathBuf::from("/tmp/sysroot"))
        );
    }

    #[test]
    fn resolve_unmounted_drive_returns_none() {
        let dm = DriveMap::new();
        assert_eq!(dm.resolve('Z'), None);
    }

    #[test]
    fn unmount_drive() {
        let mut dm = DriveMap::new();
        dm.mount('D', PathBuf::from("/mnt/data"));
        dm.unmount('D');
        assert_eq!(dm.resolve('D'), None);
    }

    #[test]
    fn mount_multiple_drives() {
        let mut dm = DriveMap::new();
        dm.mount('C', PathBuf::from("/sysroot"));
        dm.mount('D', PathBuf::from("/data"));
        dm.mount('E', PathBuf::from("/cdrom"));
        assert_eq!(dm.resolve('C'), Some(&PathBuf::from("/sysroot")));
        assert_eq!(dm.resolve('D'), Some(&PathBuf::from("/data")));
        assert_eq!(dm.resolve('E'), Some(&PathBuf::from("/cdrom")));
    }
}
