use std::path::PathBuf;

use crate::drives::DriveMap;
use crate::error::FsError;
use crate::path::parse_win_path;

/// A virtual filesystem that emulates Windows filesystem semantics on top of
/// the host OS. Windows-style paths are translated through a [`DriveMap`] to
/// real host directories.
pub struct VirtualFs {
    drives: DriveMap,
}

impl VirtualFs {
    /// Create a new virtual filesystem with `C:` mounted to the given sysroot.
    pub fn new(sysroot: PathBuf) -> Self {
        let mut drives = DriveMap::new();
        drives.mount('C', sysroot);
        Self { drives }
    }

    /// Access the underlying drive map (read-only).
    pub fn drives(&self) -> &DriveMap {
        &self.drives
    }

    /// Access the underlying drive map (e.g. to mount additional drives).
    pub fn drives_mut(&mut self) -> &mut DriveMap {
        &mut self.drives
    }

    /// Resolve a Windows-style path to a host filesystem [`PathBuf`].
    ///
    /// 1. Parse the Windows path.
    /// 2. If no drive letter is present, assume `C:`.
    /// 3. Look up the drive in the [`DriveMap`].
    /// 4. Join the host root with the remaining path components.
    pub fn resolve_path(&self, win_path: &str) -> Result<PathBuf, FsError> {
        let parsed = parse_win_path(win_path);

        let drive = parsed.drive.unwrap_or('C');

        let host_root = self
            .drives
            .resolve(drive)
            .ok_or(FsError::DriveNotMounted { drive })?;

        let mut result = host_root.clone();
        for component in &parsed.components {
            result.push(component);
        }

        Ok(result)
    }

    /// Check whether a file exists at the given Windows path.
    pub fn file_exists(&self, win_path: &str) -> bool {
        match self.resolve_path(win_path) {
            Ok(host_path) => host_path.exists(),
            Err(_) => false,
        }
    }

    /// Get the size of a file at the given Windows path.
    pub fn file_size(&self, win_path: &str) -> Result<u64, FsError> {
        let host_path = self.resolve_path(win_path)?;
        let meta = std::fs::metadata(&host_path).map_err(FsError::Io)?;
        Ok(meta.len())
    }

    /// Check if a Windows path is a directory.
    pub fn is_directory(&self, win_path: &str) -> Result<bool, FsError> {
        let host_path = self.resolve_path(win_path)?;
        let meta = std::fs::metadata(&host_path).map_err(FsError::Io)?;
        Ok(meta.is_dir())
    }

    /// Read the entire contents of a file at the given Windows path.
    pub fn read_file(&self, win_path: &str) -> Result<Vec<u8>, FsError> {
        let host_path = self.resolve_path(win_path)?;
        if !host_path.exists() {
            return Err(FsError::FileNotFound {
                path: win_path.to_string(),
            });
        }
        std::fs::read(&host_path).map_err(FsError::Io)
    }

    /// Write data to a file at the given Windows path.
    ///
    /// Parent directories are created automatically if they don't exist.
    pub fn write_file(&self, win_path: &str, data: &[u8]) -> Result<(), FsError> {
        let host_path = self.resolve_path(win_path)?;
        if let Some(parent) = host_path.parent() {
            std::fs::create_dir_all(parent).map_err(FsError::Io)?;
        }
        std::fs::write(&host_path, data).map_err(FsError::Io)
    }

    /// List entries in a directory at the given Windows path.
    ///
    /// Returns file/directory names (not full paths).
    pub fn list_directory(&self, win_path: &str) -> Result<Vec<String>, FsError> {
        let host_path = self.resolve_path(win_path)?;
        if !host_path.exists() {
            return Err(FsError::FileNotFound {
                path: win_path.to_string(),
            });
        }
        let mut entries = Vec::new();
        for entry in std::fs::read_dir(&host_path).map_err(FsError::Io)? {
            let entry = entry.map_err(FsError::Io)?;
            if let Some(name) = entry.file_name().to_str() {
                entries.push(name.to_string());
            }
        }
        entries.sort();
        Ok(entries)
    }

    /// Create a directory (and all parent directories) at the given Windows path.
    pub fn create_directory(&self, win_path: &str) -> Result<(), FsError> {
        let host_path = self.resolve_path(win_path)?;
        std::fs::create_dir_all(&host_path).map_err(FsError::Io)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Helper: create a temporary sysroot with some files.
    fn setup_sysroot() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("failed to create tempdir");
        let root = dir.path();

        // Create C:\Windows\System32\kernel32.dll
        let sys32 = root.join("Windows").join("System32");
        fs::create_dir_all(&sys32).unwrap();
        fs::write(sys32.join("kernel32.dll"), b"MZ_fake").unwrap();

        // Create C:\Windows\Fonts\arial.ttf
        let fonts = root.join("Windows").join("Fonts");
        fs::create_dir_all(&fonts).unwrap();
        fs::write(fonts.join("arial.ttf"), b"font_data").unwrap();

        dir
    }

    #[test]
    fn resolve_dos_path() {
        let tmp = setup_sysroot();
        let vfs = VirtualFs::new(tmp.path().to_path_buf());

        let resolved = vfs
            .resolve_path("C:\\Windows\\System32\\kernel32.dll")
            .unwrap();
        assert_eq!(
            resolved,
            tmp.path().join("Windows").join("System32").join("kernel32.dll")
        );
    }

    #[test]
    fn resolve_path_no_drive_defaults_to_c() {
        let tmp = setup_sysroot();
        let vfs = VirtualFs::new(tmp.path().to_path_buf());

        let resolved = vfs.resolve_path("\\Windows\\System32").unwrap();
        assert_eq!(
            resolved,
            tmp.path().join("Windows").join("System32")
        );
    }

    #[test]
    fn resolve_nt_path() {
        let tmp = setup_sysroot();
        let vfs = VirtualFs::new(tmp.path().to_path_buf());

        let resolved = vfs
            .resolve_path("\\??\\C:\\Windows\\System32\\ntdll.dll")
            .unwrap();
        assert_eq!(
            resolved,
            tmp.path().join("Windows").join("System32").join("ntdll.dll")
        );
    }

    #[test]
    fn resolve_unmounted_drive_errors() {
        let tmp = setup_sysroot();
        let vfs = VirtualFs::new(tmp.path().to_path_buf());

        let err = vfs.resolve_path("Z:\\something").unwrap_err();
        assert!(matches!(err, FsError::DriveNotMounted { drive: 'Z' }));
    }

    #[test]
    fn file_exists_positive() {
        let tmp = setup_sysroot();
        let vfs = VirtualFs::new(tmp.path().to_path_buf());

        assert!(vfs.file_exists("C:\\Windows\\System32\\kernel32.dll"));
    }

    #[test]
    fn file_exists_negative() {
        let tmp = setup_sysroot();
        let vfs = VirtualFs::new(tmp.path().to_path_buf());

        assert!(!vfs.file_exists("C:\\Windows\\System32\\nonexistent.dll"));
    }

    #[test]
    fn read_file_success() {
        let tmp = setup_sysroot();
        let vfs = VirtualFs::new(tmp.path().to_path_buf());

        let data = vfs
            .read_file("C:\\Windows\\System32\\kernel32.dll")
            .unwrap();
        assert_eq!(data, b"MZ_fake");
    }

    #[test]
    fn read_file_not_found() {
        let tmp = setup_sysroot();
        let vfs = VirtualFs::new(tmp.path().to_path_buf());

        let err = vfs.read_file("C:\\no_such_file.txt").unwrap_err();
        assert!(matches!(err, FsError::FileNotFound { .. }));
    }

    #[test]
    fn write_and_read_file() {
        let tmp = setup_sysroot();
        let vfs = VirtualFs::new(tmp.path().to_path_buf());

        vfs.write_file("C:\\Users\\test\\hello.txt", b"hello world")
            .unwrap();
        let data = vfs.read_file("C:\\Users\\test\\hello.txt").unwrap();
        assert_eq!(data, b"hello world");
    }

    #[test]
    fn list_directory_sorted() {
        let tmp = setup_sysroot();
        let vfs = VirtualFs::new(tmp.path().to_path_buf());

        let entries = vfs.list_directory("C:\\Windows").unwrap();
        assert_eq!(entries, vec!["Fonts", "System32"]);
    }

    #[test]
    fn create_directory_nested() {
        let tmp = setup_sysroot();
        let vfs = VirtualFs::new(tmp.path().to_path_buf());

        vfs.create_directory("C:\\ProgramData\\App\\Config").unwrap();
        assert!(
            tmp.path()
                .join("ProgramData")
                .join("App")
                .join("Config")
                .is_dir()
        );
    }

    #[test]
    fn resolve_with_dot_dot_segments() {
        let tmp = setup_sysroot();
        let vfs = VirtualFs::new(tmp.path().to_path_buf());

        let resolved = vfs
            .resolve_path("C:\\Windows\\System32\\..\\Fonts\\arial.ttf")
            .unwrap();
        assert_eq!(
            resolved,
            tmp.path().join("Windows").join("Fonts").join("arial.ttf")
        );
        assert!(resolved.exists());
    }

    #[test]
    fn mount_additional_drive() {
        let tmp = setup_sysroot();
        let extra = tempfile::tempdir().unwrap();
        fs::write(extra.path().join("game.exe"), b"GAME").unwrap();

        let mut vfs = VirtualFs::new(tmp.path().to_path_buf());
        vfs.drives_mut().mount('D', extra.path().to_path_buf());

        let data = vfs.read_file("D:\\game.exe").unwrap();
        assert_eq!(data, b"GAME");
    }
}
