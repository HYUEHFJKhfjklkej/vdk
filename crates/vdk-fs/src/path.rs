/// Represents a parsed Windows-style path.
#[derive(Debug, Clone)]
pub struct WinPath {
    /// Drive letter (e.g. `'C'`), if present. Always stored as uppercase.
    pub drive: Option<char>,
    /// Individual path components after the drive/prefix, normalized.
    pub components: Vec<String>,
    /// The original input string before any transformation.
    pub original: String,
}

/// Parse a Windows-style path string into a [`WinPath`].
///
/// Handles:
/// - DOS paths: `C:\Windows\System32\kernel32.dll`
/// - NT paths: `\??\C:\Windows\...` (strips the `\??\` prefix)
/// - UNC paths: `\\server\share\...` (stored with server and share as components, no drive)
/// - Forward slashes are converted to backslashes
/// - Normalizes `.`, `..`, and duplicate separators
pub fn parse_win_path(path: &str) -> WinPath {
    let original = path.to_string();

    // Step 1: convert forward slashes to backslashes
    let normalized = path.replace('/', "\\");

    // Step 2: strip NT prefix  \??\  (four characters)
    let stripped = if normalized.starts_with("\\??\\") {
        &normalized[4..]
    } else {
        &normalized
    };

    // Step 3: detect drive letter or UNC
    let (drive, remainder) = if stripped.len() >= 2
        && stripped.as_bytes()[0].is_ascii_alphabetic()
        && stripped.as_bytes()[1] == b':'
    {
        // DOS path with drive letter
        let letter = (stripped.as_bytes()[0] as char).to_ascii_uppercase();
        let rest = if stripped.len() > 2 { &stripped[2..] } else { "" };
        // Strip leading backslash(es) from the remainder
        let rest = rest.trim_start_matches('\\');
        (Some(letter), rest.to_string())
    } else if stripped.starts_with("\\\\") {
        // UNC path — treat everything after \\ as components (no drive)
        let rest = stripped.trim_start_matches('\\');
        (None, rest.to_string())
    } else {
        // Relative or rooted path without drive
        let rest = stripped.trim_start_matches('\\');
        (None, rest.to_string())
    };

    // Step 4: split into raw components and normalize . / ..
    let raw_parts: Vec<&str> = remainder
        .split('\\')
        .filter(|s| !s.is_empty())
        .collect();

    let mut components: Vec<String> = Vec::new();
    for part in raw_parts {
        match part {
            "." => { /* skip current-dir marker */ }
            ".." => {
                // Go up one level if possible
                components.pop();
            }
            other => {
                components.push(other.to_string());
            }
        }
    }

    WinPath {
        drive,
        components,
        original,
    }
}

/// Normalize a Windows path string: lowercase, backslash separators, collapse
/// `.` / `..` and duplicate separators. Returns the canonical string form.
pub fn normalize_path(path: &str) -> String {
    let parsed = parse_win_path(path);

    let mut out = String::new();

    if let Some(d) = parsed.drive {
        out.push(d.to_ascii_lowercase());
        out.push(':');
    }

    if !parsed.components.is_empty() {
        out.push('\\');
        let lower: Vec<String> = parsed
            .components
            .iter()
            .map(|c| c.to_ascii_lowercase())
            .collect();
        out.push_str(&lower.join("\\"));
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_dos_path() {
        let p = parse_win_path("C:\\Windows\\System32\\kernel32.dll");
        assert_eq!(p.drive, Some('C'));
        assert_eq!(
            p.components,
            vec!["Windows", "System32", "kernel32.dll"]
        );
    }

    #[test]
    fn parse_dos_path_forward_slashes() {
        let p = parse_win_path("C:/Windows/System32/kernel32.dll");
        assert_eq!(p.drive, Some('C'));
        assert_eq!(
            p.components,
            vec!["Windows", "System32", "kernel32.dll"]
        );
    }

    #[test]
    fn parse_nt_path() {
        let p = parse_win_path("\\??\\C:\\Windows\\System32\\ntdll.dll");
        assert_eq!(p.drive, Some('C'));
        assert_eq!(
            p.components,
            vec!["Windows", "System32", "ntdll.dll"]
        );
    }

    #[test]
    fn parse_unc_path() {
        let p = parse_win_path("\\\\server\\share\\folder\\file.txt");
        assert_eq!(p.drive, None);
        assert_eq!(
            p.components,
            vec!["server", "share", "folder", "file.txt"]
        );
    }

    #[test]
    fn parse_with_dot_segments() {
        let p = parse_win_path("C:\\Windows\\System32\\..\\Fonts\\.\\arial.ttf");
        assert_eq!(p.drive, Some('C'));
        assert_eq!(p.components, vec!["Windows", "Fonts", "arial.ttf"]);
    }

    #[test]
    fn parse_double_separators() {
        let p = parse_win_path("C:\\\\Windows\\\\System32");
        assert_eq!(p.drive, Some('C'));
        assert_eq!(p.components, vec!["Windows", "System32"]);
    }

    #[test]
    fn parse_lowercase_drive() {
        let p = parse_win_path("d:\\games\\doom.exe");
        assert_eq!(p.drive, Some('D'));
        assert_eq!(p.components, vec!["games", "doom.exe"]);
    }

    #[test]
    fn normalize_basic() {
        let n = normalize_path("C:\\Windows\\System32\\Kernel32.DLL");
        assert_eq!(n, "c:\\windows\\system32\\kernel32.dll");
    }

    #[test]
    fn normalize_with_dots() {
        let n = normalize_path("C:\\Windows\\System32\\..\\Fonts");
        assert_eq!(n, "c:\\windows\\fonts");
    }

    #[test]
    fn normalize_forward_slashes() {
        let n = normalize_path("C:/Users/Admin/Desktop");
        assert_eq!(n, "c:\\users\\admin\\desktop");
    }

    #[test]
    fn parse_relative_path_no_drive() {
        let p = parse_win_path("Windows\\System32");
        assert_eq!(p.drive, None);
        assert_eq!(p.components, vec!["Windows", "System32"]);
    }
}
