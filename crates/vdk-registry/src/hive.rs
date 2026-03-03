use serde::{Serialize, Deserialize};

/// Represents one of the top-level Windows registry hives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Hive {
    /// HKEY_LOCAL_MACHINE
    HKLM,
    /// HKEY_CURRENT_USER
    HKCU,
    /// HKEY_CLASSES_ROOT
    HKCR,
    /// HKEY_USERS
    HKU,
    /// HKEY_CURRENT_CONFIG
    HKCC,
}

impl Hive {
    /// Parse a hive from its long or short name.
    ///
    /// Accepts both canonical names like "HKEY_LOCAL_MACHINE" and short
    /// abbreviations like "HKLM". Matching is case-insensitive.
    pub fn from_str(s: &str) -> Option<Hive> {
        match s.to_uppercase().as_str() {
            "HKEY_LOCAL_MACHINE" | "HKLM" => Some(Hive::HKLM),
            "HKEY_CURRENT_USER" | "HKCU" => Some(Hive::HKCU),
            "HKEY_CLASSES_ROOT" | "HKCR" => Some(Hive::HKCR),
            "HKEY_USERS" | "HKU" => Some(Hive::HKU),
            "HKEY_CURRENT_CONFIG" | "HKCC" => Some(Hive::HKCC),
            _ => None,
        }
    }

    /// Return the canonical long name for this hive.
    pub fn as_str(&self) -> &str {
        match self {
            Hive::HKLM => "HKEY_LOCAL_MACHINE",
            Hive::HKCU => "HKEY_CURRENT_USER",
            Hive::HKCR => "HKEY_CLASSES_ROOT",
            Hive::HKU => "HKEY_USERS",
            Hive::HKCC => "HKEY_CURRENT_CONFIG",
        }
    }
}

impl std::fmt::Display for Hive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A registry value with its typed data, mirroring Windows `REG_*` types.
#[derive(Debug, Clone, PartialEq)]
pub enum RegValue {
    /// REG_SZ -- a null-terminated Unicode string.
    Sz(String),
    /// REG_EXPAND_SZ -- a null-terminated Unicode string that contains
    /// unexpanded references to environment variables (e.g. `%PATH%`).
    ExpandSz(String),
    /// REG_DWORD -- a 32-bit unsigned integer.
    Dword(u32),
    /// REG_QWORD -- a 64-bit unsigned integer.
    Qword(u64),
    /// REG_BINARY -- arbitrary binary data.
    Binary(Vec<u8>),
    /// REG_MULTI_SZ -- a sequence of null-terminated strings, terminated by
    /// an additional null character.
    MultiSz(Vec<String>),
    /// REG_NONE -- no defined value type.
    None,
}

impl RegValue {
    /// Return the numeric registry type code for this value.
    ///
    /// The codes match the Windows `REG_*` constants:
    /// - `REG_NONE`      = 0
    /// - `REG_SZ`        = 1
    /// - `REG_EXPAND_SZ` = 2
    /// - `REG_BINARY`    = 3
    /// - `REG_DWORD`     = 4
    /// - `REG_MULTI_SZ`  = 7
    /// - `REG_QWORD`     = 11
    pub fn reg_type(&self) -> u32 {
        match self {
            RegValue::None => 0,
            RegValue::Sz(_) => 1,
            RegValue::ExpandSz(_) => 2,
            RegValue::Binary(_) => 3,
            RegValue::Dword(_) => 4,
            RegValue::MultiSz(_) => 7,
            RegValue::Qword(_) => 11,
        }
    }

    /// Serialize this value to the Windows registry binary representation.
    ///
    /// - Strings (`Sz`, `ExpandSz`) are encoded as UTF-16LE with a null
    ///   terminator (two zero bytes).
    /// - `MultiSz` is encoded as a sequence of UTF-16LE null-terminated
    ///   strings followed by an extra null terminator.
    /// - `Dword` is encoded as 4 bytes little-endian.
    /// - `Qword` is encoded as 8 bytes little-endian.
    /// - `Binary` is the raw bytes.
    /// - `None` is an empty byte vector.
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            RegValue::Sz(s) | RegValue::ExpandSz(s) => {
                string_to_utf16le_bytes(s)
            }
            RegValue::Dword(v) => v.to_le_bytes().to_vec(),
            RegValue::Qword(v) => v.to_le_bytes().to_vec(),
            RegValue::Binary(b) => b.clone(),
            RegValue::MultiSz(strings) => {
                let mut buf = Vec::new();
                for s in strings {
                    // Each string as UTF-16LE with null terminator
                    let utf16: Vec<u16> = s.encode_utf16().collect();
                    for unit in &utf16 {
                        buf.extend_from_slice(&unit.to_le_bytes());
                    }
                    // Null terminator for this string
                    buf.push(0);
                    buf.push(0);
                }
                // Final null terminator marking end of the list
                buf.push(0);
                buf.push(0);
                buf
            }
            RegValue::None => Vec::new(),
        }
    }
}

/// Encode a Rust string as UTF-16LE bytes with a null terminator.
fn string_to_utf16le_bytes(s: &str) -> Vec<u8> {
    let utf16: Vec<u16> = s.encode_utf16().collect();
    let mut buf = Vec::with_capacity((utf16.len() + 1) * 2);
    for unit in &utf16 {
        buf.extend_from_slice(&unit.to_le_bytes());
    }
    // Null terminator
    buf.push(0);
    buf.push(0);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hive_from_str_long_name() {
        assert_eq!(Hive::from_str("HKEY_LOCAL_MACHINE"), Some(Hive::HKLM));
        assert_eq!(Hive::from_str("HKEY_CURRENT_USER"), Some(Hive::HKCU));
        assert_eq!(Hive::from_str("HKEY_CLASSES_ROOT"), Some(Hive::HKCR));
        assert_eq!(Hive::from_str("HKEY_USERS"), Some(Hive::HKU));
        assert_eq!(Hive::from_str("HKEY_CURRENT_CONFIG"), Some(Hive::HKCC));
    }

    #[test]
    fn hive_from_str_short_name() {
        assert_eq!(Hive::from_str("HKLM"), Some(Hive::HKLM));
        assert_eq!(Hive::from_str("HKCU"), Some(Hive::HKCU));
        assert_eq!(Hive::from_str("HKCR"), Some(Hive::HKCR));
        assert_eq!(Hive::from_str("HKU"), Some(Hive::HKU));
        assert_eq!(Hive::from_str("HKCC"), Some(Hive::HKCC));
    }

    #[test]
    fn hive_from_str_case_insensitive() {
        assert_eq!(Hive::from_str("hklm"), Some(Hive::HKLM));
        assert_eq!(Hive::from_str("hkey_local_machine"), Some(Hive::HKLM));
    }

    #[test]
    fn hive_from_str_invalid() {
        assert_eq!(Hive::from_str("BOGUS"), None);
    }

    #[test]
    fn hive_as_str() {
        assert_eq!(Hive::HKLM.as_str(), "HKEY_LOCAL_MACHINE");
        assert_eq!(Hive::HKCU.as_str(), "HKEY_CURRENT_USER");
    }

    #[test]
    fn reg_type_codes() {
        assert_eq!(RegValue::None.reg_type(), 0);
        assert_eq!(RegValue::Sz("a".into()).reg_type(), 1);
        assert_eq!(RegValue::ExpandSz("a".into()).reg_type(), 2);
        assert_eq!(RegValue::Binary(vec![]).reg_type(), 3);
        assert_eq!(RegValue::Dword(0).reg_type(), 4);
        assert_eq!(RegValue::MultiSz(vec![]).reg_type(), 7);
        assert_eq!(RegValue::Qword(0).reg_type(), 11);
    }

    #[test]
    fn sz_to_bytes_utf16le() {
        // "AB" -> 0x41 0x00 0x42 0x00 0x00 0x00
        let bytes = RegValue::Sz("AB".into()).to_bytes();
        assert_eq!(bytes, vec![0x41, 0x00, 0x42, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn dword_to_bytes() {
        let bytes = RegValue::Dword(0x01020304).to_bytes();
        assert_eq!(bytes, vec![0x04, 0x03, 0x02, 0x01]);
    }

    #[test]
    fn qword_to_bytes() {
        let bytes = RegValue::Qword(1).to_bytes();
        assert_eq!(bytes, vec![1, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn multi_sz_to_bytes() {
        let bytes = RegValue::MultiSz(vec!["A".into(), "B".into()]).to_bytes();
        // "A"\0 "B"\0 \0
        assert_eq!(
            bytes,
            vec![
                0x41, 0x00, // 'A'
                0x00, 0x00, // null term
                0x42, 0x00, // 'B'
                0x00, 0x00, // null term
                0x00, 0x00, // final null term
            ]
        );
    }

    #[test]
    fn none_to_bytes_is_empty() {
        assert!(RegValue::None.to_bytes().is_empty());
    }
}
