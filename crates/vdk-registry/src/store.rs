use std::collections::HashMap;
use serde::{Serialize, Deserialize};

use crate::hive::RegValue;

/// A registry key node containing named values and child subkeys.
///
/// Supports two JSON formats:
///
/// **Explicit** (with `values`/`subkeys` fields):
/// ```json
/// { "values": { "Name": { "type": "Sz", "data": "hello" } }, "subkeys": { "Child": {} } }
/// ```
///
/// **Flat** (human-friendly, auto-detected):
/// ```json
/// { "Name": "hello", "Count": 42, "Child": { "Nested": "val" } }
/// ```
/// In flat mode: strings → Sz, integers → Dword, objects → subkeys (recursively).
#[derive(Debug, Clone, Serialize, Default)]
pub struct RegistryKey {
    /// Named values stored under this key.
    pub values: HashMap<String, JsonRegValue>,
    /// Child subkeys, keyed by name.
    pub subkeys: HashMap<String, RegistryKey>,
}

impl<'de> Deserialize<'de> for RegistryKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::{self, MapAccess, Visitor};
        use serde_json::Value;

        struct RegistryKeyVisitor;

        impl<'de> Visitor<'de> for RegistryKeyVisitor {
            type Value = RegistryKey;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a registry key object")
            }

            fn visit_map<M>(self, mut map: M) -> Result<RegistryKey, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut values = HashMap::new();
                let mut subkeys = HashMap::new();
                let mut raw_entries: Vec<(String, Value)> = Vec::new();
                let mut has_values_field = false;
                let mut has_subkeys_field = false;

                // First pass: collect all entries
                while let Some((key, val)) = map.next_entry::<String, Value>()? {
                    if key == "values" {
                        has_values_field = true;
                    }
                    if key == "subkeys" {
                        has_subkeys_field = true;
                    }
                    raw_entries.push((key, val));
                }

                // If explicit format (has "values" or "subkeys" keys), use standard parsing
                if has_values_field || has_subkeys_field {
                    for (key, val) in raw_entries {
                        if key == "values" {
                            values = serde_json::from_value(val).map_err(de::Error::custom)?;
                        } else if key == "subkeys" {
                            subkeys = serde_json::from_value(val).map_err(de::Error::custom)?;
                        }
                        // Ignore other fields in explicit mode
                    }
                } else {
                    // Flat format: strings→Sz, integers→Dword, objects→subkeys
                    for (key, val) in raw_entries {
                        match val {
                            Value::String(s) => {
                                values.insert(key, JsonRegValue::Sz(s));
                            }
                            Value::Number(n) => {
                                if let Some(v) = n.as_u64() {
                                    if v <= u32::MAX as u64 {
                                        values.insert(key, JsonRegValue::Dword(v as u32));
                                    } else {
                                        values.insert(key, JsonRegValue::Qword(v));
                                    }
                                } else if let Some(v) = n.as_i64() {
                                    values.insert(key, JsonRegValue::Dword(v as u32));
                                }
                            }
                            Value::Object(obj) => {
                                let child: RegistryKey =
                                    serde_json::from_value(Value::Object(obj))
                                        .map_err(de::Error::custom)?;
                                subkeys.insert(key, child);
                            }
                            _ => {
                                // Skip booleans, arrays, null
                            }
                        }
                    }
                }

                Ok(RegistryKey { values, subkeys })
            }
        }

        deserializer.deserialize_map(RegistryKeyVisitor)
    }
}

/// A JSON-serializable representation of a registry value.
///
/// Uses an internally-tagged enum (`"type"` field) so that the JSON looks like:
/// ```json
/// { "type": "Sz", "data": "hello" }
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum JsonRegValue {
    Sz(String),
    ExpandSz(String),
    Dword(u32),
    Qword(u64),
    Binary(Vec<u8>),
    MultiSz(Vec<String>),
    None,
}

// ── Conversions between JsonRegValue and RegValue ──────────────────────────

impl From<JsonRegValue> for RegValue {
    fn from(jv: JsonRegValue) -> Self {
        match jv {
            JsonRegValue::Sz(s) => RegValue::Sz(s),
            JsonRegValue::ExpandSz(s) => RegValue::ExpandSz(s),
            JsonRegValue::Dword(v) => RegValue::Dword(v),
            JsonRegValue::Qword(v) => RegValue::Qword(v),
            JsonRegValue::Binary(b) => RegValue::Binary(b),
            JsonRegValue::MultiSz(v) => RegValue::MultiSz(v),
            JsonRegValue::None => RegValue::None,
        }
    }
}

impl From<&JsonRegValue> for RegValue {
    fn from(jv: &JsonRegValue) -> Self {
        match jv {
            JsonRegValue::Sz(s) => RegValue::Sz(s.clone()),
            JsonRegValue::ExpandSz(s) => RegValue::ExpandSz(s.clone()),
            JsonRegValue::Dword(v) => RegValue::Dword(*v),
            JsonRegValue::Qword(v) => RegValue::Qword(*v),
            JsonRegValue::Binary(b) => RegValue::Binary(b.clone()),
            JsonRegValue::MultiSz(v) => RegValue::MultiSz(v.clone()),
            JsonRegValue::None => RegValue::None,
        }
    }
}

impl From<RegValue> for JsonRegValue {
    fn from(rv: RegValue) -> Self {
        match rv {
            RegValue::Sz(s) => JsonRegValue::Sz(s),
            RegValue::ExpandSz(s) => JsonRegValue::ExpandSz(s),
            RegValue::Dword(v) => JsonRegValue::Dword(v),
            RegValue::Qword(v) => JsonRegValue::Qword(v),
            RegValue::Binary(b) => JsonRegValue::Binary(b),
            RegValue::MultiSz(v) => JsonRegValue::MultiSz(v),
            RegValue::None => JsonRegValue::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_reg_value_to_reg_value_roundtrip() {
        let jv = JsonRegValue::Sz("hello".into());
        let rv: RegValue = jv.clone().into();
        assert_eq!(rv, RegValue::Sz("hello".into()));
        let jv2: JsonRegValue = rv.into();
        assert_eq!(jv, jv2);
    }

    #[test]
    fn json_reg_value_dword_roundtrip() {
        let jv = JsonRegValue::Dword(42);
        let rv: RegValue = jv.clone().into();
        assert_eq!(rv, RegValue::Dword(42));
        let jv2: JsonRegValue = rv.into();
        assert_eq!(jv, jv2);
    }

    #[test]
    fn json_reg_value_none_roundtrip() {
        let jv = JsonRegValue::None;
        let rv: RegValue = jv.clone().into();
        assert_eq!(rv, RegValue::None);
        let jv2: JsonRegValue = rv.into();
        assert_eq!(jv, jv2);
    }

    #[test]
    fn registry_key_serde_roundtrip() {
        let mut key = RegistryKey::default();
        key.values.insert("Name".into(), JsonRegValue::Sz("Test".into()));

        let mut child = RegistryKey::default();
        child.values.insert("Version".into(), JsonRegValue::Dword(1));
        key.subkeys.insert("Child".into(), child);

        let json = serde_json::to_string_pretty(&key).unwrap();
        let deserialized: RegistryKey = serde_json::from_str(&json).unwrap();

        assert!(deserialized.values.contains_key("Name"));
        assert!(deserialized.subkeys.contains_key("Child"));
        let child = &deserialized.subkeys["Child"];
        assert_eq!(child.values["Version"], JsonRegValue::Dword(1));
    }

    #[test]
    fn registry_key_deserialize_empty() {
        let json = "{}";
        let key: RegistryKey = serde_json::from_str(json).unwrap();
        assert!(key.values.is_empty());
        assert!(key.subkeys.is_empty());
    }
}
