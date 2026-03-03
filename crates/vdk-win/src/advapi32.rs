use crate::handle_table::HandleObject;
use crate::types::*;
use crate::WinApiError;
use crate::WinState;
use vdk_cpu::Emulator;
use vdk_registry::{Hive, RegValue};

/// Map an HKEY constant to a registry Hive.
/// Handles both zero-extended (0x80000002) and sign-extended (0xFFFFFFFF80000002) forms.
fn hkey_to_hive(hkey: u64) -> Option<Hive> {
    let h = hkey & 0xFFFFFFFF; // mask to 32 bits
    match h {
        _ if h == HKEY_LOCAL_MACHINE => Some(Hive::HKLM),
        _ if h == HKEY_CURRENT_USER => Some(Hive::HKCU),
        _ if h == HKEY_CLASSES_ROOT => Some(Hive::HKCR),
        _ => None,
    }
}

/// Resolve an HKEY to a (Hive, subpath) pair. If the HKEY is one of the
/// well-known constants we map it directly; otherwise we look up the handle
/// in the handle table to find the hive and path that were stored when the
/// key was opened.
fn resolve_hkey(hkey: u64, state: &WinState) -> Option<(Hive, String)> {
    // Try well-known constant first
    if let Some(hive) = hkey_to_hive(hkey) {
        return Some((hive, String::new()));
    }
    // Otherwise look it up in the handle table
    if let Some(HandleObject::RegistryKey { hive, path }) = state.handles.get(hkey) {
        return Some((hive.clone(), path.clone()));
    }
    None
}

/// Build the full registry path from a base path and subkey name.
fn build_full_path(base_path: &str, subkey_name: &str) -> String {
    if base_path.is_empty() {
        subkey_name.to_string()
    } else if subkey_name.is_empty() {
        base_path.to_string()
    } else {
        format!("{}\\{}", base_path, subkey_name)
    }
}

/// Core RegOpenKeyEx logic shared between A and W variants.
fn reg_open_key_ex_impl(emu: &mut Emulator, state: &mut WinState, subkey_name: String) -> Result<(), WinApiError> {
    let hkey = emu.read_arg(0)?;
    let _subkey_ptr = emu.read_arg(1)?;
    let _reserved = emu.read_arg(2)?;
    let _desired_access = emu.read_arg(3)?;
    let result_ptr = emu.read_arg(4)?;

    log::info!("[API] RegOpenKeyEx(hkey=0x{:x}, subkey=\"{}\")", hkey, subkey_name);

    let (hive, base_path) = match resolve_hkey(hkey, state) {
        Some(v) => v,
        None => {
            log::warn!("[API] RegOpenKeyEx: unknown hkey 0x{:x}", hkey);
            if result_ptr != 0 {
                emu.write_u64(result_ptr, 0)?;
            }
            state.last_error = ERROR_FILE_NOT_FOUND;
            emu.set_return_value(ERROR_FILE_NOT_FOUND as u64)?;
            return Ok(());
        }
    };

    let full_path = build_full_path(&base_path, &subkey_name);
    log::info!("[API] RegOpenKeyEx: {}\\{}", hive, full_path);

    match state.registry.open_key(hive, &full_path) {
        Ok(_) => {
            let handle = state.handles.insert(HandleObject::RegistryKey {
                hive,
                path: full_path,
            });
            if result_ptr != 0 {
                emu.write_u64(result_ptr, handle)?;
            }
            state.last_error = ERROR_SUCCESS;
            emu.set_return_value(ERROR_SUCCESS as u64)?;
        }
        Err(_) => {
            if result_ptr != 0 {
                emu.write_u64(result_ptr, 0)?;
            }
            state.last_error = ERROR_FILE_NOT_FOUND;
            emu.set_return_value(ERROR_FILE_NOT_FOUND as u64)?;
        }
    }
    Ok(())
}

pub fn reg_open_key_ex_a(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let subkey_ptr = emu.read_arg(1)?;
    let subkey_name = if subkey_ptr != 0 {
        emu.read_string(subkey_ptr, 512)?
    } else {
        String::new()
    };
    reg_open_key_ex_impl(emu, state, subkey_name)
}

pub fn reg_open_key_ex_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let subkey_ptr = emu.read_arg(1)?;
    let subkey_name = if subkey_ptr != 0 {
        emu.read_wide_string(subkey_ptr, 512)?
    } else {
        String::new()
    };
    reg_open_key_ex_impl(emu, state, subkey_name)
}

/// Core RegCreateKeyEx logic — creates the key if it doesn't exist.
fn reg_create_key_ex_impl(emu: &mut Emulator, state: &mut WinState, subkey_name: String) -> Result<(), WinApiError> {
    let hkey = emu.read_arg(0)?;
    let _subkey_ptr = emu.read_arg(1)?;
    let _reserved = emu.read_arg(2)?;
    let _class = emu.read_arg(3)?;
    let _options = emu.read_arg(4)?;
    let _desired_access = emu.read_arg(5)?;
    let _security_attrs = emu.read_arg(6)?;
    let result_ptr = emu.read_arg(7)?;
    // arg 8 = lpDisposition (optional)
    let disposition_ptr = if let Ok(v) = emu.read_arg(8) { v } else { 0 };

    let (hive, base_path) = match resolve_hkey(hkey, state) {
        Some(v) => v,
        None => {
            if result_ptr != 0 {
                emu.write_u64(result_ptr, 0)?;
            }
            state.last_error = ERROR_FILE_NOT_FOUND;
            emu.set_return_value(ERROR_FILE_NOT_FOUND as u64)?;
            return Ok(());
        }
    };

    let full_path = build_full_path(&base_path, &subkey_name);
    log::info!("[API] RegCreateKeyEx: {}\\{}", hive, full_path);

    // Try to open first, create if not found
    let disposition;
    match state.registry.open_key(hive, &full_path) {
        Ok(_) => {
            disposition = 2u32; // REG_OPENED_EXISTING_KEY
        }
        Err(_) => {
            // Create the key
            let _ = state.registry.create_key(hive, &full_path);
            disposition = 1u32; // REG_CREATED_NEW_KEY
        }
    }

    let handle = state.handles.insert(HandleObject::RegistryKey {
        hive,
        path: full_path,
    });

    if result_ptr != 0 {
        emu.write_u64(result_ptr, handle)?;
    }
    if disposition_ptr != 0 {
        emu.write_u32(disposition_ptr, disposition)?;
    }

    state.last_error = ERROR_SUCCESS;
    emu.set_return_value(ERROR_SUCCESS as u64)?;
    Ok(())
}

pub fn reg_create_key_ex_a(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let subkey_ptr = emu.read_arg(1)?;
    let subkey_name = if subkey_ptr != 0 {
        emu.read_string(subkey_ptr, 512)?
    } else {
        String::new()
    };
    reg_create_key_ex_impl(emu, state, subkey_name)
}

pub fn reg_create_key_ex_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let subkey_ptr = emu.read_arg(1)?;
    let subkey_name = if subkey_ptr != 0 {
        emu.read_wide_string(subkey_ptr, 512)?
    } else {
        String::new()
    };
    reg_create_key_ex_impl(emu, state, subkey_name)
}

/// Core RegQueryValueEx logic shared between A and W variants.
fn reg_query_value_ex_impl(emu: &mut Emulator, state: &mut WinState, value_name: String) -> Result<(), WinApiError> {
    let hkey = emu.read_arg(0)?;
    let _value_name_ptr = emu.read_arg(1)?;
    let _reserved = emu.read_arg(2)?;
    let type_ptr = emu.read_arg(3)?;
    let data_ptr = emu.read_arg(4)?;
    let data_size_ptr = emu.read_arg(5)?;

    let (hive, path) = match resolve_hkey(hkey, state) {
        Some(v) => v,
        None => {
            state.last_error = ERROR_FILE_NOT_FOUND;
            emu.set_return_value(ERROR_FILE_NOT_FOUND as u64)?;
            return Ok(());
        }
    };

    log::info!("[API] RegQueryValueEx: {}\\{}!{}", hive, path, value_name);

    match state.registry.get_value(hive, &path, &value_name) {
        Ok(reg_value) => {
            let reg_type = reg_value.reg_type();
            let data_bytes = reg_value.to_bytes();

            // Write type if requested
            if type_ptr != 0 {
                emu.write_u32(type_ptr, reg_type)?;
            }

            // Check buffer size
            if data_size_ptr != 0 {
                let provided_size = emu.read_u32(data_size_ptr)? as usize;
                let needed_size = data_bytes.len();

                // Always write the required size
                emu.write_u32(data_size_ptr, needed_size as u32)?;

                if data_ptr == 0 {
                    // Caller is querying the size
                    state.last_error = ERROR_SUCCESS;
                    emu.set_return_value(ERROR_SUCCESS as u64)?;
                    return Ok(());
                }

                if provided_size < needed_size {
                    state.last_error = ERROR_MORE_DATA;
                    emu.set_return_value(ERROR_MORE_DATA as u64)?;
                    return Ok(());
                }

                // Write data
                emu.mem_write(data_ptr, &data_bytes)?;
            }

            state.last_error = ERROR_SUCCESS;
            emu.set_return_value(ERROR_SUCCESS as u64)?;
        }
        Err(_) => {
            state.last_error = ERROR_FILE_NOT_FOUND;
            emu.set_return_value(ERROR_FILE_NOT_FOUND as u64)?;
        }
    }
    Ok(())
}

pub fn reg_query_value_ex_a(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let value_name_ptr = emu.read_arg(1)?;
    let value_name = if value_name_ptr != 0 {
        emu.read_string(value_name_ptr, 512)?
    } else {
        String::new()
    };
    reg_query_value_ex_impl(emu, state, value_name)
}

pub fn reg_query_value_ex_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let value_name_ptr = emu.read_arg(1)?;
    let value_name = if value_name_ptr != 0 {
        emu.read_wide_string(value_name_ptr, 512)?
    } else {
        String::new()
    };
    reg_query_value_ex_impl(emu, state, value_name)
}

/// Core RegSetValueEx logic shared between A and W variants.
fn reg_set_value_ex_impl(emu: &mut Emulator, state: &mut WinState, value_name: String) -> Result<(), WinApiError> {
    let hkey = emu.read_arg(0)?;
    let _value_name_ptr = emu.read_arg(1)?;
    let _reserved = emu.read_arg(2)?;
    let value_type = emu.read_arg(3)? as u32;
    let data_ptr = emu.read_arg(4)?;
    let data_size = emu.read_arg(5)? as usize;

    let (hive, path) = match resolve_hkey(hkey, state) {
        Some(v) => v,
        None => {
            state.last_error = ERROR_FILE_NOT_FOUND;
            emu.set_return_value(ERROR_FILE_NOT_FOUND as u64)?;
            return Ok(());
        }
    };

    log::info!("[API] RegSetValueEx: {}\\{}!{} (type={})", hive, path, value_name, value_type);

    let data = if data_ptr != 0 && data_size > 0 {
        emu.mem_read(data_ptr, data_size)?
    } else {
        Vec::new()
    };

    // Convert raw bytes + type to a RegValue
    let reg_value = match value_type {
        1 => {
            // REG_SZ - UTF-16LE null-terminated string
            let s = utf16le_bytes_to_string(&data);
            RegValue::Sz(s)
        }
        2 => {
            // REG_EXPAND_SZ
            let s = utf16le_bytes_to_string(&data);
            RegValue::ExpandSz(s)
        }
        3 => {
            // REG_BINARY
            RegValue::Binary(data)
        }
        4 => {
            // REG_DWORD
            let v = if data.len() >= 4 {
                u32::from_le_bytes([data[0], data[1], data[2], data[3]])
            } else {
                0
            };
            RegValue::Dword(v)
        }
        7 => {
            // REG_MULTI_SZ
            let strings = utf16le_bytes_to_multi_string(&data);
            RegValue::MultiSz(strings)
        }
        11 => {
            // REG_QWORD
            let v = if data.len() >= 8 {
                u64::from_le_bytes(data[0..8].try_into().unwrap())
            } else {
                0
            };
            RegValue::Qword(v)
        }
        _ => {
            // Unknown type, store as binary
            RegValue::Binary(data)
        }
    };

    match state.registry.set_value(hive, &path, &value_name, reg_value) {
        Ok(()) => {
            state.last_error = ERROR_SUCCESS;
            emu.set_return_value(ERROR_SUCCESS as u64)?;
        }
        Err(_) => {
            state.last_error = ERROR_FILE_NOT_FOUND;
            emu.set_return_value(ERROR_FILE_NOT_FOUND as u64)?;
        }
    }
    Ok(())
}

pub fn reg_set_value_ex_a(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let value_name_ptr = emu.read_arg(1)?;
    let value_name = if value_name_ptr != 0 {
        emu.read_string(value_name_ptr, 512)?
    } else {
        String::new()
    };
    reg_set_value_ex_impl(emu, state, value_name)
}

pub fn reg_set_value_ex_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let value_name_ptr = emu.read_arg(1)?;
    let value_name = if value_name_ptr != 0 {
        emu.read_wide_string(value_name_ptr, 512)?
    } else {
        String::new()
    };
    reg_set_value_ex_impl(emu, state, value_name)
}

pub fn reg_close_key(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let hkey = emu.read_arg(0)?;

    // Don't close well-known constants
    if hkey_to_hive(hkey).is_some() {
        emu.set_return_value(ERROR_SUCCESS as u64)?;
        return Ok(());
    }

    state.handles.remove(hkey);
    state.last_error = ERROR_SUCCESS;
    emu.set_return_value(ERROR_SUCCESS as u64)?;
    Ok(())
}

/// RegEnumKeyExW/A — enumerate subkeys of an open registry key.
/// Returns ERROR_NO_MORE_ITEMS when index is out of range.
pub fn reg_enum_key_ex_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let hkey = emu.read_arg(0)?;
    let index = emu.read_arg(1)? as usize;
    let name_buf = emu.read_arg(2)?;
    let name_size_ptr = emu.read_arg(3)?;

    let (hive, path) = match resolve_hkey(hkey, state) {
        Some(v) => v,
        None => {
            state.last_error = ERROR_FILE_NOT_FOUND;
            emu.set_return_value(ERROR_FILE_NOT_FOUND as u64)?;
            return Ok(());
        }
    };

    log::info!("[API] RegEnumKeyExW: {}\\{} index={}", hive, path, index);

    match state.registry.enum_subkeys(hive, &path) {
        Ok(subkeys) => {
            if index >= subkeys.len() {
                state.last_error = ERROR_NO_MORE_ITEMS;
                emu.set_return_value(ERROR_NO_MORE_ITEMS as u64)?;
                return Ok(());
            }
            let key_name = &subkeys[index];
            let wide: Vec<u16> = key_name.encode_utf16().chain(std::iter::once(0)).collect();
            let chars_written = wide.len() - 1; // excluding null

            if name_buf != 0 {
                let bytes: Vec<u8> = wide.iter().flat_map(|c| c.to_le_bytes()).collect();
                let max_size = if name_size_ptr != 0 {
                    emu.read_u32(name_size_ptr)? as usize
                } else {
                    usize::MAX
                };
                let write_chars = std::cmp::min(wide.len(), max_size + 1);
                let write_bytes: Vec<u8> = wide[..write_chars].iter().flat_map(|c| c.to_le_bytes()).collect();
                emu.mem_write(name_buf, &write_bytes)?;
            }
            if name_size_ptr != 0 {
                emu.write_u32(name_size_ptr, chars_written as u32)?;
            }
            state.last_error = ERROR_SUCCESS;
            emu.set_return_value(ERROR_SUCCESS as u64)?;
        }
        Err(_) => {
            state.last_error = ERROR_NO_MORE_ITEMS;
            emu.set_return_value(ERROR_NO_MORE_ITEMS as u64)?;
        }
    }
    Ok(())
}

pub fn reg_enum_key_ex_a(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let hkey = emu.read_arg(0)?;
    let index = emu.read_arg(1)? as usize;
    let name_buf = emu.read_arg(2)?;
    let name_size_ptr = emu.read_arg(3)?;

    let (hive, path) = match resolve_hkey(hkey, state) {
        Some(v) => v,
        None => {
            state.last_error = ERROR_FILE_NOT_FOUND;
            emu.set_return_value(ERROR_FILE_NOT_FOUND as u64)?;
            return Ok(());
        }
    };

    log::info!("[API] RegEnumKeyExA: {}\\{} index={}", hive, path, index);

    match state.registry.enum_subkeys(hive, &path) {
        Ok(subkeys) => {
            if index >= subkeys.len() {
                state.last_error = ERROR_NO_MORE_ITEMS;
                emu.set_return_value(ERROR_NO_MORE_ITEMS as u64)?;
                return Ok(());
            }
            let key_name = &subkeys[index];

            if name_buf != 0 {
                let mut bytes = key_name.as_bytes().to_vec();
                bytes.push(0); // null terminator
                let max_size = if name_size_ptr != 0 {
                    emu.read_u32(name_size_ptr)? as usize
                } else {
                    usize::MAX
                };
                let write_len = std::cmp::min(bytes.len(), max_size + 1);
                emu.mem_write(name_buf, &bytes[..write_len])?;
            }
            if name_size_ptr != 0 {
                emu.write_u32(name_size_ptr, key_name.len() as u32)?;
            }
            state.last_error = ERROR_SUCCESS;
            emu.set_return_value(ERROR_SUCCESS as u64)?;
        }
        Err(_) => {
            state.last_error = ERROR_NO_MORE_ITEMS;
            emu.set_return_value(ERROR_NO_MORE_ITEMS as u64)?;
        }
    }
    Ok(())
}

/// RegEnumValueW/A — enumerate values under an open registry key.
pub fn reg_enum_value_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let hkey = emu.read_arg(0)?;
    let index = emu.read_arg(1)? as usize;
    let name_buf = emu.read_arg(2)?;
    let name_size_ptr = emu.read_arg(3)?;
    let _reserved = emu.read_arg(4)?;
    let type_ptr = emu.read_arg(5)?;
    let data_ptr = emu.read_arg(6)?;
    let data_size_ptr = emu.read_arg(7)?;

    let (hive, path) = match resolve_hkey(hkey, state) {
        Some(v) => v,
        None => {
            state.last_error = ERROR_FILE_NOT_FOUND;
            emu.set_return_value(ERROR_FILE_NOT_FOUND as u64)?;
            return Ok(());
        }
    };

    log::info!("[API] RegEnumValueW: {}\\{} index={}", hive, path, index);

    match state.registry.enum_values(hive, &path) {
        Ok(values) => {
            if index >= values.len() {
                state.last_error = ERROR_NO_MORE_ITEMS;
                emu.set_return_value(ERROR_NO_MORE_ITEMS as u64)?;
                return Ok(());
            }
            let (val_name, reg_value) = &values[index];

            // Write value name (wide)
            if name_buf != 0 {
                let wide: Vec<u16> = val_name.encode_utf16().chain(std::iter::once(0)).collect();
                let bytes: Vec<u8> = wide.iter().flat_map(|c| c.to_le_bytes()).collect();
                emu.mem_write(name_buf, &bytes)?;
                if name_size_ptr != 0 {
                    emu.write_u32(name_size_ptr, (wide.len() - 1) as u32)?;
                }
            }

            // Write type
            if type_ptr != 0 {
                emu.write_u32(type_ptr, reg_value.reg_type())?;
            }

            // Write data
            let data_bytes = reg_value.to_bytes();
            if data_size_ptr != 0 {
                let provided = emu.read_u32(data_size_ptr)? as usize;
                emu.write_u32(data_size_ptr, data_bytes.len() as u32)?;
                if data_ptr != 0 && provided >= data_bytes.len() {
                    emu.mem_write(data_ptr, &data_bytes)?;
                }
            }

            state.last_error = ERROR_SUCCESS;
            emu.set_return_value(ERROR_SUCCESS as u64)?;
        }
        Err(_) => {
            state.last_error = ERROR_NO_MORE_ITEMS;
            emu.set_return_value(ERROR_NO_MORE_ITEMS as u64)?;
        }
    }
    Ok(())
}

pub fn reg_enum_value_a(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let hkey = emu.read_arg(0)?;
    let index = emu.read_arg(1)? as usize;
    let name_buf = emu.read_arg(2)?;
    let name_size_ptr = emu.read_arg(3)?;
    let _reserved = emu.read_arg(4)?;
    let type_ptr = emu.read_arg(5)?;
    let data_ptr = emu.read_arg(6)?;
    let data_size_ptr = emu.read_arg(7)?;

    let (hive, path) = match resolve_hkey(hkey, state) {
        Some(v) => v,
        None => {
            state.last_error = ERROR_FILE_NOT_FOUND;
            emu.set_return_value(ERROR_FILE_NOT_FOUND as u64)?;
            return Ok(());
        }
    };

    log::info!("[API] RegEnumValueA: {}\\{} index={}", hive, path, index);

    match state.registry.enum_values(hive, &path) {
        Ok(values) => {
            if index >= values.len() {
                state.last_error = ERROR_NO_MORE_ITEMS;
                emu.set_return_value(ERROR_NO_MORE_ITEMS as u64)?;
                return Ok(());
            }
            let (val_name, reg_value) = &values[index];

            // Write value name (ANSI)
            if name_buf != 0 {
                let mut bytes = val_name.as_bytes().to_vec();
                bytes.push(0);
                emu.mem_write(name_buf, &bytes)?;
                if name_size_ptr != 0 {
                    emu.write_u32(name_size_ptr, val_name.len() as u32)?;
                }
            }

            // Write type
            if type_ptr != 0 {
                emu.write_u32(type_ptr, reg_value.reg_type())?;
            }

            // Write data
            let data_bytes = reg_value.to_bytes();
            if data_size_ptr != 0 {
                let provided = emu.read_u32(data_size_ptr)? as usize;
                emu.write_u32(data_size_ptr, data_bytes.len() as u32)?;
                if data_ptr != 0 && provided >= data_bytes.len() {
                    emu.mem_write(data_ptr, &data_bytes)?;
                }
            }

            state.last_error = ERROR_SUCCESS;
            emu.set_return_value(ERROR_SUCCESS as u64)?;
        }
        Err(_) => {
            state.last_error = ERROR_NO_MORE_ITEMS;
            emu.set_return_value(ERROR_NO_MORE_ITEMS as u64)?;
        }
    }
    Ok(())
}

/// RegDeleteKeyW — delete a subkey (stub, returns success).
pub fn reg_delete_key(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let hkey = emu.read_arg(0)?;
    let _subkey_ptr = emu.read_arg(1)?;

    log::info!("[API] RegDeleteKey(hkey=0x{:x})", hkey);
    state.last_error = ERROR_SUCCESS;
    emu.set_return_value(ERROR_SUCCESS as u64)?;
    Ok(())
}

/// RegNotifyChangeKeyValue — stub, returns success.
pub fn reg_notify_change_key_value(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    log::info!("[API] RegNotifyChangeKeyValue (stub)");
    state.last_error = ERROR_SUCCESS;
    emu.set_return_value(ERROR_SUCCESS as u64)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Decode a UTF-16LE byte buffer (with optional null terminator) to a Rust
/// String.
fn utf16le_bytes_to_string(data: &[u8]) -> String {
    let mut units = Vec::new();
    for i in (0..data.len()).step_by(2) {
        if i + 1 >= data.len() {
            break;
        }
        let unit = u16::from_le_bytes([data[i], data[i + 1]]);
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    String::from_utf16_lossy(&units)
}

/// Decode a REG_MULTI_SZ buffer (sequence of null-terminated UTF-16LE strings
/// terminated by an extra null).
fn utf16le_bytes_to_multi_string(data: &[u8]) -> Vec<String> {
    let mut result = Vec::new();
    let mut current = Vec::new();

    for i in (0..data.len()).step_by(2) {
        if i + 1 >= data.len() {
            break;
        }
        let unit = u16::from_le_bytes([data[i], data[i + 1]]);
        if unit == 0 {
            if current.is_empty() {
                // Double null = end of list
                break;
            }
            result.push(String::from_utf16_lossy(&current));
            current.clear();
        } else {
            current.push(unit);
        }
    }

    // If there is a trailing string without double-null
    if !current.is_empty() {
        result.push(String::from_utf16_lossy(&current));
    }

    result
}
