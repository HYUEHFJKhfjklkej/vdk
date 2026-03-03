use vdk_pe::{PeFile, ImportName};
use vdk_cpu::Emulator;
use crate::LoaderError;
use crate::dll_loader::DllLoader;

/// Resolve all imports in the PE file by patching the IAT with thunk addresses.
///
/// Each import gets a thunk that triggers dispatch, allowing the emulator's
/// handler to dispatch to a Rust-side implementation of the API.
///
/// Returns the number of imports resolved.
pub fn resolve_imports(
    emu: &mut Emulator,
    pe: &PeFile,
    base_address: u64,
) -> Result<usize, LoaderError> {
    resolve_imports_with_dlls(emu, pe, base_address, None)
}

/// Resolve imports, optionally using loaded DLLs for resolution.
///
/// If `dll_loader` is provided, imports will first be resolved against
/// loaded DLL exports before falling back to thunks.
pub fn resolve_imports_with_dlls(
    emu: &mut Emulator,
    pe: &PeFile,
    base_address: u64,
    dll_loader: Option<&DllLoader>,
) -> Result<usize, LoaderError> {
    let imports = match &pe.imports {
        Some(imports) => imports,
        None => return Ok(0),
    };

    let is_64bit = pe.is_64bit();
    let mut count = 0;

    for entry in &imports.entries {
        let dll_name = &entry.dll_name;
        log::debug!("Resolving imports from {}", dll_name);

        for func in &entry.functions {
            let func_name = match &func.name {
                ImportName::Name(name) => name.clone(),
                ImportName::Ordinal(ord) => format!("Ordinal_{}", ord),
            };

            let iat_addr = base_address + func.iat_rva as u64;
            let mut resolved_addr = 0u64;

            // 1. Try to resolve from loaded DLLs
            if let Some(loader) = dll_loader {
                let dll_key = dll_name.to_lowercase();

                // Handle apiset forwarding
                let resolved_dll = if dll_key.starts_with("api-ms-win-") || dll_key.starts_with("ext-ms-win-") {
                    resolve_apiset_name(&dll_key)
                } else {
                    dll_key
                };

                if let Some(addr) = loader.get_export(&resolved_dll, &func_name) {
                    resolved_addr = addr;
                } else if func_name.starts_with("Ordinal_") {
                    if let Ok(ord) = func_name[8..].parse::<u16>() {
                        if let Some(addr) = loader.get_export_by_ordinal(&resolved_dll, ord) {
                            resolved_addr = addr;
                        }
                    }
                }
            }

            // 2. Fall back to thunk (Rust dispatch)
            if resolved_addr == 0 {
                resolved_addr = emu.register_thunk(dll_name, &func_name)?;
            }

            // Patch the IAT entry
            if is_64bit {
                emu.write_u64(iat_addr, resolved_addr)?;
            } else {
                emu.write_u32(iat_addr, resolved_addr as u32)?;
            }

            log::trace!(
                "  {}!{} -> {:#x} (IAT at {:#x})",
                dll_name,
                func_name,
                resolved_addr,
                iat_addr
            );
            count += 1;
        }
    }

    log::debug!("Resolved {} imports", count);
    Ok(count)
}

/// Simple apiset name resolution.
fn resolve_apiset_name(name: &str) -> String {
    if name.starts_with("api-ms-win-crt-") {
        return "ucrtbase.dll".to_string();
    }
    if name.starts_with("api-ms-win-core-") {
        return "kernelbase.dll".to_string();
    }
    if name.starts_with("api-ms-win-security-") {
        return "sechost.dll".to_string();
    }
    if name.starts_with("api-ms-win-ntuser-") {
        return "user32.dll".to_string();
    }
    name.to_string()
}
