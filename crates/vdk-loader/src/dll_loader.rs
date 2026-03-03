use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use vdk_cpu::Emulator;
use vdk_mem::AddressSpace;
use vdk_pe::PeFile;

use crate::{LoaderError, mapper, relocator};

/// A DLL that has been loaded into the emulator's address space.
pub struct LoadedDll {
    /// Base address in emulated memory.
    pub base_address: u64,
    /// Virtual address of DllMain (0 if none).
    pub entry_point: u64,
    /// Size of the image in memory.
    pub size_of_image: u32,
    /// Export name -> virtual address.
    pub exports: HashMap<String, u64>,
    /// Ordinal -> virtual address.
    pub ordinal_exports: HashMap<u16, u64>,
    /// Section info: (va, size, is_executable).
    pub sections: Vec<(u64, usize, bool)>,
    /// The parsed PE file (kept for import resolution of dependents).
    #[allow(dead_code)]
    pe: PeFile,
}

/// Manages loading Windows DLLs from a sysroot directory.
pub struct DllLoader {
    sysroot: PathBuf,
    /// Loaded DLLs keyed by lowercase name (e.g. "ntdll.dll").
    pub loaded_dlls: HashMap<String, LoadedDll>,
    /// Order in which DLLs were loaded (for DllMain calling order).
    pub load_order: Vec<String>,
    /// Next base address for DLLs that need relocation.
    next_dll_base: u64,
}

/// Base address for dynamically loaded DLLs.
/// Must be within ~1.5GB of TEB (0x5_0000_4000) so GS-prefix rewriting
/// can use RIP-relative addressing (±2GB range).
const DLL_LOAD_BASE: u64 = 0x4_A000_0000;
/// Spacing between DLL allocations (16 MB).
const DLL_SPACING: u64 = 0x0100_0000;

/// Maximum distance from TEB for DLL placement (1.8 GB, leaving margin within ±2GB).
const MAX_TEB_DISTANCE: u64 = 0x7000_0000;
/// TEB base address (must match vdk_env::TEB_BASE).
const TEB_BASE: u64 = 0x5_0000_4000;

impl DllLoader {
    pub fn new(sysroot: &std::path::Path) -> Self {
        Self {
            sysroot: sysroot.to_path_buf(),
            loaded_dlls: HashMap::new(),
            load_order: Vec::new(),
            next_dll_base: DLL_LOAD_BASE,
        }
    }

    /// Check if a DLL file exists in the sysroot.
    pub fn dll_exists(&self, name: &str) -> bool {
        let path = self.sysroot.join("Windows").join("System32").join(name);
        path.exists()
    }

    /// Get the export address for a function in a loaded DLL.
    pub fn get_export(&self, dll_name: &str, func_name: &str) -> Option<u64> {
        let key = dll_name.to_lowercase();
        if let Some(dll) = self.loaded_dlls.get(&key) {
            dll.exports.get(func_name).copied()
        } else {
            None
        }
    }

    /// Get export by ordinal.
    pub fn get_export_by_ordinal(&self, dll_name: &str, ordinal: u16) -> Option<u64> {
        let key = dll_name.to_lowercase();
        if let Some(dll) = self.loaded_dlls.get(&key) {
            dll.ordinal_exports.get(&ordinal).copied()
        } else {
            None
        }
    }

    /// Get a loaded DLL by name.
    pub fn get(&self, dll_name: &str) -> Option<&LoadedDll> {
        self.loaded_dlls.get(&dll_name.to_lowercase())
    }

    /// Get the base address of a loaded DLL.
    pub fn get_base(&self, dll_name: &str) -> Option<u64> {
        self.loaded_dlls
            .get(&dll_name.to_lowercase())
            .map(|d| d.base_address)
    }

    /// Load a DLL from the sysroot, recursively loading dependencies.
    ///
    /// `loading_stack` prevents infinite recursion from circular dependencies.
    pub fn load_dll(
        &mut self,
        emu: &mut Emulator,
        address_space: &mut AddressSpace,
        name: &str,
        loading_stack: &mut HashSet<String>,
    ) -> Result<u64, LoaderError> {
        let key = name.to_lowercase();

        // Already loaded?
        if let Some(dll) = self.loaded_dlls.get(&key) {
            return Ok(dll.base_address);
        }

        // Cycle detection
        if loading_stack.contains(&key) {
            log::warn!("Circular DLL dependency detected: {}", name);
            return Ok(0);
        }
        loading_stack.insert(key.clone());

        // Find the DLL file
        let dll_path = self.sysroot.join("Windows").join("System32").join(name);
        if !dll_path.exists() {
            // Try without .dll extension
            let with_ext = if !key.ends_with(".dll") {
                self.sysroot
                    .join("Windows")
                    .join("System32")
                    .join(format!("{}.dll", name))
            } else {
                loading_stack.remove(&key);
                log::debug!("DLL not found in sysroot: {}", name);
                return Ok(0);
            };
            if !with_ext.exists() {
                loading_stack.remove(&key);
                log::debug!("DLL not found in sysroot: {}", name);
                return Ok(0);
            }
            // Recurse with the correct name
            let actual_name = format!(
                "{}",
                with_ext.file_name().unwrap().to_string_lossy()
            );
            loading_stack.remove(&key);
            return self.load_dll(emu, address_space, &actual_name, loading_stack);
        }

        log::info!("Loading DLL from sysroot: {}", dll_path.display());

        // Read and parse the PE
        let data = std::fs::read(&dll_path)?;
        let pe = PeFile::parse(&data)?;

        if !pe.is_64bit() {
            log::warn!("Skipping 32-bit DLL: {}", name);
            loading_stack.remove(&key);
            return Ok(0);
        }

        // First, recursively load dependencies
        if let Some(ref imports) = pe.imports {
            for entry in &imports.entries {
                let dep_name = entry.dll_name.to_lowercase();
                // Skip api-ms-win-* and ext-ms-win-* apisets — they forward to real DLLs
                if dep_name.starts_with("api-ms-win-") || dep_name.starts_with("ext-ms-win-") {
                    continue;
                }
                let _ = self.load_dll(emu, address_space, &entry.dll_name, loading_stack);
            }
        }

        // Choose base address
        let preferred_base = pe.optional_header.image_base;
        let base_address = if self.is_address_available(address_space, preferred_base, pe.optional_header.size_of_image as u64) {
            preferred_base
        } else {
            let base = self.next_dll_base;
            self.next_dll_base += DLL_SPACING;
            base
        };

        // Map PE into memory (RW)
        let actual_base = mapper::map_pe(emu, address_space, &pe, base_address)?;

        // Apply relocations
        let reloc_count = relocator::apply_relocations(emu, &pe, actual_base)?;
        if reloc_count > 0 {
            log::debug!("  Applied {} relocations for {}", reloc_count, name);
        }

        // Resolve imports for this DLL: patch IAT entries to point to loaded DLL
        // exports or to thunks for Rust-handled functions.
        self.resolve_dll_imports(emu, &pe, actual_base)?;

        // Build export table
        let (exports, ordinal_exports) = self.build_export_table(&pe, actual_base);
        log::info!(
            "  {} loaded at {:#x}, {} exports",
            name,
            actual_base,
            exports.len()
        );

        // Collect section info
        let sections: Vec<(u64, usize, bool)> = pe
            .sections
            .iter()
            .map(|s| {
                let va = actual_base + s.virtual_address as u64;
                let size = s.virtual_size as usize;
                let is_exec = s.characteristics & 0x2000_0000 != 0;
                (va, size, is_exec)
            })
            .collect();

        let entry_point = if pe.optional_header.address_of_entry_point != 0 {
            actual_base + pe.optional_header.address_of_entry_point as u64
        } else {
            0
        };

        self.loaded_dlls.insert(
            key.clone(),
            LoadedDll {
                base_address: actual_base,
                entry_point,
                size_of_image: pe.optional_header.size_of_image,
                exports,
                ordinal_exports,
                sections,
                pe,
            },
        );
        self.load_order.push(key.clone());

        loading_stack.remove(&key);
        Ok(actual_base)
    }

    /// Preload the standard system DLLs in dependency order.
    pub fn preload_system_dlls(
        &mut self,
        emu: &mut Emulator,
        address_space: &mut AddressSpace,
    ) -> Result<(), LoaderError> {
        let mut loading_stack = HashSet::new();

        // Load in dependency order (base DLLs first, then higher-level ones)
        let system_dlls = [
            // Tier 0: Core NT / kernel
            "ntdll.dll",
            "kernelbase.dll",
            "kernel32.dll",
            // Tier 1: C runtimes
            "ucrtbase.dll",
            "msvcrt.dll",
            "msvcp_win.dll",
            // Tier 2: Low-level subsystems
            "win32u.dll",
            "gdi32full.dll",
            "gdi32.dll",
            "user32.dll",
            "imm32.dll",
            // Tier 3: Security, RPC, registry
            "advapi32.dll",
            "sechost.dll",
            "rpcrt4.dll",
            "bcrypt.dll",
            "crypt32.dll",
            // Tier 4: Utility / forwarding
            "version.dll",
            "shlwapi.dll",
            "psapi.dll",
            "dbghelp.dll",
            "cabinet.dll",
            "wtsapi32.dll",
            "cfgmgr32.dll",
            // Tier 5: COM stack
            "combase.dll",
            "ole32.dll",
            "oleaut32.dll",
            // Tier 6: Shell and GUI controls
            "uxtheme.dll",
            "shell32.dll",
            "comctl32.dll",
            "comdlg32.dll",
            // Tier 7: Networking
            "ws2_32.dll",
            "winhttp.dll",
        ];

        for dll_name in &system_dlls {
            if self.dll_exists(dll_name) {
                match self.load_dll(emu, address_space, dll_name, &mut loading_stack) {
                    Ok(base) => {
                        if base != 0 {
                            log::info!("Preloaded {} at {:#x}", dll_name, base);
                        }
                    }
                    Err(e) => {
                        log::warn!("Failed to preload {}: {}", dll_name, e);
                    }
                }
            }
        }

        Ok(())
    }

    /// Resolve imports for a DLL, using exports from already-loaded DLLs
    /// or registering thunks for unresolved imports.
    fn resolve_dll_imports(
        &self,
        emu: &mut Emulator,
        pe: &PeFile,
        base_address: u64,
    ) -> Result<usize, LoaderError> {
        let imports = match &pe.imports {
            Some(imports) => imports,
            None => return Ok(0),
        };

        let is_64bit = pe.is_64bit();
        let mut count = 0;

        for entry in &imports.entries {
            let dll_name = &entry.dll_name;
            let dll_key = dll_name.to_lowercase();

            // Resolve api-ms-win-* apisets to their real target DLL
            let resolved_dll = if dll_key.starts_with("api-ms-win-") || dll_key.starts_with("ext-ms-win-") {
                self.resolve_apiset(&dll_key)
            } else {
                dll_key.clone()
            };

            for func in &entry.functions {
                let func_name = match &func.name {
                    vdk_pe::ImportName::Name(name) => name.clone(),
                    vdk_pe::ImportName::Ordinal(ord) => format!("Ordinal_{}", ord),
                };

                let iat_addr = base_address + func.iat_rva as u64;

                // Try to resolve from loaded DLLs first
                let mut resolved = false;

                if let Some(loaded) = self.loaded_dlls.get(&resolved_dll) {
                    if let Some(&addr) = loaded.exports.get(&func_name) {
                        if is_64bit {
                            emu.write_u64(iat_addr, addr)?;
                        } else {
                            emu.write_u32(iat_addr, addr as u32)?;
                        }
                        resolved = true;
                    } else if func_name.starts_with("Ordinal_") {
                        if let Ok(ord) = func_name[8..].parse::<u16>() {
                            if let Some(&addr) = loaded.ordinal_exports.get(&ord) {
                                if is_64bit {
                                    emu.write_u64(iat_addr, addr)?;
                                } else {
                                    emu.write_u32(iat_addr, addr as u32)?;
                                }
                                resolved = true;
                            }
                        }
                    }
                }

                if !resolved {
                    // Register a thunk (will go through Rust dispatch)
                    let thunk_addr = emu.register_thunk(dll_name, &func_name)?;
                    if is_64bit {
                        emu.write_u64(iat_addr, thunk_addr)?;
                    } else {
                        emu.write_u32(iat_addr, thunk_addr as u32)?;
                    }
                }

                count += 1;
            }
        }

        log::debug!("Resolved {} imports for DLL", count);
        Ok(count)
    }

    /// Build the export table from a loaded PE's export directory.
    fn build_export_table(
        &self,
        pe: &PeFile,
        base_address: u64,
    ) -> (HashMap<String, u64>, HashMap<u16, u64>) {
        let mut exports = HashMap::new();
        let mut ordinal_exports = HashMap::new();

        if let Some(ref export_dir) = pe.exports {
            for func in &export_dir.functions {
                let addr = base_address + func.rva as u64;

                // Handle forwarded exports
                if let Some(ref forwarder) = func.forwarder {
                    // Forwarder format: "DLL.FunctionName" or "DLL.#ordinal"
                    if let Some(dot_pos) = forwarder.find('.') {
                        let fwd_dll = &forwarder[..dot_pos];
                        let fwd_func = &forwarder[dot_pos + 1..];
                        let fwd_dll_key = if fwd_dll.to_lowercase().ends_with(".dll") {
                            fwd_dll.to_lowercase()
                        } else {
                            format!("{}.dll", fwd_dll.to_lowercase())
                        };

                        if let Some(loaded) = self.loaded_dlls.get(&fwd_dll_key) {
                            if fwd_func.starts_with('#') {
                                if let Ok(ord) = fwd_func[1..].parse::<u16>() {
                                    if let Some(&fwd_addr) = loaded.ordinal_exports.get(&ord) {
                                        if let Some(ref name) = func.name {
                                            exports.insert(name.clone(), fwd_addr);
                                        }
                                        ordinal_exports.insert(func.ordinal as u16, fwd_addr);
                                        continue;
                                    }
                                }
                            } else if let Some(&fwd_addr) = loaded.exports.get(fwd_func) {
                                if let Some(ref name) = func.name {
                                    exports.insert(name.clone(), fwd_addr);
                                }
                                ordinal_exports.insert(func.ordinal as u16, fwd_addr);
                                continue;
                            }
                        }
                    }
                    // Could not resolve forwarder; use the RVA as-is (will likely fail at runtime)
                    log::debug!("Unresolved forwarder: {}", forwarder);
                }

                if let Some(ref name) = func.name {
                    exports.insert(name.clone(), addr);
                }
                ordinal_exports.insert(func.ordinal as u16, addr);
            }
        }

        (exports, ordinal_exports)
    }

    /// Simple apiset resolution: map well-known api-ms-win-* names to real DLLs.
    fn resolve_apiset(&self, apiset_name: &str) -> String {
        let name = apiset_name.to_lowercase();

        // CRT apisets → ucrtbase.dll
        if name.starts_with("api-ms-win-crt-") {
            return "ucrtbase.dll".to_string();
        }

        // Core apisets → mostly kernelbase.dll with some exceptions
        if name.starts_with("api-ms-win-core-") {
            if name.contains("-com-") || name.contains("-winrt-") || name.contains("-marshal-") {
                return "combase.dll".to_string();
            }
            if name.contains("-shlwapi-") {
                return "shlwapi.dll".to_string();
            }
            if name.contains("-crt-l1-") || name.contains("-crt-l2-") {
                return "kernel32.dll".to_string();
            }
            return "kernelbase.dll".to_string();
        }

        // Security apisets
        if name.starts_with("api-ms-win-security-") {
            return "sechost.dll".to_string();
        }

        // User/GDI apisets
        if name.starts_with("api-ms-win-ntuser-") {
            return "user32.dll".to_string();
        }

        // Eventing apisets (ETW) → kernelbase
        if name.starts_with("api-ms-win-eventing-") {
            return "kernelbase.dll".to_string();
        }

        // Shell apisets
        if name.starts_with("api-ms-win-shell-") {
            return "shell32.dll".to_string();
        }
        if name.starts_with("api-ms-win-shcore-") {
            return "shlwapi.dll".to_string();
        }

        // Downlevel compat apisets
        if name.starts_with("api-ms-win-downlevel-") {
            return "kernel32.dll".to_string();
        }

        // State separation
        if name.starts_with("api-ms-win-stateseparation-") {
            return "kernelbase.dll".to_string();
        }

        // ext-ms-win-* apisets
        if name.starts_with("ext-ms-win-") {
            return "kernelbase.dll".to_string();
        }

        // Default: return as-is
        apiset_name.to_string()
    }

    fn is_address_available(&self, _address_space: &AddressSpace, base: u64, size: u64) -> bool {
        // Reject addresses too far from TEB for RIP-relative GS rewriting
        let mid = base + size / 2;
        let distance = if mid > TEB_BASE { mid - TEB_BASE } else { TEB_BASE - mid };
        if distance > MAX_TEB_DISTANCE {
            return false;
        }

        // Check against all loaded DLLs
        for dll in self.loaded_dlls.values() {
            let dll_end = dll.base_address + dll.size_of_image as u64;
            let new_end = base + size;
            if base < dll_end && new_end > dll.base_address {
                return false;
            }
        }
        true
    }
}
