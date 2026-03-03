use vdk_pe::PeFile;
use vdk_cpu::Emulator;
use vdk_mem::AddressSpace;
use crate::{LoaderError, mapper, relocator, import_resolver};

/// Result of loading a PE file into the emulator.
#[derive(Debug)]
pub struct LoadedPe {
    /// Base address where the PE was loaded.
    pub base_address: u64,
    /// Virtual address of the entry point (0 if none).
    pub entry_point: u64,
    /// Total size of the image in memory.
    pub size_of_image: u32,
    /// Whether this PE is a DLL.
    pub is_dll: bool,
    /// Name associated with this loaded PE.
    pub name: String,
}

/// Load a PE file into the emulator.
///
/// This performs three steps:
/// 1. Map the PE sections into emulator memory at the given (or preferred) base.
/// 2. Apply base relocations if the actual base differs from the PE's preferred base.
/// 3. Resolve imports by patching the IAT with thunk addresses.
///
/// If `preferred_base` is `None`, the PE's own `image_base` is used.
pub fn load_pe(
    emu: &mut Emulator,
    address_space: &mut AddressSpace,
    pe: &PeFile,
    name: &str,
    preferred_base: Option<u64>,
) -> Result<LoadedPe, LoaderError> {
    let base = preferred_base.unwrap_or(pe.optional_header.image_base);

    log::info!("Loading PE '{}' at base {:#x}", name, base);

    // 1. Map sections into memory
    let actual_base = mapper::map_pe(emu, address_space, pe, base)?;

    // 2. Apply relocations if the base differs from the preferred image_base
    let reloc_count = relocator::apply_relocations(emu, pe, actual_base)?;
    if reloc_count > 0 {
        log::info!("  Applied {} relocations", reloc_count);
    }

    // 3. Resolve imports via thunks
    let import_count = import_resolver::resolve_imports(emu, pe, actual_base)?;
    log::info!("  Resolved {} imports", import_count);

    // NOTE: Section permissions are NOT applied here. The caller must call
    // protect_pe_sections() after any additional writes (e.g. GS rewriting).

    let entry_point = if pe.optional_header.address_of_entry_point != 0 {
        actual_base + pe.optional_header.address_of_entry_point as u64
    } else {
        0
    };

    Ok(LoadedPe {
        base_address: actual_base,
        entry_point,
        size_of_image: pe.optional_header.size_of_image,
        is_dll: pe.is_dll(),
        name: name.to_string(),
    })
}
