use vdk_pe::PeFile;
use vdk_cpu::Emulator;
use vdk_cpu::Prot;
use vdk_mem::{AddressSpace, MemoryRegion, Protection, RegionState};
use crate::LoaderError;

/// Convert PE section characteristics to memory permissions.
pub fn section_perms(characteristics: u32) -> Prot {
    let mut perms = Prot::NONE;
    if characteristics & 0x4000_0000 != 0 {
        perms |= Prot::READ;
    }
    if characteristics & 0x8000_0000 != 0 {
        perms |= Prot::WRITE;
    }
    if characteristics & 0x2000_0000 != 0 {
        perms |= Prot::EXEC;
    }
    if perms == Prot::NONE {
        perms = Prot::READ;
    }
    perms
}

/// Convert PE section characteristics to a Windows-style `Protection` value.
pub fn section_protection(characteristics: u32) -> Protection {
    let r = characteristics & 0x4000_0000 != 0;
    let w = characteristics & 0x8000_0000 != 0;
    let x = characteristics & 0x2000_0000 != 0;
    match (r, w, x) {
        (_, _, true) if w => Protection::PAGE_EXECUTE_READWRITE,
        (_, _, true) => Protection::PAGE_EXECUTE_READ,
        (_, true, _) => Protection::PAGE_READWRITE,
        _ => Protection::PAGE_READONLY,
    }
}

/// Map a PE file into memory at `base_address`.
///
/// This maps the entire image region, writes the PE headers, and then copies
/// each section's raw data to its virtual address. The address space is updated
/// with a tracking region.
///
/// Returns the actual base address used.
pub fn map_pe(
    emu: &mut Emulator,
    address_space: &mut AddressSpace,
    pe: &PeFile,
    base_address: u64,
) -> Result<u64, LoaderError> {
    let size_of_image = pe.optional_header.size_of_image as u64;

    // Align size_of_image up to page boundary (16KB on Apple Silicon)
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) as u64 };
    let aligned_size = (size_of_image + page_size - 1) & !(page_size - 1);

    // Map the entire image region as RW initially so we can write section data.
    // macOS enforces W^X, so we can't map as RWX.
    // Sections will be mprotected to correct permissions after writing.
    emu.mem_map(base_address, aligned_size as usize, Prot::READ | Prot::WRITE)?;

    // Track in address space
    address_space.add_region(MemoryRegion {
        base: base_address,
        size: aligned_size,
        protection: Protection::PAGE_EXECUTE_READWRITE,
        state: RegionState::Committed,
        label: Some("PE image".to_string()),
    });

    // Write PE headers
    let header_size = pe.optional_header.size_of_headers as usize;
    let raw = pe.raw_data();
    let header_data = &raw[..std::cmp::min(header_size, raw.len())];
    emu.mem_write(base_address, header_data)?;

    // Map each section
    for section in &pe.sections {
        let section_va = base_address + section.virtual_address as u64;
        let raw_offset = section.pointer_to_raw_data as usize;
        let raw_size = section.size_of_raw_data as usize;

        if raw_size > 0 && raw_offset < raw.len() {
            let end = std::cmp::min(raw_offset + raw_size, raw.len());
            let section_data = &raw[raw_offset..end];
            emu.mem_write(section_va, section_data)?;
        }

        log::debug!(
            "  section {} at {:#x} (vsize={:#x}, raw={:#x})",
            section.name,
            section_va,
            section.virtual_size,
            raw_size
        );
    }

    // NOTE: Section permissions are applied later via protect_pe_sections(),
    // after relocations and import resolution are done (both need write access).

    Ok(base_address)
}

/// Apply per-section permissions (W^X compliant).
/// Call this AFTER relocations and import resolution are complete.
///
/// Only executable sections (.text) get RX protection. Data sections stay RW
/// because PE code sometimes writes to nominally "read-only" sections
/// (e.g., CRT exception table patching in .pdata). Windows doesn't strictly
/// enforce data section permissions either.
///
/// On macOS/Apple Silicon, pages are 16KB but PE sections use 4KB alignment.
/// When an executable section shares a 16KB page with a data section, the
/// entire page gets RX (needed for code execution; data reads still work).
pub fn protect_pe_sections(
    emu: &mut Emulator,
    pe: &PeFile,
    base_address: u64,
) {
    for section in &pe.sections {
        let is_exec = section.characteristics & 0x2000_0000 != 0;
        if !is_exec {
            continue; // Leave data sections RW
        }
        let va = base_address + section.virtual_address as u64;
        let size = std::cmp::max(section.virtual_size, section.size_of_raw_data) as usize;
        if size == 0 {
            continue;
        }
        let _ = emu.mem_protect(va, size, Prot::READ | Prot::EXEC);
    }
}
