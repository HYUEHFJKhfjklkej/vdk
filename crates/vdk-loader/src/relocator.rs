use vdk_pe::{PeFile, RelocationType};
use vdk_cpu::Emulator;
use crate::LoaderError;

/// Apply base relocations when the PE is loaded at a different address
/// than its preferred `image_base`.
///
/// Returns the number of relocations that were actually applied.
pub fn apply_relocations(
    emu: &mut Emulator,
    pe: &PeFile,
    actual_base: u64,
) -> Result<usize, LoaderError> {
    let preferred_base = pe.optional_header.image_base;
    let delta = actual_base as i64 - preferred_base as i64;

    if delta == 0 {
        return Ok(0);
    }

    let mut count = 0;

    for block in &pe.relocations {
        for entry in &block.entries {
            let rva = block.page_rva as u64 + entry.offset as u64;
            let addr = actual_base + rva;

            match entry.rtype {
                RelocationType::Absolute => {
                    // No-op padding entry, skip.
                }
                RelocationType::HighLow => {
                    // 32-bit relocation
                    let old = emu.read_u32(addr)?;
                    let new_val = (old as i64 + delta) as u32;
                    emu.write_u32(addr, new_val)?;
                    count += 1;
                }
                RelocationType::Dir64 => {
                    // 64-bit relocation
                    let old = emu.read_u64(addr)?;
                    let new_val = (old as i64 + delta) as u64;
                    emu.write_u64(addr, new_val)?;
                    count += 1;
                }
                RelocationType::High => {
                    // High: adjust the high 16 bits of a 32-bit value
                    let bytes = emu.mem_read(addr, 2)?;
                    let old = u16::from_le_bytes([bytes[0], bytes[1]]);
                    let high_delta = ((delta >> 16) & 0xFFFF) as u16;
                    let new_val = old.wrapping_add(high_delta);
                    emu.mem_write(addr, &new_val.to_le_bytes())?;
                    count += 1;
                }
                RelocationType::Low => {
                    // Low: adjust the low 16 bits of a 32-bit value
                    let bytes = emu.mem_read(addr, 2)?;
                    let old = u16::from_le_bytes([bytes[0], bytes[1]]);
                    let low_delta = (delta & 0xFFFF) as u16;
                    let new_val = old.wrapping_add(low_delta);
                    emu.mem_write(addr, &new_val.to_le_bytes())?;
                    count += 1;
                }
                RelocationType::Unknown(t) => {
                    log::warn!("Unknown relocation type {} at RVA {:#x}", t, rva);
                }
            }
        }
    }

    log::debug!("Applied {} relocations (delta={:#x})", count, delta);
    Ok(count)
}
