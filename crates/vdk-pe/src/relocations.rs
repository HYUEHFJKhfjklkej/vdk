use std::io::Cursor;

use byteorder::{LittleEndian, ReadBytesExt};

use crate::error::PeError;
use crate::section_table::SectionHeader;

/// A block of base relocations for a single page.
#[derive(Debug, Clone)]
pub struct RelocationBlock {
    /// RVA of the page this block applies to.
    pub page_rva: u32,
    /// Individual relocation entries within this block.
    pub entries: Vec<RelocationEntry>,
}

/// A single relocation entry within a block.
#[derive(Debug, Clone)]
pub struct RelocationEntry {
    /// The type of relocation.
    pub rtype: RelocationType,
    /// Offset within the page (12-bit value).
    pub offset: u16,
}

/// Base relocation types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelocationType {
    /// Type 0: no-op padding.
    Absolute,
    /// Type 1: add high 16 bits of delta.
    High,
    /// Type 2: add low 16 bits of delta.
    Low,
    /// Type 3: apply 32-bit delta.
    HighLow,
    /// Type 10: apply 64-bit delta.
    Dir64,
    /// An unrecognized relocation type.
    Unknown(u8),
}

impl RelocationType {
    /// Convert a 4-bit type value to a `RelocationType`.
    pub fn from_u8(value: u8) -> Self {
        match value {
            0 => RelocationType::Absolute,
            1 => RelocationType::High,
            2 => RelocationType::Low,
            3 => RelocationType::HighLow,
            10 => RelocationType::Dir64,
            other => RelocationType::Unknown(other),
        }
    }
}

/// Convert an RVA to a file offset using the section table.
fn rva_to_offset(rva: u32, sections: &[SectionHeader]) -> Option<usize> {
    for section in sections {
        let sec_start = section.virtual_address;
        let sec_end = sec_start + section.virtual_size.max(section.size_of_raw_data);
        if rva >= sec_start && rva < sec_end {
            let offset_within = (rva - sec_start) as usize;
            return Some(section.pointer_to_raw_data as usize + offset_within);
        }
    }
    None
}

impl RelocationBlock {
    /// Parse all base relocation blocks from the PE file data.
    ///
    /// `reloc_rva` and `reloc_size` come from data directory index 5.
    pub fn parse_all(
        data: &[u8],
        reloc_rva: u32,
        reloc_size: u32,
        sections: &[SectionHeader],
    ) -> Result<Vec<Self>, PeError> {
        if reloc_rva == 0 || reloc_size == 0 {
            return Ok(Vec::new());
        }

        let base_offset = match rva_to_offset(reloc_rva, sections) {
            Some(off) => off,
            None => return Err(PeError::InvalidRva(reloc_rva)),
        };

        let end_offset = base_offset + reloc_size as usize;
        if end_offset > data.len() {
            return Err(PeError::BufferTooSmall {
                needed: end_offset,
                available: data.len(),
            });
        }

        let mut blocks = Vec::new();
        let mut offset = base_offset;

        while offset + 8 <= end_offset {
            let mut cursor = Cursor::new(&data[offset..]);
            let page_rva = cursor.read_u32::<LittleEndian>()?;
            let block_size = cursor.read_u32::<LittleEndian>()?;

            if block_size == 0 {
                break;
            }

            // block_size includes the 8-byte header
            let num_entries = (block_size as usize - 8) / 2;
            let mut entries = Vec::with_capacity(num_entries);

            for _ in 0..num_entries {
                let value = cursor.read_u16::<LittleEndian>()?;
                let rtype = RelocationType::from_u8((value >> 12) as u8);
                let entry_offset = value & 0x0FFF;

                entries.push(RelocationEntry {
                    rtype,
                    offset: entry_offset,
                });
            }

            blocks.push(RelocationBlock {
                page_rva,
                entries,
            });

            offset += block_size as usize;
        }

        Ok(blocks)
    }
}
