use std::io::Cursor;

use byteorder::{LittleEndian, ReadBytesExt};

use crate::error::PeError;
use crate::optional_header::PE32PLUS_MAGIC;
use crate::section_table::SectionHeader;

/// The parsed import directory containing all imported DLLs and their functions.
#[derive(Debug, Clone)]
pub struct ImportDirectory {
    pub entries: Vec<ImportEntry>,
}

/// A single imported DLL and its functions.
#[derive(Debug, Clone)]
pub struct ImportEntry {
    /// Name of the imported DLL (e.g. "KERNEL32.dll").
    pub dll_name: String,
    /// Functions imported from this DLL.
    pub functions: Vec<ImportFunction>,
}

/// A single imported function.
#[derive(Debug, Clone)]
pub struct ImportFunction {
    /// The name or ordinal of the imported function.
    pub name: ImportName,
    /// RVA of the IAT entry that the loader will patch.
    pub iat_rva: u32,
}

/// How an imported function is identified.
#[derive(Debug, Clone)]
pub enum ImportName {
    /// Import by name (includes the hint).
    Name(String),
    /// Import by ordinal number.
    Ordinal(u16),
}

/// Read a null-terminated ASCII string from `data` at the given file offset.
fn read_cstring(data: &[u8], offset: usize) -> String {
    if offset >= data.len() {
        return String::new();
    }
    let bytes = &data[offset..];
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).to_string()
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

impl ImportDirectory {
    /// Parse the import directory from the PE file data.
    ///
    /// `import_rva` and `import_size` come from data directory index 1.
    /// `magic` is the optional header magic to distinguish PE32 vs PE32+.
    pub fn parse(
        data: &[u8],
        import_rva: u32,
        _import_size: u32,
        sections: &[SectionHeader],
        magic: u16,
    ) -> Result<Self, PeError> {
        let is_pe32plus = magic == PE32PLUS_MAGIC;
        let ilt_entry_size: usize = if is_pe32plus { 8 } else { 4 };
        let ordinal_flag: u64 = if is_pe32plus {
            0x8000_0000_0000_0000
        } else {
            0x8000_0000
        };

        let base_offset = match rva_to_offset(import_rva, sections) {
            Some(off) => off,
            None => return Err(PeError::InvalidRva(import_rva)),
        };

        let mut entries = Vec::new();
        let mut idt_offset = base_offset;

        // Each Import Directory Table entry is 20 bytes.
        // The table is terminated by an all-zero entry.
        loop {
            if idt_offset + 20 > data.len() {
                break;
            }

            let mut cursor = Cursor::new(&data[idt_offset..]);
            let ilt_rva = cursor.read_u32::<LittleEndian>()?;
            let _time_date_stamp = cursor.read_u32::<LittleEndian>()?;
            let _forwarder_chain = cursor.read_u32::<LittleEndian>()?;
            let name_rva = cursor.read_u32::<LittleEndian>()?;
            let iat_rva = cursor.read_u32::<LittleEndian>()?;

            // All-zero entry terminates the table
            if ilt_rva == 0 && name_rva == 0 {
                break;
            }

            // Read DLL name
            let dll_name = match rva_to_offset(name_rva, sections) {
                Some(off) => read_cstring(data, off),
                None => String::from("<unknown>"),
            };

            // Walk the Import Lookup Table (ILT)
            let lookup_rva = if ilt_rva != 0 { ilt_rva } else { iat_rva };
            let mut functions = Vec::new();

            if let Some(ilt_offset) = rva_to_offset(lookup_rva, sections) {
                let mut entry_offset = ilt_offset;
                let mut iat_entry_rva = iat_rva;

                loop {
                    if entry_offset + ilt_entry_size > data.len() {
                        break;
                    }

                    let mut ecursor = Cursor::new(&data[entry_offset..]);
                    let entry_value: u64 = if is_pe32plus {
                        ecursor.read_u64::<LittleEndian>()?
                    } else {
                        ecursor.read_u32::<LittleEndian>()? as u64
                    };

                    // Zero entry terminates the ILT
                    if entry_value == 0 {
                        break;
                    }

                    let import_name = if (entry_value & ordinal_flag) != 0 {
                        // Import by ordinal
                        let ordinal = (entry_value & 0xFFFF) as u16;
                        ImportName::Ordinal(ordinal)
                    } else {
                        // Import by name: entry_value is an RVA to a Hint/Name entry
                        let hint_name_rva = entry_value as u32;
                        match rva_to_offset(hint_name_rva, sections) {
                            Some(hn_offset) => {
                                // Skip 2-byte hint, then read the name
                                let name = read_cstring(data, hn_offset + 2);
                                ImportName::Name(name)
                            }
                            None => ImportName::Name(String::from("<unresolved>")),
                        }
                    };

                    functions.push(ImportFunction {
                        name: import_name,
                        iat_rva: iat_entry_rva,
                    });

                    entry_offset += ilt_entry_size;
                    iat_entry_rva += ilt_entry_size as u32;
                }
            }

            entries.push(ImportEntry {
                dll_name,
                functions,
            });

            idt_offset += 20;
        }

        Ok(ImportDirectory { entries })
    }
}
