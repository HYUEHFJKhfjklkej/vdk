use std::io::Cursor;

use byteorder::{LittleEndian, ReadBytesExt};

use crate::error::PeError;
use crate::section_table::SectionHeader;

/// The parsed export directory.
#[derive(Debug, Clone)]
pub struct ExportDirectory {
    /// Name of the exporting module.
    pub name: String,
    /// Starting ordinal number.
    pub ordinal_base: u32,
    /// Exported functions.
    pub functions: Vec<ExportFunction>,
}

/// A single exported function.
#[derive(Debug, Clone)]
pub struct ExportFunction {
    /// The ordinal value of this export.
    pub ordinal: u32,
    /// The name of this export, if it has one.
    pub name: Option<String>,
    /// RVA of the function (or the forwarded string).
    pub rva: u32,
    /// If this is a forwarded export, the forwarder string (e.g. "NTDLL.RtlAllocateHeap").
    pub forwarder: Option<String>,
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

impl ExportDirectory {
    /// Parse the export directory from the PE file data.
    ///
    /// `export_rva` and `export_size` come from data directory index 0.
    pub fn parse(
        data: &[u8],
        export_rva: u32,
        export_size: u32,
        sections: &[SectionHeader],
    ) -> Result<Self, PeError> {
        let base_offset = match rva_to_offset(export_rva, sections) {
            Some(off) => off,
            None => return Err(PeError::InvalidRva(export_rva)),
        };

        if base_offset + 40 > data.len() {
            return Err(PeError::BufferTooSmall {
                needed: base_offset + 40,
                available: data.len(),
            });
        }

        let mut cursor = Cursor::new(&data[base_offset..]);

        let _characteristics = cursor.read_u32::<LittleEndian>()?;
        let _time_date_stamp = cursor.read_u32::<LittleEndian>()?;
        let _major_version = cursor.read_u16::<LittleEndian>()?;
        let _minor_version = cursor.read_u16::<LittleEndian>()?;
        let name_rva = cursor.read_u32::<LittleEndian>()?;
        let ordinal_base = cursor.read_u32::<LittleEndian>()?;
        let number_of_functions = cursor.read_u32::<LittleEndian>()?;
        let number_of_names = cursor.read_u32::<LittleEndian>()?;
        let address_of_functions_rva = cursor.read_u32::<LittleEndian>()?;
        let address_of_names_rva = cursor.read_u32::<LittleEndian>()?;
        let address_of_name_ordinals_rva = cursor.read_u32::<LittleEndian>()?;

        // Read module name
        let name = match rva_to_offset(name_rva, sections) {
            Some(off) => read_cstring(data, off),
            None => String::new(),
        };

        // Read the AddressOfFunctions array (each entry is a 4-byte RVA)
        let func_table_offset = match rva_to_offset(address_of_functions_rva, sections) {
            Some(off) => off,
            None => return Err(PeError::InvalidRva(address_of_functions_rva)),
        };

        let mut function_rvas = Vec::with_capacity(number_of_functions as usize);
        {
            let mut fcursor = Cursor::new(&data[func_table_offset..]);
            for _ in 0..number_of_functions {
                function_rvas.push(fcursor.read_u32::<LittleEndian>()?);
            }
        }

        // Build a mapping from ordinal index -> name by reading AddressOfNames
        // and AddressOfNameOrdinals arrays.
        let mut ordinal_to_name: std::collections::HashMap<u16, String> =
            std::collections::HashMap::new();

        if number_of_names > 0 {
            let names_offset = match rva_to_offset(address_of_names_rva, sections) {
                Some(off) => off,
                None => return Err(PeError::InvalidRva(address_of_names_rva)),
            };
            let name_ordinals_offset =
                match rva_to_offset(address_of_name_ordinals_rva, sections) {
                    Some(off) => off,
                    None => {
                        return Err(PeError::InvalidRva(address_of_name_ordinals_rva));
                    }
                };

            let mut names_cursor = Cursor::new(&data[names_offset..]);
            let mut ordinals_cursor = Cursor::new(&data[name_ordinals_offset..]);

            for _ in 0..number_of_names {
                let name_entry_rva = names_cursor.read_u32::<LittleEndian>()?;
                let ordinal_index = ordinals_cursor.read_u16::<LittleEndian>()?;

                let func_name = match rva_to_offset(name_entry_rva, sections) {
                    Some(off) => read_cstring(data, off),
                    None => continue,
                };

                ordinal_to_name.insert(ordinal_index, func_name);
            }
        }

        // Build the export function list
        let export_dir_end_rva = export_rva + export_size;
        let mut functions = Vec::with_capacity(number_of_functions as usize);

        for (i, &func_rva) in function_rvas.iter().enumerate() {
            if func_rva == 0 {
                continue; // Empty/unused export slot
            }

            let ordinal = ordinal_base + i as u32;
            let name = ordinal_to_name.get(&(i as u16)).cloned();

            // Detect forwarded exports: the RVA points within the export directory itself
            let forwarder = if func_rva >= export_rva && func_rva < export_dir_end_rva {
                match rva_to_offset(func_rva, sections) {
                    Some(off) => Some(read_cstring(data, off)),
                    None => None,
                }
            } else {
                None
            };

            functions.push(ExportFunction {
                ordinal,
                name,
                rva: func_rva,
                forwarder,
            });
        }

        Ok(ExportDirectory {
            name,
            ordinal_base,
            functions,
        })
    }
}
