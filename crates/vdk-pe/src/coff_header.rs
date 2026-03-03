use std::io::Cursor;

use byteorder::{LittleEndian, ReadBytesExt};

use crate::error::PeError;

/// PE signature: "PE\0\0"
pub const PE_SIGNATURE: u32 = 0x0000_4550;

/// Intel 386 or later processors and compatible processors.
pub const IMAGE_FILE_MACHINE_I386: u16 = 0x14C;

/// x64 (AMD64 / Intel EM64T).
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;

/// IMAGE_FILE_DLL characteristic flag.
pub const IMAGE_FILE_DLL: u16 = 0x2000;

/// The COFF file header, immediately following the PE signature.
#[derive(Debug, Clone)]
pub struct CoffHeader {
    /// Target machine type.
    pub machine: u16,
    /// Number of sections.
    pub number_of_sections: u16,
    /// Timestamp (seconds since 1970-01-01).
    pub time_date_stamp: u32,
    /// File offset of the COFF symbol table, or zero.
    pub pointer_to_symbol_table: u32,
    /// Number of entries in the symbol table.
    pub number_of_symbols: u32,
    /// Size of the optional header in bytes.
    pub size_of_optional_header: u16,
    /// Flags indicating attributes of the file.
    pub characteristics: u16,
}

impl CoffHeader {
    /// Parse the PE signature and COFF header from `data` starting at `offset`.
    ///
    /// `offset` should point to the PE signature (the value of `e_lfanew`).
    pub fn parse(data: &[u8], offset: usize) -> Result<Self, PeError> {
        let needed = offset + 4 + 20; // 4-byte signature + 20-byte COFF header
        if data.len() < needed {
            return Err(PeError::BufferTooSmall {
                needed,
                available: data.len(),
            });
        }

        let mut cursor = Cursor::new(&data[offset..]);

        // Read and verify PE signature
        let signature = cursor.read_u32::<LittleEndian>()?;
        if signature != PE_SIGNATURE {
            return Err(PeError::InvalidPeSignature);
        }

        // Read COFF header (20 bytes)
        let machine = cursor.read_u16::<LittleEndian>()?;
        let number_of_sections = cursor.read_u16::<LittleEndian>()?;
        let time_date_stamp = cursor.read_u32::<LittleEndian>()?;
        let pointer_to_symbol_table = cursor.read_u32::<LittleEndian>()?;
        let number_of_symbols = cursor.read_u32::<LittleEndian>()?;
        let size_of_optional_header = cursor.read_u16::<LittleEndian>()?;
        let characteristics = cursor.read_u16::<LittleEndian>()?;

        Ok(CoffHeader {
            machine,
            number_of_sections,
            time_date_stamp,
            pointer_to_symbol_table,
            number_of_symbols,
            size_of_optional_header,
            characteristics,
        })
    }
}
