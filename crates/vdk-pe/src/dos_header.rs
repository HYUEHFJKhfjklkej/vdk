use std::io::Cursor;

use byteorder::{LittleEndian, ReadBytesExt};

use crate::error::PeError;

/// DOS MZ signature.
pub const DOS_MAGIC: u16 = 0x5A4D;

/// The DOS header found at offset 0 of a PE file.
#[derive(Debug, Clone)]
pub struct DosHeader {
    /// Must be 0x5A4D ("MZ").
    pub e_magic: u16,
    /// File offset to the PE signature.
    pub e_lfanew: u32,
}

impl DosHeader {
    /// Parse the DOS header from the beginning of the given byte slice.
    pub fn parse(data: &[u8]) -> Result<Self, PeError> {
        if data.len() < 0x40 {
            return Err(PeError::BufferTooSmall {
                needed: 0x40,
                available: data.len(),
            });
        }

        let mut cursor = Cursor::new(data);
        let e_magic = cursor.read_u16::<LittleEndian>()?;
        if e_magic != DOS_MAGIC {
            return Err(PeError::InvalidDosSignature);
        }

        // e_lfanew is at offset 0x3C
        cursor.set_position(0x3C);
        let e_lfanew = cursor.read_u32::<LittleEndian>()?;

        Ok(DosHeader { e_magic, e_lfanew })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_dos_header() {
        let mut data = vec![0u8; 0x40];
        // MZ magic
        data[0] = 0x4D;
        data[1] = 0x5A;
        // e_lfanew at offset 0x3C = 0x80
        data[0x3C] = 0x80;
        data[0x3D] = 0x00;
        data[0x3E] = 0x00;
        data[0x3F] = 0x00;

        let header = DosHeader::parse(&data).unwrap();
        assert_eq!(header.e_magic, 0x5A4D);
        assert_eq!(header.e_lfanew, 0x80);
    }

    #[test]
    fn test_invalid_dos_magic() {
        let mut data = vec![0u8; 0x40];
        data[0] = 0x00;
        data[1] = 0x00;

        let result = DosHeader::parse(&data);
        assert!(result.is_err());
        match result.unwrap_err() {
            PeError::InvalidDosSignature => {}
            other => panic!("expected InvalidDosSignature, got: {:?}", other),
        }
    }

    #[test]
    fn test_buffer_too_small() {
        let data = vec![0x4D, 0x5A]; // only 2 bytes
        let result = DosHeader::parse(&data);
        assert!(result.is_err());
        match result.unwrap_err() {
            PeError::BufferTooSmall { .. } => {}
            other => panic!("expected BufferTooSmall, got: {:?}", other),
        }
    }
}
