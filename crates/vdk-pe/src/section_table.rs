use std::io::Cursor;

use byteorder::{LittleEndian, ReadBytesExt};

use crate::error::PeError;

bitflags::bitflags! {
    /// Section characteristic flags.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SectionFlags: u32 {
        /// Section contains executable code.
        const IMAGE_SCN_CNT_CODE = 0x0000_0020;
        /// Section contains initialized data.
        const IMAGE_SCN_CNT_INITIALIZED_DATA = 0x0000_0040;
        /// Section can be executed as code.
        const IMAGE_SCN_MEM_EXECUTE = 0x2000_0000;
        /// Section can be read.
        const IMAGE_SCN_MEM_READ = 0x4000_0000;
        /// Section can be written to.
        const IMAGE_SCN_MEM_WRITE = 0x8000_0000;
    }
}

/// A section header describing one section in the PE file.
#[derive(Debug, Clone)]
pub struct SectionHeader {
    /// Section name (up to 8 ASCII characters, null-padded).
    pub name: String,
    /// Total size of the section when loaded into memory.
    pub virtual_size: u32,
    /// RVA of the section when loaded into memory.
    pub virtual_address: u32,
    /// Size of the section's raw data on disk.
    pub size_of_raw_data: u32,
    /// File offset to the section's raw data.
    pub pointer_to_raw_data: u32,
    /// Section characteristic flags.
    pub characteristics: u32,
}

impl SectionHeader {
    /// Parse `count` section headers from `data` starting at `offset`.
    ///
    /// Each section header is 40 bytes.
    pub fn parse_all(data: &[u8], offset: usize, count: u16) -> Result<Vec<Self>, PeError> {
        let needed = offset + (count as usize) * 40;
        if data.len() < needed {
            return Err(PeError::BufferTooSmall {
                needed,
                available: data.len(),
            });
        }

        let mut sections = Vec::with_capacity(count as usize);
        for i in 0..count as usize {
            let sec_offset = offset + i * 40;
            let section = Self::parse_one(data, sec_offset)?;
            sections.push(section);
        }

        Ok(sections)
    }

    fn parse_one(data: &[u8], offset: usize) -> Result<Self, PeError> {
        // Name: 8 bytes of null-padded ASCII
        let name_bytes = &data[offset..offset + 8];
        let name_end = name_bytes.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&name_bytes[..name_end]).to_string();

        let mut cursor = Cursor::new(&data[offset + 8..]);
        let virtual_size = cursor.read_u32::<LittleEndian>()?;
        let virtual_address = cursor.read_u32::<LittleEndian>()?;
        let size_of_raw_data = cursor.read_u32::<LittleEndian>()?;
        let pointer_to_raw_data = cursor.read_u32::<LittleEndian>()?;
        let _pointer_to_relocations = cursor.read_u32::<LittleEndian>()?;
        let _pointer_to_linenumbers = cursor.read_u32::<LittleEndian>()?;
        let _number_of_relocations = cursor.read_u16::<LittleEndian>()?;
        let _number_of_linenumbers = cursor.read_u16::<LittleEndian>()?;
        let characteristics = cursor.read_u32::<LittleEndian>()?;

        Ok(SectionHeader {
            name,
            virtual_size,
            virtual_address,
            size_of_raw_data,
            pointer_to_raw_data,
            characteristics,
        })
    }

    /// Return the section flags as a `SectionFlags` bitflag value.
    pub fn flags(&self) -> SectionFlags {
        SectionFlags::from_bits_truncate(self.characteristics)
    }

    /// Check if this section contains code.
    pub fn is_code(&self) -> bool {
        self.flags().contains(SectionFlags::IMAGE_SCN_CNT_CODE)
    }

    /// Check if this section is readable.
    pub fn is_readable(&self) -> bool {
        self.flags().contains(SectionFlags::IMAGE_SCN_MEM_READ)
    }

    /// Check if this section is writable.
    pub fn is_writable(&self) -> bool {
        self.flags().contains(SectionFlags::IMAGE_SCN_MEM_WRITE)
    }

    /// Check if this section is executable.
    pub fn is_executable(&self) -> bool {
        self.flags().contains(SectionFlags::IMAGE_SCN_MEM_EXECUTE)
    }
}
