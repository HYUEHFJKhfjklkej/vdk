use std::io::Cursor;

use byteorder::{LittleEndian, ReadBytesExt};

use crate::error::PeError;

/// PE32 magic number.
pub const PE32_MAGIC: u16 = 0x10B;

/// PE32+ (64-bit) magic number.
pub const PE32PLUS_MAGIC: u16 = 0x20B;

// Well-known data directory indices.
pub const IMAGE_DIRECTORY_ENTRY_EXPORT: usize = 0;
pub const IMAGE_DIRECTORY_ENTRY_IMPORT: usize = 1;
pub const IMAGE_DIRECTORY_ENTRY_RESOURCE: usize = 2;
pub const IMAGE_DIRECTORY_ENTRY_EXCEPTION: usize = 3;
pub const IMAGE_DIRECTORY_ENTRY_SECURITY: usize = 4;
pub const IMAGE_DIRECTORY_ENTRY_BASERELOC: usize = 5;
pub const IMAGE_DIRECTORY_ENTRY_DEBUG: usize = 6;
pub const IMAGE_DIRECTORY_ENTRY_TLS: usize = 9;
pub const IMAGE_DIRECTORY_ENTRY_IAT: usize = 12;

/// A data directory entry in the optional header.
#[derive(Debug, Clone)]
pub struct DataDirectory {
    /// Relative virtual address of the directory.
    pub virtual_address: u32,
    /// Size of the directory in bytes.
    pub size: u32,
}

/// The PE optional header (present in executable images).
#[derive(Debug, Clone)]
pub struct OptionalHeader {
    /// Magic number: 0x10B for PE32, 0x20B for PE32+.
    pub magic: u16,
    /// RVA of the entry point.
    pub address_of_entry_point: u32,
    /// Preferred base address of the image when loaded into memory.
    /// 32-bit for PE32, 64-bit for PE32+.
    pub image_base: u64,
    /// Alignment of sections when loaded into memory.
    pub section_alignment: u32,
    /// Alignment factor for raw data of sections in the file.
    pub file_alignment: u32,
    /// Total size of the image when loaded into memory.
    pub size_of_image: u32,
    /// Combined size of all headers rounded up to `file_alignment`.
    pub size_of_headers: u32,
    /// Required subsystem.
    pub subsystem: u16,
    /// DLL characteristics / flags.
    pub dll_characteristics: u16,
    /// Number of data directory entries.
    pub number_of_rva_and_sizes: u32,
    /// Data directory entries.
    pub data_directories: Vec<DataDirectory>,
}

impl OptionalHeader {
    /// Parse the optional header from `data` starting at `offset`.
    ///
    /// `offset` should point right after the COFF header
    /// (i.e., `e_lfanew + 4 (PE sig) + 20 (COFF header)`).
    pub fn parse(data: &[u8], offset: usize) -> Result<Self, PeError> {
        if data.len() < offset + 2 {
            return Err(PeError::BufferTooSmall {
                needed: offset + 2,
                available: data.len(),
            });
        }

        let mut cursor = Cursor::new(&data[offset..]);

        let magic = cursor.read_u16::<LittleEndian>()?;
        let is_pe32plus = match magic {
            PE32_MAGIC => false,
            PE32PLUS_MAGIC => true,
            other => return Err(PeError::InvalidOptionalHeaderMagic(other)),
        };

        // Standard fields
        let _major_linker_version = cursor.read_u8()?;
        let _minor_linker_version = cursor.read_u8()?;
        let _size_of_code = cursor.read_u32::<LittleEndian>()?;
        let _size_of_initialized_data = cursor.read_u32::<LittleEndian>()?;
        let _size_of_uninitialized_data = cursor.read_u32::<LittleEndian>()?;
        let address_of_entry_point = cursor.read_u32::<LittleEndian>()?;
        let _base_of_code = cursor.read_u32::<LittleEndian>()?;

        let image_base;
        if is_pe32plus {
            // PE32+: no BaseOfData, ImageBase is 8 bytes
            image_base = cursor.read_u64::<LittleEndian>()?;
        } else {
            // PE32: BaseOfData (4 bytes), then ImageBase (4 bytes)
            let _base_of_data = cursor.read_u32::<LittleEndian>()?;
            image_base = cursor.read_u32::<LittleEndian>()? as u64;
        }

        let section_alignment = cursor.read_u32::<LittleEndian>()?;
        let file_alignment = cursor.read_u32::<LittleEndian>()?;
        let _major_os_version = cursor.read_u16::<LittleEndian>()?;
        let _minor_os_version = cursor.read_u16::<LittleEndian>()?;
        let _major_image_version = cursor.read_u16::<LittleEndian>()?;
        let _minor_image_version = cursor.read_u16::<LittleEndian>()?;
        let _major_subsystem_version = cursor.read_u16::<LittleEndian>()?;
        let _minor_subsystem_version = cursor.read_u16::<LittleEndian>()?;
        let _win32_version_value = cursor.read_u32::<LittleEndian>()?;
        let size_of_image = cursor.read_u32::<LittleEndian>()?;
        let size_of_headers = cursor.read_u32::<LittleEndian>()?;
        let _checksum = cursor.read_u32::<LittleEndian>()?;
        let subsystem = cursor.read_u16::<LittleEndian>()?;
        let dll_characteristics = cursor.read_u16::<LittleEndian>()?;

        // Stack/Heap sizes differ between PE32 and PE32+
        if is_pe32plus {
            let _size_of_stack_reserve = cursor.read_u64::<LittleEndian>()?;
            let _size_of_stack_commit = cursor.read_u64::<LittleEndian>()?;
            let _size_of_heap_reserve = cursor.read_u64::<LittleEndian>()?;
            let _size_of_heap_commit = cursor.read_u64::<LittleEndian>()?;
        } else {
            let _size_of_stack_reserve = cursor.read_u32::<LittleEndian>()?;
            let _size_of_stack_commit = cursor.read_u32::<LittleEndian>()?;
            let _size_of_heap_reserve = cursor.read_u32::<LittleEndian>()?;
            let _size_of_heap_commit = cursor.read_u32::<LittleEndian>()?;
        }

        let _loader_flags = cursor.read_u32::<LittleEndian>()?;
        let number_of_rva_and_sizes = cursor.read_u32::<LittleEndian>()?;

        // Read data directories
        let mut data_directories = Vec::with_capacity(number_of_rva_and_sizes as usize);
        for _ in 0..number_of_rva_and_sizes {
            let virtual_address = cursor.read_u32::<LittleEndian>()?;
            let size = cursor.read_u32::<LittleEndian>()?;
            data_directories.push(DataDirectory {
                virtual_address,
                size,
            });
        }

        Ok(OptionalHeader {
            magic,
            address_of_entry_point,
            image_base,
            section_alignment,
            file_alignment,
            size_of_image,
            size_of_headers,
            subsystem,
            dll_characteristics,
            number_of_rva_and_sizes,
            data_directories,
        })
    }
}
