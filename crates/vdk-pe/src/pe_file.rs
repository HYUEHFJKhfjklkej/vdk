use crate::coff_header::{CoffHeader, IMAGE_FILE_DLL};
use crate::dos_header::DosHeader;
use crate::error::PeError;
use crate::exports::ExportDirectory;
use crate::imports::ImportDirectory;
use crate::optional_header::{
    OptionalHeader, PE32PLUS_MAGIC, IMAGE_DIRECTORY_ENTRY_BASERELOC, IMAGE_DIRECTORY_ENTRY_EXPORT,
    IMAGE_DIRECTORY_ENTRY_IMPORT,
};
use crate::relocations::RelocationBlock;
use crate::section_table::SectionHeader;

/// A fully parsed PE (Portable Executable) file.
#[derive(Debug, Clone)]
pub struct PeFile {
    /// The DOS header.
    pub dos_header: DosHeader,
    /// The COFF file header.
    pub coff_header: CoffHeader,
    /// The optional header.
    pub optional_header: OptionalHeader,
    /// Section headers.
    pub sections: Vec<SectionHeader>,
    /// Parsed import directory, if present.
    pub imports: Option<ImportDirectory>,
    /// Parsed export directory, if present.
    pub exports: Option<ExportDirectory>,
    /// Parsed base relocation blocks.
    pub relocations: Vec<RelocationBlock>,
    /// Raw file data.
    data: Vec<u8>,
}

impl PeFile {
    /// Parse a PE file from a byte slice.
    pub fn parse(data: &[u8]) -> Result<Self, PeError> {
        // Parse DOS header
        let dos_header = DosHeader::parse(data)?;
        let pe_offset = dos_header.e_lfanew as usize;

        // Parse COFF header (includes PE signature verification)
        let coff_header = CoffHeader::parse(data, pe_offset)?;

        // Optional header starts after PE signature (4) + COFF header (20)
        let optional_header_offset = pe_offset + 4 + 20;
        let optional_header = OptionalHeader::parse(data, optional_header_offset)?;

        // Section table starts after the optional header
        let section_table_offset =
            optional_header_offset + coff_header.size_of_optional_header as usize;
        let sections =
            SectionHeader::parse_all(data, section_table_offset, coff_header.number_of_sections)?;

        // Parse imports (data directory index 1)
        let imports = if optional_header.data_directories.len() > IMAGE_DIRECTORY_ENTRY_IMPORT {
            let dir = &optional_header.data_directories[IMAGE_DIRECTORY_ENTRY_IMPORT];
            if dir.virtual_address != 0 && dir.size != 0 {
                match ImportDirectory::parse(
                    data,
                    dir.virtual_address,
                    dir.size,
                    &sections,
                    optional_header.magic,
                ) {
                    Ok(imports) => Some(imports),
                    Err(_) => None,
                }
            } else {
                None
            }
        } else {
            None
        };

        // Parse exports (data directory index 0)
        let exports = if optional_header.data_directories.len() > IMAGE_DIRECTORY_ENTRY_EXPORT {
            let dir = &optional_header.data_directories[IMAGE_DIRECTORY_ENTRY_EXPORT];
            if dir.virtual_address != 0 && dir.size != 0 {
                match ExportDirectory::parse(data, dir.virtual_address, dir.size, &sections) {
                    Ok(exports) => Some(exports),
                    Err(_) => None,
                }
            } else {
                None
            }
        } else {
            None
        };

        // Parse relocations (data directory index 5)
        let relocations =
            if optional_header.data_directories.len() > IMAGE_DIRECTORY_ENTRY_BASERELOC {
                let dir = &optional_header.data_directories[IMAGE_DIRECTORY_ENTRY_BASERELOC];
                if dir.virtual_address != 0 && dir.size != 0 {
                    match RelocationBlock::parse_all(
                        data,
                        dir.virtual_address,
                        dir.size,
                        &sections,
                    ) {
                        Ok(relocs) => relocs,
                        Err(_) => Vec::new(),
                    }
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };

        Ok(PeFile {
            dos_header,
            coff_header,
            optional_header,
            sections,
            imports,
            exports,
            relocations,
            data: data.to_vec(),
        })
    }

    /// Returns `true` if this is a 64-bit PE (PE32+).
    pub fn is_64bit(&self) -> bool {
        self.optional_header.magic == PE32PLUS_MAGIC
    }

    /// Returns `true` if this PE file is a DLL.
    pub fn is_dll(&self) -> bool {
        (self.coff_header.characteristics & IMAGE_FILE_DLL) != 0
    }

    /// Convert a relative virtual address (RVA) to a file offset.
    ///
    /// Returns `None` if the RVA does not fall within any section.
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        for section in &self.sections {
            let sec_start = section.virtual_address;
            let sec_end = sec_start + section.virtual_size.max(section.size_of_raw_data);
            if rva >= sec_start && rva < sec_end {
                let offset_within = (rva - sec_start) as usize;
                return Some(section.pointer_to_raw_data as usize + offset_within);
            }
        }
        None
    }

    /// Read `size` bytes from the file at the given RVA.
    ///
    /// Returns `None` if the RVA is invalid or there is not enough data.
    pub fn read_at_rva(&self, rva: u32, size: usize) -> Option<&[u8]> {
        let offset = self.rva_to_offset(rva)?;
        if offset + size <= self.data.len() {
            Some(&self.data[offset..offset + size])
        } else {
            None
        }
    }

    /// Return the raw data for a section.
    pub fn section_data(&self, section: &SectionHeader) -> &[u8] {
        let start = section.pointer_to_raw_data as usize;
        let end = start + section.size_of_raw_data as usize;
        if end <= self.data.len() {
            &self.data[start..end]
        } else if start < self.data.len() {
            &self.data[start..]
        } else {
            &[]
        }
    }

    /// Return the virtual address of the entry point (image_base + address_of_entry_point).
    pub fn entry_point(&self) -> u64 {
        self.optional_header.image_base + self.optional_header.address_of_entry_point as u64
    }

    /// Return a reference to the raw file data.
    pub fn raw_data(&self) -> &[u8] {
        &self.data
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal valid PE32+ binary in memory for testing.
    fn build_minimal_pe() -> Vec<u8> {
        let mut buf = vec![0u8; 512];

        // === DOS Header ===
        // e_magic = MZ
        buf[0] = 0x4D;
        buf[1] = 0x5A;
        // e_lfanew = 0x80
        buf[0x3C] = 0x80;

        let pe_off: usize = 0x80;

        // === PE Signature ===
        buf[pe_off] = 0x50; // 'P'
        buf[pe_off + 1] = 0x45; // 'E'
        buf[pe_off + 2] = 0x00;
        buf[pe_off + 3] = 0x00;

        let coff_off = pe_off + 4;

        // === COFF Header (20 bytes) ===
        // Machine = AMD64 (0x8664)
        buf[coff_off] = 0x64;
        buf[coff_off + 1] = 0x86;
        // NumberOfSections = 1
        buf[coff_off + 2] = 0x01;
        buf[coff_off + 3] = 0x00;
        // TimeDateStamp = 0
        // PointerToSymbolTable = 0
        // NumberOfSymbols = 0
        // SizeOfOptionalHeader = 112 (PE32+ minimum with 0 data dirs... let's use a
        // standard size). We need at least the standard fields + data directories.
        // PE32+ optional header standard fields: 24 bytes
        // PE32+ Windows-specific fields: 88 bytes
        // = 112 bytes base + 8 * NumberOfRvaAndSizes
        // We'll use 16 data directories = 112 + 128 = 240 = 0xF0
        let opt_header_size: u16 = 240;
        buf[coff_off + 16] = (opt_header_size & 0xFF) as u8;
        buf[coff_off + 17] = ((opt_header_size >> 8) & 0xFF) as u8;
        // Characteristics = 0x0022 (executable, large address aware)
        buf[coff_off + 18] = 0x22;
        buf[coff_off + 19] = 0x00;

        let opt_off = coff_off + 20;

        // === Optional Header (PE32+) ===
        // Magic = 0x20B (PE32+)
        buf[opt_off] = 0x0B;
        buf[opt_off + 1] = 0x02;
        // MajorLinkerVersion, MinorLinkerVersion
        buf[opt_off + 2] = 0x0E; // 14
        buf[opt_off + 3] = 0x00;
        // SizeOfCode = 0x200
        buf[opt_off + 4] = 0x00;
        buf[opt_off + 5] = 0x02;
        // SizeOfInitializedData = 0
        // SizeOfUninitializedData = 0
        // AddressOfEntryPoint = 0x1000
        buf[opt_off + 16] = 0x00;
        buf[opt_off + 17] = 0x10;
        buf[opt_off + 18] = 0x00;
        buf[opt_off + 19] = 0x00;
        // BaseOfCode = 0x1000
        buf[opt_off + 20] = 0x00;
        buf[opt_off + 21] = 0x10;
        // ImageBase = 0x0000000140000000 (PE32+ 8 bytes)
        buf[opt_off + 24] = 0x00;
        buf[opt_off + 25] = 0x00;
        buf[opt_off + 26] = 0x00;
        buf[opt_off + 27] = 0x40;
        buf[opt_off + 28] = 0x01;
        buf[opt_off + 29] = 0x00;
        buf[opt_off + 30] = 0x00;
        buf[opt_off + 31] = 0x00;
        // SectionAlignment = 0x1000
        buf[opt_off + 32] = 0x00;
        buf[opt_off + 33] = 0x10;
        // FileAlignment = 0x200
        buf[opt_off + 36] = 0x00;
        buf[opt_off + 37] = 0x02;
        // MajorOperatingSystemVersion = 6
        buf[opt_off + 40] = 0x06;
        // MinorOperatingSystemVersion = 0
        // MajorImageVersion = 0
        // MinorImageVersion = 0
        // MajorSubsystemVersion = 6
        buf[opt_off + 48] = 0x06;
        // MinorSubsystemVersion = 0
        // Win32VersionValue = 0
        // SizeOfImage = 0x3000
        buf[opt_off + 56] = 0x00;
        buf[opt_off + 57] = 0x30;
        // SizeOfHeaders = 0x200
        buf[opt_off + 60] = 0x00;
        buf[opt_off + 61] = 0x02;
        // CheckSum = 0
        // Subsystem = 3 (WINDOWS_CUI)
        buf[opt_off + 68] = 0x03;
        // DllCharacteristics = 0x8160 (DYNAMIC_BASE|NX_COMPAT|TERMINAL_SERVER_AWARE|HIGH_ENTROPY_VA)
        buf[opt_off + 70] = 0x60;
        buf[opt_off + 71] = 0x81;
        // SizeOfStackReserve = 0x100000 (8 bytes for PE32+)
        buf[opt_off + 72] = 0x00;
        buf[opt_off + 73] = 0x00;
        buf[opt_off + 74] = 0x10;
        // SizeOfStackCommit = 0x1000
        buf[opt_off + 80] = 0x00;
        buf[opt_off + 81] = 0x10;
        // SizeOfHeapReserve = 0x100000
        buf[opt_off + 88] = 0x00;
        buf[opt_off + 89] = 0x00;
        buf[opt_off + 90] = 0x10;
        // SizeOfHeapCommit = 0x1000
        buf[opt_off + 96] = 0x00;
        buf[opt_off + 97] = 0x10;
        // LoaderFlags = 0
        // NumberOfRvaAndSizes = 16
        buf[opt_off + 108] = 0x10;

        // Data directories: 16 entries * 8 bytes = 128 bytes (all zeros = no directories)
        // They start at opt_off + 112

        // === Section Table ===
        let section_off = opt_off + opt_header_size as usize;
        // Make sure we have room
        while buf.len() < section_off + 40 {
            buf.resize(buf.len() + 256, 0);
        }

        // Name = ".text\0\0\0"
        buf[section_off] = b'.';
        buf[section_off + 1] = b't';
        buf[section_off + 2] = b'e';
        buf[section_off + 3] = b'x';
        buf[section_off + 4] = b't';
        // VirtualSize = 0x100
        buf[section_off + 8] = 0x00;
        buf[section_off + 9] = 0x01;
        // VirtualAddress = 0x1000
        buf[section_off + 12] = 0x00;
        buf[section_off + 13] = 0x10;
        // SizeOfRawData = 0x200
        buf[section_off + 16] = 0x00;
        buf[section_off + 17] = 0x02;
        // PointerToRawData = 0x200
        buf[section_off + 20] = 0x00;
        buf[section_off + 21] = 0x02;
        // Characteristics = 0x60000020 (CODE | EXECUTE | READ)
        buf[section_off + 36] = 0x20;
        buf[section_off + 37] = 0x00;
        buf[section_off + 38] = 0x00;
        buf[section_off + 39] = 0x60;

        // Ensure total file is at least 0x400 bytes (0x200 header + 0x200 section data)
        buf.resize(0x400, 0);

        // Put a RET instruction at the entry point (offset 0x200 in file = RVA 0x1000)
        buf[0x200] = 0xC3;

        buf
    }

    #[test]
    fn test_parse_minimal_pe() {
        let data = build_minimal_pe();
        let pe = PeFile::parse(&data).expect("failed to parse minimal PE");

        assert_eq!(pe.dos_header.e_magic, 0x5A4D);
        assert_eq!(pe.dos_header.e_lfanew, 0x80);
        assert_eq!(pe.coff_header.machine, 0x8664);
        assert_eq!(pe.coff_header.number_of_sections, 1);
        assert!(pe.is_64bit());
        assert!(!pe.is_dll());
        assert_eq!(pe.optional_header.address_of_entry_point, 0x1000);
        assert_eq!(pe.optional_header.image_base, 0x140000000);
        assert_eq!(pe.entry_point(), 0x140000000 + 0x1000);
        assert_eq!(pe.sections.len(), 1);
        assert_eq!(pe.sections[0].name, ".text");
        assert!(pe.sections[0].is_code());
        assert!(pe.sections[0].is_executable());
        assert!(pe.sections[0].is_readable());
        assert!(!pe.sections[0].is_writable());
    }

    #[test]
    fn test_rva_to_offset() {
        let data = build_minimal_pe();
        let pe = PeFile::parse(&data).unwrap();

        // RVA 0x1000 should map to file offset 0x200
        assert_eq!(pe.rva_to_offset(0x1000), Some(0x200));
        // RVA 0x1050 should map to file offset 0x250
        assert_eq!(pe.rva_to_offset(0x1050), Some(0x250));
        // RVA 0 should not resolve (no section covers it)
        assert_eq!(pe.rva_to_offset(0), None);
        // RVA 0x5000 should not resolve (beyond any section)
        assert_eq!(pe.rva_to_offset(0x5000), None);
    }

    #[test]
    fn test_read_at_rva() {
        let data = build_minimal_pe();
        let pe = PeFile::parse(&data).unwrap();

        // Read 1 byte at the entry point RVA: should be 0xC3 (RET)
        let bytes = pe.read_at_rva(0x1000, 1).unwrap();
        assert_eq!(bytes, &[0xC3]);
    }

    #[test]
    fn test_section_data() {
        let data = build_minimal_pe();
        let pe = PeFile::parse(&data).unwrap();

        let text_data = pe.section_data(&pe.sections[0]);
        assert_eq!(text_data.len(), 0x200);
        // First byte should be 0xC3 (RET)
        assert_eq!(text_data[0], 0xC3);
    }

    #[test]
    fn test_raw_data() {
        let data = build_minimal_pe();
        let pe = PeFile::parse(&data).unwrap();
        assert_eq!(pe.raw_data().len(), data.len());
    }

    #[test]
    fn test_is_dll() {
        let mut data = build_minimal_pe();
        // Set DLL flag in characteristics
        let pe_off = 0x80usize;
        let coff_off = pe_off + 4;
        let chars_off = coff_off + 18;
        // Original: 0x0022, set bit 0x2000 => 0x2022
        data[chars_off] = 0x22;
        data[chars_off + 1] = 0x20;

        let pe = PeFile::parse(&data).unwrap();
        assert!(pe.is_dll());
    }
}
