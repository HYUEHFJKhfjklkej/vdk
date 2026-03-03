/// Base address for LDR data (16KB aligned for Apple Silicon)
pub const LDR_DATA_BASE: u64 = 0x5_0000_8000;
/// Size of PEB_LDR_DATA structure
pub const LDR_DATA_SIZE: usize = 0x58;

/// LDR_DATA_TABLE_ENTRY size (simplified)
pub const LDR_ENTRY_SIZE: usize = 0x120;
/// Base for LDR entries (within same page as LDR_DATA_BASE)
pub const LDR_ENTRIES_BASE: u64 = 0x5_0000_8100;

/// Represents a loaded module in the LDR lists
#[derive(Debug, Clone)]
pub struct LdrEntry {
    pub dll_base: u64,
    pub entry_point: u64,
    pub size_of_image: u32,
    pub full_dll_name: String,  // e.g. "C:\\Windows\\System32\\kernel32.dll"
    pub base_dll_name: String,  // e.g. "kernel32.dll"
}

/// Windows LIST_ENTRY -- a doubly-linked list node (two pointers)
#[derive(Debug, Clone, Copy)]
pub struct ListEntry {
    pub flink: u64,
    pub blink: u64,
}

/// PEB_LDR_DATA structure
#[derive(Debug, Clone)]
pub struct LdrData {
    pub length: u32,
    pub initialized: u8,
    /// Head of InLoadOrderModuleList
    pub in_load_order: ListEntry,
    /// Head of InMemoryOrderModuleList
    pub in_memory_order: ListEntry,
    /// Head of InInitializationOrderModuleList
    pub in_init_order: ListEntry,
    pub entries: Vec<LdrEntry>,
}

impl Default for LdrData {
    fn default() -> Self {
        Self::new()
    }
}

impl LdrData {
    pub fn new() -> Self {
        Self {
            length: LDR_DATA_SIZE as u32,
            initialized: 1,
            in_load_order: ListEntry { flink: 0, blink: 0 },
            in_memory_order: ListEntry { flink: 0, blink: 0 },
            in_init_order: ListEntry { flink: 0, blink: 0 },
            entries: Vec::new(),
        }
    }

    /// Add a module entry
    pub fn add_entry(&mut self, entry: LdrEntry) {
        self.entries.push(entry);
    }

    /// Compute all addresses and serialize to bytes.
    /// Returns: (ldr_data_bytes, Vec<(address, entry_bytes)>)
    /// The caller must write ldr_data_bytes at LDR_DATA_BASE,
    /// and each entry_bytes at its corresponding address.
    pub fn to_bytes(&self) -> (Vec<u8>, Vec<(u64, Vec<u8>)>) {
        let entry_count = self.entries.len();
        let mut entry_results = Vec::new();

        // Calculate addresses for each entry
        let entry_addrs: Vec<u64> = (0..entry_count)
            .map(|i| LDR_ENTRIES_BASE + (i as u64) * (LDR_ENTRY_SIZE as u64))
            .collect();

        // Build the linked lists
        // InLoadOrderModuleList head is at LDR_DATA_BASE + 0x10
        let load_order_head = LDR_DATA_BASE + 0x10;
        // InMemoryOrderModuleList head is at LDR_DATA_BASE + 0x20
        let mem_order_head = LDR_DATA_BASE + 0x20;
        // InInitializationOrderModuleList head is at LDR_DATA_BASE + 0x30
        let init_order_head = LDR_DATA_BASE + 0x30;

        // For each entry, InLoadOrderLinks is at offset 0x00,
        // InMemoryOrderLinks at 0x10, InInitializationOrderLinks at 0x20

        for (i, entry) in self.entries.iter().enumerate() {
            let addr = entry_addrs[i];
            let mut buf = vec![0u8; LDR_ENTRY_SIZE];

            // InLoadOrderLinks (offset 0x00)
            let load_flink = if i + 1 < entry_count {
                entry_addrs[i + 1]
            } else {
                load_order_head
            };
            let load_blink = if i > 0 {
                entry_addrs[i - 1]
            } else {
                load_order_head
            };
            buf[0x00..0x08].copy_from_slice(&load_flink.to_le_bytes());
            buf[0x08..0x10].copy_from_slice(&load_blink.to_le_bytes());

            // InMemoryOrderLinks (offset 0x10)
            let mem_flink = if i + 1 < entry_count {
                entry_addrs[i + 1] + 0x10
            } else {
                mem_order_head
            };
            let mem_blink = if i > 0 {
                entry_addrs[i - 1] + 0x10
            } else {
                mem_order_head
            };
            buf[0x10..0x18].copy_from_slice(&mem_flink.to_le_bytes());
            buf[0x18..0x20].copy_from_slice(&mem_blink.to_le_bytes());

            // InInitializationOrderLinks (offset 0x20)
            let init_flink = if i + 1 < entry_count {
                entry_addrs[i + 1] + 0x20
            } else {
                init_order_head
            };
            let init_blink = if i > 0 {
                entry_addrs[i - 1] + 0x20
            } else {
                init_order_head
            };
            buf[0x20..0x28].copy_from_slice(&init_flink.to_le_bytes());
            buf[0x28..0x30].copy_from_slice(&init_blink.to_le_bytes());

            // DllBase (offset 0x30)
            buf[0x30..0x38].copy_from_slice(&entry.dll_base.to_le_bytes());
            // EntryPoint (offset 0x38)
            buf[0x38..0x40].copy_from_slice(&entry.entry_point.to_le_bytes());
            // SizeOfImage (offset 0x40)
            buf[0x40..0x44].copy_from_slice(&entry.size_of_image.to_le_bytes());

            // FullDllName UNICODE_STRING at offset 0x48 (Length u16, MaxLength u16, pad, Buffer u64)
            // BaseDllName UNICODE_STRING at offset 0x58
            // We store the actual string data at the end of the entry
            let full_utf16: Vec<u16> = entry.full_dll_name.encode_utf16().collect();
            let base_utf16: Vec<u16> = entry.base_dll_name.encode_utf16().collect();

            let full_byte_len = (full_utf16.len() * 2) as u16;
            let base_byte_len = (base_utf16.len() * 2) as u16;

            // Store strings starting at offset 0x80 within the entry
            let full_str_addr = addr + 0x80;
            let base_str_addr = addr + 0x80 + full_byte_len as u64 + 2; // +2 for null terminator

            // FullDllName UNICODE_STRING
            buf[0x48..0x4A].copy_from_slice(&full_byte_len.to_le_bytes());
            buf[0x4A..0x4C].copy_from_slice(&(full_byte_len + 2).to_le_bytes());
            buf[0x50..0x58].copy_from_slice(&full_str_addr.to_le_bytes());

            // BaseDllName UNICODE_STRING
            buf[0x58..0x5A].copy_from_slice(&base_byte_len.to_le_bytes());
            buf[0x5A..0x5C].copy_from_slice(&(base_byte_len + 2).to_le_bytes());
            buf[0x60..0x68].copy_from_slice(&base_str_addr.to_le_bytes());

            // Write string data at offset 0x80
            let mut offset = 0x80;
            for c in &full_utf16 {
                if offset + 2 <= LDR_ENTRY_SIZE {
                    buf[offset..offset + 2].copy_from_slice(&c.to_le_bytes());
                    offset += 2;
                }
            }
            // null terminator
            if offset + 2 <= LDR_ENTRY_SIZE {
                buf[offset..offset + 2].copy_from_slice(&0u16.to_le_bytes());
                offset += 2;
            }
            for c in &base_utf16 {
                if offset + 2 <= LDR_ENTRY_SIZE {
                    buf[offset..offset + 2].copy_from_slice(&c.to_le_bytes());
                    offset += 2;
                }
            }
            if offset + 2 <= LDR_ENTRY_SIZE {
                buf[offset..offset + 2].copy_from_slice(&0u16.to_le_bytes());
            }

            entry_results.push((addr, buf));
        }

        // Build LDR_DATA header
        let mut ldr_buf = vec![0u8; LDR_DATA_SIZE];
        // Length (offset 0x00)
        ldr_buf[0x00..0x04].copy_from_slice(&(LDR_DATA_SIZE as u32).to_le_bytes());
        // Initialized (offset 0x04)
        ldr_buf[0x04] = 1;

        // InLoadOrderModuleList (offset 0x10)
        let first_load = if !entry_addrs.is_empty() {
            entry_addrs[0]
        } else {
            load_order_head
        };
        let last_load = if !entry_addrs.is_empty() {
            *entry_addrs.last().unwrap()
        } else {
            load_order_head
        };
        ldr_buf[0x10..0x18].copy_from_slice(&first_load.to_le_bytes());
        ldr_buf[0x18..0x20].copy_from_slice(&last_load.to_le_bytes());

        // InMemoryOrderModuleList (offset 0x20)
        let first_mem = if !entry_addrs.is_empty() {
            entry_addrs[0] + 0x10
        } else {
            mem_order_head
        };
        let last_mem = if !entry_addrs.is_empty() {
            entry_addrs.last().unwrap() + 0x10
        } else {
            mem_order_head
        };
        ldr_buf[0x20..0x28].copy_from_slice(&first_mem.to_le_bytes());
        ldr_buf[0x28..0x30].copy_from_slice(&last_mem.to_le_bytes());

        // InInitializationOrderModuleList (offset 0x30)
        let first_init = if !entry_addrs.is_empty() {
            entry_addrs[0] + 0x20
        } else {
            init_order_head
        };
        let last_init = if !entry_addrs.is_empty() {
            entry_addrs.last().unwrap() + 0x20
        } else {
            init_order_head
        };
        ldr_buf[0x30..0x38].copy_from_slice(&first_init.to_le_bytes());
        ldr_buf[0x38..0x40].copy_from_slice(&last_init.to_le_bytes());

        (ldr_buf, entry_results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ldr_empty() {
        let ldr = LdrData::new();
        let (header, entries) = ldr.to_bytes();

        assert_eq!(header.len(), LDR_DATA_SIZE);
        assert!(entries.is_empty());

        // When empty, list heads should point to themselves
        let load_order_head = LDR_DATA_BASE + 0x10;
        let flink = u64::from_le_bytes(header[0x10..0x18].try_into().unwrap());
        let blink = u64::from_le_bytes(header[0x18..0x20].try_into().unwrap());
        assert_eq!(flink, load_order_head);
        assert_eq!(blink, load_order_head);
    }

    #[test]
    fn test_ldr_two_entries_linked_list() {
        let mut ldr = LdrData::new();
        ldr.add_entry(LdrEntry {
            dll_base: 0x7FF0_0000_0000,
            entry_point: 0x7FF0_0000_1000,
            size_of_image: 0x10000,
            full_dll_name: "C:\\Windows\\System32\\ntdll.dll".to_string(),
            base_dll_name: "ntdll.dll".to_string(),
        });
        ldr.add_entry(LdrEntry {
            dll_base: 0x7FF0_0001_0000,
            entry_point: 0x7FF0_0001_1000,
            size_of_image: 0x20000,
            full_dll_name: "C:\\Windows\\System32\\kernel32.dll".to_string(),
            base_dll_name: "kernel32.dll".to_string(),
        });

        let (header, entries) = ldr.to_bytes();
        assert_eq!(entries.len(), 2);

        let entry0_addr = LDR_ENTRIES_BASE;
        let entry1_addr = LDR_ENTRIES_BASE + LDR_ENTRY_SIZE as u64;
        let load_order_head = LDR_DATA_BASE + 0x10;

        // Verify header Flink points to first entry, Blink to last
        let head_flink = u64::from_le_bytes(header[0x10..0x18].try_into().unwrap());
        let head_blink = u64::from_le_bytes(header[0x18..0x20].try_into().unwrap());
        assert_eq!(head_flink, entry0_addr);
        assert_eq!(head_blink, entry1_addr);

        // Entry 0: InLoadOrderLinks
        let (addr0, buf0) = &entries[0];
        assert_eq!(*addr0, entry0_addr);
        // Flink should point to entry 1
        let e0_flink = u64::from_le_bytes(buf0[0x00..0x08].try_into().unwrap());
        assert_eq!(e0_flink, entry1_addr);
        // Blink should point back to head
        let e0_blink = u64::from_le_bytes(buf0[0x08..0x10].try_into().unwrap());
        assert_eq!(e0_blink, load_order_head);

        // Entry 1: InLoadOrderLinks
        let (addr1, buf1) = &entries[1];
        assert_eq!(*addr1, entry1_addr);
        // Flink should point back to head (circular)
        let e1_flink = u64::from_le_bytes(buf1[0x00..0x08].try_into().unwrap());
        assert_eq!(e1_flink, load_order_head);
        // Blink should point to entry 0
        let e1_blink = u64::from_le_bytes(buf1[0x08..0x10].try_into().unwrap());
        assert_eq!(e1_blink, entry0_addr);

        // Verify DllBase for entry 0
        let dll_base0 = u64::from_le_bytes(buf0[0x30..0x38].try_into().unwrap());
        assert_eq!(dll_base0, 0x7FF0_0000_0000);

        // Verify DllBase for entry 1
        let dll_base1 = u64::from_le_bytes(buf1[0x30..0x38].try_into().unwrap());
        assert_eq!(dll_base1, 0x7FF0_0001_0000);

        // Verify SizeOfImage for entry 1
        let size1 = u32::from_le_bytes(buf1[0x40..0x44].try_into().unwrap());
        assert_eq!(size1, 0x20000);
    }

    #[test]
    fn test_ldr_memory_order_links() {
        let mut ldr = LdrData::new();
        ldr.add_entry(LdrEntry {
            dll_base: 0x1000,
            entry_point: 0x1100,
            size_of_image: 0x1000,
            full_dll_name: "C:\\test.dll".to_string(),
            base_dll_name: "test.dll".to_string(),
        });
        ldr.add_entry(LdrEntry {
            dll_base: 0x2000,
            entry_point: 0x2100,
            size_of_image: 0x2000,
            full_dll_name: "C:\\test2.dll".to_string(),
            base_dll_name: "test2.dll".to_string(),
        });

        let (header, entries) = ldr.to_bytes();

        let entry0_addr = LDR_ENTRIES_BASE;
        let entry1_addr = LDR_ENTRIES_BASE + LDR_ENTRY_SIZE as u64;
        let mem_order_head = LDR_DATA_BASE + 0x20;

        // Header InMemoryOrderModuleList should point to entry0 + 0x10
        let head_mem_flink = u64::from_le_bytes(header[0x20..0x28].try_into().unwrap());
        assert_eq!(head_mem_flink, entry0_addr + 0x10);

        // Entry 0 InMemoryOrderLinks (at offset 0x10 in entry)
        let (_, buf0) = &entries[0];
        let e0_mem_flink = u64::from_le_bytes(buf0[0x10..0x18].try_into().unwrap());
        assert_eq!(e0_mem_flink, entry1_addr + 0x10);
        let e0_mem_blink = u64::from_le_bytes(buf0[0x18..0x20].try_into().unwrap());
        assert_eq!(e0_mem_blink, mem_order_head);

        // Entry 1 InMemoryOrderLinks
        let (_, buf1) = &entries[1];
        let e1_mem_flink = u64::from_le_bytes(buf1[0x10..0x18].try_into().unwrap());
        assert_eq!(e1_mem_flink, mem_order_head);
        let e1_mem_blink = u64::from_le_bytes(buf1[0x18..0x20].try_into().unwrap());
        assert_eq!(e1_mem_blink, entry0_addr + 0x10);
    }

    #[test]
    fn test_ldr_entry_strings() {
        let mut ldr = LdrData::new();
        ldr.add_entry(LdrEntry {
            dll_base: 0x1000,
            entry_point: 0x1100,
            size_of_image: 0x1000,
            full_dll_name: "C:\\Windows\\System32\\ntdll.dll".to_string(),
            base_dll_name: "ntdll.dll".to_string(),
        });

        let (_header, entries) = ldr.to_bytes();
        let (addr, buf) = &entries[0];

        // FullDllName UNICODE_STRING
        let full_len = u16::from_le_bytes(buf[0x48..0x4A].try_into().unwrap());
        let full_max_len = u16::from_le_bytes(buf[0x4A..0x4C].try_into().unwrap());
        let full_ptr = u64::from_le_bytes(buf[0x50..0x58].try_into().unwrap());

        let expected_full: Vec<u16> = "C:\\Windows\\System32\\ntdll.dll".encode_utf16().collect();
        let expected_full_byte_len = (expected_full.len() * 2) as u16;

        assert_eq!(full_len, expected_full_byte_len);
        assert_eq!(full_max_len, expected_full_byte_len + 2);
        assert_eq!(full_ptr, addr + 0x80);

        // Verify the string data at offset 0x80
        let mut decoded = Vec::new();
        let mut off = 0x80;
        for _ in 0..expected_full.len() {
            let ch = u16::from_le_bytes(buf[off..off + 2].try_into().unwrap());
            decoded.push(ch);
            off += 2;
        }
        assert_eq!(decoded, expected_full);

        // BaseDllName UNICODE_STRING
        let base_len = u16::from_le_bytes(buf[0x58..0x5A].try_into().unwrap());
        let expected_base: Vec<u16> = "ntdll.dll".encode_utf16().collect();
        let expected_base_byte_len = (expected_base.len() * 2) as u16;
        assert_eq!(base_len, expected_base_byte_len);
    }
}
