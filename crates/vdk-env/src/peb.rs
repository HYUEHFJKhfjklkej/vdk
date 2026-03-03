/// Base address for PEB allocation in emulated memory
pub const PEB_BASE: u64 = 0x5_0000_0000;
/// Size of PEB data buffer (covers all fields through offset 0x128)
pub const PEB_SIZE: usize = 0x400;

/// Simplified PEB structure for x86_64
#[derive(Debug, Clone)]
pub struct Peb {
    pub being_debugged: u8,          // offset 0x002
    pub image_base_address: u64,     // offset 0x010
    pub ldr: u64,                    // offset 0x018 (pointer to PEB_LDR_DATA)
    pub process_parameters: u64,     // offset 0x020
    pub process_heap: u64,           // offset 0x030
    pub number_of_processors: u32,   // offset 0x0B8
    pub os_major_version: u32,       // offset 0x118
    pub os_minor_version: u32,       // offset 0x11C
    pub os_build_number: u16,        // offset 0x120
    pub os_platform_id: u32,         // offset 0x124
}

impl Default for Peb {
    fn default() -> Self {
        Self::new()
    }
}

impl Peb {
    pub fn new() -> Self {
        Self {
            being_debugged: 0,
            image_base_address: 0,
            ldr: 0,
            process_parameters: 0,
            process_heap: 0,
            number_of_processors: 1,
            os_major_version: 10,
            os_minor_version: 0,
            os_build_number: 19045,
            os_platform_id: 2, // VER_PLATFORM_WIN32_NT
        }
    }

    /// Serialize PEB to bytes (for writing into emulated memory)
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = vec![0u8; PEB_SIZE];
        // offset 0x002: BeingDebugged
        buf[0x002] = self.being_debugged;
        // offset 0x010: ImageBaseAddress (u64)
        buf[0x010..0x018].copy_from_slice(&self.image_base_address.to_le_bytes());
        // offset 0x018: Ldr (pointer to PEB_LDR_DATA)
        buf[0x018..0x020].copy_from_slice(&self.ldr.to_le_bytes());
        // offset 0x020: ProcessParameters
        buf[0x020..0x028].copy_from_slice(&self.process_parameters.to_le_bytes());
        // offset 0x030: ProcessHeap
        buf[0x030..0x038].copy_from_slice(&self.process_heap.to_le_bytes());
        // offset 0x0B8: NumberOfProcessors
        buf[0x0B8..0x0BC].copy_from_slice(&self.number_of_processors.to_le_bytes());
        // offset 0x118: OSMajorVersion
        buf[0x118..0x11C].copy_from_slice(&self.os_major_version.to_le_bytes());
        // offset 0x11C: OSMinorVersion
        buf[0x11C..0x120].copy_from_slice(&self.os_minor_version.to_le_bytes());
        // offset 0x120: OSBuildNumber
        buf[0x120..0x122].copy_from_slice(&self.os_build_number.to_le_bytes());
        // offset 0x124: OSPlatformId
        buf[0x124..0x128].copy_from_slice(&self.os_platform_id.to_le_bytes());
        buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_peb_default_values() {
        let peb = Peb::new();
        let bytes = peb.to_bytes();

        assert_eq!(bytes.len(), PEB_SIZE);

        // BeingDebugged at offset 0x002 should be 0
        assert_eq!(bytes[0x002], 0);

        // NumberOfProcessors at offset 0x0B8 should be 1
        let num_procs = u32::from_le_bytes(bytes[0x0B8..0x0BC].try_into().unwrap());
        assert_eq!(num_procs, 1);

        // OSMajorVersion at offset 0x118 should be 10
        let major = u32::from_le_bytes(bytes[0x118..0x11C].try_into().unwrap());
        assert_eq!(major, 10);

        // OSMinorVersion at offset 0x11C should be 0
        let minor = u32::from_le_bytes(bytes[0x11C..0x120].try_into().unwrap());
        assert_eq!(minor, 0);

        // OSBuildNumber at offset 0x120 should be 19045
        let build = u16::from_le_bytes(bytes[0x120..0x122].try_into().unwrap());
        assert_eq!(build, 19045);

        // OSPlatformId at offset 0x124 should be 2 (VER_PLATFORM_WIN32_NT)
        let platform = u32::from_le_bytes(bytes[0x124..0x128].try_into().unwrap());
        assert_eq!(platform, 2);
    }

    #[test]
    fn test_peb_custom_values() {
        let mut peb = Peb::new();
        peb.being_debugged = 1;
        peb.image_base_address = 0x0040_0000;
        peb.ldr = 0x5_0000_8000;
        peb.process_parameters = 0x5_0001_0000;
        peb.process_heap = 0x0050_0000;

        let bytes = peb.to_bytes();

        assert_eq!(bytes[0x002], 1);

        let image_base = u64::from_le_bytes(bytes[0x010..0x018].try_into().unwrap());
        assert_eq!(image_base, 0x0040_0000);

        let ldr = u64::from_le_bytes(bytes[0x018..0x020].try_into().unwrap());
        assert_eq!(ldr, 0x5_0000_8000);

        let params = u64::from_le_bytes(bytes[0x020..0x028].try_into().unwrap());
        assert_eq!(params, 0x5_0001_0000);

        let heap = u64::from_le_bytes(bytes[0x030..0x038].try_into().unwrap());
        assert_eq!(heap, 0x0050_0000);
    }

    #[test]
    fn test_peb_size() {
        let peb = Peb::new();
        let bytes = peb.to_bytes();
        assert_eq!(bytes.len(), 0x400);
    }
}
