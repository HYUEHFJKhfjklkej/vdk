/// Base address for TEB
pub const TEB_BASE: u64 = 0x5_0000_4000;
/// Size of TEB allocation (aligned to 16KB page on Apple Silicon)
pub const TEB_SIZE: usize = 0x4000;

/// Simplified TEB structure for x86_64.
/// In Windows x64, GS:[0x30] points to TEB itself, GS:[0x60] points to PEB.
#[derive(Debug, Clone)]
pub struct Teb {
    pub seh_frame: u64,        // offset 0x000: current SEH frame
    pub stack_base: u64,       // offset 0x008: top of stack
    pub stack_limit: u64,      // offset 0x010: bottom of stack
    pub teb_address: u64,      // offset 0x030: self-pointer (NtTib.Self)
    pub peb_address: u64,      // offset 0x060: pointer to PEB
    pub thread_id: u32,        // offset 0x048: thread ID
    pub process_id: u32,       // offset 0x040: process ID
    pub last_error: u32,       // offset 0x068: last error value
    pub tls_slots: [u64; 64],  // offset 0x1480: TLS slot array
}

impl Teb {
    pub fn new(teb_addr: u64, peb_addr: u64) -> Self {
        Self {
            seh_frame: u64::MAX, // -1 = no handler
            stack_base: 0,
            stack_limit: 0,
            teb_address: teb_addr,
            peb_address: peb_addr,
            thread_id: 1,
            process_id: 0x1000,
            last_error: 0,
            tls_slots: [0u64; 64],
        }
    }

    /// Serialize TEB to bytes (for writing into emulated memory)
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = vec![0u8; TEB_SIZE];
        // offset 0x000: ExceptionList (SEH)
        buf[0x000..0x008].copy_from_slice(&self.seh_frame.to_le_bytes());
        // offset 0x008: StackBase
        buf[0x008..0x010].copy_from_slice(&self.stack_base.to_le_bytes());
        // offset 0x010: StackLimit
        buf[0x010..0x018].copy_from_slice(&self.stack_limit.to_le_bytes());
        // offset 0x030: Self (NtTib.Self)
        buf[0x030..0x038].copy_from_slice(&self.teb_address.to_le_bytes());
        // offset 0x040: ProcessId
        buf[0x040..0x044].copy_from_slice(&self.process_id.to_le_bytes());
        // offset 0x048: ThreadId
        buf[0x048..0x04C].copy_from_slice(&self.thread_id.to_le_bytes());
        // offset 0x058: ThreadLocalStoragePointer — points to TLS slot array
        // We place a small TLS pointer array at TEB + 0x0800
        let tls_array_addr = self.teb_address + 0x0800;
        buf[0x058..0x060].copy_from_slice(&tls_array_addr.to_le_bytes());
        // offset 0x060: Peb
        buf[0x060..0x068].copy_from_slice(&self.peb_address.to_le_bytes());
        // offset 0x068: LastErrorValue
        buf[0x068..0x06C].copy_from_slice(&self.last_error.to_le_bytes());

        // Initialize the TLS pointer array at offset 0x0800
        // Each entry is a pointer (8 bytes). We pre-allocate space for 64 TLS indices.
        // The TLS directory index (from PE's TLS directory) indexes into this array.
        // Each entry points to the module's TLS data block.
        // For now, all entries point to a zeroed TLS data area at TEB + 0x0A00.
        let tls_data_addr = self.teb_address + 0x0A00;
        for i in 0..64 {
            let off = 0x0800 + i * 8;
            if off + 8 <= buf.len() {
                buf[off..off + 8].copy_from_slice(&tls_data_addr.to_le_bytes());
            }
        }

        buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_teb_self_pointer() {
        let teb = Teb::new(TEB_BASE, 0x5_0000_0000);
        let bytes = teb.to_bytes();

        // GS:[0x30] should point to TEB itself
        let self_ptr = u64::from_le_bytes(bytes[0x030..0x038].try_into().unwrap());
        assert_eq!(self_ptr, TEB_BASE);
    }

    #[test]
    fn test_teb_peb_pointer() {
        let peb_addr = 0x5_0000_0000u64;
        let teb = Teb::new(TEB_BASE, peb_addr);
        let bytes = teb.to_bytes();

        // GS:[0x60] should point to PEB
        let peb_ptr = u64::from_le_bytes(bytes[0x060..0x068].try_into().unwrap());
        assert_eq!(peb_ptr, peb_addr);
    }

    #[test]
    fn test_teb_seh_default() {
        let teb = Teb::new(TEB_BASE, 0);
        let bytes = teb.to_bytes();

        // SEH frame at offset 0x000 should be u64::MAX (no handler)
        let seh = u64::from_le_bytes(bytes[0x000..0x008].try_into().unwrap());
        assert_eq!(seh, u64::MAX);
    }

    #[test]
    fn test_teb_stack_fields() {
        let mut teb = Teb::new(TEB_BASE, 0);
        teb.stack_base = 0x0030_0000;
        teb.stack_limit = 0x002F_0000;

        let bytes = teb.to_bytes();

        let base = u64::from_le_bytes(bytes[0x008..0x010].try_into().unwrap());
        assert_eq!(base, 0x0030_0000);

        let limit = u64::from_le_bytes(bytes[0x010..0x018].try_into().unwrap());
        assert_eq!(limit, 0x002F_0000);
    }

    #[test]
    fn test_teb_ids() {
        let teb = Teb::new(TEB_BASE, 0);
        let bytes = teb.to_bytes();

        let pid = u32::from_le_bytes(bytes[0x040..0x044].try_into().unwrap());
        assert_eq!(pid, 0x1000);

        let tid = u32::from_le_bytes(bytes[0x048..0x04C].try_into().unwrap());
        assert_eq!(tid, 1);
    }

    #[test]
    fn test_teb_size() {
        let teb = Teb::new(TEB_BASE, 0);
        let bytes = teb.to_bytes();
        assert_eq!(bytes.len(), TEB_SIZE);
    }
}
