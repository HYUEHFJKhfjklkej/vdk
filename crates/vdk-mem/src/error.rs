/// Errors that can occur during virtual memory operations.
#[derive(Debug, thiserror::Error)]
pub enum MemError {
    #[error("address {address:#x} already allocated")]
    AddressInUse { address: u64 },

    #[error("no free region of size {size:#x}")]
    NoFreeRegion { size: u64 },

    #[error("invalid address {address:#x}")]
    InvalidAddress { address: u64 },

    #[error("region not found at {address:#x}")]
    RegionNotFound { address: u64 },
}
