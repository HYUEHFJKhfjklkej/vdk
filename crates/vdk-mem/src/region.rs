use crate::Protection;

/// The commitment state of a memory region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegionState {
    /// The region is not allocated.
    Free,
    /// The region is reserved but not yet backed by physical storage.
    Reserved,
    /// The region is committed (backed by physical storage / the page file).
    Committed,
}

/// A contiguous region of virtual memory.
#[derive(Debug, Clone)]
pub struct MemoryRegion {
    /// Base virtual address of the region.
    pub base: u64,
    /// Size of the region in bytes.
    pub size: u64,
    /// Protection flags for the region.
    pub protection: Protection,
    /// Commitment state (free, reserved, or committed).
    pub state: RegionState,
    /// Optional label for debugging (e.g. "PE:.text", "stack", "heap").
    pub label: Option<String>,
}

impl MemoryRegion {
    /// Returns the exclusive end address of this region (base + size).
    pub fn end(&self) -> u64 {
        self.base + self.size
    }

    /// Returns `true` if `addr` falls within this region.
    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.base && addr < self.end()
    }

    /// Returns `true` if this region overlaps with the range `[base, base+size)`.
    pub fn overlaps(&self, base: u64, size: u64) -> bool {
        self.base < base + size && base < self.end()
    }
}
