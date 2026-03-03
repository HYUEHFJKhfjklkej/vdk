use crate::{AllocationType, MemError, MemoryRegion, Protection, RegionState};

/// A virtual address space composed of non-overlapping memory regions.
///
/// Regions are kept sorted by base address so that free-space searches and
/// overlap checks can be done with a simple linear scan.
pub struct AddressSpace {
    regions: Vec<MemoryRegion>,
    page_size: u64,
}

impl AddressSpace {
    /// Creates a new, empty address space with a 4 KB page size.
    pub fn new() -> Self {
        Self {
            regions: Vec::new(),
            page_size: 0x1000,
        }
    }

    /// Rounds `value` up to the nearest multiple of `self.page_size`.
    fn align_up(&self, value: u64) -> u64 {
        let mask = self.page_size - 1;
        (value + mask) & !mask
    }

    /// Rounds `value` down to the nearest multiple of `self.page_size`.
    fn align_down(&self, value: u64) -> u64 {
        value & !(self.page_size - 1)
    }

    /// Allocates a region in the address space.
    ///
    /// If `address` is `None`, a free region is located automatically.
    /// The requested `size` is rounded up to the next page boundary.
    /// Returns the base address of the allocated region.
    pub fn alloc(
        &mut self,
        address: Option<u64>,
        size: u64,
        alloc_type: AllocationType,
        protection: Protection,
    ) -> Result<u64, MemError> {
        let aligned_size = self.align_up(size);
        if aligned_size == 0 {
            return Err(MemError::InvalidAddress { address: 0 });
        }

        let base = match address {
            Some(addr) => {
                let aligned_addr = self.align_down(addr);
                // Check that the requested range does not overlap any existing region.
                if self
                    .regions
                    .iter()
                    .any(|r| r.overlaps(aligned_addr, aligned_size))
                {
                    return Err(MemError::AddressInUse {
                        address: aligned_addr,
                    });
                }
                aligned_addr
            }
            None => self
                .find_free_region(aligned_size)
                .ok_or(MemError::NoFreeRegion { size: aligned_size })?,
        };

        let state = if alloc_type.contains(AllocationType::MEM_COMMIT) {
            RegionState::Committed
        } else if alloc_type.contains(AllocationType::MEM_RESERVE) {
            RegionState::Reserved
        } else {
            RegionState::Reserved
        };

        let region = MemoryRegion {
            base,
            size: aligned_size,
            protection,
            state,
            label: None,
        };

        self.add_region(region);
        Ok(base)
    }

    /// Frees a region whose base address matches exactly.
    pub fn free(&mut self, address: u64) -> Result<(), MemError> {
        let idx = self
            .regions
            .iter()
            .position(|r| r.base == address)
            .ok_or(MemError::RegionNotFound { address })?;
        self.regions.remove(idx);
        Ok(())
    }

    /// Changes the protection of the region that contains `address`.
    ///
    /// Returns the previous protection flags on success.
    pub fn protect(
        &mut self,
        address: u64,
        _size: u64,
        protection: Protection,
    ) -> Result<Protection, MemError> {
        let region = self
            .regions
            .iter_mut()
            .find(|r| r.contains(address))
            .ok_or(MemError::RegionNotFound { address })?;
        let old = region.protection;
        region.protection = protection;
        Ok(old)
    }

    /// Queries the region that contains the given address.
    pub fn query(&self, address: u64) -> Option<&MemoryRegion> {
        self.regions.iter().find(|r| r.contains(address))
    }

    /// Searches for a gap between existing regions that is large enough to hold
    /// `size` bytes. The search starts at address `0x10000` (above the low 64 KB
    /// null-guard area typical of Windows) and walks the sorted region list.
    ///
    /// Returns the page-aligned base address of the gap, or `None` if no
    /// suitable gap exists.
    pub fn find_free_region(&self, size: u64) -> Option<u64> {
        let aligned_size = self.align_up(size);
        let start: u64 = 0x10000;

        // Work on a sorted copy of bases so we handle any insertion order.
        let mut sorted: Vec<&MemoryRegion> = self.regions.iter().collect();
        sorted.sort_by_key(|r| r.base);

        let mut candidate = self.align_up(start);

        for region in &sorted {
            // Skip regions that end before our candidate.
            if region.end() <= candidate {
                continue;
            }
            // If there is a gap before this region, check if it is large enough.
            if candidate + aligned_size <= region.base {
                return Some(candidate);
            }
            // Move candidate past this region.
            candidate = self.align_up(region.end());
        }

        // Check the space after the last region.
        Some(candidate)
    }

    /// Directly inserts a region, keeping the list sorted by base address.
    ///
    /// This is intended for use by the PE loader and other components that need
    /// to place regions at exact addresses without going through the full
    /// `alloc` path.
    pub fn add_region(&mut self, region: MemoryRegion) {
        let pos = self
            .regions
            .binary_search_by_key(&region.base, |r| r.base)
            .unwrap_or_else(|e| e);
        self.regions.insert(pos, region);
    }

    /// Returns a slice of all tracked regions, sorted by base address.
    pub fn regions(&self) -> &[MemoryRegion] {
        &self.regions
    }
}

impl Default for AddressSpace {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alloc_and_query() {
        let mut space = AddressSpace::new();
        let base = space
            .alloc(
                Some(0x40_0000),
                0x2000,
                AllocationType::MEM_COMMIT,
                Protection::PAGE_READWRITE,
            )
            .expect("alloc should succeed");

        assert_eq!(base, 0x40_0000);

        let region = space.query(0x40_0000).expect("region should exist");
        assert_eq!(region.base, 0x40_0000);
        assert_eq!(region.size, 0x2000);
        assert_eq!(region.protection, Protection::PAGE_READWRITE);
        assert_eq!(region.state, RegionState::Committed);

        // An address in the middle of the region should also resolve.
        let mid = space.query(0x40_0800).expect("mid-region query");
        assert_eq!(mid.base, 0x40_0000);

        // An address outside the region should return None.
        assert!(space.query(0x40_3000).is_none());
    }

    #[test]
    fn find_free_region_between_existing() {
        let mut space = AddressSpace::new();

        // Place two regions with a gap in between.
        space.add_region(MemoryRegion {
            base: 0x10000,
            size: 0x1000,
            protection: Protection::PAGE_READWRITE,
            state: RegionState::Committed,
            label: Some("first".into()),
        });
        space.add_region(MemoryRegion {
            base: 0x20000,
            size: 0x1000,
            protection: Protection::PAGE_READWRITE,
            state: RegionState::Committed,
            label: Some("second".into()),
        });

        // There is a gap from 0x11000..0x20000 (0xF000 bytes).
        let addr = space.find_free_region(0x1000).expect("should find gap");
        assert_eq!(addr, 0x11000);

        // A larger request that does not fit in the first gap should land
        // after the second region.
        let addr_large = space.find_free_region(0x10000).expect("should find gap");
        assert_eq!(addr_large, 0x21000);
    }

    #[test]
    fn free_region() {
        let mut space = AddressSpace::new();
        let base = space
            .alloc(
                Some(0x50_0000),
                0x3000,
                AllocationType::MEM_COMMIT,
                Protection::PAGE_READONLY,
            )
            .expect("alloc");

        assert!(space.query(base).is_some());

        space.free(base).expect("free should succeed");
        assert!(space.query(base).is_none());
    }

    #[test]
    fn double_alloc_fails() {
        let mut space = AddressSpace::new();
        space
            .alloc(
                Some(0x60_0000),
                0x1000,
                AllocationType::MEM_COMMIT,
                Protection::PAGE_READWRITE,
            )
            .expect("first alloc");

        let err = space
            .alloc(
                Some(0x60_0000),
                0x1000,
                AllocationType::MEM_COMMIT,
                Protection::PAGE_READWRITE,
            )
            .expect_err("second alloc at same address should fail");

        match err {
            MemError::AddressInUse { address } => assert_eq!(address, 0x60_0000),
            other => panic!("unexpected error: {:?}", other),
        }
    }

    #[test]
    fn overlapping_alloc_fails() {
        let mut space = AddressSpace::new();
        space
            .alloc(
                Some(0x70_0000),
                0x3000,
                AllocationType::MEM_COMMIT,
                Protection::PAGE_READWRITE,
            )
            .expect("first alloc");

        // Try to allocate a region that overlaps the tail of the first one.
        let err = space
            .alloc(
                Some(0x70_1000),
                0x1000,
                AllocationType::MEM_COMMIT,
                Protection::PAGE_READWRITE,
            )
            .expect_err("overlapping alloc should fail");

        match err {
            MemError::AddressInUse { address } => assert_eq!(address, 0x70_1000),
            other => panic!("unexpected error: {:?}", other),
        }
    }

    #[test]
    fn auto_alloc_finds_free_space() {
        let mut space = AddressSpace::new();

        // Allocate without specifying an address.
        let base = space
            .alloc(
                None,
                0x5000,
                AllocationType::MEM_COMMIT,
                Protection::PAGE_EXECUTE_READ,
            )
            .expect("auto alloc");

        // Should be page-aligned and at or above 0x10000.
        assert!(base >= 0x10000);
        assert_eq!(base % 0x1000, 0);

        let region = space.query(base).expect("region should exist");
        assert_eq!(region.size, 0x5000);
    }

    #[test]
    fn protect_changes_flags() {
        let mut space = AddressSpace::new();
        space
            .alloc(
                Some(0x80_0000),
                0x1000,
                AllocationType::MEM_COMMIT,
                Protection::PAGE_READWRITE,
            )
            .expect("alloc");

        let old = space
            .protect(0x80_0000, 0x1000, Protection::PAGE_READONLY)
            .expect("protect");
        assert_eq!(old, Protection::PAGE_READWRITE);

        let region = space.query(0x80_0000).expect("query");
        assert_eq!(region.protection, Protection::PAGE_READONLY);
    }

    #[test]
    fn reserve_then_commit_semantics() {
        let mut space = AddressSpace::new();
        let base = space
            .alloc(
                Some(0x90_0000),
                0x4000,
                AllocationType::MEM_RESERVE,
                Protection::PAGE_NOACCESS,
            )
            .expect("reserve");

        let region = space.query(base).expect("query");
        assert_eq!(region.state, RegionState::Reserved);
    }
}
