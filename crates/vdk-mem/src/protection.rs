use bitflags::bitflags;

bitflags! {
    /// Windows memory protection constants.
    ///
    /// These mirror the `PAGE_*` constants from the Windows API.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Protection: u32 {
        const PAGE_NOACCESS          = 0x01;
        const PAGE_READONLY          = 0x02;
        const PAGE_READWRITE         = 0x04;
        const PAGE_WRITECOPY         = 0x08;
        const PAGE_EXECUTE           = 0x10;
        const PAGE_EXECUTE_READ      = 0x20;
        const PAGE_EXECUTE_READWRITE = 0x40;
        const PAGE_EXECUTE_WRITECOPY = 0x80;
        const PAGE_GUARD             = 0x100;
    }
}

impl Protection {
    /// Returns `true` if the protection flags permit reading.
    pub fn is_readable(&self) -> bool {
        self.intersects(
            Protection::PAGE_READONLY
                | Protection::PAGE_READWRITE
                | Protection::PAGE_WRITECOPY
                | Protection::PAGE_EXECUTE_READ
                | Protection::PAGE_EXECUTE_READWRITE
                | Protection::PAGE_EXECUTE_WRITECOPY,
        )
    }

    /// Returns `true` if the protection flags permit writing.
    pub fn is_writable(&self) -> bool {
        self.intersects(
            Protection::PAGE_READWRITE
                | Protection::PAGE_WRITECOPY
                | Protection::PAGE_EXECUTE_READWRITE
                | Protection::PAGE_EXECUTE_WRITECOPY,
        )
    }

    /// Returns `true` if the protection flags permit execution.
    pub fn is_executable(&self) -> bool {
        self.intersects(
            Protection::PAGE_EXECUTE
                | Protection::PAGE_EXECUTE_READ
                | Protection::PAGE_EXECUTE_READWRITE
                | Protection::PAGE_EXECUTE_WRITECOPY,
        )
    }
}

bitflags! {
    /// Windows memory allocation type constants.
    ///
    /// These mirror the `MEM_*` constants from the Windows API.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AllocationType: u32 {
        const MEM_COMMIT  = 0x1000;
        const MEM_RESERVE = 0x2000;
        const MEM_RELEASE = 0x8000;
        const MEM_FREE    = 0x10000;
    }
}
