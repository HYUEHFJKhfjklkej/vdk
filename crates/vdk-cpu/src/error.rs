use thiserror::Error;

#[derive(Debug, Error)]
pub enum CpuError {
    #[error("mmap failed: addr={addr:#x}, size={size:#x}")]
    MmapFailed { addr: u64, size: usize },
    #[error("memory error: {0}")]
    Memory(#[from] vdk_mem::MemError),
    #[error("thunk not found for id {0}")]
    ThunkNotFound(u64),
    #[error("execution stopped: {reason}")]
    ExecutionStopped { reason: String },
    #[error("invalid register")]
    InvalidRegister,
}
