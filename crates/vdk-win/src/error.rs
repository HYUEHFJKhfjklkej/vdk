use thiserror::Error;

#[derive(Debug, Error)]
pub enum WinApiError {
    #[error("cpu error: {0}")]
    Cpu(#[from] vdk_cpu::CpuError),
    #[error("memory error: {0}")]
    Memory(#[from] vdk_mem::MemError),
    #[error("fs error: {0}")]
    Fs(#[from] vdk_fs::FsError),
    #[error("registry error: {0}")]
    Registry(#[from] vdk_registry::RegistryError),
    #[error("unknown api: {dll}!{name}")]
    UnknownApi { dll: String, name: String },
    #[error("invalid handle: {0:#x}")]
    InvalidHandle(u64),
}
