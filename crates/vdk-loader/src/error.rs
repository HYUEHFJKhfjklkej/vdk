use thiserror::Error;

#[derive(Debug, Error)]
pub enum LoaderError {
    #[error("PE parse error: {0}")]
    Pe(#[from] vdk_pe::PeError),
    #[error("CPU error: {0}")]
    Cpu(#[from] vdk_cpu::CpuError),
    #[error("Memory error: {0}")]
    Memory(#[from] vdk_mem::MemError),
    #[error("unsupported relocation type: {0}")]
    UnsupportedRelocation(String),
    #[error("import not resolved: {dll}!{name}")]
    UnresolvedImport { dll: String, name: String },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}
