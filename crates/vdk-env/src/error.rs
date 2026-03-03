use thiserror::Error;

#[derive(Debug, Error)]
pub enum EnvError {
    #[error("memory error: {0}")]
    Memory(#[from] vdk_mem::MemError),
    #[error("structure too large: {name} needs {needed} bytes")]
    StructureTooLarge { name: String, needed: usize },
    #[error("already initialized")]
    AlreadyInitialized,
}
