/// Errors that can occur while parsing a PE file.
#[derive(Debug, Clone, thiserror::Error)]
pub enum PeError {
    #[error("invalid DOS signature (expected 0x5A4D)")]
    InvalidDosSignature,

    #[error("invalid PE signature (expected 0x00004550)")]
    InvalidPeSignature,

    #[error("invalid optional header magic: 0x{0:04X}")]
    InvalidOptionalHeaderMagic(u16),

    #[error("unsupported machine type: 0x{0:04X}")]
    UnsupportedMachine(u16),

    #[error("section '{name}' is out of bounds")]
    SectionOutOfBounds { name: String },

    #[error("invalid RVA: 0x{0:08X}")]
    InvalidRva(u32),

    #[error("I/O error: {0}")]
    Io(String),

    #[error("buffer too small: needed {needed} bytes, only {available} available")]
    BufferTooSmall { needed: usize, available: usize },
}

impl From<std::io::Error> for PeError {
    fn from(e: std::io::Error) -> Self {
        PeError::Io(e.to_string())
    }
}
