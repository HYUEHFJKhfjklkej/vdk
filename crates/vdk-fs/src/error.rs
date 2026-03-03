#[derive(Debug, thiserror::Error)]
pub enum FsError {
    #[error("file not found: {path}")]
    FileNotFound { path: String },
    #[error("access denied: {path}")]
    AccessDenied { path: String },
    #[error("invalid path: {path}")]
    InvalidPath { path: String },
    #[error("drive not mounted: {drive}")]
    DriveNotMounted { drive: char },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}
