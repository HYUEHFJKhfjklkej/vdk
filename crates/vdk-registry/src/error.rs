#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("key not found: {path}")]
    KeyNotFound { path: String },
    #[error("value not found: {name} in {path}")]
    ValueNotFound { name: String, path: String },
    #[error("invalid hive: {name}")]
    InvalidHive { name: String },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}
