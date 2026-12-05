//! Domain error types for `reforge`.

use thiserror::Error;

/// Unified result alias for library operations.
pub type Result<T> = std::result::Result<T, ReforgeError>;

/// Top-level library error type covering configuration, LLM protocols,
/// connectors, reverse-engineering triage, tool execution, and storage.
#[derive(Debug, Error)]
pub enum ReforgeError {
    /// Configuration loading, validation, or persistence failure.
    #[error("configuration error: {0}")]
    Config(String),

    /// LLM API communication, authentication, or streaming error.
    #[error("llm provider error ({provider}): {message}")]
    Llm {
        /// Provider identifier.
        provider: String,
        /// Human-readable error detail.
        message: String,
    },

    /// Unified connector parsing, conversion, or bridge failure.
    #[error("connector error: {0}")]
    Connector(String),

    /// Reverse engineering engine or binary inspection error.
    #[error("reverse-engineering engine error: {0}")]
    ReEngine(String),

    /// Tool execution failure.
    #[error("tool execution error ({tool}): {message}")]
    ToolExecution {
        /// Tool name.
        tool: String,
        /// Failure detail.
        message: String,
    },

    /// Operation blocked by the active security profile or user denial.
    #[error("security policy blocked operation: {0}")]
    SecurityDenied(String),

    /// Session storage or export failure.
    #[error("session error: {0}")]
    Session(String),

    /// Operation cancelled by user or timeout.
    #[error("operation cancelled")]
    Cancelled,

    /// Underlying filesystem or process I/O error.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization/deserialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// TOML deserialization error.
    #[error("toml parse error: {0}")]
    TomlDe(#[from] toml::de::Error),

    /// TOML serialization error.
    #[error("toml serialize error: {0}")]
    TomlSer(#[from] toml::ser::Error),

    /// YAML serialization/deserialization error.
    #[error("yaml error: {0}")]
    Yaml(#[from] serde_yaml::Error),
}
