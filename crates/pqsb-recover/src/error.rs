use thiserror::Error;

/// Unified error type for `pqsb-recover`.
#[derive(Debug, Error)]
pub enum RecoverError {
    #[error("invalid seed or mnemonic: {0}")]
    Seed(String),

    #[error("invalid argument: {0}")]
    InvalidInput(String),

    #[error("network mismatch: {0}")]
    NetworkMismatch(String),

    #[error("vault is already burned/spent: {0}")]
    VaultBurned(String),

    #[error("vault safety check failed: {0}")]
    SafetyCheck(String),

    #[error("one or more doctor checks failed")]
    DoctorFailed,

    #[error("chain backend error: {0}")]
    Chain(String),

    #[error("miner relay error: {0}")]
    Relay(String),

    #[error("local state ledger error: {0}")]
    Ledger(String),

    #[error("operation cancelled")]
    Cancelled,

    #[error("search cancelled after {tries} tries (checkpoint saved)")]
    SearchCancelled { tries: u64 },

    #[error("search exhausted after {tries} tries without finding a valid spend")]
    SearchExhausted { tries: u64 },

    #[error("PQSB core error: {0}")]
    Qsb(#[from] lygos_qsb::QsbError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, RecoverError>;
