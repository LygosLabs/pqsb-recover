//! One error type for the crate. Messages say what was wrong and never carry a secret.

/// Everything this crate refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum QsbError {
    /// A label, kind or network this crate does not name.
    #[error("unknown {what}: {value}")]
    Unknown {
        /// What was looked up.
        what: &'static str,
        /// The value given.
        value: String,
    },
    /// A vault index at or above 2^31.
    #[error("vault index {0} is not below 2^31")]
    IndexRange(u32),
    /// A key, layout or set of secrets that breaks the rules of key generation (window separation, distinct and
    /// non-DER commitments, the script limits). Derived secrets never do; secrets from elsewhere can.
    #[error("setup: {0}")]
    Setup(String),
    /// A script that does not decode.
    #[error("script does not decode: {0}")]
    ScriptDecode(String),
    /// A transaction or funding that is not the shape a spend takes.
    #[error("spend shape: {0}")]
    Shape(String),
    /// A solution that does not pass: an opening that misses its window, a pin that cannot be met, too many
    /// arrangements left to a forger, a repeated or out-of-range selection.
    #[error("solution: {0}")]
    Solution(String),
    /// The interpreter gate refused the spend; Core's error name and where.
    #[error("gate: {0}")]
    Gate(String),
    /// Job bytes that do not parse, or that do not match the lock they claim.
    #[error("job: {0}")]
    Job(String),
    /// A checkpoint that does not belong to this job.
    #[error("checkpoint: {0}")]
    Checkpoint(String),
    /// The search cannot run or cannot go on: options out of range, a worker thread that panicked.
    #[error("search: {0}")]
    Search(String),
    /// The operating system gave no randomness.
    #[error("no randomness from the operating system: {0}")]
    Random(String),
    /// A value outside what the arithmetic takes.
    #[error("out of range: {0}")]
    Range(String),
}
