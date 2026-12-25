use bytes::Bytes;

/// Decides what the backend holds for a value, and encrypts it.
///
/// What is stored is self-describing: `open` finds the key and algorithm from the stored
/// bytes alone, so values sealed under older keys stay readable. `path` is the store key;
/// an envelope must bind it as associated data.
pub trait Sealer: Send + Sync + 'static {
    /// The envelope of `plaintext`, or `plaintext` itself where `path` is to be stored in
    /// the clear.
    fn seal(&self, path: &[u8], plaintext: &Bytes) -> Result<Bytes, SealError>;
    fn open(&self, path: &[u8], stored: &Bytes) -> Result<Bytes, SealError>;
    /// Whether [`seal`](Self::seal) would now use another key or algorithm than `stored`
    /// is sealed with, or none, or one where it has none.
    fn needs_reseal(&self, path: &[u8], stored: &[u8]) -> bool;
}

/// Why a value could not be sealed or opened. Must not carry key material.
#[derive(Debug, thiserror::Error)]
pub enum SealError {
    /// Trying again gives the same.
    #[error(transparent)]
    Failed(Box<dyn std::error::Error + Send + Sync>),
    /// Whoever holds the key cannot be reached. Nothing is known to be wrong with the
    /// key or the value, and the same call may succeed later.
    #[error(transparent)]
    Away(Box<dyn std::error::Error + Send + Sync>),
}

impl SealError {
    pub fn new(source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self::Failed(source.into())
    }

    pub fn away(source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self::Away(source.into())
    }
}
