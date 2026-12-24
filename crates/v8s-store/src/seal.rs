/// Encrypts values before they reach the backend.
///
/// An envelope is self-describing: `open` finds the key and algorithm from the
/// envelope alone, so values sealed under older keys stay readable. `path` is
/// the store key and must be bound as associated data.
pub trait Sealer: Send + Sync + 'static {
    fn seal(&self, path: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, SealError>;
    fn open(&self, path: &[u8], envelope: &[u8]) -> Result<Vec<u8>, SealError>;
    /// Whether `envelope` was sealed with anything but the active key and algorithm.
    fn needs_reseal(&self, envelope: &[u8]) -> bool;
}

/// Why a value could not be sealed or opened. Must not carry key material.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct SealError(Box<dyn std::error::Error + Send + Sync>);

impl SealError {
    pub fn new(source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self(source.into())
    }
}
