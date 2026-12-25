//! Constant-time comparison of secrets.

use subtle::ConstantTimeEq;

/// Whether `a` equals `b`, in time that depends only on their lengths.
#[must_use]
pub fn eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests {
    #[test]
    fn compares() {
        assert!(super::eq(b"secret", b"secret"));
        assert!(!super::eq(b"secret", b"secreT"));
        assert!(!super::eq(b"secret", b"secre"));
        assert!(super::eq(b"", b""));
    }
}
