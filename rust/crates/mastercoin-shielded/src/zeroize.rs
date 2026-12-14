//! Zero-dependency volatile memory scrubbing (`Drop` zeroization) and constant-time
//! comparison helpers for secret-bearing types (Phase 4 security gate P4-F8).
//!
//! Uses `core::ptr::write_volatile` followed by `compiler_fence(Ordering::SeqCst)` so
//! LLVM dead-store elimination cannot elide secret wiping when keys or blindings go
//! out of scope.

use core::fmt;
use core::ptr::write_volatile;
use core::sync::atomic::{compiler_fence, Ordering};

use crate::secp256k1::Scalar;

/// Scrub a mutable byte slice with volatile zero writes.
#[inline(never)]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, uniquely borrowed pointer to a `u8`.
        unsafe { write_volatile(b, 0u8) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Scrub a mutable `u64` limb slice with volatile zero writes.
#[inline(never)]
pub fn zeroize_u64s(limbs: &mut [u64]) {
    for w in limbs.iter_mut() {
        // SAFETY: `w` is a valid, aligned, uniquely borrowed pointer to a `u64`.
        unsafe { write_volatile(w, 0u64) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Constant-time byte-slice equality (no early exit on mismatch).
#[inline(never)]
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

/// Fixed-size secret byte buffer that scrubs itself with volatile writes on `Drop`
/// and prints `[redacted]` in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretBytes<const N: usize> {
    inner: [u8; N],
}

impl<const N: usize> SecretBytes<N> {
    pub fn new(bytes: [u8; N]) -> Self {
        Self { inner: bytes }
    }

    pub fn as_bytes(&self) -> &[u8; N] {
        &self.inner
    }

    pub fn zeroize(&mut self) {
        zeroize_bytes(&mut self.inner);
    }
}

impl<const N: usize> Drop for SecretBytes<N> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes<{N}>([redacted])")
    }
}

/// Secret secp256k1 scalar wrapper that scrubs its limbs via volatile writes on `Drop`
/// and redacts itself in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretScalar {
    inner: Scalar,
}

impl SecretScalar {
    pub fn new(scalar: Scalar) -> Self {
        Self { inner: scalar }
    }

    pub fn from_be_bytes_exact(bytes: &[u8; 32]) -> Option<Self> {
        Scalar::from_be_bytes_exact(bytes).map(Self::new)
    }

    pub fn expose(&self) -> Scalar {
        self.inner
    }

    pub fn zeroize(&mut self) {
        zeroize_u64s(&mut self.inner.0);
    }
}

impl Drop for SecretScalar {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for SecretScalar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretScalar([redacted])")
    }
}
