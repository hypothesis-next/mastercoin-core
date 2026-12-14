//! Zero-dependency volatile memory scrubbing (`Drop` zeroization) and constant-time
//! comparison helpers for secret-bearing types (Phase 4 security gate P4-F8).
//!
//! Uses `core::ptr::write_volatile` followed by `compiler_fence(Ordering::SeqCst)` so
//! LLVM dead-store elimination cannot elide secret wiping when keys or blindings go
//! out of scope. Secret wrappers (`SecretBytes`, `SecretScalar`) heap-box their inner
//! storage so moving the wrapper only moves a pointer (avoiding stale stack copies
//! across moves) and implement constant-time `PartialEq` instead of derived
//! short-circuiting equality.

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

/// Straight-line branchless constant-time 4-limb (`[u64; 4]`) equality (0 conditional jumps).
#[inline(never)]
pub fn ct_eq_u64s(a: &[u64; 4], b: &[u64; 4]) -> bool {
    let diff = (a[0] ^ b[0]) | (a[1] ^ b[1]) | (a[2] ^ b[2]) | (a[3] ^ b[3]);
    let nz = (diff | diff.wrapping_neg()) >> 63;
    core::hint::black_box(nz) == 0
}

/// Fixed-size secret byte buffer stored at a single heap-boxed address so moves do not
/// scatter copies across stack frames, scrubs itself in place with volatile writes on
/// `Drop`, compares in constant time (`PartialEq`), and prints `[redacted]` in `Debug`.
pub struct SecretBytes<const N: usize> {
    inner: Box<[u8; N]>,
}

impl<const N: usize> SecretBytes<N> {
    pub fn new(mut bytes: [u8; N]) -> Self {
        let mut inner = Box::new([0u8; N]);
        inner.copy_from_slice(&bytes);
        zeroize_bytes(&mut bytes);
        Self { inner }
    }

    pub fn as_bytes(&self) -> &[u8; N] {
        &self.inner
    }

    pub fn zeroize(&mut self) {
        zeroize_bytes(&mut *self.inner);
    }
}

impl<const N: usize> Clone for SecretBytes<N> {
    fn clone(&self) -> Self {
        let mut inner = Box::new([0u8; N]);
        inner.copy_from_slice(&*self.inner);
        Self { inner }
    }
}

impl<const N: usize> PartialEq for SecretBytes<N> {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_bytes(&*self.inner, &*other.inner)
    }
}

impl<const N: usize> Eq for SecretBytes<N> {}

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

/// Secret secp256k1 scalar wrapper stored at a single heap-boxed address so moves do not
/// scatter copies across stack frames, scrubs its limbs via volatile writes on `Drop`,
/// compares in constant time (`PartialEq`), and redacts itself in `Debug`.
pub struct SecretScalar {
    inner: Box<Scalar>,
}

impl SecretScalar {
    pub fn new(mut scalar: Scalar) -> Self {
        let mut inner = Box::new(Scalar([0u64; 4]));
        inner.0.copy_from_slice(&scalar.0);
        zeroize_u64s(&mut scalar.0);
        Self { inner }
    }

    pub fn from_be_bytes_exact(bytes: &[u8; 32]) -> Option<Self> {
        Scalar::from_be_bytes_exact(bytes).map(Self::new)
    }

    /// Borrow the underlying scalar without creating an un-zeroized stack copy.
    pub fn expose_ref(&self) -> &Scalar {
        &self.inner
    }

    pub fn zeroize(&mut self) {
        zeroize_u64s(&mut self.inner.0);
    }
}

impl Clone for SecretScalar {
    fn clone(&self) -> Self {
        let mut inner = Box::new(Scalar([0u64; 4]));
        inner.0.copy_from_slice(&self.inner.0);
        Self { inner }
    }
}

impl PartialEq for SecretScalar {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_u64s(&self.inner.0, &other.inner.0)
    }
}

impl Eq for SecretScalar {}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_wrappers_keep_stable_heap_address_across_moves_and_ct_eq() {
        let sb1 = SecretBytes::new([0xAAu8; 32]);
        let ptr_before = sb1.as_bytes().as_ptr();
        let move_fn = |s: SecretBytes<32>| s;
        let mut sb_moved = move_fn(sb1);
        assert_eq!(
            sb_moved.as_bytes().as_ptr(),
            ptr_before,
            "moving SecretBytes must not relocate secret bytes onto a new stack slot"
        );
        let sb_same = SecretBytes::new([0xAAu8; 32]);
        let mut diff_bytes = [0xAAu8; 32];
        diff_bytes[31] = 0xAB;
        let sb_diff = SecretBytes::new(diff_bytes);
        assert_eq!(sb_moved, sb_same);
        assert_ne!(sb_moved, sb_diff);
        sb_moved.zeroize();
        assert_eq!(sb_moved.as_bytes(), &[0u8; 32]);
        assert_eq!(format!("{:?}", sb_moved), "SecretBytes<32>([redacted])");

        let ss1 = SecretScalar::new(Scalar::from_u64(0x1234_5678));
        let s_ptr_before = ss1.expose_ref() as *const Scalar;
        let move_sc = |s: SecretScalar| s;
        let mut ss_moved = move_sc(ss1);
        assert_eq!(
            ss_moved.expose_ref() as *const Scalar,
            s_ptr_before,
            "moving SecretScalar must keep a single stable heap address"
        );
        assert_eq!(ss_moved, SecretScalar::new(Scalar::from_u64(0x1234_5678)));
        assert_ne!(ss_moved, SecretScalar::new(Scalar::from_u64(0x1234_5679)));
        assert!(ct_eq_u64s(&[1, 2, 3, 4], &[1, 2, 3, 4]));
        assert!(!ct_eq_u64s(&[1, 2, 3, 4], &[1, 2, 3, 5]));
        let ss_cloned = ss_moved.clone();
        assert_ne!(
            ss_cloned.expose_ref() as *const Scalar,
            ss_moved.expose_ref() as *const Scalar
        );
        assert_eq!(ss_cloned, ss_moved);
        ss_moved.zeroize();
        assert_eq!(ss_moved.expose_ref().0, [0u64; 4]);
        assert_eq!(format!("{:?}", ss_moved), "SecretScalar([redacted])");
    }
}
