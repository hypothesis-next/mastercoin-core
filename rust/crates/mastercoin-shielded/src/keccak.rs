//! Pure-Rust NIST FIPS 202 Keccak-f[1600]: SHA3-256, SHA3-512, SHAKE128, SHAKE256.

const RC: [u64; 24] = [
    0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808a, 0x8000_0000_8000_8000,
    0x0000_0000_0000_808b, 0x0000_0000_8000_0001, 0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
    0x0000_0000_0000_008a, 0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
    0x0000_0000_8000_808b, 0x8000_0000_0000_008b, 0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
    0x8000_0000_0000_8002, 0x8000_0000_0000_0080, 0x0000_0000_0000_800a, 0x8000_0000_8000_000a,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
];

const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &RC {
        // Theta
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + 5 * y] ^= d;
            }
        }

        // Rho and Pi
        let mut cur = state[1];
        for i in 0..24 {
            let j = PI[i];
            let tmp = state[j];
            state[j] = cur.rotate_left(RHO[i]);
            cur = tmp;
        }

        // Chi
        for y in 0..5 {
            let base = 5 * y;
            let t = [
                state[base],
                state[base + 1],
                state[base + 2],
                state[base + 3],
                state[base + 4],
            ];
            for x in 0..5 {
                state[base + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
        }

        // Iota
        state[0] ^= rc;
    }
}

fn sponge(rate: usize, pad_byte: u8, input: &[u8], out_len: usize) -> Vec<u8> {
    let mut state = [0u64; 25];
    let mut block = [0u8; 200];

    let mut pos = 0;
    while pos + rate <= input.len() {
        for i in 0..(rate / 8) {
            let off = pos + i * 8;
            let lane = u64::from_le_bytes([
                input[off],
                input[off + 1],
                input[off + 2],
                input[off + 3],
                input[off + 4],
                input[off + 5],
                input[off + 6],
                input[off + 7],
            ]);
            state[i] ^= lane;
        }
        keccak_f1600(&mut state);
        pos += rate;
    }

    let rem = &input[pos..];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] ^= pad_byte;
    block[rate - 1] ^= 0x80;

    for i in 0..(rate / 8) {
        let off = i * 8;
        let lane = u64::from_le_bytes([
            block[off],
            block[off + 1],
            block[off + 2],
            block[off + 3],
            block[off + 4],
            block[off + 5],
            block[off + 6],
            block[off + 7],
        ]);
        state[i] ^= lane;
    }
    keccak_f1600(&mut state);

    let mut out = Vec::with_capacity(out_len);
    while out.len() < out_len {
        for i in 0..(rate / 8) {
            let bytes = state[i].to_le_bytes();
            let take = (out_len - out.len()).min(8);
            out.extend_from_slice(&bytes[..take]);
            if out.len() == out_len {
                break;
            }
        }
        if out.len() < out_len {
            keccak_f1600(&mut state);
        }
    }
    // Scrub sponge state and padding block so secret inputs (keys/seeds/KDF) do not linger on stack.
    for lane in &mut state {
        // SAFETY: `lane` is a valid, aligned, uniquely borrowed `&mut u64`.
        unsafe { core::ptr::write_volatile(lane, 0u64) };
    }
    for byte in &mut block {
        // SAFETY: `byte` is a valid, aligned, uniquely borrowed `&mut u8`.
        unsafe { core::ptr::write_volatile(byte, 0u8) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    out
}

/// Streaming FIPS 202 SHAKE128 extendable-output function (rate = 168 bytes).
///
/// Used by FIPS 203 ML-KEM `SampleNTT` (Algorithm 7) so rejection sampling
/// can squeeze an unbounded number of XOF blocks without a fixed buffer limit.
pub struct Shake128Xof {
    state: [u64; 25],
    buf: [u8; 168],
    pos: usize,
}

impl Shake128Xof {
    const RATE: usize = 168;

    pub fn new(input: &[u8]) -> Self {
        let mut state = [0u64; 25];
        let mut block = [0u8; Self::RATE];

        let mut pos = 0;
        while pos + Self::RATE <= input.len() {
            for i in 0..(Self::RATE / 8) {
                let off = pos + i * 8;
                let lane = u64::from_le_bytes([
                    input[off],
                    input[off + 1],
                    input[off + 2],
                    input[off + 3],
                    input[off + 4],
                    input[off + 5],
                    input[off + 6],
                    input[off + 7],
                ]);
                state[i] ^= lane;
            }
            keccak_f1600(&mut state);
            pos += Self::RATE;
        }

        let rem = &input[pos..];
        block[..rem.len()].copy_from_slice(rem);
        block[rem.len()] ^= 0x1f;
        block[Self::RATE - 1] ^= 0x80;

        for i in 0..(Self::RATE / 8) {
            let off = i * 8;
            let lane = u64::from_le_bytes([
                block[off],
                block[off + 1],
                block[off + 2],
                block[off + 3],
                block[off + 4],
                block[off + 5],
                block[off + 6],
                block[off + 7],
            ]);
            state[i] ^= lane;
        }
        keccak_f1600(&mut state);

        let mut xof = Self {
            state,
            buf: [0u8; Self::RATE],
            pos: 0,
        };
        xof.fill_buf();
        xof
    }

    fn fill_buf(&mut self) {
        for i in 0..(Self::RATE / 8) {
            self.buf[i * 8..(i + 1) * 8].copy_from_slice(&self.state[i].to_le_bytes());
        }
        self.pos = 0;
    }

    pub fn squeeze(&mut self, out: &mut [u8]) {
        let mut written = 0;
        while written < out.len() {
            if self.pos == Self::RATE {
                keccak_f1600(&mut self.state);
                self.fill_buf();
            }
            let take = (out.len() - written).min(Self::RATE - self.pos);
            out[written..written + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            written += take;
        }
    }
}

impl Drop for Shake128Xof {
    fn drop(&mut self) {
        for lane in &mut self.state {
            unsafe { core::ptr::write_volatile(lane, 0u64) };
        }
        for b in &mut self.buf {
            unsafe { core::ptr::write_volatile(b, 0u8) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

pub fn sha3_256(input: &[u8]) -> [u8; 32] {
    let v = sponge(136, 0x06, input, 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
}

pub fn sha3_512(input: &[u8]) -> [u8; 64] {
    let v = sponge(72, 0x06, input, 64);
    let mut out = [0u8; 64];
    out.copy_from_slice(&v);
    out
}

pub fn shake128(input: &[u8], out_len: usize) -> Vec<u8> {
    sponge(168, 0x1f, input, out_len)
}

pub fn shake256(input: &[u8], out_len: usize) -> Vec<u8> {
    sponge(136, 0x1f, input, out_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    #[test]
    fn test_fips202_vectors() {
        assert_eq!(
            hex(&sha3_256(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            hex(&sha3_256(b"abc")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            hex(&sha3_512(b"abc")),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
        assert_eq!(
            hex(&shake128(b"abc", 16)),
            "5881092dd818bf5cf8a3ddb793fbcba7"
        );
        assert_eq!(
            hex(&shake256(b"abc", 16)),
            "483366601360a8771c6863080cc4114d"
        );
        // Rate-1 (135 B: pad_byte ^ 0x80 share last byte), exact rate (136 B), and multi-block squeeze (200 B > 136 B)
        assert_eq!(
            hex(&sha3_256(&[b'a'; 135])),
            "8094bb53c44cfb1e67b7c30447f9a1c33696d2463ecc1d9c92538913392843c9"
        );
        assert_eq!(
            hex(&sha3_256(&[b'a'; 136])),
            "3fc5559f14db8e453a0a3091edbd2bc25e11528d81c66fa570a4efdcc2695ee1"
        );
        let squeezed = shake256(b"abc", 200);
        assert_eq!(
            hex(&squeezed[184..200]),
            "e6f3b5d710ed3b677513771af6bfe119"
        );
    }
}
