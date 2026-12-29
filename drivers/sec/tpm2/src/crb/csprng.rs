//! FIPS 180-4 SHA-256 and reseedable ChaCha20/SHA-256 CSPRNG fallback.

use core::sync::atomic::{AtomicUsize, Ordering};
use kernel_driver_kit::sec_crtp::chacha20_xor;

static CSPRNG_INSTANCE_SEQ: AtomicUsize = AtomicUsize::new(1);

/// FIPS 180-4 SHA-256 implementation (`no_std`, zero allocations).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha256_chunks(&[data])
}

/// Computes SHA-256 over a sequence of slices without allocating.
pub fn sha256_chunks(chunks: &[&[u8]]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let compress = |state: &mut [u32; 8], block: &[u8; 64]| {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(hh);
    };

    let mut buf = [0u8; 64];
    let mut buf_len = 0usize;
    let mut total_bits = 0u64;

    for chunk in chunks {
        total_bits = total_bits.wrapping_add((chunk.len() as u64) * 8);
        let mut off = 0usize;
        while off < chunk.len() {
            let take = (64 - buf_len).min(chunk.len() - off);
            buf[buf_len..buf_len + take].copy_from_slice(&chunk[off..off + take]);
            buf_len += take;
            off += take;
            if buf_len == 64 {
                compress(&mut h, &buf);
                buf_len = 0;
            }
        }
    }

    buf[buf_len] = 0x80;
    buf_len += 1;
    if buf_len > 56 {
        for b in &mut buf[buf_len..64] {
            *b = 0;
        }
        compress(&mut h, &buf);
        buf_len = 0;
    }
    for b in &mut buf[buf_len..56] {
        *b = 0;
    }
    buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
    compress(&mut h, &buf);

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

/// Reseedable ChaCha20/SHA-256 CSPRNG with fast-key-erasure backtracking resistance.
#[derive(Clone)]
pub struct ChaChaShaCsprng {
    key: [u8; 32],
    nonce_salt: [u8; 12],
    counter: u64,
    reseed_count: u64,
    seeded: bool,
}

impl ChaChaShaCsprng {
    /// Initializes a domain-separated CSPRNG instance (marked unseeded until `seed_entropy`).
    pub fn new(domain: &[u8]) -> Self {
        let seq = CSPRNG_INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed) as u64;
        let stack_addr = (&seq as *const u64 as usize) as u64;
        let key = sha256_chunks(&[
            b"dinoforge-chacha-sha256-init-v1",
            domain,
            &seq.to_le_bytes(),
            &stack_addr.to_le_bytes(),
        ]);
        let salt_digest = sha256_chunks(&[b"dinoforge-chacha-nonce-init-v1", &key]);
        let mut nonce_salt = [0u8; 12];
        nonce_salt.copy_from_slice(&salt_digest[..12]);
        Self {
            key,
            nonce_salt,
            counter: 0,
            reseed_count: 0,
            seeded: false,
        }
    }

    /// Mixes external boot/timer/CPU/hardware entropy into the CSPRNG state.
    pub fn seed_entropy(&mut self, seed: &[u8]) {
        self.reseed_count = self.reseed_count.wrapping_add(1);
        let new_key = sha256_chunks(&[
            b"dinoforge-chacha-sha256-reseed-v1",
            &self.key,
            &self.reseed_count.to_le_bytes(),
            &self.counter.to_le_bytes(),
            seed,
        ]);
        let salt_digest = sha256_chunks(&[
            b"dinoforge-chacha-nonce-reseed-v1",
            &new_key,
            &self.nonce_salt,
            seed,
        ]);
        self.key = new_key;
        self.nonce_salt.copy_from_slice(&salt_digest[..12]);
        self.seeded = true;
    }

    pub const fn is_seeded(&self) -> bool {
        self.seeded
    }

    /// Generates 32 cryptographically strong bytes and ratchets the key for forward secrecy.
    pub fn next_32(&mut self) -> [u8; 32] {
        self.counter = self.counter.wrapping_add(1);
        let ctr_bytes = self.counter.to_le_bytes();
        let mut nonce = self.nonce_salt;
        for i in 0..8 {
            nonce[4 + i] ^= ctr_bytes[i];
        }
        let mut block = [0u8; 64];
        chacha20_xor(&self.key, &nonce, 1, &mut block);
        let mut out = [0u8; 32];
        out.copy_from_slice(&block[..32]);
        self.key.copy_from_slice(&block[32..64]);
        for b in &mut block {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        out
    }
}
