//! Pure-Rust `#![no_std]` SHA-256, HMAC-SHA256, PBKDF2-HMAC-SHA256, PRF-384, PTK, and CCMP/GCMP framing.

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[derive(Clone)]
struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    const fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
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

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let blk = self.buf;
                self.compress(&blk);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[..64]);
            self.compress(&blk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let blk = self.buf;
            self.compress(&blk);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.buf;
        self.compress(&blk);

        let mut out = [0u8; 32];
        for (i, &word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Computes FIPS 180-4 SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Computes RFC 2104 HMAC-SHA256 over multiple message chunks.
pub fn hmac_sha256_chunks(key: &[u8], chunks: &[&[u8]]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hk = sha256(key);
        k_block[..32].copy_from_slice(&hk);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    for &c in chunks {
        inner.update(c);
    }
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

/// Computes RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    hmac_sha256_chunks(key, &[msg])
}

/// Derives a 32-byte Pairwise Master Key (PMK) using PBKDF2-HMAC-SHA256 (RFC 2898 / 802.11i).
pub fn pbkdf2_hmac_sha256(passphrase: &[u8], ssid: &[u8], iterations: u32) -> [u8; 32] {
    let iters = iterations.max(1);
    let mut u = hmac_sha256_chunks(passphrase, &[ssid, &1u32.to_be_bytes()]);
    let mut out = u;
    for _ in 1..iters {
        u = hmac_sha256(passphrase, &u);
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    out
}

/// IEEE 802.11i KDF / PRF-384 using HMAC-SHA256 (outputs 48 bytes: KCK[16] || KEK[16] || TK[16]).
pub fn prf_384(pmk: &[u8; 32], label: &[u8], context: &[u8]) -> [u8; 48] {
    let mut out = [0u8; 48];
    let bits_le = 384u16.to_le_bytes();
    let b1 = hmac_sha256_chunks(pmk, &[&1u16.to_le_bytes(), label, context, &bits_le]);
    let b2 = hmac_sha256_chunks(pmk, &[&2u16.to_le_bytes(), label, context, &bits_le]);
    out[0..32].copy_from_slice(&b1);
    out[32..48].copy_from_slice(&b2[..16]);
    out
}

/// Pairwise Transient Key (PTK) derived during the 802.11i 4-way handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ptk {
    pub kck: [u8; 16],
    pub kek: [u8; 16],
    pub tk: [u8; 32],
}

/// Derives PTK (KCK, KEK, TK) from PMK, authenticator MAC (`aa`), supplicant MAC (`spa`),
/// `anonce`, and `snonce` per IEEE 802.11-2020 §12.7.1.3.
pub fn derive_ptk(
    pmk: &[u8; 32],
    aa: [u8; 6],
    spa: [u8; 6],
    anonce: &[u8; 32],
    snonce: &[u8; 32],
) -> Ptk {
    let mut ctx = [0u8; 76];
    let (min_mac, max_mac) = if aa <= spa { (aa, spa) } else { (spa, aa) };
    let (min_n, max_n) = if anonce <= snonce {
        (anonce, snonce)
    } else {
        (snonce, anonce)
    };
    ctx[0..6].copy_from_slice(&min_mac);
    ctx[6..12].copy_from_slice(&max_mac);
    ctx[12..44].copy_from_slice(min_n);
    ctx[44..76].copy_from_slice(max_n);

    let p384 = prf_384(pmk, b"Pairwise key expansion", &ctx);
    let mut kck = [0u8; 16];
    let mut kek = [0u8; 16];
    let mut tk = [0u8; 32];
    kck.copy_from_slice(&p384[0..16]);
    kek.copy_from_slice(&p384[16..32]);
    tk[0..16].copy_from_slice(&p384[32..48]);
    let b3 = hmac_sha256_chunks(
        pmk,
        &[
            &3u16.to_le_bytes(),
            b"Pairwise key expansion",
            &ctx,
            &512u16.to_le_bytes(),
        ],
    );
    tk[16..32].copy_from_slice(&b3[..16]);
    Ptk { kck, kek, tk }
}

/// 8-byte CCMP/GCMP MAC header carrying 48-bit Packet Number (`PN0..PN5`), `ExtIV=1`, and `KeyID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CcmpGcmpHeader {
    pub pn: u64,
    pub key_id: u8,
}

impl CcmpGcmpHeader {
    pub const LEN: usize = 8;

    pub fn encode(&self) -> [u8; 8] {
        [
            (self.pn & 0xFF) as u8,
            ((self.pn >> 8) & 0xFF) as u8,
            0x00,
            ((self.key_id & 0x03) << 6) | 0x20,
            ((self.pn >> 16) & 0xFF) as u8,
            ((self.pn >> 24) & 0xFF) as u8,
            ((self.pn >> 32) & 0xFF) as u8,
            ((self.pn >> 40) & 0xFF) as u8,
        ]
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 8 || (raw[3] & 0x20) == 0 {
            return None;
        }
        let pn = (raw[0] as u64)
            | ((raw[1] as u64) << 8)
            | ((raw[4] as u64) << 16)
            | ((raw[5] as u64) << 24)
            | ((raw[6] as u64) << 32)
            | ((raw[7] as u64) << 40);
        Some(Self {
            pn,
            key_id: (raw[3] >> 6) & 0x03,
        })
    }
}
