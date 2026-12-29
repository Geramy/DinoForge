//! Pure `no_std` RFC 8439 Section 2.5 Poly1305 one-time authenticator.

/// Streaming RFC 8439 Section 2.5 Poly1305 authenticator using five 26-bit limbs
/// and `u128` multiply-accumulate arithmetic modulo `2^130 - 5`.
pub struct Poly1305 {
    r: [u64; 5],
    s: [u64; 4], // 5 * r[1..5]
    h: [u64; 5],
    pad_s: u128,
    buf: [u8; 16],
    buf_len: usize,
}

impl Poly1305 {
    /// Initializes Poly1305 from a 32-byte one-time key `(r || s)`.
    pub fn new(key: &[u8; 32]) -> Self {
        let mut r_bytes = [0u8; 16];
        r_bytes.copy_from_slice(&key[..16]);
        r_bytes[3] &= 15;
        r_bytes[7] &= 15;
        r_bytes[11] &= 15;
        r_bytes[15] &= 15;
        r_bytes[4] &= 252;
        r_bytes[8] &= 252;
        r_bytes[12] &= 252;

        let r_val = u128::from_le_bytes(r_bytes);
        let r0 = (r_val & 0x3ff_ffff) as u64;
        let r1 = ((r_val >> 26) & 0x3ff_ffff) as u64;
        let r2 = ((r_val >> 52) & 0x3ff_ffff) as u64;
        let r3 = ((r_val >> 78) & 0x3ff_ffff) as u64;
        let r4 = ((r_val >> 104) & 0x3ff_ffff) as u64;

        let mut s_bytes = [0u8; 16];
        s_bytes.copy_from_slice(&key[16..32]);
        let pad_s = u128::from_le_bytes(s_bytes);

        Self {
            r: [r0, r1, r2, r3, r4],
            s: [r1 * 5, r2 * 5, r3 * 5, r4 * 5],
            h: [0; 5],
            pad_s,
            buf: [0; 16],
            buf_len: 0,
        }
    }

    fn process_block(&mut self, block: &[u8]) {
        debug_assert!(!block.is_empty() && block.len() <= 16);
        let mut padded = [0u8; 17];
        padded[..block.len()].copy_from_slice(block);
        padded[block.len()] = 1;

        let mut lo_bytes = [0u8; 16];
        lo_bytes.copy_from_slice(&padded[..16]);
        let lo = u128::from_le_bytes(lo_bytes);
        let hi = padded[16] as u64;

        let h0 = self.h[0] + (lo & 0x3ff_ffff) as u64;
        let h1 = self.h[1] + ((lo >> 26) & 0x3ff_ffff) as u64;
        let h2 = self.h[2] + ((lo >> 52) & 0x3ff_ffff) as u64;
        let h3 = self.h[3] + ((lo >> 78) & 0x3ff_ffff) as u64;
        let h4 = self.h[4] + (((lo >> 104) as u64) | (hi << 24));

        let [r0, r1, r2, r3, r4] = self.r;
        let [s1, s2, s3, s4] = self.s;

        // Multiply h * r mod (2^130 - 5) in u128 (max sum < 2^59, cannot overflow)
        let d0 = (h0 as u128) * (r0 as u128)
            + (h1 as u128) * (s4 as u128)
            + (h2 as u128) * (s3 as u128)
            + (h3 as u128) * (s2 as u128)
            + (h4 as u128) * (s1 as u128);
        let d1 = (h0 as u128) * (r1 as u128)
            + (h1 as u128) * (r0 as u128)
            + (h2 as u128) * (s4 as u128)
            + (h3 as u128) * (s3 as u128)
            + (h4 as u128) * (s2 as u128);
        let d2 = (h0 as u128) * (r2 as u128)
            + (h1 as u128) * (r1 as u128)
            + (h2 as u128) * (r0 as u128)
            + (h3 as u128) * (s4 as u128)
            + (h4 as u128) * (s3 as u128);
        let d3 = (h0 as u128) * (r3 as u128)
            + (h1 as u128) * (r2 as u128)
            + (h2 as u128) * (r1 as u128)
            + (h3 as u128) * (r0 as u128)
            + (h4 as u128) * (s4 as u128);
        let d4 = (h0 as u128) * (r4 as u128)
            + (h1 as u128) * (r3 as u128)
            + (h2 as u128) * (r2 as u128)
            + (h3 as u128) * (r1 as u128)
            + (h4 as u128) * (r0 as u128);

        let mut c = d0 >> 26;
        let mut nh0 = (d0 as u64) & 0x3ff_ffff;
        let d1 = d1 + c;
        c = d1 >> 26;
        let mut nh1 = (d1 as u64) & 0x3ff_ffff;
        let d2 = d2 + c;
        c = d2 >> 26;
        let nh2 = (d2 as u64) & 0x3ff_ffff;
        let d3 = d3 + c;
        c = d3 >> 26;
        let nh3 = (d3 as u64) & 0x3ff_ffff;
        let d4 = d4 + c;
        c = d4 >> 26;
        let nh4 = (d4 as u64) & 0x3ff_ffff;

        nh0 += (c as u64) * 5;
        let c0 = nh0 >> 26;
        nh0 &= 0x3ff_ffff;
        nh1 += c0;

        self.h = [nh0, nh1, nh2, nh3, nh4];
    }

    /// Streams arbitrary-length input bytes into the Poly1305 state.
    pub fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (16 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 16 {
                let block = self.buf;
                self.buf_len = 0;
                self.process_block(&block);
            }
        }

        while data.len() >= 16 {
            self.process_block(&data[..16]);
            data = &data[16..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    /// Finalizes and returns the 16-byte Poly1305 authentication tag.
    pub fn finalize(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            let rem = self.buf;
            let len = self.buf_len;
            self.buf_len = 0;
            self.process_block(&rem[..len]);
        }

        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;
        let mut c = h1 >> 26;
        h1 &= 0x3ff_ffff;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x3ff_ffff;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x3ff_ffff;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x3ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x3ff_ffff;
        h1 += c;

        let mut g0 = h0 + 5;
        c = g0 >> 26;
        g0 &= 0x3ff_ffff;
        let mut g1 = h1 + c;
        c = g1 >> 26;
        g1 &= 0x3ff_ffff;
        let mut g2 = h2 + c;
        c = g2 >> 26;
        g2 &= 0x3ff_ffff;
        let mut g3 = h3 + c;
        c = g3 >> 26;
        g3 &= 0x3ff_ffff;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        let mask = (g4 >> 63).wrapping_sub(1);
        h0 = (h0 & !mask) | (g0 & mask);
        h1 = (h1 & !mask) | (g1 & mask);
        h2 = (h2 & !mask) | (g2 & mask);
        h3 = (h3 & !mask) | (g3 & mask);
        h4 = (h4 & !mask) | (g4 & mask);

        let h_u128 = (h0 as u128)
            | ((h1 as u128) << 26)
            | ((h2 as u128) << 52)
            | ((h3 as u128) << 78)
            | ((h4 as u128) << 104);

        h_u128.wrapping_add(self.pad_s).to_le_bytes()
    }
}

/// Computes the RFC 8439 Section 2.5 Poly1305 MAC over `msg` using a 32-byte key.
pub fn poly1305_mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut state = Poly1305::new(key);
    state.update(msg);
    state.finalize()
}
