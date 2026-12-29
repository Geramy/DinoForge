/// Pure `no_std` RFC 8439 ChaCha20 XOR stream cipher (20 rounds).
pub fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], mut counter: u32, data: &mut [u8]) {
    #[inline(always)]
    fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(7);
    }

    let mut init = [0u32; 16];
    init[0] = 0x6170_7865;
    init[1] = 0x3320_646e;
    init[2] = 0x7962_2d32;
    init[3] = 0x6b20_6574;
    for i in 0..8 {
        init[4 + i] = u32::from_le_bytes([
            key[i * 4],
            key[i * 4 + 1],
            key[i * 4 + 2],
            key[i * 4 + 3],
        ]);
    }
    init[13] = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
    init[14] = u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
    init[15] = u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);

    let mut off = 0usize;
    while off < data.len() {
        init[12] = counter;
        let mut x = init;
        for _ in 0..10 {
            qr(&mut x, 0, 4, 8, 12);
            qr(&mut x, 1, 5, 9, 13);
            qr(&mut x, 2, 6, 10, 14);
            qr(&mut x, 3, 7, 11, 15);
            qr(&mut x, 0, 5, 10, 15);
            qr(&mut x, 1, 6, 11, 12);
            qr(&mut x, 2, 7, 8, 13);
            qr(&mut x, 3, 4, 9, 14);
        }
        let mut block = [0u8; 64];
        for i in 0..16 {
            let w = x[i].wrapping_add(init[i]).to_le_bytes();
            block[i * 4..i * 4 + 4].copy_from_slice(&w);
        }
        let n = (data.len() - off).min(64);
        for i in 0..n {
            data[off + i] ^= block[i];
        }
        off += n;
        counter = counter.wrapping_add(1);
    }
}

/// Compact `no_std` domain-separated 256-bit sponge hash based on ChaCha20 permutation.
pub fn hash_256(data: &[u8], domain: &[u8]) -> [u8; 32] {
    let mut state = [0u8; 32];
    for (i, &b) in domain.iter().enumerate() {
        state[i % 32] ^= b.wrapping_mul(31).wrapping_add(i as u8);
    }
    let mut nonce = [0u8; 12];
    let mut ctr = 1u32;
    let mut off = 0usize;
    while off < data.len() || off == 0 {
        let mut blk = [0u8; 32];
        let n = (data.len().saturating_sub(off)).min(32);
        if n > 0 {
            blk[..n].copy_from_slice(&data[off..off + n]);
        }
        blk[n % 32] ^= 0x80;
        nonce[0..4].copy_from_slice(&(data.len() as u32).to_le_bytes());
        nonce[4..8].copy_from_slice(&ctr.to_le_bytes());
        chacha20_xor(&state, &nonce, ctr, &mut blk);
        for i in 0..32 {
            state[i] ^= blk[i];
        }
        if n == 0 {
            break;
        }
        off += n;
        ctr = ctr.wrapping_add(1);
    }
    let mut out = state;
    chacha20_xor(&state, &[0x5A; 12], 0xD140, &mut out);
    out
}
