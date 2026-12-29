//! Pure `no_std` RFC 8439 ChaCha20 block cipher and stream XOR primitives.

/// RFC 8439 Section 2.3 ChaCha20 quarter round.
#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

#[inline]
fn load_le_u32(src: &[u8]) -> u32 {
    u32::from_le_bytes([src[0], src[1], src[2], src[3]])
}

/// RFC 8439 Section 2.3 ChaCha20 block function (64-byte keystream block).
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let initial: [u32; 16] = [
        0x6170_7865,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        load_le_u32(&key[0..4]),
        load_le_u32(&key[4..8]),
        load_le_u32(&key[8..12]),
        load_le_u32(&key[12..16]),
        load_le_u32(&key[16..20]),
        load_le_u32(&key[20..24]),
        load_le_u32(&key[24..28]),
        load_le_u32(&key[28..32]),
        counter,
        load_le_u32(&nonce[0..4]),
        load_le_u32(&nonce[4..8]),
        load_le_u32(&nonce[8..12]),
    ];

    let mut working = initial;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(initial[i]).to_le_bytes();
        let off = i * 4;
        out[off..off + 4].copy_from_slice(&word);
    }
    out
}

/// RFC 8439 Section 2.4 ChaCha20 XOR stream cipher starting at `initial_counter`.
pub fn chacha20_xor(key: &[u8; 32], initial_counter: u32, nonce: &[u8; 12], buf: &mut [u8]) {
    let mut counter = initial_counter;
    let mut offset = 0usize;
    while offset < buf.len() {
        let block = chacha20_block(key, counter, nonce);
        let n = (buf.len() - offset).min(64);
        for i in 0..n {
            buf[offset + i] ^= block[i];
        }
        offset += n;
        counter = counter.wrapping_add(1);
    }
}

/// RFC 8439 Section 2.6 one-time Poly1305 key generation (ChaCha20 block counter = 0).
pub fn poly1305_key_gen(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    let block = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block[..32]);
    otk
}
