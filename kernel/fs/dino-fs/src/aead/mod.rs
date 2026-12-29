//! Pure `no_std` RFC 8439 ChaCha20 + Poly1305 AEAD implementation for DinoFS.
//!
//! Zero heap allocations, zero external dependencies, constant-time Poly1305
//! final reduction and tag comparison.

mod chacha20;
mod poly1305;

pub use chacha20::{chacha20_block, chacha20_xor, poly1305_key_gen};
pub use poly1305::{Poly1305, poly1305_mac};

/// Streaming RFC 8439 Section 2.8 AEAD Poly1305 MAC construction:
/// `AAD || pad16(AAD) || ciphertext || pad16(ciphertext) || le64(len(AAD)) || le64(len(ct))`.
pub struct AeadMac {
    poly: Poly1305,
    aad_len: u64,
    ct_len: u64,
    aad_closed: bool,
}

impl AeadMac {
    /// Creates an AEAD MAC instance from a 32-byte Poly1305 one-time key.
    pub fn new(otk: &[u8; 32]) -> Self {
        Self {
            poly: Poly1305::new(otk),
            aad_len: 0,
            ct_len: 0,
            aad_closed: false,
        }
    }

    /// Creates an AEAD MAC instance deriving the one-time Poly1305 key via ChaCha20 block 0.
    pub fn from_chacha20_key(key: &[u8; 32], nonce: &[u8; 12]) -> Self {
        let otk = poly1305_key_gen(key, nonce);
        Self::new(&otk)
    }

    fn pad16(&mut self, len: u64) {
        let rem = (len & 15) as usize;
        if rem != 0 {
            let zeros = [0u8; 16];
            self.poly.update(&zeros[..16 - rem]);
        }
    }

    /// Feeds additional authenticated data (must be called before ciphertext).
    pub fn update_aad(&mut self, aad: &[u8]) {
        debug_assert!(!self.aad_closed);
        self.poly.update(aad);
        self.aad_len = self.aad_len.wrapping_add(aad.len() as u64);
    }

    fn close_aad(&mut self) {
        if !self.aad_closed {
            self.pad16(self.aad_len);
            self.aad_closed = true;
        }
    }

    /// Streams ciphertext chunks into the AEAD MAC.
    pub fn update_ciphertext(&mut self, ciphertext: &[u8]) {
        self.close_aad();
        self.poly.update(ciphertext);
        self.ct_len = self.ct_len.wrapping_add(ciphertext.len() as u64);
    }

    /// Finalizes the RFC 8439 AEAD tag.
    pub fn finalize(mut self) -> [u8; 16] {
        self.close_aad();
        self.pad16(self.ct_len);
        self.poly.update(&self.aad_len.to_le_bytes());
        self.poly.update(&self.ct_len.to_le_bytes());
        self.poly.finalize()
    }
}

/// Constant-time 16-byte authentication tag comparison.
#[inline]
pub fn ct_eq_tag(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// RFC 8439 Section 2.8 in-place ChaCha20-Poly1305 encryption returning the 16-byte tag.
pub fn chacha20_poly1305_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; 16] {
    chacha20_xor(key, 1, nonce, buf);
    let mut mac = AeadMac::from_chacha20_key(key, nonce);
    mac.update_aad(aad);
    mac.update_ciphertext(buf);
    mac.finalize()
}

/// RFC 8439 Section 2.8 in-place ChaCha20-Poly1305 decryption with constant-time tag verification.
/// Returns `false` (leaving `buf` unmodified) if the authentication tag fails.
pub fn chacha20_poly1305_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    let mut mac = AeadMac::from_chacha20_key(key, nonce);
    mac.update_aad(aad);
    mac.update_ciphertext(buf);
    let expected = mac.finalize();
    if !ct_eq_tag(&expected, tag) {
        return false;
    }
    chacha20_xor(key, 1, nonce, buf);
    true
}
