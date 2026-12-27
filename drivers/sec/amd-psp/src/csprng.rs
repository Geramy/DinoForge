//! Reseedable ChaCha20/domain-hash CSPRNG with key ratcheting for AMD PSP software fallback.

use core::sync::atomic::{AtomicUsize, Ordering};
use kernel_driver_kit::sec_crtp::{chacha20_xor, hash_256};

static CSPRNG_INSTANCE_SEQ: AtomicUsize = AtomicUsize::new(1);

/// Reseedable ChaCha20/domain-hash CSPRNG with key ratcheting for software fallback.
#[derive(Clone)]
pub struct PspCsprng {
    key: [u8; 32],
    nonce_salt: [u8; 12],
    counter: u64,
    reseed_count: u64,
    seeded: bool,
}

impl PspCsprng {
    pub fn new(domain: &[u8]) -> Self {
        let seq = CSPRNG_INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed) as u64;
        let stack_addr = (&seq as *const u64 as usize) as u64;
        let mut init_buf = [0u8; 48];
        let dlen = domain.len().min(32);
        init_buf[..dlen].copy_from_slice(&domain[..dlen]);
        init_buf[32..40].copy_from_slice(&seq.to_le_bytes());
        init_buf[40..48].copy_from_slice(&stack_addr.to_le_bytes());
        let key = hash_256(&init_buf, b"amd-psp-csprng-init-v1");
        let salt_hash = hash_256(&key, b"amd-psp-csprng-salt-v1");
        let mut nonce_salt = [0u8; 12];
        nonce_salt.copy_from_slice(&salt_hash[..12]);
        Self {
            key,
            nonce_salt,
            counter: 0,
            reseed_count: 0,
            seeded: false,
        }
    }

    pub fn seed_entropy(&mut self, seed: &[u8]) {
        self.reseed_count = self.reseed_count.wrapping_add(1);
        let mut mix = [0u8; 112];
        mix[0..32].copy_from_slice(&self.key);
        mix[32..40].copy_from_slice(&self.reseed_count.to_le_bytes());
        mix[40..48].copy_from_slice(&self.counter.to_le_bytes());
        let seed_hash = hash_256(seed, b"amd-psp-entropy-condense");
        mix[48..80].copy_from_slice(&seed_hash);
        let take = seed.len().min(32);
        mix[80..80 + take].copy_from_slice(&seed[..take]);
        self.key = hash_256(&mix, b"amd-psp-csprng-reseed-v1");
        let salt_hash = hash_256(&self.key, b"amd-psp-csprng-salt-reseed");
        self.nonce_salt.copy_from_slice(&salt_hash[..12]);
        self.seeded = true;
    }

    pub const fn is_seeded(&self) -> bool {
        self.seeded
    }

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
