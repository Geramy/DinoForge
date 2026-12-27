//! Apple SEP cryptographic operations, ChaCha20 CSPRNG fallback, ARMv8.3 PAC/BTI key
//! derivation, and `SecurityHw` implementation for `AppleSepHw`.

use crate::rtkit::{
    AppleSepHw, EP_ATTEST, SEP_OP_DERIVE_HUK, SEP_OP_EXTEND_PCR, SEP_OP_SIGN_QUOTE, SepBuf32,
    SepPcrExtendPayload, SepQuotePayload, SepRtkitMsg,
};
use core::sync::atomic::{AtomicUsize, Ordering};
use kernel_driver_kit::sec_crtp::{SecurityCapabilities, SecurityHw, chacha20_xor, hash_256};
use kernel_hal::HalError;

/// ARMv8.3 Pointer Authentication and ARMv8.5 BTI `SCTLR_EL1` control bits.
pub const SCTLR_EL1_ENDB: u64 = 1 << 13;
pub const SCTLR_EL1_ENDA: u64 = 1 << 27;
pub const SCTLR_EL1_ENIB: u64 = 1 << 30;
pub const SCTLR_EL1_ENIA: u64 = 1 << 31;
pub const SCTLR_EL1_BT0: u64 = 1 << 35;
pub const SCTLR_EL1_BT1: u64 = 1 << 36;

static CSPRNG_INSTANCE_SEQ: AtomicUsize = AtomicUsize::new(1);

/// Reseedable ChaCha20 CSPRNG fallback for offline/non-SEP hosts.
#[derive(Clone)]
pub struct SepCsprng {
    key: [u8; 32],
    nonce_salt: [u8; 12],
    counter: u64,
    reseed_count: u64,
    seeded: bool,
}

impl SepCsprng {
    pub fn new(domain: &[u8]) -> Self {
        let seq = CSPRNG_INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed) as u64;
        let stack_addr = (&seq as *const u64 as usize) as u64;
        let mut init_buf = [0u8; 48];
        let dlen = domain.len().min(32);
        init_buf[..dlen].copy_from_slice(&domain[..dlen]);
        init_buf[32..40].copy_from_slice(&seq.to_le_bytes());
        init_buf[40..48].copy_from_slice(&stack_addr.to_le_bytes());
        let key = hash_256(&init_buf, b"apple-sep-csprng-init-v1");
        let salt = hash_256(&key, b"apple-sep-csprng-salt-v1");
        let mut nonce_salt = [0u8; 12];
        nonce_salt.copy_from_slice(&salt[..12]);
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
        let sh = hash_256(seed, b"apple-sep-entropy-condense");
        mix[48..80].copy_from_slice(&sh);
        let take = seed.len().min(32);
        mix[80..80 + take].copy_from_slice(&seed[..take]);
        self.key = hash_256(&mix, b"apple-sep-csprng-reseed-v1");
        let salt = hash_256(&self.key, b"apple-sep-csprng-salt-reseed");
        self.nonce_salt.copy_from_slice(&salt[..12]);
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

/// 128-bit ARMv8.3 Pointer Authentication key pair (`AP*KeyLo_EL1`, `AP*KeyHi_EL1`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PacKey128 {
    pub lo: u64,
    pub hi: u64,
}

impl PacKey128 {
    pub const fn from_bytes(b: &[u8; 16]) -> Self {
        let lo = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let hi = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
        Self { lo, hi }
    }

    pub const fn is_nonzero(&self) -> bool {
        self.lo != 0 || self.hi != 0
    }
}

/// ARMv8.3 Pointer Authentication (all 5×128-bit EL1 keys: `APIA`, `APIB`, `APDA`, `APDB`, `APGA`)
/// and ARMv8.5 BTI configuration ready for `kernel/arch/aarch64` system register programming.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacBtiConfig {
    pub apia: PacKey128,
    pub apib: PacKey128,
    pub apda: PacKey128,
    pub apdb: PacKey128,
    pub apga: PacKey128,
    /// Convenience mirrors of `apia.lo` / `apia.hi`.
    pub apia_key_lo: u64,
    pub apia_key_hi: u64,
    /// `SCTLR_EL1` enable bitmask (`EnIA/EnIB/EnDA/EnDB` and `BT0/BT1`).
    pub sctlr_el1_pac_bits: u64,
    pub bti_enabled: bool,
    pub pac_enabled: bool,
    /// Honestly `false` until `kernel/arch/aarch64` writes `AP*Key*_EL1` + `SCTLR_EL1` + `ISB`.
    pub hardware_programmed: bool,
}

impl PacBtiConfig {
    /// Called by `kernel/arch/aarch64` immediately after writing all 5 `AP*Key*_EL1` pairs
    /// and updating `SCTLR_EL1` with `self.sctlr_el1_pac_bits` followed by `ISB`.
    pub fn mark_hardware_programmed(&mut self) {
        self.hardware_programmed = true;
    }
}

/// Derives all 5 fresh 128-bit ARMv8.3 PAC key pairs (`APIA`, `APIB`, `APDA`, `APDB`, `APGA`)
/// from SEP TRNG (or seeded CSPRNG fallback) and computes the `SCTLR_EL1` bitmask.
///
/// Always returns `hardware_programmed: false` because programming `AP*Key*_EL1` + `SCTLR_EL1`
/// is performed by `kernel/arch/aarch64`.
pub fn configure_pac_keys(hw: &mut AppleSepHw, enable_pac: bool, enable_bti: bool) -> PacBtiConfig {
    let e0 = hw.hw_random_32();
    let e1 = hw.hw_random_32();
    let e2 = hw.hw_random_32();

    let mut k = [[0u8; 16]; 5];
    k[0].copy_from_slice(&e0[0..16]);
    k[1].copy_from_slice(&e0[16..32]);
    k[2].copy_from_slice(&e1[0..16]);
    k[3].copy_from_slice(&e1[16..32]);
    k[4].copy_from_slice(&e2[0..16]);

    let apia = PacKey128::from_bytes(&k[0]);
    let apib = PacKey128::from_bytes(&k[1]);
    let apda = PacKey128::from_bytes(&k[2]);
    let apdb = PacKey128::from_bytes(&k[3]);
    let apga = PacKey128::from_bytes(&k[4]);

    let mut sctlr_bits = 0u64;
    if enable_pac {
        sctlr_bits |= SCTLR_EL1_ENIA | SCTLR_EL1_ENIB | SCTLR_EL1_ENDA | SCTLR_EL1_ENDB;
    }
    if enable_bti {
        sctlr_bits |= SCTLR_EL1_BT0 | SCTLR_EL1_BT1;
    }

    PacBtiConfig {
        apia,
        apib,
        apda,
        apdb,
        apga,
        apia_key_lo: apia.lo,
        apia_key_hi: apia.hi,
        sctlr_el1_pac_bits: sctlr_bits,
        bti_enabled: enable_bti,
        pac_enabled: enable_pac,
        hardware_programmed: false,
    }
}

impl SecurityHw for AppleSepHw {
    fn hw_capabilities(&self) -> SecurityCapabilities {
        SecurityCapabilities {
            vendor: "Apple",
            chip_name: if self.hw_present {
                "apple-sep-rtkit-v12"
            } else {
                "apple-sep-sw-fallback"
            },
            hw_tpm2: false,
            amd_sev_snp: false,
            apple_sep_pac: self.hw_present,
            measured_boot: true,
            hw_rng: self.hw_present,
        }
    }

    fn hw_random_32(&mut self) -> [u8; 32] {
        if self.hw_present {
            if let Ok(hw_bytes) = self.get_random_hw() {
                self.csprng.seed_entropy(&hw_bytes);
                return hw_bytes;
            }
        }
        self.csprng.next_32()
    }

    fn hw_derive_huk(&mut self) -> [u8; 32] {
        if self.hw_present && self.mailbox.is_some() {
            let mut buf = SepBuf32 { bytes: [0u8; 32] };
            let iova = (&mut buf as *mut SepBuf32 as usize) as u64;
            let tag = self.alloc_tag();
            let req = SepRtkitMsg::keystore(tag, SEP_OP_DERIVE_HUK, 0, 0, iova);
            if let Ok(reply) = self.send_and_recv_rtkit(req) {
                if reply.param() == 0 {
                    let mut huk = [0u8; 32];
                    for (i, dst) in huk.iter_mut().enumerate() {
                        *dst = unsafe { core::ptr::read_volatile(&buf.bytes[i]) };
                    }
                    if huk.iter().any(|&b| b != 0) {
                        self.huk_hw_derived = true;
                        return huk;
                    }
                }
            }
        }
        self.huk_hw_derived = false;
        let sw_seed = self.csprng.next_32();
        hash_256(&sw_seed, b"apple-sep-sw-huk-v1")
    }

    fn hw_extend_pcr(&mut self, pcr_index: u8, digest: &[u8; 32]) -> Result<(), HalError> {
        if self.hw_present && self.mailbox.is_some() {
            let payload = SepPcrExtendPayload {
                pcr_index: pcr_index as u32,
                digest_len: 32,
                digest: *digest,
            };
            let iova = (&payload as *const SepPcrExtendPayload as usize) as u64;
            let tag = self.alloc_tag();
            let req = SepRtkitMsg::new(EP_ATTEST, tag, SEP_OP_EXTEND_PCR, pcr_index, 32, iova);
            let reply = self.send_and_recv_rtkit(req)?;
            if reply.param() != 0 {
                return Err(HalError::Unsupported);
            }
        }
        Ok(())
    }

    fn hw_sign_quote(&mut self, pcr_root: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
        if self.hw_present && self.mailbox.is_some() {
            let mut payload = SepQuotePayload {
                pcr_root: *pcr_root,
                nonce: *nonce,
                signature_out: [0u8; 32],
            };
            let iova = (&mut payload as *mut SepQuotePayload as usize) as u64;
            let tag = self.alloc_tag();
            let req = SepRtkitMsg::attest(tag, SEP_OP_SIGN_QUOTE, 0x00FF, iova);
            if let Ok(reply) = self.send_and_recv_rtkit(req) {
                if reply.param() == 0 {
                    let mut sig = [0u8; 32];
                    for (i, dst) in sig.iter_mut().enumerate() {
                        *dst = unsafe { core::ptr::read_volatile(&payload.signature_out[i]) };
                    }
                    if sig.iter().any(|&b| b != 0) {
                        self.last_quote_hw = true;
                        return sig;
                    }
                }
            }
        }
        self.last_quote_hw = false;
        let mut msg = [0u8; 80];
        msg[0..32].copy_from_slice(&self.sw_attest_key);
        msg[32..64].copy_from_slice(pcr_root);
        msg[64..80].copy_from_slice(nonce);
        hash_256(&msg, b"apple-sep-sw-attest")
    }
}
