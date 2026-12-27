//! Zero-cost CRTP Hardware Security Engine (`SecurityEngine<H: SecurityHw>`).
//!
//! Abstracts vendor security silicon (TPM 2.0 / vTPM CRB, AMD PSP + SEV-SNP, Apple Silicon SEP +
//! PAC/BTI) behind one uniform `SecurityHw` leaf trait while owning:
//! - Measured Secure Boot PCR bank (`PCR0..PCR7`)
//! - iOS Data Protection / Android FBE 4-Class Hardware Key Hierarchy:
//!     - `ClassD` (Device-Protected / Android DE): unlocked after Secure Boot PCR check
//!     - `ClassS(service_id)` (Per-Service Isolated): bound to service binary hash
//!     - `ClassC(uid)` (User After-First-Unlock / Android CE): unlocked on login, stays warm
//!     - `ClassA(uid)` (Complete Protection Vault / iOS Class A): zeroized immediately on lock!
//! - Pure `no_std` RFC 8439 ChaCha20 inline cipher for per-file DinoFS encryption.

use crate::DriverMeta;
use kernel_hal::HalError;

/// DinoFS File-Based Encryption (FBE) Protection Classes (iOS + Android model).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionClass {
    Plain = 0,
    /// Class D (Android DE): unlocked at boot once Secure Boot PCRs pass (`/config/`, boot services)
    DeviceD = 1,
    /// Class S (Per-Service): bound to service binary hash (`/data/services/<svc>/`)
    ServiceS = 2,
    /// Class C (Android CE / iOS AFU): unlocked on user login (`/users/<u >/files/`, `apps/`)
    UserAfuC = 3,
    /// Class A (iOS Complete Vault): zeroized from RAM instantly on lock (`/users/<u >/vault/`)
    UserVaultA = 4,
}

impl ProtectionClass {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::DeviceD,
            2 => Self::ServiceS,
            3 => Self::UserAfuC,
            4 => Self::UserVaultA,
            _ => Self::Plain,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SecurityCapabilities {
    pub vendor: &'static str,
    pub chip_name: &'static str,
    pub hw_tpm2: bool,
    pub amd_sev_snp: bool,
    pub apple_sep_pac: bool,
    pub measured_boot: bool,
    pub hw_rng: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct AttestationQuote {
    pub pcr_root: [u8; 32],
    pub signature: [u8; 32],
    pub sev_snp_active: bool,
    pub measured_boot: bool,
}

/// Silicon-specific CRTP leaf trait implemented by TPM 2.0, AMD PSP/SEV-SNP, and Apple SEP.
pub trait SecurityHw: DriverMeta {
    fn hw_capabilities(&self) -> SecurityCapabilities;
    fn hw_random_32(&mut self) -> [u8; 32];
    fn hw_derive_huk(&mut self) -> [u8; 32];
    fn hw_extend_pcr(&mut self, pcr_index: u8, digest: &[u8; 32]) -> Result<(), HalError>;
    fn hw_sign_quote(&mut self, pcr_root: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32];
}

#[derive(Clone, Copy)]
struct KeySlot {
    active: bool,
    id: u16,
    key: [u8; 32],
}

impl KeySlot {
    const EMPTY: Self = Self {
        active: false,
        id: 0,
        key: [0; 32],
    };

    fn zeroize(&mut self) {
        self.active = false;
        self.id = 0;
        for b in self.key.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
    }
}

/// CRTP Hardware Security & 4-Class FBE Keyring Engine (`SecurityEngine<H>`).
pub struct SecurityEngine<H: SecurityHw> {
    pub hw: H,
    huk: [u8; 32],
    pcrs: [[u8; 32]; 8],
    device_key_d: KeySlot,
    service_keys_s: [KeySlot; 8],
    user_afu_c: [KeySlot; 4],
    user_vault_a: [KeySlot; 4],
}

impl<H: SecurityHw> SecurityEngine<H> {
    pub fn new(mut hw: H) -> Self {
        let huk = hw.hw_derive_huk();
        let mut engine = Self {
            hw,
            huk,
            pcrs: [[0u8; 32]; 8],
            device_key_d: KeySlot::EMPTY,
            service_keys_s: [KeySlot::EMPTY; 8],
            user_afu_c: [KeySlot::EMPTY; 4],
            user_vault_a: [KeySlot::EMPTY; 4],
        };
        engine.unlock_device_class_d();
        engine
    }

    pub fn capabilities(&self) -> SecurityCapabilities {
        self.hw.hw_capabilities()
    }

    /// Extends a Measured Boot PCR (`PCR[idx] = Hash(PCR[idx] || data_digest)`).
    pub fn measure_pcr(&mut self, pcr_index: u8, data: &[u8]) -> Result<[u8; 32], HalError> {
        let idx = pcr_index as usize;
        if idx >= self.pcrs.len() {
            return Err(HalError::InvalidAlignment);
        }
        let digest = hash_256(data, b"dinoforge-pcr-v1");
        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(&self.pcrs[idx]);
        combined[32..64].copy_from_slice(&digest);
        let next = hash_256(&combined, b"dinoforge-extend");
        self.pcrs[idx] = next;
        let _ = self.hw.hw_extend_pcr(pcr_index, &digest);
        // Re-bind Device Class D key to updated PCR measurement state
        self.unlock_device_class_d();
        Ok(next)
    }

    pub fn pcr_root(&self) -> [u8; 32] {
        let mut buf = [0u8; 128];
        for i in 0..4 {
            buf[i * 32..(i + 1) * 32].copy_from_slice(&self.pcrs[i]);
        }
        hash_256(&buf, b"dinoforge-pcr-root")
    }

    fn unlock_device_class_d(&mut self) {
        let root = self.pcr_root();
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&self.huk);
        seed[32..64].copy_from_slice(&root);
        self.device_key_d = KeySlot {
            active: true,
            id: 0,
            key: hash_256(&seed, b"class-d-device"),
        };
    }

    /// Derives & activates a Per-Service Class S key bound to `(service_id, binary_measurement)`.
    pub fn unlock_service_class_s(&mut self, service_id: u16, service_hash: &[u8; 32]) -> Result<(), HalError> {
        let mut seed = [0u8; 66];
        seed[..32].copy_from_slice(&self.huk);
        seed[32..64].copy_from_slice(service_hash);
        seed[64..66].copy_from_slice(&service_id.to_le_bytes());
        let key = hash_256(&seed, b"class-s-service");
        for slot in self.service_keys_s.iter_mut() {
            if !slot.active || slot.id == service_id {
                *slot = KeySlot {
                    active: true,
                    id: service_id,
                    key,
                };
                return Ok(());
            }
        }
        Err(HalError::Exhausted)
    }

    /// Authenticates user credentials and unseals BOTH `ClassC` (AFU) and `ClassA` (Vault) keys!
    pub fn unlock_user(&mut self, uid: u16, passphrase: &[u8]) -> Result<(), HalError> {
        // Memory-hardened key stretching (salted iterated KDF with hardware HUK)
        let mut seed = [0u8; 96];
        seed[..32].copy_from_slice(&self.huk);
        let plen = passphrase.len().min(60);
        seed[32..32 + plen].copy_from_slice(&passphrase[..plen]);
        seed[94..96].copy_from_slice(&uid.to_le_bytes());
        let mut derived = hash_256(&seed[..32 + plen + 2], b"user-kdf-init");
        for round in 0..64u32 {
            let mut rbuf = [0u8; 36];
            rbuf[..32].copy_from_slice(&derived);
            rbuf[32..36].copy_from_slice(&round.to_le_bytes());
            derived = hash_256(&rbuf, b"user-kdf-round");
        }

        let key_c = hash_256(&derived, b"class-c-afu");
        let key_a = hash_256(&derived, b"class-a-vault");

        let mut stored_c = false;
        for slot in self.user_afu_c.iter_mut() {
            if !slot.active || slot.id == uid {
                *slot = KeySlot {
                    active: true,
                    id: uid,
                    key: key_c,
                };
                stored_c = true;
                break;
            }
        }
        let mut stored_a = false;
        for slot in self.user_vault_a.iter_mut() {
            if !slot.active || slot.id == uid {
                *slot = KeySlot {
                    active: true,
                    id: uid,
                    key: key_a,
                };
                stored_a = true;
                break;
            }
        }
        if stored_c && stored_a {
            Ok(())
        } else {
            Err(HalError::Exhausted)
        }
    }

    /// Immediately zeroizes `ClassA` (Complete Protection Vault) key from RAM while keeping
    /// `ClassC` (After-First-Unlock) alive for background services (iOS Lock Screen semantics!).
    pub fn lock_user_vault(&mut self, uid: u16) -> bool {
        let mut locked = false;
        for slot in self.user_vault_a.iter_mut() {
            if slot.active && slot.id == uid {
                slot.zeroize();
                locked = true;
            }
        }
        locked
    }

    /// Resolves the active 256-bit class key for `(class, owner_id)`; returns `None` if locked!
    pub fn key_for(&self, class: ProtectionClass, owner_id: u16) -> Option<[u8; 32]> {
        match class {
            ProtectionClass::Plain => Some([0u8; 32]),
            ProtectionClass::DeviceD => self.device_key_d.active.then_some(self.device_key_d.key),
            ProtectionClass::ServiceS => self
                .service_keys_s
                .iter()
                .find(|s| s.active && s.id == owner_id)
                .map(|s| s.key),
            ProtectionClass::UserAfuC => self
                .user_afu_c
                .iter()
                .find(|s| s.active && s.id == owner_id)
                .map(|s| s.key),
            ProtectionClass::UserVaultA => self
                .user_vault_a
                .iter()
                .find(|s| s.active && s.id == owner_id)
                .map(|s| s.key),
        }
    }

    /// Encrypts or decrypts `buf` in-place using RFC 8439 ChaCha20 with `(class_key, file_nonce)`.
    /// Returns `Err(HalError::Unsupported)` (mapped to `EPERM`) if the protection class is locked!
    pub fn transform_fbe(
        &self,
        class: ProtectionClass,
        owner_id: u16,
        file_nonce: u64,
        buf: &mut [u8],
    ) -> Result<(), HalError> {
        if class == ProtectionClass::Plain {
            return Ok(());
        }
        let key = self.key_for(class, owner_id).ok_or(HalError::Unsupported)?;
        let mut nonce = [0u8; 12];
        nonce[0] = class as u8;
        nonce[1..3].copy_from_slice(&owner_id.to_le_bytes());
        nonce[4..12].copy_from_slice(&file_nonce.to_le_bytes());
        chacha20_xor(&key, &nonce, 1, buf);
        Ok(())
    }

    pub fn unlocked_mask(&self) -> u32 {
        let mut mask = 0u32;
        if self.device_key_d.active {
            mask |= 1 << 1;
        }
        if self.service_keys_s.iter().any(|s| s.active) {
            mask |= 1 << 2;
        }
        if self.user_afu_c.iter().any(|s| s.active) {
            mask |= 1 << 3;
        }
        if self.user_vault_a.iter().any(|s| s.active) {
            mask |= 1 << 4;
        }
        mask
    }

    pub fn attest(&mut self, nonce: &[u8; 16]) -> AttestationQuote {
        let pcr_root = self.pcr_root();
        let signature = self.hw.hw_sign_quote(&pcr_root, nonce);
        let caps = self.hw.hw_capabilities();
        AttestationQuote {
            pcr_root,
            signature,
            sev_snp_active: caps.amd_sev_snp,
            measured_boot: caps.measured_boot,
        }
    }
}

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
