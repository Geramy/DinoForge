//! Zero-cost CRTP Hardware Security Engine (`SecurityEngine<H: SecurityHw>`).
//!
//! Abstracts vendor security silicon (TPM 2.0 / vTPM CRB, AMD PSP + SEV-SNP, Apple Silicon SEP +
//! PAC/BTI) behind one uniform `SecurityHw` leaf trait while owning Measured Boot PCRs and the
//! 4-class FBE key hierarchy (`ClassD`, `ClassS`, `ClassC`, `ClassA`).

pub mod cipher;
pub mod types;

pub use cipher::{chacha20_xor, hash_256};
pub use types::*;

use kernel_hal::HalError;
use types::KeySlot;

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
    pub fn unlock_service_class_s(
        &mut self,
        service_id: u16,
        service_hash: &[u8; 32],
    ) -> Result<(), HalError> {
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

    /// Authenticates user credentials and unseals BOTH `ClassC` (AFU) and `ClassA` (Vault) keys.
    pub fn unlock_user(&mut self, uid: u16, passphrase: &[u8]) -> Result<(), HalError> {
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
    /// `ClassC` (After-First-Unlock) alive for background services.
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

    /// Resolves the active 256-bit class key for `(class, owner_id)`; returns `None` if locked.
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
