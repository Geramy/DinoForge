//! CRTP Goodix biometric enrollment, 5-strike lockout, and FBE vault unlock engine.

use super::template::{
    FingerprintTemplate, MAX_ENROLLED_FINGERS, MAX_FAILED_ATTEMPTS, MAX_TRACKED_USERS,
    VaultUnlockToken, ct_eq_bytes32, ct_eq_u32, ct_ge_u32, ct_select_u32, ct_template_similarity,
    extract_template,
};
use crate::spi::{ExposureConfig, FingerprintHw, RawFpFrame};
use kernel_driver_kit::sec_crtp::{ProtectionClass, SecurityEngine, SecurityHw, hash_256};
use kernel_hal::HalError;

#[derive(Clone, Copy)]
struct EnrolledSlot {
    active: bool,
    uid: u16,
    finger_idx: u8,
    template: FingerprintTemplate,
}

impl EnrolledSlot {
    const EMPTY: Self = Self {
        active: false,
        uid: 0,
        finger_idx: 0,
        template: FingerprintTemplate::EMPTY,
    };
}

#[derive(Clone, Copy)]
struct UserLockoutState {
    active: bool,
    uid: u16,
    failed_attempts: u8,
    locked_out: bool,
}

impl UserLockoutState {
    const EMPTY: Self = Self {
        active: false,
        uid: 0,
        failed_attempts: 0,
        locked_out: false,
    };
}

/// CRTP Under-Display Fingerprint Biometric & FBE Vault Unlock Engine (`GoodixFpEngine<H>`).
pub struct GoodixFpEngine<H: FingerprintHw> {
    pub hw: H,
    slots: [EnrolledSlot; MAX_TRACKED_USERS * MAX_ENROLLED_FINGERS],
    lockouts: [UserLockoutState; MAX_TRACKED_USERS],
    signing_key: [u8; 32],
    token_counter: u64,
    match_threshold: u32,
}

impl<H: FingerprintHw> GoodixFpEngine<H> {
    pub fn new(hw: H, device_binding_secret: &[u8; 32]) -> Self {
        let signing_key = hash_256(device_binding_secret, b"goodix-fp-vault-signer-v1");
        Self {
            hw,
            slots: [EnrolledSlot::EMPTY; MAX_TRACKED_USERS * MAX_ENROLLED_FINGERS],
            lockouts: [UserLockoutState::EMPTY; MAX_TRACKED_USERS],
            signing_key,
            token_counter: 0,
            match_threshold: 700, // 70.0% ridge-block + minutiae similarity threshold
        }
    }

    /// Powers on `ldob13`, initializes QUPv3 GENI SPI, resets the sensor, and probes chip ID.
    pub fn probe_and_init(&mut self) -> Result<u16, HalError> {
        self.hw.hw_power_on()?;
        self.hw.hw_reset()?;
        let chip_id = self.hw.hw_probe_chip_id()?;
        // Mix probed silicon chip ID into hardware-bound token signing key
        let mut mix = [0u8; 34];
        mix[0..32].copy_from_slice(&self.signing_key);
        mix[32..34].copy_from_slice(&chip_id.to_le_bytes());
        self.signing_key = hash_256(&mix, b"goodix-fp-chip-bind-v1");
        Ok(chip_id)
    }

    /// Captures a live 16-bit raw optical frame from the under-display sensor.
    pub fn capture_frame(&mut self, cfg: ExposureConfig) -> Result<RawFpFrame, HalError> {
        self.hw.hw_capture_raw_frame(cfg)
    }

    pub fn failed_attempts(&self, uid: u16) -> u8 {
        self.lockouts
            .iter()
            .find(|u| u.active && u.uid == uid)
            .map_or(0, |u| u.failed_attempts)
    }

    pub fn is_locked_out(&self, uid: u16) -> bool {
        self.lockouts
            .iter()
            .find(|u| u.active && u.uid == uid)
            .is_some_and(|u| u.locked_out)
    }

    /// Resets biometric lockout after primary passphrase authentication succeeds.
    pub fn clear_lockout_after_passphrase(&mut self, uid: u16) {
        for st in self.lockouts.iter_mut() {
            if st.active && st.uid == uid {
                st.failed_attempts = 0;
                st.locked_out = false;
            }
        }
    }

    fn lockout_entry_mut(&mut self, uid: u16) -> Result<&mut UserLockoutState, HalError> {
        if let Some(pos) = self.lockouts.iter().position(|u| u.active && u.uid == uid) {
            return Ok(&mut self.lockouts[pos]);
        }
        if let Some(pos) = self.lockouts.iter().position(|u| !u.active) {
            self.lockouts[pos] = UserLockoutState {
                active: true,
                uid,
                failed_attempts: 0,
                locked_out: false,
            };
            return Ok(&mut self.lockouts[pos]);
        }
        Err(HalError::Exhausted)
    }

    /// Enrolls a finger (`finger_idx` in `0..MAX_ENROLLED_FINGERS`) for `uid` from a raw optical frame.
    pub fn enroll_finger(
        &mut self,
        uid: u16,
        finger_idx: u8,
        raw_frame: &RawFpFrame,
    ) -> Result<FingerprintTemplate, HalError> {
        if (finger_idx as usize) >= MAX_ENROLLED_FINGERS {
            return Err(HalError::InvalidAlignment);
        }
        let template = extract_template(raw_frame)?;
        let _ = self.lockout_entry_mut(uid)?;

        // Overwrite existing (uid, finger_idx) slot or claim an empty slot
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| s.active && s.uid == uid && s.finger_idx == finger_idx)
        {
            slot.template = template;
            return Ok(template);
        }

        // Enforce per-uid enrollment limit (`MAX_ENROLLED_FINGERS = 5`)
        let user_count = self
            .slots
            .iter()
            .filter(|s| s.active && s.uid == uid)
            .count();
        if user_count >= MAX_ENROLLED_FINGERS {
            return Err(HalError::Exhausted);
        }

        if let Some(empty) = self.slots.iter_mut().find(|s| !s.active) {
            *empty = EnrolledSlot {
                active: true,
                uid,
                finger_idx,
                template,
            };
            return Ok(template);
        }
        Err(HalError::Exhausted)
    }

    /// Constant-time biometric verification across all enrolled slots for `uid`.
    /// Returns `Ok(finger_idx)` on match, `Err(HalError::Unsupported)` on mismatch,
    /// and `Err(HalError::Exhausted)` once locked out after `MAX_FAILED_ATTEMPTS = 5` strikes.
    pub fn verify_finger(&mut self, uid: u16, raw_frame: &RawFpFrame) -> Result<u8, HalError> {
        let (finger_idx, _commitment) = self.verify_finger_inner(uid, raw_frame)?;
        Ok(finger_idx)
    }

    fn verify_finger_inner(
        &mut self,
        uid: u16,
        raw_frame: &RawFpFrame,
    ) -> Result<(u8, [u8; 32]), HalError> {
        if self.is_locked_out(uid) {
            return Err(HalError::Exhausted);
        }
        let candidate = match extract_template(raw_frame) {
            Ok(t) => t,
            Err(e) => {
                self.record_failure(uid);
                return Err(e);
            }
        };

        // Constant-time scan over EVERY slot in the table (zero early exit!)
        let mut best_score: u32 = 0;
        let mut best_finger: u32 = 0;
        let mut matched_any: u32 = 0;
        let mut matched_commitment = [0u8; 32];

        for slot in self.slots.iter() {
            let score = ct_template_similarity(&candidate, &slot.template);
            let active_mask = ct_eq_u32(slot.active as u32, 1);
            let uid_mask = ct_eq_u32(slot.uid as u32, uid as u32);
            let thresh_mask = ct_ge_u32(score, self.match_threshold);
            let better_mask = ct_ge_u32(score, best_score);
            let hit = active_mask & uid_mask & thresh_mask & better_mask;

            best_score = ct_select_u32(hit, score, best_score);
            best_finger = ct_select_u32(hit, slot.finger_idx as u32, best_finger);
            matched_any |= hit;

            let byte_mask = (hit & 0xFF) as u8;
            for i in 0..32 {
                matched_commitment[i] = (slot.template.commitment[i] & byte_mask)
                    | (matched_commitment[i] & !byte_mask);
            }
        }

        if matched_any != 0 {
            if let Ok(st) = self.lockout_entry_mut(uid) {
                st.failed_attempts = 0;
            }
            Ok((best_finger as u8, matched_commitment))
        } else {
            let locked = self.record_failure(uid);
            if locked {
                Err(HalError::Exhausted)
            } else {
                Err(HalError::Unsupported)
            }
        }
    }

    fn record_failure(&mut self, uid: u16) -> bool {
        if let Ok(st) = self.lockout_entry_mut(uid) {
            st.failed_attempts = st.failed_attempts.saturating_add(1);
            if st.failed_attempts >= MAX_FAILED_ATTEMPTS {
                st.locked_out = true;
            }
            st.locked_out
        } else {
            true
        }
    }

    /// Computes the keyed 256-bit signature over a `VaultUnlockToken` payload.
    fn sign_token_payload(
        &self,
        uid: u16,
        finger_idx: u8,
        target_class: ProtectionClass,
        chip_id: u16,
        counter: u64,
        challenge_nonce: &[u8; 16],
        template_commitment: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = [0u8; 94];
        msg[0..32].copy_from_slice(&self.signing_key);
        msg[32..34].copy_from_slice(&uid.to_le_bytes());
        msg[34] = finger_idx;
        msg[35] = target_class as u8;
        msg[36..38].copy_from_slice(&chip_id.to_le_bytes());
        msg[38..46].copy_from_slice(&counter.to_le_bytes());
        msg[46..62].copy_from_slice(challenge_nonce);
        msg[62..94].copy_from_slice(template_commitment);
        hash_256(&msg, b"dinoforge-fbe-class-a-unlock-v1")
    }

    /// Verifies the user's fingerprint and issues a hardware-signed `VaultUnlockToken` bound to
    /// `challenge_nonce` for `SecurityEngine` FBE Class-A (`UserVaultA`) unlock.
    pub fn verify_and_issue_vault_token(
        &mut self,
        uid: u16,
        raw_frame: &RawFpFrame,
        challenge_nonce: &[u8; 16],
    ) -> Result<VaultUnlockToken, HalError> {
        let (finger_idx, commitment) = self.verify_finger_inner(uid, raw_frame)?;
        self.token_counter = self.token_counter.saturating_add(1);
        let chip_id = self.hw.hw_chip_id();
        let target_class = ProtectionClass::UserVaultA;
        let signature = self.sign_token_payload(
            uid,
            finger_idx,
            target_class,
            chip_id,
            self.token_counter,
            challenge_nonce,
            &commitment,
        );
        Ok(VaultUnlockToken {
            uid,
            finger_idx,
            target_class,
            chip_id,
            counter: self.token_counter,
            challenge_nonce: *challenge_nonce,
            template_commitment: commitment,
            signature,
        })
    }

    /// Constant-time verification of a `VaultUnlockToken` against the active challenge nonce.
    pub fn verify_vault_token(
        &self,
        token: &VaultUnlockToken,
        expected_nonce: &[u8; 16],
    ) -> bool {
        if token.target_class != ProtectionClass::UserVaultA {
            return false;
        }
        let mut nonce_diff = 0u8;
        for i in 0..16 {
            nonce_diff |= token.challenge_nonce[i] ^ expected_nonce[i];
        }
        if nonce_diff != 0 {
            return false;
        }
        let expected_sig = self.sign_token_payload(
            token.uid,
            token.finger_idx,
            token.target_class,
            token.chip_id,
            token.counter,
            &token.challenge_nonce,
            &token.template_commitment,
        );
        ct_eq_bytes32(&token.signature, &expected_sig)
    }

    /// Direct integration hook: validates a signed biometric `VaultUnlockToken` in constant time
    /// and unlocks the user's `SecurityEngine` FBE Class-A vault.
    pub fn unlock_security_engine_vault<S: SecurityHw>(
        &self,
        sec: &mut SecurityEngine<S>,
        token: &VaultUnlockToken,
        expected_nonce: &[u8; 16],
        sealed_user_passphrase: &[u8],
    ) -> Result<(), HalError> {
        if !self.verify_vault_token(token, expected_nonce) {
            return Err(HalError::Unsupported);
        }
        sec.unlock_user(token.uid, sealed_user_passphrase)
    }
}
