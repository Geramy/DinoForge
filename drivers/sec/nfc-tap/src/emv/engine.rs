//! Bounded zero-heap EMV Contactless HCE + eSE Tap-to-Pay state machine engine.

use super::apdu::{
    CommandApdu, EmvSessionState, INS_GPO, INS_READ_RECORD, INS_SELECT, MAX_AID_LEN,
    MAX_CARD_LABEL_LEN, MAX_PAYMENT_CARDS, PaymentCardSlot, SW_CLA_NOT_SUPPORTED,
    SW_INS_NOT_SUPPORTED, classify_aid, write_sw,
};
use kernel_driver_kit::sec_crtp::{ProtectionClass, SecurityEngine, SecurityHw, hash_256};
use kernel_hal::HalError;

/// Bounded zero-heap EMV Contactless HCE + eSE Tap-to-Pay Engine.
pub struct EmvTapEngine {
    pub(super) cards: [PaymentCardSlot; MAX_PAYMENT_CARDS],
    default_slot: Option<u8>,
    pub(super) state: EmvSessionState,
}

impl EmvTapEngine {
    pub const fn new() -> Self {
        Self {
            cards: [PaymentCardSlot::EMPTY; MAX_PAYMENT_CARDS],
            default_slot: None,
            state: EmvSessionState::Idle,
        }
    }

    pub const fn state(&self) -> EmvSessionState {
        self.state
    }

    pub fn reset_session(&mut self) {
        self.state = EmvSessionState::Idle;
    }

    /// Provisions a virtual contactless card in `slot_id` (`0..MAX_PAYMENT_CARDS`).
    pub fn provision_card(
        &mut self,
        slot_id: u8,
        label: &str,
        pan_last4: [u8; 4],
        aid: &[u8],
        ese_backed: bool,
    ) -> Result<(), HalError> {
        let idx = slot_id as usize;
        if idx >= MAX_PAYMENT_CARDS || aid.len() < 5 || aid.len() > MAX_AID_LEN {
            return Err(HalError::InvalidAlignment);
        }
        let mut slot = PaymentCardSlot::EMPTY;
        slot.active = true;
        slot.slot_id = slot_id;
        slot.network = classify_aid(aid);
        let lbytes = label.as_bytes();
        let llen = lbytes.len().min(MAX_CARD_LABEL_LEN);
        slot.label[..llen].copy_from_slice(&lbytes[..llen]);
        slot.label_len = llen as u8;
        slot.pan_last4 = pan_last4;
        slot.aid[..aid.len()].copy_from_slice(aid);
        slot.aid_len = aid.len() as u8;
        slot.ese_backed = ese_backed;

        // Deterministic per-card key diversifier from AID + PAN last-4 + slot
        let mut div_in = [0u8; MAX_AID_LEN + 5];
        div_in[..aid.len()].copy_from_slice(aid);
        div_in[aid.len()..aid.len() + 4].copy_from_slice(&pan_last4);
        div_in[aid.len() + 4] = slot_id;
        let div_hash = hash_256(&div_in[..aid.len() + 5], b"dinoforge-emv-card-div-v1");
        slot.key_diversifier.copy_from_slice(&div_hash[..16]);

        self.cards[idx] = slot;
        if self.default_slot.is_none() {
            self.default_slot = Some(slot_id);
        }
        Ok(())
    }

    /// Removes and zeroizes a provisioned card slot.
    pub fn remove_card(&mut self, slot_id: u8) -> Result<(), HalError> {
        let idx = slot_id as usize;
        if idx >= MAX_PAYMENT_CARDS {
            return Err(HalError::InvalidAlignment);
        }
        self.cards[idx].disarm_and_zeroize();
        self.cards[idx] = PaymentCardSlot::EMPTY;
        if self.default_slot == Some(slot_id) {
            self.default_slot = self.cards.iter().find(|c| c.active).map(|c| c.slot_id);
        }
        Ok(())
    }

    pub fn card(&self, slot_id: u8) -> Option<&PaymentCardSlot> {
        let c = self.cards.get(slot_id as usize)?;
        c.active.then_some(c)
    }

    pub fn card_count(&self) -> usize {
        self.cards.iter().filter(|c| c.active).count()
    }

    /// Arms a provisioned card for contactless tap-to-pay using a hardware FBE Class-A Vault key.
    ///
    /// Derives an isolated per-card ARQC session key via `hash_256(fbe_vault_key || key_diversifier)`.
    pub fn arm_card_with_fbe_key(
        &mut self,
        slot_id: u8,
        fbe_vault_key: &[u8; 32],
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<(), HalError> {
        let idx = slot_id as usize;
        if idx >= MAX_PAYMENT_CARDS || !self.cards[idx].active {
            return Err(HalError::Unsupported);
        }
        let mut seed = [0u8; 48];
        seed[..32].copy_from_slice(fbe_vault_key);
        seed[32..48].copy_from_slice(&self.cards[idx].key_diversifier);
        self.cards[idx].arqc_session_key = hash_256(&seed, b"dinoforge-emv-session-key-v1");
        self.cards[idx].armed = true;
        self.cards[idx].armed_until_ms = if ttl_ms == 0 {
            0
        } else {
            now_ms.saturating_add(ttl_ms)
        };
        Ok(())
    }

    /// Arms a provisioned card directly from an unlocked [`SecurityEngine`] FBE Class-A Vault (`UserVaultA`).
    /// Returns `Err(HalError::Unsupported)` if the user's Class-A Vault is locked!
    pub fn arm_card_from_security_engine<S: SecurityHw>(
        &mut self,
        sec: &SecurityEngine<S>,
        uid: u16,
        slot_id: u8,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<(), HalError> {
        let fbe_key = sec
            .key_for(ProtectionClass::UserVaultA, uid)
            .ok_or(HalError::Unsupported)?;
        self.arm_card_with_fbe_key(slot_id, &fbe_key, now_ms, ttl_ms)
    }

    /// Disarms and zeroizes one card slot.
    pub fn disarm_card(&mut self, slot_id: u8) {
        if let Some(c) = self.cards.get_mut(slot_id as usize) {
            c.disarm_and_zeroize();
        }
    }

    /// Immediately disarms and volatile-zeroizes ALL card slots (e.g. on screen lock).
    pub fn disarm_all(&mut self) {
        for c in self.cards.iter_mut() {
            c.disarm_and_zeroize();
        }
        self.state = EmvSessionState::Idle;
    }

    /// Deterministic FBE-keyed 8-byte ARQC cryptogram computation helper.
    pub fn compute_arqc(
        session_key: &[u8; 32],
        aid: &[u8],
        pan_last4: &[u8; 4],
        atc: u16,
        pdol_data: &[u8],
    ) -> [u8; 8] {
        let mut msg = [0u8; 128];
        let mut pos = 0usize;
        msg[pos..pos + 32].copy_from_slice(session_key);
        pos += 32;
        let alen = aid.len().min(MAX_AID_LEN);
        msg[pos..pos + alen].copy_from_slice(&aid[..alen]);
        pos += alen;
        msg[pos..pos + 4].copy_from_slice(pan_last4);
        pos += 4;
        msg[pos..pos + 2].copy_from_slice(&atc.to_be_bytes());
        pos += 2;
        let plen = pdol_data.len().min(msg.len() - pos);
        msg[pos..pos + plen].copy_from_slice(&pdol_data[..plen]);
        pos += plen;

        let digest = hash_256(&msg[..pos], b"dinoforge-emv-arqc-v1");
        let mut arqc = [0u8; 8];
        arqc.copy_from_slice(&digest[..8]);
        arqc
    }

    /// Processes a single ISO 7816-4 Command APDU and writes the Response APDU (data + 2-byte SW)
    /// into `out`, returning the response length in bytes.
    pub fn process_apdu(&mut self, apdu_bytes: &[u8], now_ms: u64, out: &mut [u8]) -> usize {
        if out.len() < 2 {
            return 0;
        }
        let cmd = match CommandApdu::parse(apdu_bytes) {
            Ok(c) => c,
            Err(sw) => return write_sw(out, 0, sw),
        };

        match (cmd.cla, cmd.ins) {
            (0x00, INS_SELECT) => self.handle_select(&cmd, out),
            (0x80, INS_GPO) => self.handle_gpo(&cmd, now_ms, out),
            (0x00, INS_READ_RECORD) => self.handle_read_record(&cmd, now_ms, out),
            (0x00 | 0x80, _) => write_sw(out, 0, SW_INS_NOT_SUPPORTED),
            _ => write_sw(out, 0, SW_CLA_NOT_SUPPORTED),
        }
    }
}
