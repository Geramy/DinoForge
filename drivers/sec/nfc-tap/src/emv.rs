//! ISO 14443-4 / EMV Contactless Tap-to-Pay (HCE + eSE) State Machine & APDU Responder.
//!
//! Features:
//! - Up to `MAX_PAYMENT_CARDS = 4` provisioned contactless payment cards with label,
//!   masked PAN last-4, AID, Application Transaction Counter (`ATC`), and Vault/biometric armed gate.
//! - Real ISO 7816-4 / EMV Contactless APDU command parser and BER-TLV response generator:
//!   - `SELECT PPSE` (`2PAY.SYS.DDF01`)
//!   - `SELECT AID` (`Visa A0000000031010`, `Mastercard A0000000041010`, `DinoPay F044494E4F504159`)
//!   - `GET PROCESSING OPTIONS (GPO)` -> generates a deterministic FBE-keyed **8-byte ARQC**
//!     cryptogram (`SW=9000`) when armed, or returns **`SW=6985`** (Conditions Not Satisfied)
//!     when locked/disarmed or expired!
//!   - `READ RECORD` (`INS=0xB2`) returning masked PAN / cardholder metadata when armed (`6985` if locked).

use kernel_driver_kit::sec_crtp::{ProtectionClass, SecurityEngine, SecurityHw, hash_256};
use kernel_hal::HalError;

/// Maximum provisioned virtual payment card slots.
pub const MAX_PAYMENT_CARDS: usize = 4;
/// Maximum card display label length.
pub const MAX_CARD_LABEL_LEN: usize = 24;
/// Maximum EMV AID length (ISO 7816-4 allows 5..=16 bytes).
pub const MAX_AID_LEN: usize = 16;

/// EMV Proximity Payment System Environment (PPSE) DF Name: `"2PAY.SYS.DDF01"`.
pub const PPSE_AID: &[u8] = b"2PAY.SYS.DDF01";
/// Visa Credit/Debit Contactless AID (`A0 00 00 00 03 10 10`).
pub const AID_VISA: &[u8] = &[0xA0, 0x00, 0x00, 0x00, 0x03, 0x10, 0x10];
/// Mastercard Credit/Debit Contactless AID (`A0 00 00 00 04 10 10`).
pub const AID_MASTERCARD: &[u8] = &[0xA0, 0x00, 0x00, 0x00, 0x04, 0x10, 0x10];
/// DinoForge Native Contactless Payment AID (`F0` + `"DINOPAY"` = `F0 44 49 4E 4F 50 41 59`).
pub const AID_DINOPAY: &[u8] = &[0xF0, 0x44, 0x49, 0x4E, 0x4F, 0x50, 0x41, 0x59];

/// ISO 7816-4 / EMV Status Words (`SW1 || SW2`).
pub const SW_OK: u16 = 0x9000;
pub const SW_CONDITIONS_NOT_SATISFIED: u16 = 0x6985;
pub const SW_WRONG_LENGTH: u16 = 0x6700;
pub const SW_SECURITY_STATUS_NOT_SATISFIED: u16 = 0x6982;
pub const SW_FUNC_NOT_SUPPORTED: u16 = 0x6A81;
pub const SW_FILE_NOT_FOUND: u16 = 0x6A82;
pub const SW_INCORRECT_P1P2: u16 = 0x6A86;
pub const SW_INS_NOT_SUPPORTED: u16 = 0x6D00;
pub const SW_CLA_NOT_SUPPORTED: u16 = 0x6E00;

/// EMV Contactless APDU instruction codes.
pub const INS_SELECT: u8 = 0xA4;
pub const INS_GPO: u8 = 0xA8;
pub const INS_READ_RECORD: u8 = 0xB2;

/// Card network classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardNetwork {
    Visa,
    Mastercard,
    DinoPay,
    Custom,
}

/// Provisioned contactless payment card slot (HCE or eSE-backed).
#[derive(Clone, Copy)]
pub struct PaymentCardSlot {
    pub active: bool,
    pub slot_id: u8,
    pub network: CardNetwork,
    pub label: [u8; MAX_CARD_LABEL_LEN],
    pub label_len: u8,
    pub pan_last4: [u8; 4],
    pub aid: [u8; MAX_AID_LEN],
    pub aid_len: u8,
    pub ese_backed: bool,
    pub armed: bool,
    pub armed_until_ms: u64,
    pub atc: u16,
    /// Per-card key diversifier bound into the FBE-derived ARQC session key.
    pub key_diversifier: [u8; 16],
    /// Ephemeral Vault/FBE-derived ARQC key; volatile-zeroized immediately on disarm!
    arqc_session_key: [u8; 32],
}

impl core::fmt::Debug for PaymentCardSlot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PaymentCardSlot")
            .field("active", &self.active)
            .field("slot_id", &self.slot_id)
            .field("network", &self.network)
            .field("label", &self.label_str())
            .field("pan_last4", &self.pan_last4_str())
            .field("ese_backed", &self.ese_backed)
            .field("armed", &self.armed)
            .field("atc", &self.atc)
            .finish()
    }
}

impl PaymentCardSlot {
    pub const EMPTY: Self = Self {
        active: false,
        slot_id: 0,
        network: CardNetwork::Custom,
        label: [0u8; MAX_CARD_LABEL_LEN],
        label_len: 0,
        pan_last4: *b"0000",
        aid: [0u8; MAX_AID_LEN],
        aid_len: 0,
        ese_backed: false,
        armed: false,
        armed_until_ms: 0,
        atc: 0,
        key_diversifier: [0u8; 16],
        arqc_session_key: [0u8; 32],
    };

    pub fn label_str(&self) -> &str {
        core::str::from_utf8(&self.label[..self.label_len as usize]).unwrap_or("")
    }

    pub fn pan_last4_str(&self) -> &str {
        core::str::from_utf8(&self.pan_last4).unwrap_or("0000")
    }

    pub fn aid_slice(&self) -> &[u8] {
        &self.aid[..self.aid_len as usize]
    }

    pub fn is_armed_at(&self, now_ms: u64) -> bool {
        self.active && self.armed && (self.armed_until_ms == 0 || now_ms <= self.armed_until_ms)
    }

    /// Volatile-zeroizes the ephemeral FBE-derived ARQC session key and disarms the card.
    pub fn disarm_and_zeroize(&mut self) {
        self.armed = false;
        self.armed_until_ms = 0;
        for b in self.arqc_session_key.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
    }
}

/// Decoded ISO 7816-4 Command APDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandApdu<'a> {
    pub cla: u8,
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
    pub data: &'a [u8],
    pub le: Option<u8>,
}

impl<'a> CommandApdu<'a> {
    /// Parses a short-length ISO 7816-4 Command APDU (`4` to `261` bytes).
    pub fn parse(raw: &'a [u8]) -> Result<Self, u16> {
        if raw.len() < 4 {
            return Err(SW_WRONG_LENGTH);
        }
        let cla = raw[0];
        let ins = raw[1];
        let p1 = raw[2];
        let p2 = raw[3];

        if raw.len() == 4 {
            return Ok(Self {
                cla,
                ins,
                p1,
                p2,
                data: &[],
                le: None,
            });
        }
        if raw.len() == 5 {
            return Ok(Self {
                cla,
                ins,
                p1,
                p2,
                data: &[],
                le: Some(raw[4]),
            });
        }

        let lc = raw[4] as usize;
        if raw.len() == 5 + lc {
            Ok(Self {
                cla,
                ins,
                p1,
                p2,
                data: &raw[5..5 + lc],
                le: None,
            })
        } else if raw.len() == 6 + lc {
            Ok(Self {
                cla,
                ins,
                p1,
                p2,
                data: &raw[5..5 + lc],
                le: Some(raw[5 + lc]),
            })
        } else {
            Err(SW_WRONG_LENGTH)
        }
    }
}

/// EMV Contactless session state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmvSessionState {
    Idle,
    PpseSelected,
    AidSelected(u8),
    GpoAuthorized { slot_id: u8, atc: u16, arqc: [u8; 8] },
}

/// Bounded zero-heap EMV Contactless HCE + eSE Tap-to-Pay Engine.
pub struct EmvTapEngine {
    cards: [PaymentCardSlot; MAX_PAYMENT_CARDS],
    default_slot: Option<u8>,
    state: EmvSessionState,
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

    fn handle_select(&mut self, cmd: &CommandApdu<'_>, out: &mut [u8]) -> usize {
        if cmd.p1 != 0x04 || cmd.p2 != 0x00 {
            return write_sw(out, 0, SW_INCORRECT_P1P2);
        }

        // 1. SELECT PPSE ("2PAY.SYS.DDF01")
        if cmd.data == PPSE_AID {
            if self.card_count() == 0 {
                return write_sw(out, 0, SW_FILE_NOT_FOUND);
            }
            self.state = EmvSessionState::PpseSelected;
            return self.build_ppse_response(out);
        }

        // 2. SELECT Payment Application AID (Visa / Mastercard / DinoPay / custom)
        let mut matched_idx: Option<usize> = None;
        for (i, card) in self.cards.iter().enumerate() {
            if card.active && card.aid_slice() == cmd.data {
                matched_idx = Some(i);
                break;
            }
        }
        let Some(idx) = matched_idx else {
            return write_sw(out, 0, SW_FILE_NOT_FOUND);
        };

        self.state = EmvSessionState::AidSelected(idx as u8);
        self.build_aid_fci_response(idx, out)
    }

    fn build_ppse_response(&self, out: &mut [u8]) -> usize {
        // Build BF0C (FCI Issuer Discretionary Data) containing Tag 61 directory entries
        let mut dir_entries = [0u8; 192];
        let mut dpos = 0usize;
        let mut priority = 1u8;

        for card in self.cards.iter().filter(|c| c.active) {
            let aid = card.aid_slice();
            let lbl = &card.label[..card.label_len as usize];
            // Entry body: 4F <len> <aid> | 50 <len> <lbl> | 87 01 <priority>
            let entry_len = 2 + aid.len() + 2 + lbl.len() + 3;
            if dpos + 2 + entry_len > dir_entries.len() {
                break;
            }
            dir_entries[dpos] = 0x61;
            dir_entries[dpos + 1] = entry_len as u8;
            dpos += 2;
            dir_entries[dpos] = 0x4F;
            dir_entries[dpos + 1] = aid.len() as u8;
            dpos += 2;
            dir_entries[dpos..dpos + aid.len()].copy_from_slice(aid);
            dpos += aid.len();
            dir_entries[dpos] = 0x50;
            dir_entries[dpos + 1] = lbl.len() as u8;
            dpos += 2;
            dir_entries[dpos..dpos + lbl.len()].copy_from_slice(lbl);
            dpos += lbl.len();
            dir_entries[dpos] = 0x87;
            dir_entries[dpos + 1] = 0x01;
            dir_entries[dpos + 2] = priority;
            dpos += 3;
            priority = priority.saturating_add(1);
        }

        // Wrap in A5 -> BF0C
        let bf0c_len = 3 + dpos;
        let fci_inner_len = 2 + PPSE_AID.len() + 2 + bf0c_len;
        if out.len() < 2 + fci_inner_len + 2 {
            return write_sw(out, 0, SW_WRONG_LENGTH);
        }

        let mut p = 0usize;
        out[p] = 0x6F; // FCI Template
        out[p + 1] = fci_inner_len as u8;
        p += 2;
        out[p] = 0x84; // DF Name
        out[p + 1] = PPSE_AID.len() as u8;
        p += 2;
        out[p..p + PPSE_AID.len()].copy_from_slice(PPSE_AID);
        p += PPSE_AID.len();
        out[p] = 0xA5; // FCI Proprietary Template
        out[p + 1] = bf0c_len as u8;
        p += 2;
        out[p] = 0xBF;
        out[p + 1] = 0x0C;
        out[p + 2] = dpos as u8;
        p += 3;
        out[p..p + dpos].copy_from_slice(&dir_entries[..dpos]);
        p += dpos;

        write_sw(out, p, SW_OK)
    }

    fn build_aid_fci_response(&self, idx: usize, out: &mut [u8]) -> usize {
        let card = &self.cards[idx];
        let aid = card.aid_slice();
        let lbl = &card.label[..card.label_len as usize];
        // PDOL requesting Terminal Transaction Qualifiers (9F66, 4B) + Amount (9F02, 6B) + Unpredictable Number (9F37, 4B)
        let pdol: [u8; 9] = [0x9F, 0x66, 0x04, 0x9F, 0x02, 0x06, 0x9F, 0x37, 0x04];

        let a5_len = (2 + lbl.len()) + (3 + pdol.len());
        let fci_len = (2 + aid.len()) + (2 + a5_len);
        if out.len() < 2 + fci_len + 2 {
            return write_sw(out, 0, SW_WRONG_LENGTH);
        }

        let mut p = 0usize;
        out[p] = 0x6F;
        out[p + 1] = fci_len as u8;
        p += 2;
        out[p] = 0x84;
        out[p + 1] = aid.len() as u8;
        p += 2;
        out[p..p + aid.len()].copy_from_slice(aid);
        p += aid.len();
        out[p] = 0xA5;
        out[p + 1] = a5_len as u8;
        p += 2;
        out[p] = 0x50; // Application Label
        out[p + 1] = lbl.len() as u8;
        p += 2;
        out[p..p + lbl.len()].copy_from_slice(lbl);
        p += lbl.len();
        out[p] = 0x9F; // PDOL (Tag 9F38)
        out[p + 1] = 0x38;
        out[p + 2] = pdol.len() as u8;
        p += 3;
        out[p..p + pdol.len()].copy_from_slice(&pdol);
        p += pdol.len();

        write_sw(out, p, SW_OK)
    }

    fn handle_gpo(&mut self, cmd: &CommandApdu<'_>, now_ms: u64, out: &mut [u8]) -> usize {
        if cmd.p1 != 0x00 || cmd.p2 != 0x00 {
            return write_sw(out, 0, SW_INCORRECT_P1P2);
        }
        // GPO command data must start with Tag 0x83 (PDOL related data)
        if cmd.data.len() < 2 || cmd.data[0] != 0x83 {
            return write_sw(out, 0, SW_WRONG_LENGTH);
        }
        let pdol_len = cmd.data[1] as usize;
        if cmd.data.len() < 2 + pdol_len {
            return write_sw(out, 0, SW_WRONG_LENGTH);
        }
        let pdol_data = &cmd.data[2..2 + pdol_len];

        let slot_id = match self.state {
            EmvSessionState::AidSelected(id) => id,
            _ => return write_sw(out, 0, SW_CONDITIONS_NOT_SATISFIED),
        };
        let idx = slot_id as usize;
        if idx >= MAX_PAYMENT_CARDS || !self.cards[idx].active {
            return write_sw(out, 0, SW_CONDITIONS_NOT_SATISFIED);
        }

        // Biometric / FBE Vault armed gate check!
        if !self.cards[idx].is_armed_at(now_ms) {
            return write_sw(out, 0, SW_CONDITIONS_NOT_SATISFIED);
        }

        // Increment Application Transaction Counter (ATC) and derive deterministic 8-byte ARQC
        self.cards[idx].atc = self.cards[idx].atc.wrapping_add(1).max(1);
        let atc = self.cards[idx].atc;
        let arqc = Self::compute_arqc(
            &self.cards[idx].arqc_session_key,
            self.cards[idx].aid_slice(),
            &self.cards[idx].pan_last4,
            atc,
            pdol_data,
        );

        self.state = EmvSessionState::GpoAuthorized { slot_id, atc, arqc };

        // Build EMV Response Message Template Format 2 (Tag 0x77):
        //   82 02 <AIP>           (4 bytes)
        //   9F 27 01 80           (4 bytes: CID = ARQC)
        //   9F 36 02 <ATC_BE>     (5 bytes: Application Transaction Counter)
        //   9F 26 08 <ARQC_8B>    (11 bytes: Application Cryptogram)
        //   9F 10 04 <IAD_4B>     (7 bytes: Issuer Application Data)
        let inner_len = 4 + 4 + 5 + 11 + 7;
        if out.len() < 2 + inner_len + 2 {
            return write_sw(out, 0, SW_WRONG_LENGTH);
        }

        let mut p = 0usize;
        out[p] = 0x77;
        out[p + 1] = inner_len as u8;
        p += 2;
        // AIP (Contactless EMV mode + CDA supported)
        out[p..p + 4].copy_from_slice(&[0x82, 0x02, 0x20, 0x00]);
        p += 4;
        // CID = 0x80 (ARQC)
        out[p..p + 4].copy_from_slice(&[0x9F, 0x27, 0x01, 0x80]);
        p += 4;
        // ATC
        let atc_be = atc.to_be_bytes();
        out[p..p + 5].copy_from_slice(&[0x9F, 0x36, 0x02, atc_be[0], atc_be[1]]);
        p += 5;
        // ARQC (8 bytes)
        out[p..p + 3].copy_from_slice(&[0x9F, 0x26, 0x08]);
        p += 3;
        out[p..p + 8].copy_from_slice(&arqc);
        p += 8;
        // IAD (includes eSE flag + DinoForge version byte)
        let ese_byte = if self.cards[idx].ese_backed { 0xE5 } else { 0xC0 };
        out[p..p + 7].copy_from_slice(&[0x9F, 0x10, 0x04, 0x06, 0x01, ese_byte, 0x03]);
        p += 7;

        write_sw(out, p, SW_OK)
    }

    fn handle_read_record(&self, cmd: &CommandApdu<'_>, now_ms: u64, out: &mut [u8]) -> usize {
        let slot_id = match self.state {
            EmvSessionState::AidSelected(id)
            | EmvSessionState::GpoAuthorized { slot_id: id, .. } => id,
            _ => return write_sw(out, 0, SW_CONDITIONS_NOT_SATISFIED),
        };
        let idx = slot_id as usize;
        if idx >= MAX_PAYMENT_CARDS || !self.cards[idx].is_armed_at(now_ms) {
            return write_sw(out, 0, SW_CONDITIONS_NOT_SATISFIED);
        }
        if cmd.p1 == 0 {
            return write_sw(out, 0, SW_INCORRECT_P1P2);
        }
        // Return Tag 70 EMV record containing Tag 5F20 (Card Label) + Tag 5A (masked PAN last-4)
        let card = &self.cards[idx];
        let lbl = &card.label[..card.label_len as usize];
        let inner_len = (3 + lbl.len()) + (2 + 4);
        if out.len() < 2 + inner_len + 2 {
            return write_sw(out, 0, SW_WRONG_LENGTH);
        }
        let mut p = 0usize;
        out[p] = 0x70;
        out[p + 1] = inner_len as u8;
        p += 2;
        out[p..p + 3].copy_from_slice(&[0x5F, 0x20, lbl.len() as u8]);
        p += 3;
        out[p..p + lbl.len()].copy_from_slice(lbl);
        p += lbl.len();
        out[p..p + 2].copy_from_slice(&[0x5A, 0x04]);
        p += 2;
        out[p..p + 4].copy_from_slice(&card.pan_last4);
        p += 4;
        write_sw(out, p, SW_OK)
    }
}

/// Classifies an EMV AID into a [`CardNetwork`].
pub fn classify_aid(aid: &[u8]) -> CardNetwork {
    if aid == AID_VISA {
        CardNetwork::Visa
    } else if aid == AID_MASTERCARD {
        CardNetwork::Mastercard
    } else if aid == AID_DINOPAY {
        CardNetwork::DinoPay
    } else {
        CardNetwork::Custom
    }
}

/// Extracts the trailing 2-byte status word (`SW1 || SW2`) from a Response APDU.
pub fn extract_sw(resp: &[u8]) -> Option<u16> {
    if resp.len() < 2 {
        return None;
    }
    Some(u16::from_be_bytes([resp[resp.len() - 2], resp[resp.len() - 1]]))
}

/// Extracts the 8-byte Tag `9F26` ARQC cryptogram from a GPO Response APDU.
pub fn extract_arqc_from_gpo_response(resp: &[u8]) -> Option<[u8; 8]> {
    if resp.len() < 15 || extract_sw(resp) != Some(SW_OK) {
        return None;
    }
    let body = &resp[..resp.len() - 2];
    if body.len() < 2 || body[0] != 0x77 {
        return None;
    }
    let mut i = 2usize;
    let end = (2 + body[1] as usize).min(body.len());
    while i < end {
        let tag_hi = body[i];
        i += 1;
        let is_two_byte = (tag_hi & 0x1F) == 0x1F;
        let tag: u16 = if is_two_byte {
            if i >= end {
                return None;
            }
            let lo = body[i];
            i += 1;
            ((tag_hi as u16) << 8) | (lo as u16)
        } else {
            tag_hi as u16
        };
        if i >= end {
            return None;
        }
        let len = body[i] as usize;
        i += 1;
        if i + len > end {
            return None;
        }
        if tag == 0x9F26 && len == 8 {
            let mut arqc = [0u8; 8];
            arqc.copy_from_slice(&body[i..i + 8]);
            return Some(arqc);
        }
        i += len;
    }
    None
}

/// Helper to build a `SELECT` Command APDU (`00 A4 04 00 <Lc> <aid> 00`).
pub fn build_select_apdu(aid: &[u8], out: &mut [u8]) -> Result<usize, HalError> {
    let total = 5 + aid.len() + 1;
    if aid.len() > 255 || out.len() < total {
        return Err(HalError::Exhausted);
    }
    out[0] = 0x00;
    out[1] = INS_SELECT;
    out[2] = 0x04;
    out[3] = 0x00;
    out[4] = aid.len() as u8;
    out[5..5 + aid.len()].copy_from_slice(aid);
    out[5 + aid.len()] = 0x00; // Le = 256
    Ok(total)
}

/// Helper to build a `GET PROCESSING OPTIONS` Command APDU (`80 A8 00 00 <Lc> 83 <pdol_len> <pdol> 00`).
pub fn build_gpo_apdu(pdol_data: &[u8], out: &mut [u8]) -> Result<usize, HalError> {
    let lc = 2 + pdol_data.len();
    let total = 5 + lc + 1;
    if lc > 255 || out.len() < total {
        return Err(HalError::Exhausted);
    }
    out[0] = 0x80;
    out[1] = INS_GPO;
    out[2] = 0x00;
    out[3] = 0x00;
    out[4] = lc as u8;
    out[5] = 0x83;
    out[6] = pdol_data.len() as u8;
    out[7..7 + pdol_data.len()].copy_from_slice(pdol_data);
    out[7 + pdol_data.len()] = 0x00;
    Ok(total)
}

fn write_sw(out: &mut [u8], pos: usize, sw: u16) -> usize {
    let bytes = sw.to_be_bytes();
    out[pos] = bytes[0];
    out[pos + 1] = bytes[1];
    pos + 2
}
