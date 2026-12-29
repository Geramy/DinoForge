//! ISO 7816-4 / EMV Contactless APDU codecs, status words, AIDs, and slot types.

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
    pub(super) arqc_session_key: [u8; 32],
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

pub(super) fn write_sw(out: &mut [u8], pos: usize, sw: u16) -> usize {
    let bytes = sw.to_be_bytes();
    out[pos] = bytes[0];
    out[pos + 1] = bytes[1];
    pos + 2
}
