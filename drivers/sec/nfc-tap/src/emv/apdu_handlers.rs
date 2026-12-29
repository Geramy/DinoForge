//! ISO 14443-4 / EMV Contactless APDU handlers (`SELECT`, `GPO`, `READ RECORD`) for `EmvTapEngine`.

use super::apdu::{
    CommandApdu, EmvSessionState, MAX_PAYMENT_CARDS, PPSE_AID, SW_CONDITIONS_NOT_SATISFIED,
    SW_FILE_NOT_FOUND, SW_INCORRECT_P1P2, SW_OK, SW_WRONG_LENGTH, write_sw,
};
use super::engine::EmvTapEngine;

impl EmvTapEngine {
    pub(super) fn handle_select(&mut self, cmd: &CommandApdu<'_>, out: &mut [u8]) -> usize {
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

    pub(super) fn handle_gpo(
        &mut self,
        cmd: &CommandApdu<'_>,
        now_ms: u64,
        out: &mut [u8],
    ) -> usize {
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

    pub(super) fn handle_read_record(
        &self,
        cmd: &CommandApdu<'_>,
        now_ms: u64,
        out: &mut [u8],
    ) -> usize {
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
