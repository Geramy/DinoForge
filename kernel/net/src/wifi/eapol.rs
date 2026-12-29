//! IEEE 802.11i EAPOL-Key frame codec and supplicant 4-way handshake state machine.

use super::crypto::{Ptk, derive_ptk, hmac_sha256};
use super::types::{
    KEY_INFO_ACK, KEY_INFO_INSTALL, KEY_INFO_MIC, KEY_INFO_PAIRWISE, KEY_INFO_SECURE,
    KEY_INFO_VERSION_HMAC_SHA256,
};
use kernel_hal::HalError;

/// IEEE 802.1X EAPOL-Key frame (99-byte fixed header + optional key_data).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EapolKeyFrame {
    pub version: u8,
    pub descriptor_type: u8,
    pub key_info: u16,
    pub key_len: u16,
    pub replay_counter: u64,
    pub nonce: [u8; 32],
    pub key_iv: [u8; 16],
    pub key_rsc: [u8; 8],
    pub key_mic: [u8; 16],
    pub key_data_len: u16,
    pub key_data: [u8; 64],
}

impl EapolKeyFrame {
    pub const FIXED_LEN: usize = 99;

    pub const fn new(key_info: u16, key_len: u16, replay_counter: u64, nonce: [u8; 32]) -> Self {
        Self {
            version: 2,
            descriptor_type: 2,
            key_info,
            key_len,
            replay_counter,
            nonce,
            key_iv: [0; 16],
            key_rsc: [0; 8],
            key_mic: [0; 16],
            key_data_len: 0,
            key_data: [0; 64],
        }
    }

    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let kd_len = (self.key_data_len as usize).min(self.key_data.len());
        let total = Self::FIXED_LEN + kd_len;
        if out.len() < total {
            return None;
        }
        let body_len = (total - 4) as u16;
        out[0] = self.version;
        out[1] = 3;
        out[2..4].copy_from_slice(&body_len.to_be_bytes());
        out[4] = self.descriptor_type;
        out[5..7].copy_from_slice(&self.key_info.to_be_bytes());
        out[7..9].copy_from_slice(&self.key_len.to_be_bytes());
        out[9..17].copy_from_slice(&self.replay_counter.to_be_bytes());
        out[17..49].copy_from_slice(&self.nonce);
        out[49..65].copy_from_slice(&self.key_iv);
        out[65..73].copy_from_slice(&self.key_rsc);
        out[73..81].fill(0);
        out[81..97].copy_from_slice(&self.key_mic);
        out[97..99].copy_from_slice(&(kd_len as u16).to_be_bytes());
        if kd_len > 0 {
            out[99..total].copy_from_slice(&self.key_data[..kd_len]);
        }
        Some(total)
    }

    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < Self::FIXED_LEN || data[1] != 3 {
            return None;
        }
        let body_len = u16::from_be_bytes([data[2], data[3]]) as usize;
        if data.len() < 4 + body_len {
            return None;
        }
        let key_data_len = u16::from_be_bytes([data[97], data[98]]) as usize;
        if Self::FIXED_LEN + key_data_len > data.len() || key_data_len > 64 {
            return None;
        }
        let mut nonce = [0u8; 32];
        let mut key_iv = [0u8; 16];
        let mut key_rsc = [0u8; 8];
        let mut key_mic = [0u8; 16];
        let mut key_data = [0u8; 64];
        nonce.copy_from_slice(&data[17..49]);
        key_iv.copy_from_slice(&data[49..65]);
        key_rsc.copy_from_slice(&data[65..73]);
        key_mic.copy_from_slice(&data[81..97]);
        if key_data_len > 0 {
            key_data[..key_data_len].copy_from_slice(&data[99..99 + key_data_len]);
        }
        Some(Self {
            version: data[0],
            descriptor_type: data[4],
            key_info: u16::from_be_bytes([data[5], data[6]]),
            key_len: u16::from_be_bytes([data[7], data[8]]),
            replay_counter: u64::from_be_bytes([
                data[9], data[10], data[11], data[12], data[13], data[14], data[15], data[16],
            ]),
            nonce,
            key_iv,
            key_rsc,
            key_mic,
            key_data_len: key_data_len as u16,
            key_data,
        })
    }

    /// Computes the 16-byte EAPOL-Key MIC (truncated HMAC-SHA256 over the encoded frame with MIC zeroed).
    pub fn compute_mic(&self, kck: &[u8; 16]) -> [u8; 16] {
        let mut clone = *self;
        clone.key_mic = [0; 16];
        let mut buf = [0u8; 192];
        let len = clone.encode(&mut buf).unwrap_or(0);
        let full = hmac_sha256(kck, &buf[..len]);
        let mut mic = [0u8; 16];
        mic.copy_from_slice(&full[..16]);
        mic
    }

    /// Signs `self.key_mic` in place using `kck`.
    pub fn sign(&mut self, kck: &[u8; 16]) {
        self.key_mic = self.compute_mic(kck);
    }

    /// Constant-time verification of `self.key_mic` against `kck`.
    pub fn verify_mic(&self, kck: &[u8; 16]) -> bool {
        let expected = self.compute_mic(kck);
        let mut diff = 0u8;
        for i in 0..16 {
            diff |= self.key_mic[i] ^ expected[i];
        }
        diff == 0
    }
}

/// Supplicant-side IEEE 802.11i EAPOL-Key 4-way handshake state machine.
pub struct Eapol4WayHandshake {
    pmk: [u8; 32],
    aa: [u8; 6],
    spa: [u8; 6],
    snonce: [u8; 32],
    anonce: [u8; 32],
    pub ptk: Option<Ptk>,
    pub completed: bool,
}

impl Eapol4WayHandshake {
    pub const fn new(pmk: [u8; 32], aa: [u8; 6], spa: [u8; 6], snonce: [u8; 32]) -> Self {
        Self {
            pmk,
            aa,
            spa,
            snonce,
            anonce: [0; 32],
            ptk: None,
            completed: false,
        }
    }

    /// Processes Message 1 from the AP, derives PTK, and returns signed Message 2.
    pub fn process_msg1(&mut self, msg1: &EapolKeyFrame) -> Result<EapolKeyFrame, HalError> {
        let req = KEY_INFO_PAIRWISE | KEY_INFO_ACK;
        if (msg1.key_info & req) != req || (msg1.key_info & KEY_INFO_MIC) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        self.anonce = msg1.nonce;
        let ptk = derive_ptk(&self.pmk, self.aa, self.spa, &self.anonce, &self.snonce);
        self.ptk = Some(ptk);

        let mut msg2 = EapolKeyFrame::new(
            KEY_INFO_VERSION_HMAC_SHA256 | KEY_INFO_PAIRWISE | KEY_INFO_MIC,
            msg1.key_len,
            msg1.replay_counter,
            self.snonce,
        );
        msg2.sign(&ptk.kck);
        Ok(msg2)
    }

    /// Processes Message 3 from the AP, verifies its MIC & ANonce, and returns signed Message 4.
    pub fn process_msg3(&mut self, msg3: &EapolKeyFrame) -> Result<EapolKeyFrame, HalError> {
        let ptk = self.ptk.ok_or(HalError::NotMapped)?;
        let req = KEY_INFO_PAIRWISE | KEY_INFO_INSTALL | KEY_INFO_ACK | KEY_INFO_MIC | KEY_INFO_SECURE;
        if (msg3.key_info & req) != req || msg3.nonce != self.anonce {
            return Err(HalError::InvalidAlignment);
        }
        if !msg3.verify_mic(&ptk.kck) {
            return Err(HalError::InvalidAlignment);
        }
        let mut msg4 = EapolKeyFrame::new(
            KEY_INFO_VERSION_HMAC_SHA256 | KEY_INFO_PAIRWISE | KEY_INFO_MIC | KEY_INFO_SECURE,
            msg3.key_len,
            msg3.replay_counter,
            [0; 32],
        );
        msg4.sign(&ptk.kck);
        self.completed = true;
        Ok(msg4)
    }
}
