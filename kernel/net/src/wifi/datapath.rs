//! 802.11 <-> 802.3 QoS Data & CCMP/GCMP protected encapsulation, decapsulation, and replay checks.

use super::crypto::{CcmpGcmpHeader, hmac_sha256};
use super::engine::WifiEngine;
use super::types::{FC0_QOS_DATA, SecurityMode, WifiHw};
use kernel_hal::HalError;

impl<H: WifiHw> WifiEngine<H> {
    /// Encapsulates an 802.3 Ethernet II frame into an 802.11 QoS Data + LLC/SNAP frame.
    pub fn tx_ethernet_frame(&mut self, eth_frame: &[u8]) -> Result<usize, HalError> {
        let Some(bss) = self.active_bss else {
            return Err(HalError::NotMapped);
        };
        if eth_frame.len() < 14 || eth_frame.len() > 1518 {
            return Err(HalError::InvalidAlignment);
        }
        let seq = self.next_seq();
        let mut dot11 = [0u8; 1600];
        dot11[0] = FC0_QOS_DATA;
        dot11[1] = 0x01; // ToDS = 1
        dot11[4..10].copy_from_slice(&bss.bssid);
        dot11[10..16].copy_from_slice(&self.hw.hw_mac_addr());
        dot11[16..22].copy_from_slice(&eth_frame[0..6]);
        dot11[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
        dot11[26..32].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
        dot11[32..34].copy_from_slice(&eth_frame[12..14]);
        let payload = &eth_frame[14..];
        let total = 34 + payload.len();
        dot11[34..total].copy_from_slice(payload);

        self.hw.hw_tx_80211(&dot11[..total])?;
        self.tx_80211_frames = self.tx_80211_frames.saturating_add(1);
        Ok(total)
    }

    /// Encapsulates an 802.3 Ethernet II frame into a Protected 802.11 QoS Data frame.
    pub fn tx_ethernet_frame_protected(&mut self, eth_frame: &[u8]) -> Result<usize, HalError> {
        let Some(bss) = self.active_bss else {
            return Err(HalError::NotMapped);
        };
        if eth_frame.len() < 14 || eth_frame.len() > 1518 {
            return Err(HalError::InvalidAlignment);
        }
        let seq = self.next_seq();
        let pn = self.tx_pn;
        self.tx_pn = self.tx_pn.wrapping_add(1);
        let mic_len = match bss.security {
            SecurityMode::Wpa3SaeGcmp256 => 16usize,
            _ => 8usize,
        };

        let mut dot11 = [0u8; 1640];
        dot11[0] = FC0_QOS_DATA;
        dot11[1] = 0x41; // ToDS = 1 | Protected = 1
        dot11[4..10].copy_from_slice(&bss.bssid);
        dot11[10..16].copy_from_slice(&self.hw.hw_mac_addr());
        dot11[16..22].copy_from_slice(&eth_frame[0..6]);
        dot11[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());

        let ccmp = CcmpGcmpHeader { pn, key_id: 0 }.encode();
        dot11[26..34].copy_from_slice(&ccmp);

        dot11[34..40].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
        dot11[40..42].copy_from_slice(&eth_frame[12..14]);
        let payload = &eth_frame[14..];
        let body_end = 42 + payload.len();
        dot11[42..body_end].copy_from_slice(payload);

        let tag = hmac_sha256(&self.active_tk, &dot11[..body_end]);
        let total = body_end + mic_len;
        dot11[body_end..total].copy_from_slice(&tag[..mic_len]);

        self.hw.hw_tx_80211(&dot11[..total])?;
        self.tx_80211_frames = self.tx_80211_frames.saturating_add(1);
        Ok(total)
    }

    /// Decapsulates an 802.11 QoS Data + LLC/SNAP frame back into 802.3 Ethernet II.
    pub fn decap_80211_to_ethernet(dot11: &[u8], out_eth: &mut [u8]) -> Option<usize> {
        if dot11.len() < 34 || dot11[0] != FC0_QOS_DATA {
            return None;
        }
        let protected = (dot11[1] & 0x40) != 0;
        let (llc_off, end_trim) = if protected {
            if dot11.len() < 42 + 8 || CcmpGcmpHeader::decode(&dot11[26..34]).is_none() {
                return None;
            }
            (34usize, 8usize)
        } else {
            (26usize, 0usize)
        };

        if &dot11[llc_off..llc_off + 6] != &[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00] {
            return None;
        }
        let payload_start = llc_off + 8;
        let payload_end = dot11.len().checked_sub(end_trim)?;
        if payload_end < payload_start {
            return None;
        }
        let payload = &dot11[payload_start..payload_end];
        let eth_len = 14 + payload.len();
        if out_eth.len() < eth_len {
            return None;
        }
        let from_ds = (dot11[1] & 0x02) != 0;
        if from_ds {
            out_eth[0..6].copy_from_slice(&dot11[4..10]);
            out_eth[6..12].copy_from_slice(&dot11[16..22]);
        } else {
            out_eth[0..6].copy_from_slice(&dot11[16..22]);
            out_eth[6..12].copy_from_slice(&dot11[10..16]);
        }
        out_eth[12..14].copy_from_slice(&dot11[llc_off + 6..llc_off + 8]);
        out_eth[14..eth_len].copy_from_slice(payload);
        Some(eth_len)
    }

    /// Polls the radio leaf for an incoming 802.11 frame and decapsulates it to 802.3 Ethernet II.
    pub fn rx_ethernet_frame(&mut self, out_eth: &mut [u8]) -> Option<usize> {
        let mut raw = [0u8; 1640];
        let n = self.hw.hw_rx_80211(&mut raw)?;
        let eth_len = Self::decap_80211_to_ethernet(&raw[..n], out_eth)?;
        self.rx_80211_frames = self.rx_80211_frames.saturating_add(1);
        Some(eth_len)
    }

    /// Polls a Protected CCMP/GCMP 802.11 QoS Data frame with PN replay & MIC verification.
    pub fn rx_ethernet_frame_protected(&mut self, out_eth: &mut [u8]) -> Option<usize> {
        let bss = self.active_bss?;
        let mic_len = match bss.security {
            SecurityMode::Wpa3SaeGcmp256 => 16usize,
            _ => 8usize,
        };
        let mut raw = [0u8; 1640];
        let n = self.hw.hw_rx_80211(&mut raw)?;
        if n < 42 + mic_len || raw[0] != FC0_QOS_DATA || (raw[1] & 0x40) == 0 {
            return None;
        }
        let ccmp = CcmpGcmpHeader::decode(&raw[26..34])?;
        if ccmp.pn <= self.rx_last_pn {
            return None;
        }
        let body_end = n - mic_len;
        let expected_tag = hmac_sha256(&self.active_tk, &raw[..body_end]);
        let mut diff = 0u8;
        for i in 0..mic_len {
            diff |= raw[body_end + i] ^ expected_tag[i];
        }
        if diff != 0 {
            return None;
        }
        if &raw[34..40] != &[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00] {
            return None;
        }
        let payload = &raw[42..body_end];
        let eth_len = 14 + payload.len();
        if out_eth.len() < eth_len {
            return None;
        }
        let from_ds = (raw[1] & 0x02) != 0;
        if from_ds {
            out_eth[0..6].copy_from_slice(&raw[4..10]);
            out_eth[6..12].copy_from_slice(&raw[16..22]);
        } else {
            out_eth[0..6].copy_from_slice(&raw[16..22]);
            out_eth[6..12].copy_from_slice(&raw[10..16]);
        }
        out_eth[12..14].copy_from_slice(&raw[40..42]);
        out_eth[14..eth_len].copy_from_slice(payload);
        self.rx_last_pn = ccmp.pn;
        self.rx_80211_frames = self.rx_80211_frames.saturating_add(1);
        Some(eth_len)
    }

    pub fn tx_count(&self) -> u64 {
        self.tx_80211_frames
    }

    pub fn rx_count(&self) -> u64 {
        self.rx_80211_frames
    }

    pub fn tx_seq(&self) -> u16 {
        self.tx_seq
    }
}
