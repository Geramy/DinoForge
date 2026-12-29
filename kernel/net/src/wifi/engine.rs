//! CRTP `WifiEngine<H>` MLME connection, SAE/PSK authentication, and EAPOL 4-way handshake.

use super::crypto::pbkdf2_hmac_sha256;
use super::eapol::{Eapol4WayHandshake, EapolKeyFrame};
use super::frames::{
    build_assoc_req, build_auth_frame, build_probe_req, parse_assoc_resp, parse_auth_frame,
    parse_beacon_or_probe_resp,
};
use super::sae::SaeHandshake;
use super::types::{
    AUTH_ALG_OPEN, AUTH_ALG_SAE, BssInfo, ETH_TYPE_EAPOL, HandshakeResult, MlmeState,
    SecurityMode, WifiControlKnob, WifiHw,
};
use kernel_hal::HalError;

/// Shared CRTP 802.11 MLME + WPA3-SAE + EAPOL 4-Way + 802.11<->802.3 VPP bridge engine.
pub struct WifiEngine<H: WifiHw> {
    pub hw: H,
    pub state: MlmeState,
    pub active_bss: Option<BssInfo>,
    pub aid: u16,
    pub(super) tx_seq: u16,
    pub(super) tx_pn: u64,
    pub(super) rx_last_pn: u64,
    pub(super) active_tk: [u8; 32],
    pub(super) tx_80211_frames: u64,
    pub(super) rx_80211_frames: u64,
}

impl<H: WifiHw> WifiEngine<H> {
    pub const fn new(hw: H) -> Self {
        Self {
            hw,
            state: MlmeState::Idle,
            active_bss: None,
            aid: 0,
            tx_seq: 0,
            tx_pn: 1,
            rx_last_pn: 0,
            active_tk: [0; 32],
            tx_80211_frames: 0,
            rx_80211_frames: 0,
        }
    }

    pub(super) fn next_seq(&mut self) -> u16 {
        let s = self.tx_seq;
        self.tx_seq = (self.tx_seq + 1) & 0x0FFF;
        s
    }

    /// Applies any vendor-agnostic control-plane knob directly through the leaf hardware.
    pub fn apply_knob(&mut self, knob: WifiControlKnob) -> Result<(), HalError> {
        self.hw.hw_apply_knob(knob)
    }

    /// Connects to a scanned BSS with hardware CCMP/GCMP-256 key offload (fast path).
    pub fn connect(&mut self, bss: BssInfo, pmk_key: &[u8; 32]) -> Result<(), HalError> {
        self.state = MlmeState::Scanning;
        self.hw.hw_set_channel(bss.band, bss.channel, bss.width)?;
        self.state = MlmeState::Authenticating;
        if bss.security != SecurityMode::Open {
            self.hw.hw_install_hw_key(bss.security, pmk_key)?;
            self.active_tk = *pmk_key;
        }
        self.state = MlmeState::Associating;
        let _ = self.hw.hw_apply_knob(WifiControlKnob::Associate {
            bssid: bss.bssid,
            security: bss.security,
        });
        self.active_bss = Some(bss);
        self.state = MlmeState::Connected;
        Ok(())
    }

    /// Drives a full real 802.11 frame-level connection handshake over `self.hw`.
    pub fn connect_handshake(
        &mut self,
        bss: BssInfo,
        passphrase: &[u8],
        snonce: [u8; 32],
    ) -> Result<HandshakeResult, HalError> {
        let sta_mac = self.hw.hw_mac_addr();
        let ssid = &bss.ssid[..(bss.ssid_len as usize).min(32)];
        let mut tx_buf = [0u8; 512];
        let mut rx_buf = [0u8; 512];

        self.state = MlmeState::Scanning;
        self.hw.hw_set_channel(bss.band, bss.channel, bss.width)?;
        let seq = self.next_seq();
        let plen = build_probe_req(sta_mac, ssid, bss.channel as u8, seq, &mut tx_buf)
            .ok_or(HalError::InvalidAlignment)?;
        self.hw.hw_tx_80211(&tx_buf[..plen])?;
        if let Some(rn) = self.hw.hw_rx_80211(&mut rx_buf) {
            let _ = parse_beacon_or_probe_resp(&rx_buf[..rn]);
        }

        self.state = MlmeState::Authenticating;
        let mut sae_used = false;
        let pmk = match bss.security {
            SecurityMode::Open => {
                self.open_auth(&bss, sta_mac, &mut tx_buf, &mut rx_buf)?;
                [0u8; 32]
            }
            SecurityMode::Wpa2PskCcmp128 => {
                self.open_auth(&bss, sta_mac, &mut tx_buf, &mut rx_buf)?;
                pbkdf2_hmac_sha256(passphrase, ssid, 4096)
            }
            SecurityMode::Wpa3SaeGcmp256 => {
                sae_used = true;
                self.sae_auth(&bss, sta_mac, passphrase, snonce, &mut tx_buf, &mut rx_buf)?
            }
        };

        self.state = MlmeState::Associating;
        let seq = self.next_seq();
        let aslen = build_assoc_req(bss.bssid, sta_mac, ssid, bss.security, seq, &mut tx_buf)
            .ok_or(HalError::InvalidAlignment)?;
        self.hw.hw_tx_80211(&tx_buf[..aslen])?;
        let rn = self.hw.hw_rx_80211(&mut rx_buf).ok_or(HalError::Exhausted)?;
        let (assoc_status, aid) =
            parse_assoc_resp(&rx_buf[..rn]).ok_or(HalError::InvalidAlignment)?;
        if assoc_status != 0 {
            return Err(HalError::InvalidAlignment);
        }
        self.aid = aid;
        self.active_bss = Some(bss);
        let _ = self.hw.hw_apply_knob(WifiControlKnob::Associate {
            bssid: bss.bssid,
            security: bss.security,
        });

        let mut tk = [0u8; 32];
        let mut eapol_done = false;
        if bss.security != SecurityMode::Open {
            self.state = MlmeState::FourWayHandshake;
            let mut hs = Eapol4WayHandshake::new(pmk, bss.bssid, sta_mac, snonce);

            let rn1 = self.hw.hw_rx_80211(&mut rx_buf).ok_or(HalError::Exhausted)?;
            let mut eth_tmp = [0u8; 256];
            let el1 = Self::decap_80211_to_ethernet(&rx_buf[..rn1], &mut eth_tmp)
                .ok_or(HalError::InvalidAlignment)?;
            if u16::from_be_bytes([eth_tmp[12], eth_tmp[13]]) != ETH_TYPE_EAPOL {
                return Err(HalError::InvalidAlignment);
            }
            let msg1 = EapolKeyFrame::parse(&eth_tmp[14..el1]).ok_or(HalError::InvalidAlignment)?;
            let msg2 = hs.process_msg1(&msg1)?;
            self.tx_eapol_frame(&msg2)?;

            let rn3 = self.hw.hw_rx_80211(&mut rx_buf).ok_or(HalError::Exhausted)?;
            let el3 = Self::decap_80211_to_ethernet(&rx_buf[..rn3], &mut eth_tmp)
                .ok_or(HalError::InvalidAlignment)?;
            if u16::from_be_bytes([eth_tmp[12], eth_tmp[13]]) != ETH_TYPE_EAPOL {
                return Err(HalError::InvalidAlignment);
            }
            let msg3 = EapolKeyFrame::parse(&eth_tmp[14..el3]).ok_or(HalError::InvalidAlignment)?;
            let msg4 = hs.process_msg3(&msg3)?;
            self.tx_eapol_frame(&msg4)?;

            let ptk = hs.ptk.ok_or(HalError::InvalidAlignment)?;
            tk = ptk.tk;
            self.active_tk = tk;
            self.hw.hw_install_hw_key(bss.security, &tk)?;
            eapol_done = hs.completed;
        }

        self.state = MlmeState::Connected;
        Ok(HandshakeResult {
            aid,
            pmk,
            tk,
            sae_used,
            eapol_4way_completed: eapol_done,
        })
    }

    fn open_auth(
        &mut self,
        bss: &BssInfo,
        sta_mac: [u8; 6],
        tx_buf: &mut [u8; 512],
        rx_buf: &mut [u8; 512],
    ) -> Result<(), HalError> {
        let seq = self.next_seq();
        let alen = build_auth_frame(
            bss.bssid,
            bss.bssid,
            sta_mac,
            AUTH_ALG_OPEN,
            1,
            0,
            &[],
            seq,
            tx_buf,
        )
        .ok_or(HalError::InvalidAlignment)?;
        self.hw.hw_tx_80211(&tx_buf[..alen])?;
        let rn = self.hw.hw_rx_80211(rx_buf).ok_or(HalError::Exhausted)?;
        let (_, _, status, _) = parse_auth_frame(&rx_buf[..rn]).ok_or(HalError::InvalidAlignment)?;
        if status != 0 {
            return Err(HalError::InvalidAlignment);
        }
        Ok(())
    }

    fn sae_auth(
        &mut self,
        bss: &BssInfo,
        sta_mac: [u8; 6],
        passphrase: &[u8],
        snonce: [u8; 32],
        tx_buf: &mut [u8; 512],
        rx_buf: &mut [u8; 512],
    ) -> Result<[u8; 32], HalError> {
        let mut sae = SaeHandshake::new(passphrase, sta_mac, bss.bssid, snonce);
        let mut commit = [0u8; 66];
        let clen = sae.build_commit(&mut commit).ok_or(HalError::InvalidAlignment)?;
        let seq1 = self.next_seq();
        let alen = build_auth_frame(
            bss.bssid,
            bss.bssid,
            sta_mac,
            AUTH_ALG_SAE,
            1,
            0,
            &commit[..clen],
            seq1,
            tx_buf,
        )
        .ok_or(HalError::InvalidAlignment)?;
        self.hw.hw_tx_80211(&tx_buf[..alen])?;

        let rn1 = self.hw.hw_rx_80211(rx_buf).ok_or(HalError::Exhausted)?;
        let (alg, aseq, status, body) =
            parse_auth_frame(&rx_buf[..rn1]).ok_or(HalError::InvalidAlignment)?;
        if alg != AUTH_ALG_SAE || aseq != 1 || status != 0 {
            return Err(HalError::InvalidAlignment);
        }
        sae.process_peer_commit(body)?;

        let mut confirm = [0u8; 34];
        let cflen = sae
            .build_confirm(&mut confirm)
            .ok_or(HalError::InvalidAlignment)?;
        let seq2 = self.next_seq();
        let alen2 = build_auth_frame(
            bss.bssid,
            bss.bssid,
            sta_mac,
            AUTH_ALG_SAE,
            2,
            0,
            &confirm[..cflen],
            seq2,
            tx_buf,
        )
        .ok_or(HalError::InvalidAlignment)?;
        self.hw.hw_tx_80211(&tx_buf[..alen2])?;

        let rn2 = self.hw.hw_rx_80211(rx_buf).ok_or(HalError::Exhausted)?;
        let (alg2, aseq2, status2, body2) =
            parse_auth_frame(&rx_buf[..rn2]).ok_or(HalError::InvalidAlignment)?;
        if alg2 != AUTH_ALG_SAE || aseq2 != 2 || status2 != 0 {
            return Err(HalError::InvalidAlignment);
        }
        sae.verify_peer_confirm(body2)
    }

    fn tx_eapol_frame(&mut self, frame: &EapolKeyFrame) -> Result<(), HalError> {
        let Some(bss) = self.active_bss else {
            return Err(HalError::NotMapped);
        };
        let mut eth = [0u8; 220];
        eth[0..6].copy_from_slice(&bss.bssid);
        eth[6..12].copy_from_slice(&self.hw.hw_mac_addr());
        eth[12..14].copy_from_slice(&ETH_TYPE_EAPOL.to_be_bytes());
        let n = frame.encode(&mut eth[14..]).ok_or(HalError::InvalidAlignment)?;
        let _ = self.tx_ethernet_frame(&eth[..14 + n])?;
        Ok(())
    }
}
