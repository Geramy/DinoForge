//! 802.11ac/ax/be/bn (Wi-Fi 5 / 6 / 6E / 7 / 8 UHR) MLME, real 802.11 management frames,
//! 802.11i EAPOL-Key 4-way handshake (PBKDF2-HMAC-SHA256 / PRF-384 / MIC), WPA3-SAE Dragonfly
//! Commit/Confirm key agreement, CCMP/GCMP header framing, sequence-number tracking,
//! universal `WifiControlKnob` abstraction, and CRTP `WifiEngine<H>`.
//!
//! Zero `#[cfg(target_arch)]`, zero `dyn` vtables, 100% `#![no_std]`.

mod crypto;
mod datapath;
mod eapol;
mod engine;
mod frames;
mod sae;
mod types;

pub use crypto::{
    CcmpGcmpHeader, Ptk, derive_ptk, hmac_sha256, hmac_sha256_chunks, pbkdf2_hmac_sha256,
    prf_384, sha256,
};
pub use eapol::{Eapol4WayHandshake, EapolKeyFrame};
pub use engine::WifiEngine;
pub use frames::{
    build_assoc_req, build_assoc_resp, build_auth_frame, build_beacon_or_probe_resp,
    build_probe_req, parse_assoc_resp, parse_auth_frame, parse_beacon_or_probe_resp,
};
pub use sae::{SaeHandshake, SaeState};
pub use types::{
    AUTH_ALG_OPEN, AUTH_ALG_SAE, BAND_2_4GHZ, BAND_5GHZ, BAND_6GHZ, BssInfo, ChannelWidth,
    ETH_TYPE_EAPOL, FC0_ASSOC_REQ, FC0_ASSOC_RESP, FC0_AUTH, FC0_BEACON, FC0_DEAUTH,
    FC0_PROBE_REQ, FC0_PROBE_RESP, FC0_QOS_DATA, HandshakeResult, KEY_INFO_ACK,
    KEY_INFO_ENCRYPTED_KEY_DATA, KEY_INFO_INSTALL, KEY_INFO_MIC, KEY_INFO_PAIRWISE,
    KEY_INFO_SECURE, KEY_INFO_VERSION_HMAC_SHA256, MlmeState, SecurityMode, Wifi7RefHw,
    WifiBand, WifiControlKnob, WifiGen, WifiHw,
};
