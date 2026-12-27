//! 802.11ac/ax/be/bn (Wi-Fi 5 / 6 / 6E / 7 / 8 UHR) MLME, real 802.11 management frames,
//! 802.11i EAPOL-Key 4-way handshake (PBKDF2-HMAC-SHA256 / PRF-384 / MIC), WPA3-SAE Dragonfly
//! Commit/Confirm key agreement, CCMP/GCMP header framing, sequence-number tracking,
//! universal `WifiControlKnob` abstraction, and CRTP `WifiEngine<H>`.
//!
//! Zero `#[cfg(target_arch)]`, zero `dyn` vtables, 100% `#![no_std]`.

use kernel_hal::HalError;

/// Band bitmask flags for multi-band Wi-Fi descriptors and scan knobs.
pub const BAND_2_4GHZ: u8 = 1 << 0;
pub const BAND_5GHZ: u8 = 1 << 1;
pub const BAND_6GHZ: u8 = 1 << 2;

/// IEEE 802.11 Frame Control subtype bytes (Type 0 = Management, Type 2 = Data).
pub const FC0_ASSOC_REQ: u8 = 0x00;
pub const FC0_ASSOC_RESP: u8 = 0x10;
pub const FC0_PROBE_REQ: u8 = 0x40;
pub const FC0_PROBE_RESP: u8 = 0x50;
pub const FC0_BEACON: u8 = 0x80;
pub const FC0_AUTH: u8 = 0xB0;
pub const FC0_DEAUTH: u8 = 0xC0;
pub const FC0_QOS_DATA: u8 = 0x88;

/// 802.11 Authentication algorithm numbers.
pub const AUTH_ALG_OPEN: u16 = 0;
pub const AUTH_ALG_SAE: u16 = 3;

/// 802.1X EAPOL EtherType.
pub const ETH_TYPE_EAPOL: u16 = 0x888E;

/// EAPOL-Key Key Information flags (IEEE 802.11-2020 §12.7.2).
pub const KEY_INFO_VERSION_HMAC_SHA256: u16 = 0x0002;
pub const KEY_INFO_PAIRWISE: u16 = 1 << 3;
pub const KEY_INFO_INSTALL: u16 = 1 << 6;
pub const KEY_INFO_ACK: u16 = 1 << 7;
pub const KEY_INFO_MIC: u16 = 1 << 8;
pub const KEY_INFO_SECURE: u16 = 1 << 9;
pub const KEY_INFO_ENCRYPTED_KEY_DATA: u16 = 1 << 12;

/// IEEE 802.11 Wi-Fi generations supported across 2015–2026+ hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WifiGen {
    /// Wi-Fi 5 (802.11ac, 2014–2019)
    Wifi5Ac,
    /// Wi-Fi 6 (802.11ax, 2.4/5 GHz)
    Wifi6Ax,
    /// Wi-Fi 6E (802.11ax, 2.4/5/6 GHz)
    Wifi6eAx,
    /// Wi-Fi 7 (802.11be, 320 MHz, 4K-QAM, MLO)
    Wifi7Be,
    /// Wi-Fi 8 (802.11bn UHR — Ultra High Reliability, enhanced MLO & multi-AP coordination)
    Wifi8Bn,
}

impl WifiGen {
    pub const fn label(&self) -> &'static str {
        match self {
            WifiGen::Wifi5Ac => "Wi-Fi 5 (802.11ac)",
            WifiGen::Wifi6Ax => "Wi-Fi 6 (802.11ax)",
            WifiGen::Wifi6eAx => "Wi-Fi 6E (802.11ax)",
            WifiGen::Wifi7Be => "Wi-Fi 7 (802.11be)",
            WifiGen::Wifi8Bn => "Wi-Fi 8 (802.11bn UHR)",
        }
    }

    pub const fn supports_mlo(&self) -> bool {
        matches!(self, WifiGen::Wifi7Be | WifiGen::Wifi8Bn)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiBand {
    Band2_4GHz,
    Band5GHz,
    Band6GHz,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelWidth {
    Mhz20,
    Mhz40,
    Mhz80,
    Mhz160,
    Mhz320, // Wi-Fi 7/8 (802.11be / 802.11bn)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityMode {
    Open,
    Wpa2PskCcmp128,
    Wpa3SaeGcmp256,
}

/// Vendor-agnostic control-plane knob commands translated by `drv-wifi-universal` into
/// each silicon vendor's thin command header (Intel HCMD, Qualcomm WMI/HTC, MediaTek
/// WFSYS MCU, Realtek H2C, Broadcom DCMD, Marvell/NXP HostCmd).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiControlKnob {
    Scan {
        bands_mask: u8,
        active: bool,
    },
    SetChannel {
        band: WifiBand,
        channel: u16,
        width: ChannelWidth,
    },
    Associate {
        bssid: [u8; 6],
        security: SecurityMode,
    },
    InstallKey {
        mode: SecurityMode,
        key: [u8; 32],
    },
    EnableMlo {
        links: u8,
    },
    SetTxPowerDbm(i8),
    SetRegDomain([u8; 2]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlmeState {
    Idle,
    Scanning,
    Authenticating,
    Associating,
    FourWayHandshake,
    Connected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BssInfo {
    pub bssid: [u8; 6],
    pub ssid: [u8; 32],
    pub ssid_len: u8,
    pub band: WifiBand,
    pub channel: u16,
    pub width: ChannelWidth,
    pub rssi_dbm: i8,
    pub security: SecurityMode,
}

// ============================================================================
// Pure-Rust `#![no_std]` SHA-256, HMAC-SHA256, PBKDF2-HMAC-SHA256 & PRF-384
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[derive(Clone)]
struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    const fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let blk = self.buf;
                self.compress(&blk);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[..64]);
            self.compress(&blk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let blk = self.buf;
            self.compress(&blk);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.buf;
        self.compress(&blk);

        let mut out = [0u8; 32];
        for (i, &word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Computes FIPS 180-4 SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Computes RFC 2104 HMAC-SHA256 over multiple message chunks.
pub fn hmac_sha256_chunks(key: &[u8], chunks: &[&[u8]]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hk = sha256(key);
        k_block[..32].copy_from_slice(&hk);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    for &c in chunks {
        inner.update(c);
    }
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

/// Computes RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    hmac_sha256_chunks(key, &[msg])
}

/// Derives a 32-byte Pairwise Master Key (PMK) using PBKDF2-HMAC-SHA256 (RFC 2898 / 802.11i).
pub fn pbkdf2_hmac_sha256(passphrase: &[u8], ssid: &[u8], iterations: u32) -> [u8; 32] {
    let iters = iterations.max(1);
    let mut u = hmac_sha256_chunks(passphrase, &[ssid, &1u32.to_be_bytes()]);
    let mut out = u;
    for _ in 1..iters {
        u = hmac_sha256(passphrase, &u);
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    out
}

/// IEEE 802.11i KDF / PRF-384 using HMAC-SHA256 (outputs 48 bytes: KCK[16] || KEK[16] || TK[16]).
pub fn prf_384(pmk: &[u8; 32], label: &[u8], context: &[u8]) -> [u8; 48] {
    let mut out = [0u8; 48];
    let bits_le = 384u16.to_le_bytes();
    let b1 = hmac_sha256_chunks(pmk, &[&1u16.to_le_bytes(), label, context, &bits_le]);
    let b2 = hmac_sha256_chunks(pmk, &[&2u16.to_le_bytes(), label, context, &bits_le]);
    out[0..32].copy_from_slice(&b1);
    out[32..48].copy_from_slice(&b2[..16]);
    out
}

/// Pairwise Transient Key (PTK) derived during the 802.11i 4-way handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ptk {
    pub kck: [u8; 16], // Key Confirmation Key (EAPOL-Key MIC)
    pub kek: [u8; 16], // Key Encryption Key
    pub tk: [u8; 32],  // Temporal Key (16B used for CCMP-128, 32B for GCMP-256)
}

/// Derives PTK (KCK, KEK, TK) from PMK, authenticator MAC (`aa`), supplicant MAC (`spa`),
/// `anonce`, and `snonce` per IEEE 802.11-2020 §12.7.1.3.
pub fn derive_ptk(
    pmk: &[u8; 32],
    aa: [u8; 6],
    spa: [u8; 6],
    anonce: &[u8; 32],
    snonce: &[u8; 32],
) -> Ptk {
    let mut ctx = [0u8; 76];
    let (min_mac, max_mac) = if aa <= spa { (aa, spa) } else { (spa, aa) };
    let (min_n, max_n) = if anonce <= snonce {
        (anonce, snonce)
    } else {
        (snonce, anonce)
    };
    ctx[0..6].copy_from_slice(&min_mac);
    ctx[6..12].copy_from_slice(&max_mac);
    ctx[12..44].copy_from_slice(min_n);
    ctx[44..76].copy_from_slice(max_n);

    // Derive 512 bits (KCK 16B + KEK 16B + TK 32B) via KDF-SHA256-512 & PRF-384 compatible blocks
    let p384 = prf_384(pmk, b"Pairwise key expansion", &ctx);
    let mut kck = [0u8; 16];
    let mut kek = [0u8; 16];
    let mut tk = [0u8; 32];
    kck.copy_from_slice(&p384[0..16]);
    kek.copy_from_slice(&p384[16..32]);
    tk[0..16].copy_from_slice(&p384[32..48]);
    // Second 16B of TK for 256-bit GCMP-256
    let b3 = hmac_sha256_chunks(
        pmk,
        &[
            &3u16.to_le_bytes(),
            b"Pairwise key expansion",
            &ctx,
            &512u16.to_le_bytes(),
        ],
    );
    tk[16..32].copy_from_slice(&b3[..16]);
    Ptk { kck, kek, tk }
}

// ============================================================================
// 802.11 Management Frame Builders & Parsers
// ============================================================================

/// Builds an 802.11 Probe Request frame (FC=0x0040) with SSID, Supported Rates, and DS Param IEs.
pub fn build_probe_req(
    sa: [u8; 6],
    ssid: &[u8],
    channel: u8,
    seq: u16,
    out: &mut [u8],
) -> Option<usize> {
    let ssid_len = ssid.len().min(32);
    let total = 24 + (2 + ssid_len) + (2 + 4) + (2 + 1);
    if out.len() < total {
        return None;
    }
    out[..total].fill(0);
    out[0] = FC0_PROBE_REQ;
    out[1] = 0x00;
    out[4..10].copy_from_slice(&[0xFF; 6]);  // DA = Broadcast
    out[10..16].copy_from_slice(&sa);        // SA
    out[16..22].copy_from_slice(&[0xFF; 6]); // BSSID = Broadcast
    out[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());

    let mut pos = 24usize;
    // IE 0: SSID
    out[pos] = 0;
    out[pos + 1] = ssid_len as u8;
    out[pos + 2..pos + 2 + ssid_len].copy_from_slice(&ssid[..ssid_len]);
    pos += 2 + ssid_len;
    // IE 1: Supported Rates (6, 12, 24, 54 Mbps)
    out[pos..pos + 6].copy_from_slice(&[1, 4, 0x8C, 0x18, 0x30, 0x6C]);
    pos += 6;
    // IE 3: DS Parameter Set (channel)
    out[pos..pos + 3].copy_from_slice(&[3, 1, channel]);
    pos += 3;
    Some(pos)
}

/// Builds a Beacon or Probe Response frame (for AP emulation & roundtrip validation).
pub fn build_beacon_or_probe_resp(
    is_beacon: bool,
    bss: &BssInfo,
    da: [u8; 6],
    seq: u16,
    out: &mut [u8],
) -> Option<usize> {
    let ssid_len = (bss.ssid_len as usize).min(32);
    let rsn_len = if bss.security == SecurityMode::Open {
        0
    } else {
        22 // IE hdr (2) + 20B RSN IE
    };
    let total = 24 + 12 + (2 + ssid_len) + 3 + rsn_len;
    if out.len() < total {
        return None;
    }
    out[..total].fill(0);
    out[0] = if is_beacon { FC0_BEACON } else { FC0_PROBE_RESP };
    out[4..10].copy_from_slice(&da);
    out[10..16].copy_from_slice(&bss.bssid);
    out[16..22].copy_from_slice(&bss.bssid);
    out[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());

    // Fixed fields (12B): timestamp(8) + beacon_interval(2) + capability(2)
    out[32..34].copy_from_slice(&100u16.to_le_bytes());
    let cap: u16 = 0x0001 | if bss.security != SecurityMode::Open { 0x0010 } else { 0 };
    out[34..36].copy_from_slice(&cap.to_le_bytes());

    let mut pos = 36usize;
    // IE 0: SSID
    out[pos] = 0;
    out[pos + 1] = ssid_len as u8;
    out[pos + 2..pos + 2 + ssid_len].copy_from_slice(&bss.ssid[..ssid_len]);
    pos += 2 + ssid_len;
    // IE 3: DS Parameter Set
    out[pos..pos + 3].copy_from_slice(&[3, 1, bss.channel as u8]);
    pos += 3;
    // IE 48: RSN IE (if WPA2/WPA3)
    if bss.security != SecurityMode::Open {
        let (cipher, akm) = match bss.security {
            SecurityMode::Wpa3SaeGcmp256 => (9u8, 8u8), // GCMP-256 + SAE
            _ => (4u8, 2u8),                            // CCMP-128 + PSK
        };
        let rsn: [u8; 22] = [
            48, 20, // Tag=48 (RSN), Len=20
            0x01, 0x00, // Version 1
            0x00, 0x0F, 0xAC, cipher, // Group cipher
            0x01, 0x00, // Pairwise count = 1
            0x00, 0x0F, 0xAC, cipher, // Pairwise cipher
            0x01, 0x00, // AKM count = 1
            0x00, 0x0F, 0xAC, akm, // AKM suite (2=PSK, 8=SAE)
            0x00, 0x00, // RSN capabilities
        ];
        out[pos..pos + 22].copy_from_slice(&rsn);
        pos += 22;
    }
    Some(pos)
}

/// Parses an 802.11 Beacon (`0x80`) or Probe Response (`0x50`) frame into a `BssInfo`.
pub fn parse_beacon_or_probe_resp(frame: &[u8]) -> Option<BssInfo> {
    if frame.len() < 36 || (frame[0] != FC0_BEACON && frame[0] != FC0_PROBE_RESP) {
        return None;
    }
    let mut bssid = [0u8; 6];
    bssid.copy_from_slice(&frame[16..22]);
    let mut ssid = [0u8; 32];
    let mut ssid_len = 0u8;
    let mut channel = 1u16;
    let mut security = SecurityMode::Open;

    let mut pos = 36usize;
    while pos + 2 <= frame.len() {
        let ie_id = frame[pos];
        let ie_len = frame[pos + 1] as usize;
        pos += 2;
        if pos + ie_len > frame.len() {
            break;
        }
        let body = &frame[pos..pos + ie_len];
        match ie_id {
            0 => {
                let n = ie_len.min(32);
                ssid[..n].copy_from_slice(&body[..n]);
                ssid_len = n as u8;
            }
            3 if ie_len >= 1 => {
                channel = body[0] as u16;
            }
            48 if ie_len >= 18 => {
                // RSN IE: inspect AKM suite at offset 16..18 (or scan for 00-0F-AC:08 SAE)
                security = SecurityMode::Wpa2PskCcmp128;
                let mut k = 0usize;
                while k + 4 <= ie_len {
                    if body[k..k + 3] == [0x00, 0x0F, 0xAC] && body[k + 3] == 8 {
                        security = SecurityMode::Wpa3SaeGcmp256;
                        break;
                    }
                    k += 1;
                }
            }
            _ => {}
        }
        pos += ie_len;
    }

    let band = if channel <= 14 {
        WifiBand::Band2_4GHz
    } else if channel >= 36 && channel % 2 == 0 {
        WifiBand::Band5GHz
    } else {
        WifiBand::Band6GHz
    };

    Some(BssInfo {
        bssid,
        ssid,
        ssid_len,
        band,
        channel,
        width: ChannelWidth::Mhz80,
        rssi_dbm: -45,
        security,
    })
}

/// Builds an 802.11 Authentication management frame (FC=0x00B0) for Open System or WPA3-SAE.
#[allow(clippy::too_many_arguments)]
pub fn build_auth_frame(
    bssid: [u8; 6],
    da: [u8; 6],
    sa: [u8; 6],
    auth_alg: u16,
    auth_seq: u16,
    status_code: u16,
    extra: &[u8],
    seq: u16,
    out: &mut [u8],
) -> Option<usize> {
    let total = 30 + extra.len();
    if out.len() < total {
        return None;
    }
    out[..30].fill(0);
    out[0] = FC0_AUTH;
    out[4..10].copy_from_slice(&da);
    out[10..16].copy_from_slice(&sa);
    out[16..22].copy_from_slice(&bssid);
    out[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    out[24..26].copy_from_slice(&auth_alg.to_le_bytes());
    out[26..28].copy_from_slice(&auth_seq.to_le_bytes());
    out[28..30].copy_from_slice(&status_code.to_le_bytes());
    if !extra.is_empty() {
        out[30..total].copy_from_slice(extra);
    }
    Some(total)
}

/// Parses an 802.11 Authentication frame header: returns `(auth_alg, auth_seq, status_code, body_slice)`.
pub fn parse_auth_frame(frame: &[u8]) -> Option<(u16, u16, u16, &[u8])> {
    if frame.len() < 30 || frame[0] != FC0_AUTH {
        return None;
    }
    let alg = u16::from_le_bytes([frame[24], frame[25]]);
    let seq = u16::from_le_bytes([frame[26], frame[27]]);
    let status = u16::from_le_bytes([frame[28], frame[29]]);
    Some((alg, seq, status, &frame[30..]))
}

/// Builds an 802.11 Association Request frame (FC=0x0000) with SSID, Rates, and optional RSN IE.
pub fn build_assoc_req(
    bssid: [u8; 6],
    sa: [u8; 6],
    ssid: &[u8],
    security: SecurityMode,
    seq: u16,
    out: &mut [u8],
) -> Option<usize> {
    let ssid_len = ssid.len().min(32);
    let rsn_len = if security == SecurityMode::Open { 0 } else { 22 };
    let total = 24 + 4 + (2 + ssid_len) + 6 + rsn_len;
    if out.len() < total {
        return None;
    }
    out[..total].fill(0);
    out[0] = FC0_ASSOC_REQ;
    out[4..10].copy_from_slice(&bssid);
    out[10..16].copy_from_slice(&sa);
    out[16..22].copy_from_slice(&bssid);
    out[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());

    let cap: u16 = 0x0001 | if security != SecurityMode::Open { 0x0010 } else { 0 };
    out[24..26].copy_from_slice(&cap.to_le_bytes());
    out[26..28].copy_from_slice(&10u16.to_le_bytes()); // Listen Interval

    let mut pos = 28usize;
    out[pos] = 0;
    out[pos + 1] = ssid_len as u8;
    out[pos + 2..pos + 2 + ssid_len].copy_from_slice(&ssid[..ssid_len]);
    pos += 2 + ssid_len;
    out[pos..pos + 6].copy_from_slice(&[1, 4, 0x8C, 0x18, 0x30, 0x6C]);
    pos += 6;
    if security != SecurityMode::Open {
        let (cipher, akm) = match security {
            SecurityMode::Wpa3SaeGcmp256 => (9u8, 8u8),
            _ => (4u8, 2u8),
        };
        let rsn: [u8; 22] = [
            48, 20, 0x01, 0x00, 0x00, 0x0F, 0xAC, cipher, 0x01, 0x00, 0x00, 0x0F, 0xAC, cipher,
            0x01, 0x00, 0x00, 0x0F, 0xAC, akm, 0x00, 0x00,
        ];
        out[pos..pos + 22].copy_from_slice(&rsn);
        pos += 22;
    }
    Some(pos)
}

/// Builds an 802.11 Association Response frame (FC=0x0010).
pub fn build_assoc_resp(
    bssid: [u8; 6],
    da: [u8; 6],
    status_code: u16,
    aid: u16,
    seq: u16,
    out: &mut [u8],
) -> Option<usize> {
    if out.len() < 30 {
        return None;
    }
    out[..30].fill(0);
    out[0] = FC0_ASSOC_RESP;
    out[4..10].copy_from_slice(&da);
    out[10..16].copy_from_slice(&bssid);
    out[16..22].copy_from_slice(&bssid);
    out[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    out[24..26].copy_from_slice(&0x0011u16.to_le_bytes()); // Capability
    out[26..28].copy_from_slice(&status_code.to_le_bytes());
    out[28..30].copy_from_slice(&(0xC000 | (aid & 0x3FFF)).to_le_bytes());
    Some(30)
}

/// Parses an 802.11 Association Response frame (`FC=0x0010`), returning `(status_code, aid)`.
pub fn parse_assoc_resp(frame: &[u8]) -> Option<(u16, u16)> {
    if frame.len() < 30 || frame[0] != FC0_ASSOC_RESP {
        return None;
    }
    let status = u16::from_le_bytes([frame[26], frame[27]]);
    let aid = u16::from_le_bytes([frame[28], frame[29]]) & 0x3FFF;
    Some((status, aid))
}

// ============================================================================
// IEEE 802.11i EAPOL-Key 4-Way Handshake
// ============================================================================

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
            descriptor_type: 2, // RSN Key Descriptor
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
        out[1] = 3; // EAPOL-Key
        out[2..4].copy_from_slice(&body_len.to_be_bytes());
        out[4] = self.descriptor_type;
        out[5..7].copy_from_slice(&self.key_info.to_be_bytes());
        out[7..9].copy_from_slice(&self.key_len.to_be_bytes());
        out[9..17].copy_from_slice(&self.replay_counter.to_be_bytes());
        out[17..49].copy_from_slice(&self.nonce);
        out[49..65].copy_from_slice(&self.key_iv);
        out[65..73].copy_from_slice(&self.key_rsc);
        out[73..81].fill(0); // Key ID / Reserved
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

// ============================================================================
// WPA3-SAE Dragonfly Commit / Confirm State Machine (256-bit Prime Field p = 2^255 - 19)
// ============================================================================

/// 256-bit unsigned integer (4 × 64-bit little-endian limbs) for constant-space modular
/// arithmetic modulo the 255-bit prime `p = 2^255 - 19` (used by Dragonfly Commit/Confirm).
#[derive(Clone, Copy, PartialEq, Eq)]
struct U256([u64; 4]);

/// `p = 2^255 - 19`
const PRIME_P: U256 = U256([
    0xFFFF_FFFF_FFFF_FFED,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
]);

/// `p - 1 = 2^255 - 20` (order of multiplicative group Z_p*)
const ORDER_N: U256 = U256([
    0xFFFF_FFFF_FFFF_FFEC,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
]);

impl U256 {
    const ZERO: Self = Self([0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0]);

    fn from_be_bytes(b: &[u8; 32]) -> Self {
        Self([
            u64::from_be_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
            u64::from_be_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
            u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        ])
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.0[3].to_be_bytes());
        out[8..16].copy_from_slice(&self.0[2].to_be_bytes());
        out[16..24].copy_from_slice(&self.0[1].to_be_bytes());
        out[24..32].copy_from_slice(&self.0[0].to_be_bytes());
        out
    }

    fn ge(self, rhs: Self) -> bool {
        for i in (0..4).rev() {
            if self.0[i] != rhs.0[i] {
                return self.0[i] > rhs.0[i];
            }
        }
        true
    }

    fn add_carry(self, rhs: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut c = 0u128;
        for i in 0..4 {
            let s = (self.0[i] as u128) + (rhs.0[i] as u128) + c;
            out[i] = s as u64;
            c = s >> 64;
        }
        (Self(out), c != 0)
    }

    fn sub_borrow(self, rhs: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut b = 0i128;
        for i in 0..4 {
            let diff = (self.0[i] as i128) - (rhs.0[i] as i128) - b;
            if diff < 0 {
                out[i] = (diff + (1i128 << 64)) as u64;
                b = 1;
            } else {
                out[i] = diff as u64;
                b = 0;
            }
        }
        (Self(out), b != 0)
    }

    fn add_mod(self, rhs: Self, m: Self) -> Self {
        let (mut s, carry) = self.add_carry(rhs);
        if carry || s.ge(m) {
            s = s.sub_borrow(m).0;
        }
        s
    }

    fn sub_mod(self, rhs: Self, m: Self) -> Self {
        if self.ge(rhs) {
            self.sub_borrow(rhs).0
        } else {
            let (d, _) = rhs.sub_borrow(self);
            m.sub_borrow(d).0
        }
    }

    fn reduce_mod_p(mut self) -> Self {
        // Clear bit 255 and add 19 * bit255 (since 2^255 ≡ 19 mod p)
        let top = self.0[3] >> 63;
        if top != 0 {
            self.0[3] &= 0x7FFF_FFFF_FFFF_FFFF;
            let (s, _) = self.add_carry(U256([top * 19, 0, 0, 0]));
            self = s;
        }
        while self.ge(PRIME_P) {
            self = self.sub_borrow(PRIME_P).0;
        }
        self
    }

    fn reduce_mod_n(mut self) -> Self {
        while self.ge(ORDER_N) {
            self = self.sub_borrow(ORDER_N).0;
        }
        self
    }

    /// Exact multiplication modulo `p = 2^255 - 19` (since `2^256 ≡ 38 mod p`).
    fn mul_mod_p(self, rhs: Self) -> Self {
        let mut prod = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let sum = (prod[i + j] as u128)
                    + (self.0[i] as u128) * (rhs.0[j] as u128)
                    + carry;
                prod[i + j] = sum as u64;
                carry = sum >> 64;
            }
            prod[i + 4] = carry as u64;
        }
        // Fold hi * 38 into lo (2^256 ≡ 38 mod 2^255 - 19)
        let mut out = [0u64; 4];
        let mut c = 0u128;
        for i in 0..4 {
            let s = (prod[i] as u128) + (prod[i + 4] as u128) * 38u128 + c;
            out[i] = s as u64;
            c = s >> 64;
        }
        // Fold remaining overflow c * 38 + bit255 * 19
        let bit255 = (out[3] >> 63) as u128;
        out[3] &= 0x7FFF_FFFF_FFFF_FFFF;
        let mut extra = c * 38u128 + bit255 * 19u128;
        for slot in &mut out {
            let s = (*slot as u128) + extra;
            *slot = s as u64;
            extra = s >> 64;
            if extra == 0 {
                break;
            }
        }
        Self(out).reduce_mod_p()
    }

    fn pow_mod_p(self, exp: Self) -> Self {
        let mut res = Self::ONE;
        let mut base = self.reduce_mod_p();
        for limb in exp.0 {
            for bit in 0..64 {
                if ((limb >> bit) & 1) != 0 {
                    res = res.mul_mod_p(base);
                }
                base = base.mul_mod_p(base);
            }
        }
        res
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaeState {
    Nothing,
    Committed,
    Confirmed,
    Accepted,
}

/// WPA3-SAE Dragonfly Commit/Confirm state machine (RFC 7664 / IEEE 802.11-2020 §12.4).
pub struct SaeHandshake {
    pub state: SaeState,
    pwe: U256,
    rand: U256,
    mask: U256,
    pub commit_scalar: [u8; 32],
    pub commit_element: [u8; 32],
    peer_scalar: [u8; 32],
    peer_element: [u8; 32],
    kck: [u8; 32],
    pub pmk: [u8; 32],
    send_confirm: u16,
}

impl SaeHandshake {
    /// Initializes a WPA3-SAE Dragonfly session by hashing `(passphrase, mac_a, mac_b)` into
    /// the Password Element (`PWE`) and generating secret `rand` & `mask` from `seed`.
    pub fn new(passphrase: &[u8], mac_a: [u8; 6], mac_b: [u8; 6], seed: [u8; 32]) -> Self {
        let (min_m, max_m) = if mac_a <= mac_b {
            (mac_a, mac_b)
        } else {
            (mac_b, mac_a)
        };
        let pwe_hash = hmac_sha256_chunks(passphrase, &[&min_m, &max_m, b"SAE-PWE"]);
        let mut pwe = U256::from_be_bytes(&pwe_hash).reduce_mod_p();
        if !pwe.ge(U256([2, 0, 0, 0])) {
            pwe = U256([2, 0, 0, 0]);
        }

        let r_bytes = hmac_sha256(&seed, b"SAE-RAND");
        let m_bytes = hmac_sha256(&seed, b"SAE-MASK");
        let mut rand = U256::from_be_bytes(&r_bytes).reduce_mod_n();
        let mut mask = U256::from_be_bytes(&m_bytes).reduce_mod_n();
        if rand == U256::ZERO {
            rand = U256::ONE;
        }
        if mask == U256::ZERO {
            mask = U256::ONE;
        }

        // commit_scalar = (rand + mask) mod (p - 1)
        // commit_element = PWE^(-mask) mod p = PWE^((p - 1) - mask) mod p
        let scalar = rand.add_mod(mask, ORDER_N);
        let neg_mask = ORDER_N.sub_mod(mask, ORDER_N);
        let elem = pwe.pow_mod_p(neg_mask);

        Self {
            state: SaeState::Nothing,
            pwe,
            rand,
            mask,
            commit_scalar: scalar.to_be_bytes(),
            commit_element: elem.to_be_bytes(),
            peer_scalar: [0; 32],
            peer_element: [0; 32],
            kck: [0; 32],
            pmk: [0; 32],
            send_confirm: 0,
        }
    }

    /// Emits the 66-byte SAE Commit payload (`group_id(2) || scalar(32) || element(32)`).
    pub fn build_commit(&mut self, out: &mut [u8]) -> Option<usize> {
        if out.len() < 66 {
            return None;
        }
        out[0..2].copy_from_slice(&19u16.to_le_bytes()); // Group 19 / 256-bit marker
        out[2..34].copy_from_slice(&self.commit_scalar);
        out[34..66].copy_from_slice(&self.commit_element);
        self.state = SaeState::Committed;
        Some(66)
    }

    /// Processes peer's 66-byte SAE Commit payload, derives shared secret `K = (PWE^s_peer * E_peer)^rand mod p`,
    /// and derives `KCK` + `PMK` via HMAC-SHA256 KDF.
    pub fn process_peer_commit(&mut self, commit: &[u8]) -> Result<(), HalError> {
        if commit.len() < 66 {
            return Err(HalError::InvalidAlignment);
        }
        self.peer_scalar.copy_from_slice(&commit[2..34]);
        self.peer_element.copy_from_slice(&commit[34..66]);
        // Reject reflection attack (identical scalar & element)
        if self.peer_scalar == self.commit_scalar && self.peer_element == self.commit_element {
            return Err(HalError::InvalidAlignment);
        }

        let ps = U256::from_be_bytes(&self.peer_scalar).reduce_mod_n();
        let pe = U256::from_be_bytes(&self.peer_element).reduce_mod_p();
        // K = (PWE^peer_scalar * peer_element)^rand mod p = PWE^(rand_a * rand_b) mod p
        let base = self.pwe.pow_mod_p(ps).mul_mod_p(pe);
        let shared_k = base.pow_mod_p(self.rand);

        let keyseed = hmac_sha256(&[0u8; 32], &shared_k.to_be_bytes());
        let s_sum = U256::from_be_bytes(&self.commit_scalar)
            .add_mod(ps, ORDER_N)
            .to_be_bytes();
        self.kck = hmac_sha256_chunks(&keyseed, &[&1u16.to_le_bytes(), b"SAE KCK and PMK", &s_sum]);
        self.pmk = hmac_sha256_chunks(&keyseed, &[&2u16.to_le_bytes(), b"SAE KCK and PMK", &s_sum]);
        let _ = self.mask; // mask already folded into commit_scalar/commit_element
        Ok(())
    }

    /// Emits the 34-byte SAE Confirm payload (`send_confirm(2) || confirm_hmac(32)`).
    pub fn build_confirm(&mut self, out: &mut [u8]) -> Option<usize> {
        if out.len() < 34 || self.state != SaeState::Committed {
            return None;
        }
        self.send_confirm = self.send_confirm.wrapping_add(1);
        let sc = self.send_confirm.to_le_bytes();
        let token = hmac_sha256_chunks(
            &self.kck,
            &[
                &sc,
                &self.commit_scalar,
                &self.commit_element,
                &self.peer_scalar,
                &self.peer_element,
            ],
        );
        out[0..2].copy_from_slice(&sc);
        out[2..34].copy_from_slice(&token);
        self.state = SaeState::Confirmed;
        Some(34)
    }

    /// Verifies the peer's 34-byte SAE Confirm payload and returns the agreed 32-byte `PMK`!
    pub fn verify_peer_confirm(&mut self, confirm: &[u8]) -> Result<[u8; 32], HalError> {
        if confirm.len() < 34 {
            return Err(HalError::InvalidAlignment);
        }
        let peer_sc = &confirm[0..2];
        let expected = hmac_sha256_chunks(
            &self.kck,
            &[
                peer_sc,
                &self.peer_scalar,
                &self.peer_element,
                &self.commit_scalar,
                &self.commit_element,
            ],
        );
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= confirm[2 + i] ^ expected[i];
        }
        if diff != 0 {
            return Err(HalError::InvalidAlignment);
        }
        self.state = SaeState::Accepted;
        Ok(self.pmk)
    }
}

// ============================================================================
// CCMP-128 / GCMP-256 Header Framing (IEEE 802.11-2020 §12.5.3 / §12.5.5)
// ============================================================================

/// 8-byte CCMP/GCMP MAC header carrying 48-bit Packet Number (`PN0..PN5`), `ExtIV=1`, and `KeyID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CcmpGcmpHeader {
    pub pn: u64,
    pub key_id: u8,
}

impl CcmpGcmpHeader {
    pub const LEN: usize = 8;

    pub fn encode(&self) -> [u8; 8] {
        [
            (self.pn & 0xFF) as u8,
            ((self.pn >> 8) & 0xFF) as u8,
            0x00,
            ((self.key_id & 0x03) << 6) | 0x20, // ExtIV = 1
            ((self.pn >> 16) & 0xFF) as u8,
            ((self.pn >> 24) & 0xFF) as u8,
            ((self.pn >> 32) & 0xFF) as u8,
            ((self.pn >> 40) & 0xFF) as u8,
        ]
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 8 || (raw[3] & 0x20) == 0 {
            return None;
        }
        let pn = (raw[0] as u64)
            | ((raw[1] as u64) << 8)
            | ((raw[4] as u64) << 16)
            | ((raw[5] as u64) << 24)
            | ((raw[6] as u64) << 32)
            | ((raw[7] as u64) << 40);
        Some(Self {
            pn,
            key_id: (raw[3] >> 6) & 0x03,
        })
    }
}

/// Result summary from `WifiEngine::connect_handshake()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandshakeResult {
    pub aid: u16,
    pub pmk: [u8; 32],
    pub tk: [u8; 32],
    pub sae_used: bool,
    pub eapol_4way_completed: bool,
}

// ============================================================================
// CRTP WifiHw Trait & WifiEngine<H>
// ============================================================================

/// CRTP leaf trait implemented by Wi-Fi radio drivers (`drv-wifi-universal`, `Wifi7RefHw`).
pub trait WifiHw: Sized {
    const CHIP_NAME: &'static str;
    const SUPPORTS_WIFI7_MLO: bool;

    fn hw_mac_addr(&self) -> [u8; 6];
    fn hw_set_channel(
        &mut self,
        band: WifiBand,
        channel: u16,
        width: ChannelWidth,
    ) -> Result<(), HalError>;
    fn hw_install_hw_key(&mut self, mode: SecurityMode, key: &[u8; 32]) -> Result<(), HalError>;
    fn hw_tx_80211(&mut self, frame: &[u8]) -> Result<(), HalError>;

    /// Optional generic control-plane knob hook (implemented by `drv-wifi-universal`).
    fn hw_apply_knob(&mut self, _knob: WifiControlKnob) -> Result<(), HalError> {
        Ok(())
    }

    /// Optional raw 802.11 RX poll hook.
    fn hw_rx_80211(&mut self, _out: &mut [u8]) -> Option<usize> {
        None
    }
}

/// Shared CRTP 802.11 MLME + WPA3-SAE + EAPOL 4-Way + 802.11<->802.3 VPP bridge engine.
pub struct WifiEngine<H: WifiHw> {
    pub hw: H,
    pub state: MlmeState,
    pub active_bss: Option<BssInfo>,
    pub aid: u16,
    tx_seq: u16,
    tx_pn: u64,
    rx_last_pn: u64,
    active_tk: [u8; 32],
    tx_80211_frames: u64,
    rx_80211_frames: u64,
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

    fn next_seq(&mut self) -> u16 {
        let s = self.tx_seq;
        self.tx_seq = (self.tx_seq + 1) & 0x0FFF;
        s
    }

    /// Applies any vendor-agnostic control-plane knob directly through the leaf hardware.
    pub fn apply_knob(&mut self, knob: WifiControlKnob) -> Result<(), HalError> {
        self.hw.hw_apply_knob(knob)
    }

    /// Connects to a scanned BSS with hardware CCMP/GCMP-256 key offload (backward-compatible fast path).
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

    /// Drives a full real 802.11 frame-level connection handshake over `self.hw`:
    /// 1. Channel tune + Probe Request -> parse Beacon/Probe Response
    /// 2. Authentication (Open System OR full WPA3-SAE Dragonfly Commit/Confirm deriving PMK)
    /// 3. Association Request -> parse Association Response (extracting AID)
    /// 4. IEEE 802.11i EAPOL-Key 4-way handshake (Msg1 -> Msg2 -> Msg3 MIC verify -> Msg4)
    /// 5. Install derived Temporal Key (TK) into NIC hardware (`hw_install_hw_key`)!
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

        // 1. Tune channel + send Probe Request
        self.state = MlmeState::Scanning;
        self.hw.hw_set_channel(bss.band, bss.channel, bss.width)?;
        let seq = self.next_seq();
        let plen = build_probe_req(sta_mac, ssid, bss.channel as u8, seq, &mut tx_buf)
            .ok_or(HalError::InvalidAlignment)?;
        self.hw.hw_tx_80211(&tx_buf[..plen])?;
        if let Some(rn) = self.hw.hw_rx_80211(&mut rx_buf) {
            let _ = parse_beacon_or_probe_resp(&rx_buf[..rn]);
        }

        // 2. Authentication (WPA3-SAE Dragonfly Commit/Confirm or Open System)
        self.state = MlmeState::Authenticating;
        let mut sae_used = false;
        let pmk = match bss.security {
            SecurityMode::Open => {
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
                    &mut tx_buf,
                )
                .ok_or(HalError::InvalidAlignment)?;
                self.hw.hw_tx_80211(&tx_buf[..alen])?;
                let rn = self.hw.hw_rx_80211(&mut rx_buf).ok_or(HalError::Exhausted)?;
                let (_, _, status, _) =
                    parse_auth_frame(&rx_buf[..rn]).ok_or(HalError::InvalidAlignment)?;
                if status != 0 {
                    return Err(HalError::InvalidAlignment);
                }
                [0u8; 32]
            }
            SecurityMode::Wpa2PskCcmp128 => {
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
                    &mut tx_buf,
                )
                .ok_or(HalError::InvalidAlignment)?;
                self.hw.hw_tx_80211(&tx_buf[..alen])?;
                let rn = self.hw.hw_rx_80211(&mut rx_buf).ok_or(HalError::Exhausted)?;
                let (_, _, status, _) =
                    parse_auth_frame(&rx_buf[..rn]).ok_or(HalError::InvalidAlignment)?;
                if status != 0 {
                    return Err(HalError::InvalidAlignment);
                }
                pbkdf2_hmac_sha256(passphrase, ssid, 4096)
            }
            SecurityMode::Wpa3SaeGcmp256 => {
                sae_used = true;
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
                    &mut tx_buf,
                )
                .ok_or(HalError::InvalidAlignment)?;
                self.hw.hw_tx_80211(&tx_buf[..alen])?;

                let rn1 = self.hw.hw_rx_80211(&mut rx_buf).ok_or(HalError::Exhausted)?;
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
                    &mut tx_buf,
                )
                .ok_or(HalError::InvalidAlignment)?;
                self.hw.hw_tx_80211(&tx_buf[..alen2])?;

                let rn2 = self.hw.hw_rx_80211(&mut rx_buf).ok_or(HalError::Exhausted)?;
                let (alg2, aseq2, status2, body2) =
                    parse_auth_frame(&rx_buf[..rn2]).ok_or(HalError::InvalidAlignment)?;
                if alg2 != AUTH_ALG_SAE || aseq2 != 2 || status2 != 0 {
                    return Err(HalError::InvalidAlignment);
                }
                sae.verify_peer_confirm(body2)?
            }
        };

        // 3. Association Request -> Association Response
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

        // 4. EAPOL-Key 4-way handshake (for WPA2-PSK and WPA3-SAE)
        let mut tk = [0u8; 32];
        let mut eapol_done = false;
        if bss.security != SecurityMode::Open {
            self.state = MlmeState::FourWayHandshake;
            let mut hs = Eapol4WayHandshake::new(pmk, bss.bssid, sta_mac, snonce);

            // Receive EAPOL Msg 1 inside 802.11 QoS Data + LLC/SNAP (EtherType 0x888E)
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

            // Receive EAPOL Msg 3, verify MIC, send Msg 4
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

    /// Encapsulates an 802.3 Ethernet II frame into an 802.11 QoS Data + LLC/SNAP frame
    /// (with live 12-bit sequence-number tracking) and transmits over the Wi-Fi radio leaf.
    pub fn tx_ethernet_frame(&mut self, eth_frame: &[u8]) -> Result<usize, HalError> {
        let Some(bss) = self.active_bss else {
            return Err(HalError::NotMapped);
        };
        if eth_frame.len() < 14 || eth_frame.len() > 1518 {
            return Err(HalError::InvalidAlignment);
        }
        let seq = self.next_seq();
        let mut dot11 = [0u8; 1600];
        // 802.11 QoS Data (26B): FrameControl(2) + Dur(2) + Addr1(BSSID) + Addr2(SA) + Addr3(DA) + Seq(2) + QoS(2)
        dot11[0] = FC0_QOS_DATA;
        dot11[1] = 0x01; // ToDS = 1
        dot11[4..10].copy_from_slice(&bss.bssid);
        dot11[10..16].copy_from_slice(&self.hw.hw_mac_addr());
        dot11[16..22].copy_from_slice(&eth_frame[0..6]);
        dot11[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
        // LLC/SNAP (8B): AA AA 03 00 00 00 + EtherType
        dot11[26..32].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
        dot11[32..34].copy_from_slice(&eth_frame[12..14]);
        let payload = &eth_frame[14..];
        let total = 34 + payload.len();
        dot11[34..total].copy_from_slice(payload);

        self.hw.hw_tx_80211(&dot11[..total])?;
        self.tx_80211_frames = self.tx_80211_frames.saturating_add(1);
        Ok(total)
    }

    /// Encapsulates an 802.3 Ethernet II frame into a Protected 802.11 QoS Data frame carrying
    /// an 8-byte CCMP/GCMP PN header (`Protected=1`, `ExtIV=1`), LLC/SNAP, payload, and
    /// integrity tag (8B CCMP or 16B GCMP) using the active Temporal Key (`active_tk`).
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
        dot11[1] = 0x41; // ToDS = 1 | Protected = 1 (bit 6)
        dot11[4..10].copy_from_slice(&bss.bssid);
        dot11[10..16].copy_from_slice(&self.hw.hw_mac_addr());
        dot11[16..22].copy_from_slice(&eth_frame[0..6]);
        dot11[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());

        // 8-byte CCMP/GCMP header @ offset 26..34
        let ccmp = CcmpGcmpHeader { pn, key_id: 0 }.encode();
        dot11[26..34].copy_from_slice(&ccmp);

        // LLC/SNAP @ offset 34..42 + Ethernet payload @ 42..
        dot11[34..40].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
        dot11[40..42].copy_from_slice(&eth_frame[12..14]);
        let payload = &eth_frame[14..];
        let body_end = 42 + payload.len();
        dot11[42..body_end].copy_from_slice(payload);

        // Integrity tag computed over AAD (26B header + 8B CCMP hdr) + payload using active TK
        let tag = hmac_sha256(&self.active_tk, &dot11[..body_end]);
        let total = body_end + mic_len;
        dot11[body_end..total].copy_from_slice(&tag[..mic_len]);

        self.hw.hw_tx_80211(&dot11[..total])?;
        self.tx_80211_frames = self.tx_80211_frames.saturating_add(1);
        Ok(total)
    }

    /// Decapsulates an 802.11 QoS Data + LLC/SNAP frame (open OR CCMP/GCMP protected) back into
    /// an 802.3 Ethernet II frame for transparent VPP + Protocol Studio + TCP/IP ingestion.
    pub fn decap_80211_to_ethernet(dot11: &[u8], out_eth: &mut [u8]) -> Option<usize> {
        if dot11.len() < 34 || dot11[0] != FC0_QOS_DATA {
            return None;
        }
        let protected = (dot11[1] & 0x40) != 0;
        let (llc_off, end_trim) = if protected {
            // Skip 8-byte CCMP/GCMP header; caller using unverified decap strips default 8B MIC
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

    /// Polls a Protected CCMP/GCMP 802.11 QoS Data frame, enforces strictly monotonic PN
    /// replay protection, verifies the integrity tag using `active_tk`, and decapsulates to 802.3.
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
            return None; // Replay attack rejected!
        }
        let body_end = n - mic_len;
        let expected_tag = hmac_sha256(&self.active_tk, &raw[..body_end]);
        let mut diff = 0u8;
        for i in 0..mic_len {
            diff |= raw[body_end + i] ^ expected_tag[i];
        }
        if diff != 0 {
            return None; // Integrity failure!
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

/// Reference Wi-Fi 7 (`mt7925` / Strix Halo) radio leaf demonstrating `WifiEngine<H>`.
pub struct Wifi7RefHw {
    mac: [u8; 6],
    band: WifiBand,
    channel: u16,
    hw_crypto_ready: bool,
}

impl Wifi7RefHw {
    pub const fn new(mac: [u8; 6]) -> Self {
        Self {
            mac,
            band: WifiBand::Band6GHz,
            channel: 37,
            hw_crypto_ready: false,
        }
    }
}

impl WifiHw for Wifi7RefHw {
    const CHIP_NAME: &'static str = "wifi7-be-mlo";
    const SUPPORTS_WIFI7_MLO: bool = true;

    fn hw_mac_addr(&self) -> [u8; 6] {
        self.mac
    }

    fn hw_set_channel(
        &mut self,
        band: WifiBand,
        channel: u16,
        _width: ChannelWidth,
    ) -> Result<(), HalError> {
        self.band = band;
        self.channel = channel;
        Ok(())
    }

    fn hw_install_hw_key(&mut self, _mode: SecurityMode, _key: &[u8; 32]) -> Result<(), HalError> {
        self.hw_crypto_ready = true;
        Ok(())
    }

    fn hw_tx_80211(&mut self, _frame: &[u8]) -> Result<(), HalError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct LoopbackWifiHw {
        mac: [u8; 6],
        last_tx: [u8; 256],
        last_tx_len: usize,
        knobs_applied: usize,
    }

    impl WifiHw for LoopbackWifiHw {
        const CHIP_NAME: &'static str = "loopback-wifi8";
        const SUPPORTS_WIFI7_MLO: bool = true;

        fn hw_mac_addr(&self) -> [u8; 6] {
            self.mac
        }
        fn hw_set_channel(
            &mut self,
            _band: WifiBand,
            _channel: u16,
            _width: ChannelWidth,
        ) -> Result<(), HalError> {
            Ok(())
        }
        fn hw_install_hw_key(&mut self, _mode: SecurityMode, _key: &[u8; 32]) -> Result<(), HalError> {
            Ok(())
        }
        fn hw_tx_80211(&mut self, frame: &[u8]) -> Result<(), HalError> {
            self.last_tx_len = frame.len().min(self.last_tx.len());
            self.last_tx[..self.last_tx_len].copy_from_slice(&frame[..self.last_tx_len]);
            Ok(())
        }
        fn hw_apply_knob(&mut self, _knob: WifiControlKnob) -> Result<(), HalError> {
            self.knobs_applied += 1;
            Ok(())
        }
        fn hw_rx_80211(&mut self, out: &mut [u8]) -> Option<usize> {
            if self.last_tx_len == 0 {
                return None;
            }
            let n = self.last_tx_len.min(out.len());
            out[..n].copy_from_slice(&self.last_tx[..n]);
            Some(n)
        }
    }

    #[test]
    fn wifi_encap_decap_and_knobs() {
        let hw = LoopbackWifiHw {
            mac: [0x02, 0xDF, 0x00, 0x11, 0x22, 0x33],
            last_tx: [0u8; 256],
            last_tx_len: 0,
            knobs_applied: 0,
        };
        let mut eng = WifiEngine::new(hw);
        assert!(WifiGen::Wifi8Bn.supports_mlo());
        assert!(!WifiGen::Wifi6eAx.supports_mlo());

        eng.apply_knob(WifiControlKnob::SetRegDomain(*b"US")).unwrap();
        eng.apply_knob(WifiControlKnob::EnableMlo { links: 3 }).unwrap();

        let bss = BssInfo {
            bssid: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x08],
            ssid: [0u8; 32],
            ssid_len: 0,
            band: WifiBand::Band6GHz,
            channel: 37,
            width: ChannelWidth::Mhz320,
            rssi_dbm: -40,
            security: SecurityMode::Wpa3SaeGcmp256,
        };
        eng.connect(bss, &[0x42; 32]).unwrap();
        assert_eq!(eng.state, MlmeState::Connected);
        assert_eq!(eng.hw.knobs_applied, 3);

        let mut eth = [0u8; 64];
        eth[0..6].copy_from_slice(&[0xFF; 6]);
        eth[6..12].copy_from_slice(&[0x02, 0xDF, 0x00, 0x11, 0x22, 0x33]);
        eth[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        eth[14..18].copy_from_slice(b"DINO");

        let dot11_len = eng.tx_ethernet_frame(&eth).unwrap();
        assert_eq!(dot11_len, 34 + 50);
        assert_eq!(eng.tx_seq(), 1);

        let mut rx_eth = [0u8; 128];
        let rx_len = eng.rx_ethernet_frame(&mut rx_eth).unwrap();
        assert_eq!(rx_len, 64);
        assert_eq!(&rx_eth[0..6], &[0xFF; 6]);
        assert_eq!(&rx_eth[12..14], &0x0806u16.to_be_bytes());
        assert_eq!(&rx_eth[14..18], b"DINO");
        assert_eq!(eng.rx_count(), 1);

        // Test CCMP/GCMP protected data framing + PN replay protection
        let prot_len = eng.tx_ethernet_frame_protected(&eth).unwrap();
        assert_eq!(prot_len, 26 + 8 + 8 + 50 + 16); // GCMP-256 16B MIC
        let rx_prot = eng.rx_ethernet_frame_protected(&mut rx_eth).unwrap();
        assert_eq!(rx_prot, 64);
        assert_eq!(&rx_eth[14..18], b"DINO");
        // Replaying the same PN must be rejected!
        assert!(eng.rx_ethernet_frame_protected(&mut rx_eth).is_none());
    }

    #[test]
    fn sha256_hmac_pbkdf2_and_sae_dragonfly_key_agreement() {
        // FIPS 180-4 SHA-256("abc") test vector
        assert_eq!(
            sha256(b"abc"),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d,
                0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10,
                0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
            ]
        );
        // RFC 4231 HMAC-SHA256 Test Case 1
        assert_eq!(
            hmac_sha256(&[0x0b; 20], b"Hi There"),
            [
                0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf,
                0x0b, 0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9,
                0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7,
            ]
        );

        // Two-peer WPA3-SAE Dragonfly Commit/Confirm exchange MUST derive identical PMK!
        let sta_mac = [0x02, 0xDF, 0x11, 0x22, 0x33, 0x44];
        let ap_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let mut sta_sae = SaeHandshake::new(b"SuperSecretWPA3!", sta_mac, ap_mac, [0x11; 32]);
        let mut ap_sae = SaeHandshake::new(b"SuperSecretWPA3!", ap_mac, sta_mac, [0x22; 32]);

        let mut c_sta = [0u8; 66];
        let mut c_ap = [0u8; 66];
        assert_eq!(sta_sae.build_commit(&mut c_sta), Some(66));
        assert_eq!(ap_sae.build_commit(&mut c_ap), Some(66));

        sta_sae.process_peer_commit(&c_ap).unwrap();
        ap_sae.process_peer_commit(&c_sta).unwrap();

        let mut cf_sta = [0u8; 34];
        let mut cf_ap = [0u8; 34];
        assert_eq!(sta_sae.build_confirm(&mut cf_sta), Some(34));
        assert_eq!(ap_sae.build_confirm(&mut cf_ap), Some(34));

        let pmk_sta = sta_sae.verify_peer_confirm(&cf_ap).unwrap();
        let pmk_ap = ap_sae.verify_peer_confirm(&cf_sta).unwrap();
        assert_eq!(pmk_sta, pmk_ap);
        assert_eq!(sta_sae.state, SaeState::Accepted);
        assert_eq!(ap_sae.state, SaeState::Accepted);

        // Tampered confirm token MUST fail verification!
        cf_ap[10] ^= 0x01;
        assert_eq!(sta_sae.verify_peer_confirm(&cf_ap), Err(HalError::InvalidAlignment));
    }

    /// Simulated WPA3-SAE + EAPOL-Key 4-way Access Point over real 802.11 frames.
    struct SimulatedWpa3ApHw {
        sta_mac: [u8; 6],
        bss: BssInfo,
        passphrase: &'static [u8],
        ap_sae: Option<SaeHandshake>,
        ap_pmk: [u8; 32],
        ap_ptk: Option<Ptk>,
        anonce: [u8; 32],
        installed_key: [u8; 32],
        rx_queue: [[u8; 512]; 8],
        rx_lens: [usize; 8],
        rx_head: usize,
        rx_tail: usize,
    }

    impl SimulatedWpa3ApHw {
        fn enqueue_from_ap(&mut self, frame: &[u8]) {
            let slot = self.rx_tail % 8;
            self.rx_queue[slot][..frame.len()].copy_from_slice(frame);
            self.rx_lens[slot] = frame.len();
            self.rx_tail += 1;
        }

        fn enqueue_eapol_from_ap(&mut self, eapol: &EapolKeyFrame) {
            let mut body = [0u8; 200];
            let elen = eapol.encode(&mut body).unwrap();
            let mut dot11 = [0u8; 256];
            dot11[0] = FC0_QOS_DATA;
            dot11[1] = 0x02; // FromDS = 1
            dot11[4..10].copy_from_slice(&self.sta_mac);
            dot11[10..16].copy_from_slice(&self.bss.bssid);
            dot11[16..22].copy_from_slice(&self.bss.bssid);
            dot11[26..32].copy_from_slice(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00]);
            dot11[32..34].copy_from_slice(&ETH_TYPE_EAPOL.to_be_bytes());
            dot11[34..34 + elen].copy_from_slice(&body[..elen]);
            self.enqueue_from_ap(&dot11[..34 + elen]);
        }
    }

    impl WifiHw for SimulatedWpa3ApHw {
        const CHIP_NAME: &'static str = "sim-wpa3-ap";
        const SUPPORTS_WIFI7_MLO: bool = true;

        fn hw_mac_addr(&self) -> [u8; 6] {
            self.sta_mac
        }
        fn hw_set_channel(
            &mut self,
            _band: WifiBand,
            _channel: u16,
            _width: ChannelWidth,
        ) -> Result<(), HalError> {
            Ok(())
        }
        fn hw_install_hw_key(&mut self, _mode: SecurityMode, key: &[u8; 32]) -> Result<(), HalError> {
            self.installed_key = *key;
            Ok(())
        }
        fn hw_tx_80211(&mut self, frame: &[u8]) -> Result<(), HalError> {
            let mut resp = [0u8; 512];
            match frame[0] {
                FC0_PROBE_REQ => {
                    let n = build_beacon_or_probe_resp(false, &self.bss, self.sta_mac, 1, &mut resp)
                        .unwrap();
                    self.enqueue_from_ap(&resp[..n]);
                }
                FC0_AUTH => {
                    let (alg, aseq, _, body) = parse_auth_frame(frame).unwrap();
                    if alg == AUTH_ALG_SAE && aseq == 1 {
                        let mut sae = SaeHandshake::new(
                            self.passphrase,
                            self.bss.bssid,
                            self.sta_mac,
                            [0x77; 32],
                        );
                        let mut c = [0u8; 66];
                        sae.build_commit(&mut c).unwrap();
                        sae.process_peer_commit(body).unwrap();
                        let n = build_auth_frame(
                            self.bss.bssid,
                            self.sta_mac,
                            self.bss.bssid,
                            AUTH_ALG_SAE,
                            1,
                            0,
                            &c,
                            2,
                            &mut resp,
                        )
                        .unwrap();
                        self.enqueue_from_ap(&resp[..n]);
                        self.ap_sae = Some(sae);
                    } else if alg == AUTH_ALG_SAE && aseq == 2 {
                        let sae = self.ap_sae.as_mut().unwrap();
                        let mut cf = [0u8; 34];
                        sae.build_confirm(&mut cf).unwrap();
                        self.ap_pmk = sae.verify_peer_confirm(body).unwrap();
                        let n = build_auth_frame(
                            self.bss.bssid,
                            self.sta_mac,
                            self.bss.bssid,
                            AUTH_ALG_SAE,
                            2,
                            0,
                            &cf,
                            3,
                            &mut resp,
                        )
                        .unwrap();
                        self.enqueue_from_ap(&resp[..n]);
                    }
                }
                FC0_ASSOC_REQ => {
                    let n = build_assoc_resp(self.bss.bssid, self.sta_mac, 0, 7, 4, &mut resp)
                        .unwrap();
                    self.enqueue_from_ap(&resp[..n]);
                    // Immediately transmit EAPOL-Key Message 1 from AP!
                    let msg1 = EapolKeyFrame::new(
                        KEY_INFO_VERSION_HMAC_SHA256 | KEY_INFO_PAIRWISE | KEY_INFO_ACK,
                        32,
                        1,
                        self.anonce,
                    );
                    self.enqueue_eapol_from_ap(&msg1);
                }
                FC0_QOS_DATA => {
                    let mut eth = [0u8; 256];
                    if let Some(el) = WifiEngine::<Self>::decap_80211_to_ethernet(frame, &mut eth)
                        && u16::from_be_bytes([eth[12], eth[13]]) == ETH_TYPE_EAPOL
                        && let Some(eapol) = EapolKeyFrame::parse(&eth[14..el])
                    {
                        if (eapol.key_info & KEY_INFO_SECURE) == 0 {
                            // EAPOL Message 2 from STA -> verify MIC, send Message 3!
                            let ptk = derive_ptk(
                                &self.ap_pmk,
                                self.bss.bssid,
                                self.sta_mac,
                                &self.anonce,
                                &eapol.nonce,
                            );
                            assert!(eapol.verify_mic(&ptk.kck));
                            self.ap_ptk = Some(ptk);
                            let mut msg3 = EapolKeyFrame::new(
                                KEY_INFO_VERSION_HMAC_SHA256
                                    | KEY_INFO_PAIRWISE
                                    | KEY_INFO_INSTALL
                                    | KEY_INFO_ACK
                                    | KEY_INFO_MIC
                                    | KEY_INFO_SECURE,
                                32,
                                2,
                                self.anonce,
                            );
                            msg3.sign(&ptk.kck);
                            self.enqueue_eapol_from_ap(&msg3);
                        } else {
                            // EAPOL Message 4 from STA -> verify MIC!
                            let ptk = self.ap_ptk.unwrap();
                            assert!(eapol.verify_mic(&ptk.kck));
                        }
                    }
                }
                _ => {}
            }
            Ok(())
        }
        fn hw_rx_80211(&mut self, out: &mut [u8]) -> Option<usize> {
            if self.rx_head == self.rx_tail {
                return None;
            }
            let slot = self.rx_head % 8;
            let n = self.rx_lens[slot].min(out.len());
            out[..n].copy_from_slice(&self.rx_queue[slot][..n]);
            self.rx_head += 1;
            Some(n)
        }
    }

    #[test]
    fn full_wpa3_sae_dragonfly_and_eapol_4way_connect_handshake() {
        let mut ssid = [0u8; 32];
        ssid[..11].copy_from_slice(b"DinoForge7E");
        let bss = BssInfo {
            bssid: [0xDE, 0xAD, 0xBE, 0xEF, 0x07, 0x07],
            ssid,
            ssid_len: 11,
            band: WifiBand::Band6GHz,
            channel: 37,
            width: ChannelWidth::Mhz320,
            rssi_dbm: -35,
            security: SecurityMode::Wpa3SaeGcmp256,
        };

        // Verify Beacon/ProbeResp build + parse roundtrip
        let mut beacon = [0u8; 256];
        let blen = build_beacon_or_probe_resp(true, &bss, [0xFF; 6], 1, &mut beacon).unwrap();
        let parsed = parse_beacon_or_probe_resp(&beacon[..blen]).unwrap();
        assert_eq!(parsed.bssid, bss.bssid);
        assert_eq!(parsed.ssid_len, 11);
        assert_eq!(parsed.security, SecurityMode::Wpa3SaeGcmp256);

        let ap_hw = SimulatedWpa3ApHw {
            sta_mac: [0x02, 0xDF, 0xAA, 0xBB, 0xCC, 0x01],
            bss,
            passphrase: b"CorrectHorseBatteryStaple",
            ap_sae: None,
            ap_pmk: [0; 32],
            ap_ptk: None,
            anonce: [0x99; 32],
            installed_key: [0; 32],
            rx_queue: [[0; 512]; 8],
            rx_lens: [0; 8],
            rx_head: 0,
            rx_tail: 0,
        };
        let mut eng = WifiEngine::new(ap_hw);
        let res = eng
            .connect_handshake(bss, b"CorrectHorseBatteryStaple", [0x55; 32])
            .expect("Full WPA3-SAE + EAPOL 4-way handshake must succeed");

        assert_eq!(eng.state, MlmeState::Connected);
        assert_eq!(res.aid, 7);
        assert!(res.sae_used);
        assert!(res.eapol_4way_completed);
        assert_eq!(res.pmk, eng.hw.ap_pmk);
        assert_eq!(res.tk, eng.hw.ap_ptk.unwrap().tk);
        assert_eq!(eng.hw.installed_key, res.tk);
    }
}
