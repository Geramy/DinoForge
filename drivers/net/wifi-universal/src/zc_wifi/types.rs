use crate::profiles::WifiChipDescriptor;
use kernel_driver_kit::zc_dma_crtp::{
    ZcDmaError, 
    ZcIrqStatus, ZcRxCompletion, ZcTxSubmission, ZeroCopyDmaHw,
};
use kernel_hal::{
    HalError, 
};

/// Default zero-copy Wi-Fi descriptor ring depth.
pub const WIFI_ZC_RING_LEN: usize = 32;
/// Capacity of the kernel-only MLME management/control frame ring.
pub const WIFI_MLME_RING_LEN: usize = 16;
/// Maximum bytes stored per kernel-only MLME frame entry.
pub const WIFI_MLME_MAX_BYTES: usize = 512;
/// Maximum A-MSDU subframes tracked per 4 KiB zero-copy RX page.
pub const WIFI_MAX_AMSDU_SUBFRAMES: usize = 8;

/// Hardware 802.11 cipher suite negotiated for inline silicon encryption/decryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiHwCipher {
    None,
    Ccmp128 { key_idx: u8 },
    Gcmp128 { key_idx: u8 },
    Gcmp256 { key_idx: u8 },
}

/// IEEE 802.11 frame class decoded from the 2-byte Frame Control field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dot11FrameClass {
    /// Type `0b00`: Beacon, Probe, Auth, Assoc, Action, Deauth (kernel MLME only!).
    Management,
    /// Type `0b01`: ACK, BlockAck, RTS, CTS, PS-Poll (kernel MLME only!).
    Control,
    /// Type `0b10` (non-null): User payload Data / QoS-Data frame eligible for VMO page-flip.
    Data { is_qos: bool, is_amsdu: bool },
    /// Type `0b10` (null/QoS-null): Power-save / keepalive (kernel MLME only!).
    DataNull,
}

/// Classifies an IEEE 802.11 MAC header without copying payload bytes.
pub fn classify_dot11_frame(dot11: &[u8]) -> Option<Dot11FrameClass> {
    if dot11.len() < 2 {
        return None;
    }
    let fc = u16::from_le_bytes([dot11[0], dot11[1]]);
    let ftype = (fc >> 2) & 0x3;
    let subtype = (fc >> 4) & 0xF;
    match ftype {
        0 => Some(Dot11FrameClass::Management),
        1 => Some(Dot11FrameClass::Control),
        2 => {
            // Subtypes with bit 2 set (4,5,6,7,12,13,14,15) are Null/CF-Ack-no-data.
            if (subtype & 0x04) != 0 {
                return Some(Dot11FrameClass::DataNull);
            }
            let is_qos = (subtype & 0x08) != 0;
            let is_amsdu = if is_qos && dot11.len() >= 26 {
                (dot11[24] & 0x80) != 0
            } else {
                false
            };
            Some(Dot11FrameClass::Data { is_qos, is_amsdu })
        }
        _ => None,
    }
}

/// Subframe offset/length span inside a zero-copy A-MSDU de-aggregated 4 KiB RX page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AmsduSubframeSpan {
    pub offset: u16,
    pub len: u16,
}

/// Universal zero-copy Wi-Fi RX descriptor shared by all `devices/*` silicon leaves.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WifiZcRxDesc {
    pub buf_iova: u64,
    pub len: u16,
    pub payload_offset: u16,
    pub mlo_link_id: u8,
    pub tid: u8,
    pub cipher_tag: u8,
    pub hw_decrypted: bool,
    pub crypto_ok: bool,
    pub is_mlme: bool,
    pub amsdu_count: u8,
    pub done: bool,
    pub amsdu_spans: [AmsduSubframeSpan; WIFI_MAX_AMSDU_SUBFRAMES],
    pub silicon_meta: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<WifiZcRxDesc>() * WIFI_ZC_RING_LEN <= 4096);

impl WifiZcRxDesc {
    pub const fn empty_for_iova(buf_iova: u64) -> Self {
        Self {
            buf_iova,
            len: 0,
            payload_offset: 0,
            mlo_link_id: 0,
            tid: 0,
            cipher_tag: 0,
            hw_decrypted: false,
            crypto_ok: false,
            is_mlme: false,
            amsdu_count: 0,
            done: false,
            amsdu_spans: [AmsduSubframeSpan { offset: 0, len: 0 }; WIFI_MAX_AMSDU_SUBFRAMES],
            silicon_meta: [0; 32],
        }
    }
}

/// Universal zero-copy Wi-Fi TX descriptor shared by all `devices/*` silicon leaves.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WifiZcTxDesc {
    pub buf_iova: u64,
    pub len: u16,
    pub mlo_link_id: u8,
    pub tid: u8,
    pub cipher_tag: u8,
    pub hw_encrypt: bool,
    pub done: bool,
    pub silicon_txd: [u8; 40],
}

const _: () = assert!(core::mem::size_of::<WifiZcTxDesc>() * WIFI_ZC_RING_LEN <= 4096);

impl WifiZcTxDesc {
    pub const fn empty() -> Self {
        Self {
            buf_iova: 0,
            len: 0,
            mlo_link_id: 0,
            tid: 0,
            cipher_tag: 0,
            hw_encrypt: false,
            done: false,
            silicon_txd: [0; 40],
        }
    }
}

/// Kernel-only MLME management/control frame entry (NEVER mapped to user VMOs or user IOMMUs).
#[derive(Clone, Copy)]
pub struct MlmeKernelFrame {
    pub valid: bool,
    pub class: Dot11FrameClass,
    pub mlo_link_id: u8,
    pub len: u16,
    pub bytes: [u8; WIFI_MLME_MAX_BYTES],
}

impl MlmeKernelFrame {
    pub const EMPTY: Self = Self {
        valid: false,
        class: Dot11FrameClass::Management,
        mlo_link_id: 0,
        len: 0,
        bytes: [0; WIFI_MLME_MAX_BYTES],
    };

    pub fn as_slice(&self) -> &[u8] {
        let n = (self.len as usize).min(WIFI_MLME_MAX_BYTES);
        &self.bytes[..n]
    }
}

/// Trait implemented by every per-chip Wi-Fi silicon leaf in `src/devices/*` on top of
/// `ZeroCopyDmaHw`.
pub trait WifiZcHw:
    ZeroCopyDmaHw<RxDesc = WifiZcRxDesc, TxDesc = WifiZcTxDesc>
{
    fn chip_descriptor(&self) -> &'static WifiChipDescriptor;
    fn hw_cipher(&self) -> WifiHwCipher;
    fn hw_set_cipher(&mut self, cipher: WifiHwCipher);
    fn hw_encode_txd(
        &self,
        buf_iova: u64,
        len: u16,
        mlo_link_id: u8,
        tid: u8,
        cipher: WifiHwCipher,
    ) -> WifiZcTxDesc;
    fn hw_inject_pending_irq(&mut self, status: ZcIrqStatus);
    fn hw_bind_count(&self) -> usize;
    fn hw_detach_count(&self) -> usize;
}

/// Errors returned by zero-copy Wi-Fi channel operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiZcError {
    Dma(ZcDmaError),
    /// An IEEE 802.11 Management/Control/Null frame was intercepted into the kernel-only MLME ring
    /// and strictly blocked from leaking into any user VMO.
    MlmeFrameIsolated,
    /// Hardware WPA3 GCMP-256 / CCMP decryption failed or was not performed when required.
    HwDecryptFailed,
    /// Invalid or malformed 802.11 header.
    InvalidDot11Frame,
}

impl From<ZcDmaError> for WifiZcError {
    #[inline]
    fn from(err: ZcDmaError) -> Self {
        Self::Dma(err)
    }
}

impl From<HalError> for WifiZcError {
    #[inline]
    fn from(err: HalError) -> Self {
        Self::Dma(ZcDmaError::from(err))
    }
}

/// Outcome of a zero-copy Wi-Fi RX Data frame page-flip into a user socket VMO.
#[derive(Debug, Clone, Copy)]
pub struct WifiZcRxDataCompletion {
    pub dma: ZcRxCompletion,
    pub mlo_link_id: u8,
    pub tid: u8,
    pub hw_decrypted: bool,
    pub amsdu_count: u8,
    pub amsdu_spans: [AmsduSubframeSpan; WIFI_MAX_AMSDU_SUBFRAMES],
}

/// Outcome of a zero-copy Wi-Fi TX VMO COW-pin submission.
#[derive(Debug, Clone, Copy)]
pub struct WifiZcTxSubmission {
    pub dma: ZcTxSubmission,
    pub mlo_link_id: u8,
    pub tid: u8,
    pub cipher: WifiHwCipher,
}

