//! Apple Silicon SEP AKF mailbox register constants, RTKit v12 opcodes, and frame codecs.

use kernel_driver_kit::rtkit_crtp::{self, RtkitEndpointDesc};

/// Apple Silicon SEP AKF mailbox MMIO register offsets (reused from `kernel_driver_kit::rtkit_crtp`).
pub const SEP_AKF_A2I_CONTROL: u64 = rtkit_crtp::A2I_CONTROL;
pub const SEP_AKF_I2A_CONTROL: u64 = rtkit_crtp::I2A_CONTROL;
pub const SEP_AKF_A2I_SEND0: u64 = rtkit_crtp::A2I_SEND0;
pub const SEP_AKF_A2I_SEND1: u64 = rtkit_crtp::A2I_SEND1;
pub const SEP_AKF_I2A_RECV0: u64 = rtkit_crtp::I2A_RECV0;
pub const SEP_AKF_I2A_RECV1: u64 = rtkit_crtp::I2A_RECV1;

/// Apple Silicon AKF FIFO control status bits (reused from `kernel_driver_kit::rtkit_crtp`).
pub const AKF_CTRL_FULL: u32 = rtkit_crtp::CTRL_FULL;
pub const AKF_CTRL_EMPTY: u32 = rtkit_crtp::CTRL_EMPTY;

/// Apple RTKit v12 system & SEP application endpoint identifiers.
pub const RTKIT_EP_MGMT: u8 = rtkit_crtp::EP_MGMT;
pub const RTKIT_EP_CRASHLOG: u8 = rtkit_crtp::EP_CRASHLOG;
pub const RTKIT_EP_SYSLOG: u8 = rtkit_crtp::EP_SYSLOG;
pub const RTKIT_EP_DEBUG: u8 = rtkit_crtp::EP_DEBUG;
pub const RTKIT_EP_IOREPORT: u8 = rtkit_crtp::EP_IOREPORT;
pub const EP_KEYSTORE: u8 = 0x10;
pub const EP_ATTEST: u8 = 0x11;
pub const EP_DISCOVERY: u8 = 0xFE;

/// Apple RTKit v12 management opcodes (`RTKIT_EP_MGMT`, reused from `kernel_driver_kit::rtkit_crtp`).
pub const RTKIT_MGMT_HELLO: u8 = rtkit_crtp::HELLO;
pub const RTKIT_MGMT_HELLO_ACK: u8 = rtkit_crtp::HELLO_ACK;
pub const RTKIT_MGMT_STARTEP: u8 = rtkit_crtp::STARTEP;
pub const RTKIT_MGMT_IOP_PWR_STATE: u8 = rtkit_crtp::IOP_PWR_STATE;
pub const RTKIT_MGMT_IOP_PWR_STATE_ACK: u8 = rtkit_crtp::IOP_PWR_STATE_ACK;
pub const RTKIT_MGMT_EPMAP: u8 = rtkit_crtp::EPMAP;
pub const RTKIT_MGMT_EPMAP_ACK: u8 = rtkit_crtp::EPMAP_ACK;

/// RTKit system-endpoint buffer negotiation opcode (reused from `kernel_driver_kit::rtkit_crtp`).
pub const RTKIT_OP_BUFFER_REQUEST: u8 = rtkit_crtp::BUFFER_REQUEST;
pub const RTKIT_OP_BUFFER_RESPONSE: u8 = rtkit_crtp::BUFFER_RESPONSE;

/// RTKit protocol version and IOP power states (reused from `kernel_driver_kit::rtkit_crtp`).
pub const RTKIT_VERSION_12: u16 = rtkit_crtp::RTKIT_MAX_VERSION;
pub const RTKIT_PWR_STATE_SLEEP: u16 = rtkit_crtp::RTKIT_PWR_STATE_SLEEP;
pub const RTKIT_PWR_STATE_ON: u16 = rtkit_crtp::RTKIT_PWR_STATE_ON;

/// Static RTKit v12 endpoint descriptor table for the Apple Silicon SEP coprocessor.
pub const SEP_RTKIT_ENDPOINTS: &[RtkitEndpointDesc] = &[
    RtkitEndpointDesc {
        id: RTKIT_EP_SYSLOG,
        name: "sep-syslog",
        auto_start: true,
        needs_buffer: true,
    },
    RtkitEndpointDesc {
        id: EP_KEYSTORE,
        name: "sep-keystore",
        auto_start: true,
        needs_buffer: false,
    },
    RtkitEndpointDesc {
        id: EP_ATTEST,
        name: "sep-attest",
        auto_start: true,
        needs_buffer: false,
    },
];

/// Common SEP RTKit application command opcodes.
pub const SEP_OP_PING: u8 = 0x01;
pub const SEP_OP_DERIVE_KEY: u8 = 0x02;
pub const SEP_OP_DERIVE_HUK: u8 = 0x02;
pub const SEP_OP_ZEROIZE_CLASS_A: u8 = 0x03;
pub const SEP_OP_SIGN_QUOTE: u8 = 0x04;
pub const SEP_OP_GET_RANDOM: u8 = 0x05;
pub const SEP_OP_EXTEND_PCR: u8 = 0x06;

/// 128-bit Apple SEP RTKit AKF mailbox message frame (`SEND0`/`SEND1` and `RECV0`/`RECV1`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SepRtkitMsg {
    /// Low 64 bits: `[7:0] endpoint`, `[15:8] tag`, `[23:16] opcode`, `[31:24] param`, `[63:32] data_lo`.
    pub msg0: u64,
    /// High 64 bits: DART IOVA, endpoint bitmap, or 64-bit payload argument.
    pub msg1: u64,
}

const _: () = assert!(core::mem::size_of::<SepRtkitMsg>() == 16);

impl SepRtkitMsg {
    pub const fn new(
        endpoint: u8,
        tag: u8,
        opcode: u8,
        param: u8,
        data_lo: u32,
        data_hi: u64,
    ) -> Self {
        let msg0 = (endpoint as u64)
            | ((tag as u64) << 8)
            | ((opcode as u64) << 16)
            | ((param as u64) << 24)
            | ((data_lo as u64) << 32);
        Self {
            msg0,
            msg1: data_hi,
        }
    }

    pub const fn discovery(tag: u8) -> Self {
        Self::new(EP_DISCOVERY, tag, SEP_OP_PING, 0, 0, 0)
    }

    pub const fn keystore(tag: u8, opcode: u8, key_class: u8, owner_id: u16, iova: u64) -> Self {
        Self::new(EP_KEYSTORE, tag, opcode, key_class, owner_id as u32, iova)
    }

    pub const fn attest(tag: u8, opcode: u8, pcr_mask: u32, nonce_hi: u64) -> Self {
        Self::new(EP_ATTEST, tag, opcode, 0, pcr_mask, nonce_hi)
    }

    /// Builds an RTKit management `HELLO` / `HELLO_ACK` frame encoding `(min_ver, max_ver)`.
    pub const fn rtkit_hello(opcode: u8, min_ver: u16, max_ver: u16) -> Self {
        let packed = (min_ver as u32) | ((max_ver as u32) << 16);
        Self::new(RTKIT_EP_MGMT, 0, opcode, 0, packed, 0)
    }

    /// Builds an RTKit management `EPMAP` / `EPMAP_ACK` frame.
    pub const fn rtkit_epmap(base_chunk: u8, done: bool, bitmap: u64) -> Self {
        Self::new(
            RTKIT_EP_MGMT,
            0,
            RTKIT_MGMT_EPMAP,
            base_chunk,
            if done { 1 } else { 0 },
            bitmap,
        )
    }

    /// Builds an RTKit management `STARTEP` frame for `target_ep`.
    pub const fn rtkit_startep(tag: u8, target_ep: u8, start: bool) -> Self {
        Self::new(
            RTKIT_EP_MGMT,
            tag,
            RTKIT_MGMT_STARTEP,
            target_ep,
            if start { 1 } else { 0 },
            0,
        )
    }

    /// Builds an RTKit system-endpoint `BUFFER_REQUEST` / `BUFFER_RESPONSE` frame.
    pub const fn rtkit_buffer(endpoint: u8, tag: u8, size_bytes: u32, iova: u64) -> Self {
        Self::new(endpoint, tag, RTKIT_OP_BUFFER_RESPONSE, 0, size_bytes, iova)
    }

    /// Builds an RTKit management `IOP_PWR_STATE` / `IOP_PWR_STATE_ACK` frame.
    pub const fn rtkit_iop_pwr_state(opcode: u8, tag: u8, state: u16) -> Self {
        Self::new(RTKIT_EP_MGMT, tag, opcode, 0, state as u32, 0)
    }

    pub const fn endpoint(&self) -> u8 {
        (self.msg0 & 0xFF) as u8
    }

    pub const fn tag(&self) -> u8 {
        ((self.msg0 >> 8) & 0xFF) as u8
    }

    pub const fn opcode(&self) -> u8 {
        ((self.msg0 >> 16) & 0xFF) as u8
    }

    pub const fn param(&self) -> u8 {
        ((self.msg0 >> 24) & 0xFF) as u8
    }

    pub const fn data_lo(&self) -> u32 {
        (self.msg0 >> 32) as u32
    }

    pub const fn data_hi(&self) -> u64 {
        self.msg1
    }

    pub const fn to_le_bytes(&self) -> [u8; 16] {
        let lo = self.msg0.to_le_bytes();
        let hi = self.msg1.to_le_bytes();
        [
            lo[0], lo[1], lo[2], lo[3], lo[4], lo[5], lo[6], lo[7], hi[0], hi[1], hi[2], hi[3],
            hi[4], hi[5], hi[6], hi[7],
        ]
    }

    pub const fn from_le_bytes(b: [u8; 16]) -> Self {
        let msg0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let msg1 = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
        Self { msg0, msg1 }
    }
}

/// Summary of a completed RTKit v12 boot & endpoint handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RtkitHandshakeState {
    pub negotiated_version: u16,
    pub endpoint_bitmap: u64,
    pub started_endpoints_mask: u64,
    pub buffers_provisioned: u32,
    pub iop_power_on: bool,
}

/// 64-byte aligned shared payload for `SEP_OP_EXTEND_PCR` (transfers all 32 SHA-256 digest bytes).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy)]
pub struct SepPcrExtendPayload {
    pub pcr_index: u32,
    pub digest_len: u32,
    pub digest: [u8; 32],
}

/// 64-byte aligned shared payload for `SEP_OP_SIGN_QUOTE`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy)]
pub struct SepQuotePayload {
    pub pcr_root: [u8; 32],
    pub nonce: [u8; 16],
    pub signature_out: [u8; 32],
}

/// 64-byte aligned 32-byte transfer buffer for `SEP_OP_GET_RANDOM` and `SEP_OP_DERIVE_HUK`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy)]
pub struct SepBuf32 {
    pub bytes: [u8; 32],
}
