//! RTKit protocol constants, message packing, and endpoint descriptors.

pub const A2I_CONTROL: u64 = 0x110;
pub const I2A_CONTROL: u64 = 0x114;
pub const A2I_SEND0: u64 = 0x800;
pub const A2I_SEND1: u64 = 0x808;
pub const I2A_RECV0: u64 = 0x830;
pub const I2A_RECV1: u64 = 0x838;

/// Apple Silicon ASC / AKF FIFO control status bits.
pub const CTRL_FULL: u32 = 1 << 16;
pub const CTRL_EMPTY: u32 = 1 << 17;

/// Standard RTKit v12 system endpoint identifiers.
pub const EP_MGMT: u8 = 0x00;
pub const EP_CRASHLOG: u8 = 0x01;
pub const EP_SYSLOG: u8 = 0x02;
pub const EP_DEBUG: u8 = 0x03;
pub const EP_IOREPORT: u8 = 0x04;
pub const EP_OSLOG: u8 = 0x08;

/// RTKit v12 Management endpoint (`EP_MGMT`) opcodes (encoded in bits `[59:52]` of `msg0`).
pub const HELLO: u8 = 0x01;
pub const HELLO_ACK: u8 = 0x02;
pub const PING: u8 = 0x03;
pub const PING_ACK: u8 = 0x04;
pub const STARTEP: u8 = 0x05;
pub const IOP_PWR_STATE: u8 = 0x06;
pub const IOP_PWR_STATE_ACK: u8 = 0x07;
pub const EPMAP: u8 = 0x08;
pub const EPMAP_ACK: u8 = 0x08;

/// RTKit v12 system-endpoint buffer negotiation opcodes (bits `[59:52]` of `msg0`).
pub const BUFFER_REQUEST: u8 = 0x01;
pub const BUFFER_RESPONSE: u8 = 0x01;

/// Supported RTKit protocol version bounds and IOP power state constants.
pub const RTKIT_MIN_VERSION: u16 = 11;
pub const RTKIT_MAX_VERSION: u16 = 12;
pub const RTKIT_PWR_STATE_SLEEP: u16 = 0x0001;
pub const RTKIT_PWR_STATE_ON: u16 = 0x0220;

pub(super) const MAILBOX_RING_DEPTH: usize = 32;

/// Apple Silicon ASC/AKF RTKit mailbox message frame (`SEND0`/`SEND1`, `RECV0`/`RECV1`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RtkitMsg {
    pub msg0: u64,
    pub msg1: u32,
}

impl RtkitMsg {
    pub const EMPTY: Self = Self { msg0: 0, msg1: 0 };

    #[inline]
    pub const fn new(endpoint: u8, msg0: u64) -> Self {
        Self {
            msg0,
            msg1: endpoint as u32,
        }
    }

    #[inline]
    pub const fn endpoint(&self) -> u8 {
        (self.msg1 & 0xFF) as u8
    }

    /// Extracts the 8-bit RTKit message type/opcode from bits `[59:52]` of `msg0`.
    #[inline]
    pub const fn msg_type(&self) -> u8 {
        ((self.msg0 >> 52) & 0xFF) as u8
    }

    #[inline]
    pub const fn mgmt(opcode: u8, payload: u64) -> Self {
        let msg0 = ((opcode as u64) << 52) | (payload & 0x000F_FFFF_FFFF_FFFF);
        Self::new(EP_MGMT, msg0)
    }

    #[inline]
    pub const fn hello(min_ver: u16, max_ver: u16) -> Self {
        Self::mgmt(HELLO, ((max_ver as u64) << 16) | (min_ver as u64))
    }

    #[inline]
    pub const fn hello_ack(min_ver: u16, max_ver: u16) -> Self {
        Self::mgmt(HELLO_ACK, ((max_ver as u64) << 16) | (min_ver as u64))
    }

    #[inline]
    pub const fn epmap(base_chunk: u8, bitmap: u32, last: bool) -> Self {
        let payload = ((last as u64) << 51)
            | (((base_chunk & 0x7) as u64) << 32)
            | (bitmap as u64);
        Self::mgmt(EPMAP, payload)
    }

    #[inline]
    pub const fn epmap_ack(base_chunk: u8, more: bool) -> Self {
        let payload = ((more as u64) << 51) | (((base_chunk & 0x7) as u64) << 32);
        Self::mgmt(EPMAP_ACK, payload)
    }

    #[inline]
    pub const fn start_ep(target_ep: u8, start: bool) -> Self {
        let flag = if start { 1u64 << 1 } else { 0 };
        Self::mgmt(STARTEP, ((target_ep as u64) << 32) | flag)
    }

    #[inline]
    pub const fn iop_pwr_state(state: u16) -> Self {
        Self::mgmt(IOP_PWR_STATE, state as u64)
    }

    #[inline]
    pub const fn iop_pwr_state_ack(state: u16) -> Self {
        Self::mgmt(IOP_PWR_STATE_ACK, state as u64)
    }

    #[inline]
    pub const fn buffer_request(endpoint: u8, size_pages: u8, iova: u64) -> Self {
        let msg0 = ((BUFFER_REQUEST as u64) << 52)
            | ((size_pages as u64) << 44)
            | (iova & 0x0000_0FFF_FFFF_FFFF);
        Self::new(endpoint, msg0)
    }

    #[inline]
    pub const fn buffer_response(endpoint: u8, size_pages: u8, iova: u64) -> Self {
        let msg0 = ((BUFFER_RESPONSE as u64) << 52)
            | ((size_pages as u64) << 44)
            | (iova & 0x0000_0FFF_FFFF_FFFF);
        Self::new(endpoint, msg0)
    }

    #[inline]
    pub const fn buffer_size_pages(&self) -> u8 {
        ((self.msg0 >> 44) & 0xFF) as u8
    }

    #[inline]
    pub const fn buffer_iova(&self) -> u64 {
        self.msg0 & 0x0000_0FFF_FFFF_FFFF
    }
}

/// Lifecycle state of an Apple Silicon RTKit v12 coprocessor channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtkitState {
    Reset,
    HelloSent,
    HelloAcked,
    EpMapDone,
    EndpointsStarted,
    Running,
    Sleeping,
    Crashed,
}

/// Static descriptor for a coprocessor RTKit endpoint declared by a leaf driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtkitEndpointDesc {
    pub id: u8,
    pub name: &'static str,
    pub auto_start: bool,
    pub needs_buffer: bool,
}
