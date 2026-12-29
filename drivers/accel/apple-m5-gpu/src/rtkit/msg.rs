use core::mem::size_of;
use kernel_driver_kit::rtkit_crtp::{
    self, RtkitEndpointDesc, RtkitMsg as CoreRtkitMsg,
};

// Apple ASC Mailbox register offsets (reused from shared kernel_driver_kit::rtkit_crtp)
pub const MBOX_A2I_CONTROL: u64 = rtkit_crtp::A2I_CONTROL;
pub const MBOX_I2A_CONTROL: u64 = rtkit_crtp::I2A_CONTROL;
pub const MBOX_A2I_SEND0: u64 = rtkit_crtp::A2I_SEND0;
pub const MBOX_A2I_SEND1: u64 = rtkit_crtp::A2I_SEND1;
pub const MBOX_I2A_RECV0: u64 = rtkit_crtp::I2A_RECV0;
pub const MBOX_I2A_RECV1: u64 = rtkit_crtp::I2A_RECV1;

/// I2A control bit indicating the ASC -> AP mailbox FIFO is empty.
pub const MBOX_I2A_EMPTY: u32 = rtkit_crtp::CTRL_EMPTY;

// RTKit Endpoints (reused from kernel_driver_kit::rtkit_crtp + AGX application endpoint)
pub const RTKIT_EP_MGMT: u8 = rtkit_crtp::EP_MGMT;
pub const RTKIT_EP_CRASHLOG: u8 = rtkit_crtp::EP_CRASHLOG;
pub const RTKIT_EP_SYSLOG: u8 = rtkit_crtp::EP_SYSLOG;
pub const RTKIT_EP_DEBUG: u8 = rtkit_crtp::EP_DEBUG;
pub const RTKIT_EP_IOREPORT: u8 = rtkit_crtp::EP_IOREPORT;
pub const RTKIT_EP_OSLOG: u8 = rtkit_crtp::EP_OSLOG;
pub const RTKIT_EP_AGX_WORK: u8 = 0x20;

// RTKit Management opcodes (reused from kernel_driver_kit::rtkit_crtp)
pub const RTKIT_MGMT_HELLO: u64 = rtkit_crtp::HELLO as u64;
pub const RTKIT_MGMT_HELLO_REPLY: u64 = rtkit_crtp::HELLO_ACK as u64;
pub const RTKIT_MGMT_PING: u64 = rtkit_crtp::PING as u64;
pub const RTKIT_MGMT_PING_ACK: u64 = rtkit_crtp::PING_ACK as u64;
pub const RTKIT_MGMT_STARTEP: u64 = rtkit_crtp::STARTEP as u64;
pub const RTKIT_MGMT_SET_IOP_PWR: u64 = rtkit_crtp::IOP_PWR_STATE as u64;
pub const RTKIT_MGMT_IOP_PWR_ACK: u64 = rtkit_crtp::IOP_PWR_STATE_ACK as u64;
pub const RTKIT_MGMT_EPMAP: u64 = rtkit_crtp::EPMAP as u64;
pub const RTKIT_PWR_ON: u64 = rtkit_crtp::RTKIT_PWR_STATE_ON as u64;

/// System endpoint buffer allocation request/response opcode (bits [59:52]).
pub const RTKIT_SYS_BUFFER_REQUEST: u64 = rtkit_crtp::BUFFER_REQUEST as u64;
/// AGX firmware endpoint (`0x20`) message sub-opcodes in bits [63:56] of `msg0`.
pub const AGX_MSG_INIT_DATA: u64 = 0x01;
pub const AGX_MSG_DOORBELL: u64 = 0x02;
pub const AGX_MSG_STAMP_COMPLETE: u64 = 0x03;

pub const RTKIT_MIN_VERSION: u16 = rtkit_crtp::RTKIT_MIN_VERSION;
pub const RTKIT_MAX_VERSION: u16 = rtkit_crtp::RTKIT_MAX_VERSION;
pub const RTKIT_PROTOCOL_V12: u16 = rtkit_crtp::RTKIT_MAX_VERSION;

/// Static RTKit v12 endpoint descriptor table for the Apple Silicon AGX GPU ASC coprocessor.
pub const AGX_RTKIT_ENDPOINTS: &[RtkitEndpointDesc] = &[
    RtkitEndpointDesc {
        id: RTKIT_EP_CRASHLOG,
        name: "crashlog",
        auto_start: true,
        needs_buffer: true,
    },
    RtkitEndpointDesc {
        id: RTKIT_EP_SYSLOG,
        name: "syslog",
        auto_start: true,
        needs_buffer: true,
    },
    RtkitEndpointDesc {
        id: RTKIT_EP_IOREPORT,
        name: "ioreport",
        auto_start: true,
        needs_buffer: true,
    },
    RtkitEndpointDesc {
        id: RTKIT_EP_OSLOG,
        name: "oslog",
        auto_start: true,
        needs_buffer: true,
    },
    RtkitEndpointDesc {
        id: RTKIT_EP_AGX_WORK,
        name: "agx-firmware",
        auto_start: true,
        needs_buffer: false,
    },
];

/// Typed Apple ASC RTKit mailbox endpoints.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtkitEndpoint {
    Mgmt = RTKIT_EP_MGMT,
    Crashlog = RTKIT_EP_CRASHLOG,
    Syslog = RTKIT_EP_SYSLOG,
    Debug = RTKIT_EP_DEBUG,
    IoReporter = RTKIT_EP_IOREPORT,
    OsLog = RTKIT_EP_OSLOG,
    AgxFirmware = RTKIT_EP_AGX_WORK,
}

impl RtkitEndpoint {
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            RTKIT_EP_MGMT => Some(Self::Mgmt),
            RTKIT_EP_CRASHLOG => Some(Self::Crashlog),
            RTKIT_EP_SYSLOG => Some(Self::Syslog),
            RTKIT_EP_DEBUG => Some(Self::Debug),
            RTKIT_EP_IOREPORT => Some(Self::IoReporter),
            RTKIT_EP_OSLOG => Some(Self::OsLog),
            RTKIT_EP_AGX_WORK => Some(Self::AgxFirmware),
            _ => None,
        }
    }
}

/// Typed Apple ASC RTKit Management endpoint (`Mgmt = 0`) message opcodes (bits [59:52] of `msg0`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtkitMgmtMsg {
    Hello = rtkit_crtp::HELLO,
    HelloAck = rtkit_crtp::HELLO_ACK,
    Ping = rtkit_crtp::PING,
    PingAck = rtkit_crtp::PING_ACK,
    StartEp = rtkit_crtp::STARTEP,
    PowerState = rtkit_crtp::IOP_PWR_STATE,
    PowerStateAck = rtkit_crtp::IOP_PWR_STATE_ACK,
    EpMap = rtkit_crtp::EPMAP,
}

impl RtkitMgmtMsg {
    #[inline]
    pub const fn as_u64(self) -> u64 {
        self as u64
    }

    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            rtkit_crtp::HELLO => Some(Self::Hello),
            rtkit_crtp::HELLO_ACK => Some(Self::HelloAck),
            rtkit_crtp::PING => Some(Self::Ping),
            rtkit_crtp::PING_ACK => Some(Self::PingAck),
            rtkit_crtp::STARTEP => Some(Self::StartEp),
            rtkit_crtp::IOP_PWR_STATE => Some(Self::PowerState),
            rtkit_crtp::IOP_PWR_STATE_ACK => Some(Self::PowerStateAck),
            rtkit_crtp::EPMAP => Some(Self::EpMap),
            _ => None,
        }
    }
}

/// RTKit boot handshake protocol state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtkitState {
    Reset,
    HelloSent,
    HelloAcked,
    EpMapDone,
    EndpointsStarted,
    Ready,
}

/// Apple AGX hardware command queue kind encoded into `AgxWorkQueueEntry::flags`.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgxWorkQueueKind {
    /// Compute Data Master (CDM) shader dispatch queue.
    ComputeCdm = 1,
    /// Vertex / Tiling Accelerator (TA) geometry queue.
    VertexTa = 2,
    /// 3D Fragment / Tile-Based Deferred Renderer (3D) queue.
    Fragment3d = 3,
}

impl AgxWorkQueueKind {
    #[inline]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    #[inline]
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            1 => Some(Self::ComputeCdm),
            2 => Some(Self::VertexTa),
            3 => Some(Self::Fragment3d),
            _ => None,
        }
    }
}

/// 128-bit Apple ASC RTKit mailbox message `(msg0, msg1)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtkitMsg {
    pub msg0: u64,
    pub msg1: u64,
}

impl RtkitMsg {
    #[inline]
    pub const fn from_core(core_msg: CoreRtkitMsg) -> Self {
        Self {
            msg0: core_msg.msg0,
            msg1: core_msg.msg1 as u64,
        }
    }

    #[inline]
    pub const fn to_core(self) -> CoreRtkitMsg {
        CoreRtkitMsg {
            msg0: self.msg0,
            msg1: self.msg1 as u32,
        }
    }

    pub const fn new(endpoint: u8, payload: u64) -> Self {
        Self::from_core(CoreRtkitMsg::new(endpoint, payload))
    }

    pub const fn with_endpoint(endpoint: RtkitEndpoint, payload: u64) -> Self {
        Self::new(endpoint.as_u8(), payload)
    }

    pub const fn endpoint(&self) -> u8 {
        self.to_core().endpoint()
    }

    pub const fn mgmt_opcode(&self) -> Option<RtkitMgmtMsg> {
        let core_msg = self.to_core();
        if core_msg.endpoint() != rtkit_crtp::EP_MGMT {
            return None;
        }
        RtkitMgmtMsg::from_u8(core_msg.msg_type())
    }

    pub const fn sys_opcode(&self) -> u64 {
        self.to_core().msg_type() as u64
    }

    pub const fn mgmt_hello(min_ver: u16, max_ver: u16) -> Self {
        Self::from_core(CoreRtkitMsg::hello(min_ver, max_ver))
    }

    pub const fn mgmt_hello_ack(min_ver: u16, max_ver: u16) -> Self {
        Self::from_core(CoreRtkitMsg::hello_ack(min_ver, max_ver))
    }

    pub const fn mgmt_epmap(base_chunk: u8, bitmap: u32, last: bool) -> Self {
        Self::from_core(CoreRtkitMsg::epmap(base_chunk, bitmap, last))
    }

    pub const fn mgmt_epmap_ack(base_chunk: u8, more: bool) -> Self {
        Self::from_core(CoreRtkitMsg::epmap_ack(base_chunk, more))
    }

    pub const fn mgmt_ping(seq: u32) -> Self {
        Self::from_core(CoreRtkitMsg::mgmt(rtkit_crtp::PING, seq as u64))
    }

    pub const fn mgmt_start_ep(ep: u8) -> Self {
        Self::from_core(CoreRtkitMsg::start_ep(ep, true))
    }

    pub const fn mgmt_start_ep_ack(ep: u8) -> Self {
        Self::from_core(CoreRtkitMsg::mgmt(
            rtkit_crtp::STARTEP,
            ((ep as u64) << 32) | 1,
        ))
    }

    pub const fn mgmt_power_state(pwr_state: u64) -> Self {
        Self::from_core(CoreRtkitMsg::iop_pwr_state((pwr_state & 0xFFFF) as u16))
    }

    pub const fn mgmt_power_state_ack(pwr_state: u64) -> Self {
        Self::from_core(CoreRtkitMsg::iop_pwr_state_ack((pwr_state & 0xFFFF) as u16))
    }

    /// ASC -> AP `BUFFER_REQUEST` on a system endpoint (`size_pages` in bits `[51:44]`).
    pub const fn sys_buffer_request(ep: RtkitEndpoint, size_pages: u8) -> Self {
        Self::from_core(CoreRtkitMsg::buffer_request(ep.as_u8(), size_pages, 0))
    }

    /// AP -> ASC `BUFFER_RESPONSE` supplying real physical/IOVA DMA buffer address + page count.
    pub const fn sys_buffer_response(ep: RtkitEndpoint, phys_addr: u64, size_pages: u8) -> Self {
        Self::from_core(CoreRtkitMsg::buffer_response(
            ep.as_u8(),
            size_pages,
            phys_addr,
        ))
    }

    /// AP -> ASC AGX `InitData` submission carrying physical pointer to `AgxInitData`.
    pub const fn agx_init_data(init_data_phys: u64) -> Self {
        let payload = (AGX_MSG_INIT_DATA << 56) | (init_data_phys & 0x00FF_FFFF_FFFF_FFFF);
        Self::with_endpoint(RtkitEndpoint::AgxFirmware, payload)
    }

    /// AP -> ASC AGX work queue doorbell.
    pub const fn agx_doorbell(queue_id: u16, work_iova: u64) -> Self {
        let payload = ((queue_id as u64) << 48) | (work_iova & 0x0000_FFFF_FFFF_FFFF);
        Self::with_endpoint(RtkitEndpoint::AgxFirmware, payload)
    }

    /// ASC -> AP AGX stamp completion notification carrying completed stamp value in bits `[47:0]`.
    pub const fn agx_stamp_complete(stamp_value: u64) -> Self {
        let payload = (AGX_MSG_STAMP_COMPLETE << 56) | (stamp_value & 0x0000_FFFF_FFFF_FFFF);
        Self::with_endpoint(RtkitEndpoint::AgxFirmware, payload)
    }
}

/// Hardware AGX firmware initialization structure written into physical DMA memory and passed
/// to ASC on `RtkitEndpoint::AgxFirmware` (`0x20`) alongside the TTBAT physical pointer.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AgxInitData {
    pub magic: [u8; 4],
    pub version: u32,
    pub ttbat_phys: u64,
    pub work_ring_phys: u64,
    pub work_ring_depth: u32,
    pub flags: u32,
    pub stamp_base_phys: u64,
    pub crashlog_phys: u64,
    pub syslog_phys: u64,
    pub ioreport_phys: u64,
}

const _: () = assert!(size_of::<AgxInitData>() == 64);
pub const AGX_INIT_DATA_MAGIC: [u8; 4] = *b"AGXI";

/// Shared-memory AGX work-queue descriptor consumed by ASC firmware.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AgxWorkQueueEntry {
    pub queue_id: u16,
    pub flags: u16,
    pub cmd_len: u32,
    pub cmd_gpuva: u64,
    pub stamp_gpuva: u64,
    pub stamp_value: u64,
    pub reserved: [u64; 4],
}

const _: () = assert!(size_of::<AgxWorkQueueEntry>() == 64);

pub const AGX_RING_DEPTH: usize = 16;
pub(super) const RTKIT_TX_LOG_DEPTH: usize = 32;

