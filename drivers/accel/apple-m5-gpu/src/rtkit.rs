//! Apple Silicon ASC RTKit v12 Mailbox & AGX Firmware DMA Command Queue Submission.
//!
//! Apple Silicon GPUs are driven through an ARM64 System Coprocessor (ASC) running RTKit v12
//! firmware over a 128-bit memory-mapped mailbox (`A2I` AP->ASC, `I2A` ASC->AP) plus
//! DMA-backed shared-memory work rings (`AgxWorkQueueEntry`) synchronized via atomic hardware
//! `AgxStamp`s and `I2A` completion notifications.

use core::mem::size_of;
use core::sync::atomic::{AtomicU64, Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::rtkit_crtp::{
    self, RtkitEndpointDesc, RtkitMailbox, RtkitMsg as CoreRtkitMsg,
};
use kernel_hal::{FrameAllocator, HalError, PhysAddr};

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
const RTKIT_TX_LOG_DEPTH: usize = 32;

/// ASC RTKit v12 mailbox + DMA-backed AGX work submission ring + bidirectional RTKit state machine.
pub struct AscRtkitChannel {
    /// Shared Apple Silicon ASC/AKF RTKit mailbox transport from `kernel_driver_kit::rtkit_crtp`.
    core_mailbox: RtkitMailbox,
    /// Read-only MMIO mirror used by immutable `&self` stamp-polling helpers.
    mailbox_mmio: Option<MmioRegion>,
    /// Physical address of the 16-entry (1024-byte) DMA work queue ring (`0` if unbound).
    dma_ring_phys: u64,
    /// Host/kernel virtual address of the DMA work queue ring (`0` if unbound).
    dma_ring_va: u64,
    /// Physical address of the shared hardware completion stamp memory (`0` if unbound).
    stamp_phys: u64,
    /// Host/kernel virtual address of the shared hardware completion stamp memory (`0` if unbound).
    stamp_va: u64,
    /// Physical addresses of allocated RTKit system telemetry buffers (`crashlog`, `syslog`, `ioreport`).
    pub crashlog_phys: u64,
    pub syslog_phys: u64,
    pub ioreport_phys: u64,
    /// Most recently enqueued work descriptor (also written to DMA RAM when bound).
    last_entry: Option<AgxWorkQueueEntry>,
    write_idx: usize,
    completed_stamp: AtomicU64,
    next_stamp: u64,
    booted: bool,
    state: RtkitState,
    protocol_version: u16,
    epmap_bitmap: u64,
    started_endpoints_mask: u64,
    init_data: Option<AgxInitData>,
    tx_log: [RtkitMsg; RTKIT_TX_LOG_DEPTH],
    tx_count: usize,
}

impl AscRtkitChannel {
    pub const fn new(mailbox_virt: Option<u64>) -> Self {
        Self {
            core_mailbox: RtkitMailbox::from_optional_mmio(mailbox_virt),
            mailbox_mmio: match mailbox_virt {
                Some(va) => Some(MmioRegion::new(va)),
                None => None,
            },
            dma_ring_phys: 0,
            dma_ring_va: 0,
            stamp_phys: 0,
            stamp_va: 0,
            crashlog_phys: 0,
            syslog_phys: 0,
            ioreport_phys: 0,
            last_entry: None,
            write_idx: 0,
            completed_stamp: AtomicU64::new(0),
            next_stamp: 1,
            booted: false,
            state: RtkitState::Reset,
            protocol_version: 0,
            epmap_bitmap: 0,
            started_endpoints_mask: 0,
            init_data: None,
            tx_log: [RtkitMsg { msg0: 0, msg1: 0 }; RTKIT_TX_LOG_DEPTH],
            tx_count: 0,
        }
    }

    pub const fn core_mailbox(&self) -> &RtkitMailbox {
        &self.core_mailbox
    }

    pub fn core_mailbox_mut(&mut self) -> &mut RtkitMailbox {
        &mut self.core_mailbox
    }

    /// Binds a real DMA-backed work queue ring and completion stamp buffer.
    pub fn bind_dma_ring(
        &mut self,
        ring_phys: PhysAddr,
        ring_va: u64,
        stamp_phys: PhysAddr,
        stamp_va: u64,
    ) {
        self.dma_ring_phys = ring_phys.as_u64();
        self.dma_ring_va = ring_va;
        self.stamp_phys = stamp_phys.as_u64();
        self.stamp_va = stamp_va;
        if ring_va != 0 {
            unsafe {
                core::ptr::write_bytes(ring_va as *mut u8, 0, AGX_RING_DEPTH * size_of::<AgxWorkQueueEntry>());
            }
        }
        if stamp_va != 0 {
            unsafe {
                core::ptr::write_volatile(stamp_va as *mut u64, 0u64);
            }
        }
        fence(Ordering::Release);
    }

    /// Allocates a 4 KiB DMA work-queue ring page and a 4 KiB stamp page from `alloc`.
    pub fn bind_dma_from_allocator<FA: FrameAllocator>(
        &mut self,
        alloc: &mut FA,
        hhdm_offset: u64,
    ) -> Result<(PhysAddr, PhysAddr), HalError> {
        let ring_pa = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let stamp_pa = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let ring_va = hhdm_offset.wrapping_add(ring_pa.as_u64());
        let stamp_va = hhdm_offset.wrapping_add(stamp_pa.as_u64());
        self.bind_dma_ring(ring_pa, ring_va, stamp_pa, stamp_va);
        Ok((ring_pa, stamp_pa))
    }

    pub const fn dma_ring_phys(&self) -> PhysAddr {
        PhysAddr::new(self.dma_ring_phys)
    }

    pub const fn stamp_phys(&self) -> PhysAddr {
        PhysAddr::new(self.stamp_phys)
    }

    pub const fn init_data(&self) -> Option<&AgxInitData> {
        self.init_data.as_ref()
    }

    pub const fn epmap_bitmap(&self) -> u64 {
        self.epmap_bitmap
    }

    pub const fn state(&self) -> RtkitState {
        self.state
    }

    pub const fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    pub const fn is_booted(&self) -> bool {
        self.booted
    }

    pub const fn is_endpoint_started(&self, ep: RtkitEndpoint) -> bool {
        let bit = ep.as_u8() as u32;
        if bit >= 64 {
            return false;
        }
        (self.started_endpoints_mask & (1u64 << bit)) != 0
    }

    pub const fn tx_count(&self) -> usize {
        self.tx_count
    }

    pub fn tx_history(&self) -> &[RtkitMsg] {
        let n = if self.tx_count < RTKIT_TX_LOG_DEPTH {
            self.tx_count
        } else {
            RTKIT_TX_LOG_DEPTH
        };
        &self.tx_log[..n]
    }

    pub fn send_msg(&mut self, msg: RtkitMsg) {
        let _ = self.core_mailbox.send(msg.to_core(), 100_000);
        let slot = self.tx_count % RTKIT_TX_LOG_DEPTH;
        self.tx_log[slot] = msg;
        self.tx_count = self.tx_count.wrapping_add(1);
    }

    /// Attempts to read one 128-bit message from the ASC -> AP (`I2A`) mailbox FIFO.
    pub fn try_recv_msg(&self) -> Option<RtkitMsg> {
        let mbox = self.mailbox_mmio?;
        let ctrl = mbox.read32(rtkit_crtp::I2A_CONTROL);
        if (ctrl & rtkit_crtp::CTRL_EMPTY) != 0 {
            return None;
        }
        fence(Ordering::Acquire);
        let msg0 = mbox.read64_lo_hi(rtkit_crtp::I2A_RECV0);
        let msg1 = mbox.read64_lo_hi(rtkit_crtp::I2A_RECV1);
        Some(RtkitMsg { msg0, msg1 })
    }

    fn try_recv_core(&mut self) -> Option<RtkitMsg> {
        self.core_mailbox.try_recv().map(RtkitMsg::from_core)
    }

    /// Runs the FULL bidirectional Apple ASC RTKit v12 boot sequence:
    /// 1. `HELLO` -> `HELLO_ACK` (negotiates RTKit v12)
    /// 2. `EPMAP` -> `EPMAP_ACK` (discovers all ASC endpoints)
    /// 3. `STARTEP` + `BUFFER_REQUEST` / `BUFFER_RESPONSE` (allocates real crashlog/syslog/ioreport
    ///    DMA buffers via `alloc` and hands physical addresses to ASC)
    /// 4. `STARTEP(AgxFirmware = 0x20)`
    /// 5. `IOP_PWR_STATE(RTKIT_PWR_ON)` -> `IOP_PWR_ACK`
    /// 6. Binds DMA work ring + stamp memory, writes `AgxInitData` with `ttbat_phys` into DMA RAM,
    ///    and submits `AgxInitData` physical pointer on `RtkitEndpoint::AgxFirmware` (`0x20`)!
    pub fn boot_rtkit_full<FA: FrameAllocator>(
        &mut self,
        ttbat_phys: PhysAddr,
        alloc: &mut FA,
        hhdm_offset: u64,
        poll_limit: u32,
    ) -> Result<AgxInitData, HalError> {
        // Ensure DMA ring & completion stamp memory are bound.
        if self.dma_ring_va == 0 || self.stamp_va == 0 {
            let _ = self.bind_dma_from_allocator(alloc, hhdm_offset)?;
        }

        // Step 1: HELLO -> HELLO_ACK
        self.send_msg(RtkitMsg::mgmt_hello(RTKIT_MIN_VERSION, RTKIT_MAX_VERSION));
        self.state = RtkitState::HelloSent;

        let ack = if self.core_mailbox.is_live_mmio() {
            let mut found = None;
            for _ in 0..poll_limit.max(1) {
                if let Some(m) = self.try_recv_core() {
                    if m.mgmt_opcode() == Some(RtkitMgmtMsg::HelloAck) {
                        found = Some(m);
                        break;
                    }
                }
                core::hint::spin_loop();
            }
            found.ok_or(HalError::Exhausted)?
        } else {
            RtkitMsg::mgmt_hello_ack(RTKIT_MIN_VERSION, RTKIT_PROTOCOL_V12)
        };

        let ack_min = (ack.msg0 & 0xFFFF) as u16;
        let ack_max = ((ack.msg0 >> 16) & 0xFFFF) as u16;
        let negotiated = ack_max.min(RTKIT_MAX_VERSION);
        if negotiated < RTKIT_MIN_VERSION || negotiated < ack_min {
            return Err(HalError::Unsupported);
        }
        self.protocol_version = negotiated;
        self.state = RtkitState::HelloAcked;

        // Step 2: EPMAP -> EPMAP_ACK
        let mut epmap_bits: u64 = 0;
        if self.core_mailbox.is_live_mmio() {
            let mut seen_chunks: u8 = 0;
            for _ in 0..8 {
                let mut found = None;
                for _ in 0..poll_limit.max(1) {
                    if let Some(m) = self.try_recv_core() {
                        if m.mgmt_opcode() == Some(RtkitMgmtMsg::EpMap) {
                            let chunk = ((m.msg0 >> 32) & 0x7) as u8;
                            if (seen_chunks & (1u8 << chunk)) == 0 {
                                seen_chunks |= 1u8 << chunk;
                                found = Some(m);
                                break;
                            }
                        }
                    }
                    core::hint::spin_loop();
                }
                let msg = found.ok_or(HalError::Exhausted)?;
                let base_chunk = ((msg.msg0 >> 32) & 0x7) as u8;
                let bitmap = (msg.msg0 & 0xFFFF_FFFF) as u32;
                let is_last = ((msg.msg0 >> 51) & 1) != 0;
                if base_chunk < 2 {
                    epmap_bits |= (bitmap as u64) << ((base_chunk as u32) * 32);
                }
                self.send_msg(RtkitMsg::mgmt_epmap_ack(base_chunk, !is_last));
                if is_last {
                    break;
                }
            }
        } else {
            epmap_bits = (1u64 << RTKIT_EP_CRASHLOG)
                | (1u64 << RTKIT_EP_SYSLOG)
                | (1u64 << RTKIT_EP_IOREPORT)
                | (1u64 << RTKIT_EP_OSLOG)
                | (1u64 << RTKIT_EP_AGX_WORK);
            self.send_msg(RtkitMsg::mgmt_epmap_ack(0, false));
        }
        self.epmap_bitmap = epmap_bits;
        self.state = RtkitState::EpMapDone;

        // Step 3: Start system endpoints + service BUFFER_REQUEST -> BUFFER_RESPONSE with real DMA buffers
        let sys_eps = [
            RtkitEndpoint::Crashlog,
            RtkitEndpoint::Syslog,
            RtkitEndpoint::IoReporter,
            RtkitEndpoint::OsLog,
        ];
        for ep in sys_eps {
            self.send_msg(RtkitMsg::mgmt_start_ep(ep.as_u8()));
            self.started_endpoints_mask |= 1u64 << (ep.as_u8() as u32);

            let req_pages = if self.core_mailbox.is_live_mmio() {
                let mut found_req = None;
                for _ in 0..poll_limit.max(1) {
                    if let Some(m) = self.try_recv_core() {
                        if m.endpoint() == ep.as_u8() && m.sys_opcode() == RTKIT_SYS_BUFFER_REQUEST
                        {
                            found_req = Some(m);
                            break;
                        }
                    }
                    core::hint::spin_loop();
                }
                let msg = found_req.ok_or(HalError::Exhausted)?;
                (msg.to_core().buffer_size_pages() as usize).max(1)
            } else {
                1
            };

            let buf_pa = if req_pages == 1 {
                alloc.alloc_frame()
            } else {
                alloc.alloc_contiguous(req_pages)
            }
            .ok_or(HalError::OutOfMemory)?;
            unsafe {
                core::ptr::write_bytes(
                    hhdm_offset.wrapping_add(buf_pa.as_u64()) as *mut u8,
                    0,
                    req_pages * 4096,
                );
            }
            match ep {
                RtkitEndpoint::Crashlog => self.crashlog_phys = buf_pa.as_u64(),
                RtkitEndpoint::Syslog => self.syslog_phys = buf_pa.as_u64(),
                RtkitEndpoint::IoReporter => self.ioreport_phys = buf_pa.as_u64(),
                _ => {}
            }
            self.send_msg(RtkitMsg::sys_buffer_response(ep, buf_pa.as_u64(), req_pages as u8));
            if self.core_mailbox.is_live_mmio() {
                let mut got_ep_ack = false;
                for _ in 0..poll_limit.max(1) {
                    if let Some(m) = self.try_recv_core() {
                        if m.mgmt_opcode() == Some(RtkitMgmtMsg::StartEp)
                            && (((m.msg0 >> 32) & 0xFF) as u8) == ep.as_u8()
                        {
                            got_ep_ack = true;
                            break;
                        }
                    }
                    core::hint::spin_loop();
                }
                if !got_ep_ack {
                    return Err(HalError::Exhausted);
                }
            }
        }

        // Step 4: Start AGX GPU Firmware endpoint (0x20) -> await STARTEP_ACK
        self.send_msg(RtkitMsg::mgmt_start_ep(RtkitEndpoint::AgxFirmware.as_u8()));
        if self.core_mailbox.is_live_mmio() {
            let mut got_agx_ack = false;
            for _ in 0..poll_limit.max(1) {
                if let Some(m) = self.try_recv_core() {
                    if m.mgmt_opcode() == Some(RtkitMgmtMsg::StartEp)
                        && (((m.msg0 >> 32) & 0xFF) as u8) == RtkitEndpoint::AgxFirmware.as_u8()
                    {
                        got_agx_ack = true;
                        break;
                    }
                }
                core::hint::spin_loop();
            }
            if !got_agx_ack {
                return Err(HalError::Exhausted);
            }
        }
        self.started_endpoints_mask |= 1u64 << (RtkitEndpoint::AgxFirmware.as_u8() as u32);
        self.state = RtkitState::EndpointsStarted;

        // Step 5: IOP_PWR_STATE(ON) -> IOP_PWR_ACK
        self.send_msg(RtkitMsg::mgmt_power_state(RTKIT_PWR_ON));
        if self.core_mailbox.is_live_mmio() {
            let mut got_pwr_ack = false;
            for _ in 0..poll_limit.max(1) {
                if let Some(m) = self.try_recv_core() {
                    if m.mgmt_opcode() == Some(RtkitMgmtMsg::PowerStateAck) {
                        got_pwr_ack = true;
                        break;
                    }
                }
                core::hint::spin_loop();
            }
            if !got_pwr_ack {
                return Err(HalError::Exhausted);
            }
        }

        // Step 6: Build & write AgxInitData + TTBAT physical pointer into DMA RAM and submit to ASC!
        let init_pa = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
        let init_data = AgxInitData {
            magic: AGX_INIT_DATA_MAGIC,
            version: negotiated as u32,
            ttbat_phys: ttbat_phys.as_u64(),
            work_ring_phys: self.dma_ring_phys,
            work_ring_depth: AGX_RING_DEPTH as u32,
            flags: 1,
            stamp_base_phys: self.stamp_phys,
            crashlog_phys: self.crashlog_phys,
            syslog_phys: self.syslog_phys,
            ioreport_phys: self.ioreport_phys,
        };
        unsafe {
            core::ptr::write_volatile(
                hhdm_offset.wrapping_add(init_pa.as_u64()) as *mut AgxInitData,
                init_data,
            );
        }
        fence(Ordering::Release);
        self.send_msg(RtkitMsg::agx_init_data(init_pa.as_u64()));

        self.init_data = Some(init_data);
        self.state = RtkitState::Ready;
        self.booted = true;
        Ok(init_data)
    }

    /// Runs the Apple ASC RTKit v12 boot protocol handshake (backward-compatible offline/MMIO path).
    pub fn boot_rtkit_handshake(&mut self) -> Result<u16, HalError> {
        if self.booted && self.state == RtkitState::Ready {
            return Ok(self.protocol_version);
        }

        // Step 1: Send Mgmt::Hello advertising RTKit v11..=v12.
        self.send_msg(RtkitMsg::mgmt_hello(RTKIT_MIN_VERSION, RTKIT_MAX_VERSION));
        self.state = RtkitState::HelloSent;

        // Step 2: Obtain HelloAck from ASC I2A mailbox (or synthesize v12 reply in offline mode).
        let ack = if self.core_mailbox.is_live_mmio() {
            let mut received = None;
            for _ in 0..100_000 {
                if let Some(msg) = self.try_recv_core() {
                    if msg.mgmt_opcode() == Some(RtkitMgmtMsg::HelloAck) {
                        received = Some(msg);
                        break;
                    }
                }
                core::hint::spin_loop();
            }
            received.ok_or(HalError::Exhausted)?
        } else {
            RtkitMsg::mgmt_hello_ack(RTKIT_MIN_VERSION, RTKIT_PROTOCOL_V12)
        };

        if ack.mgmt_opcode() != Some(RtkitMgmtMsg::HelloAck) {
            return Err(HalError::Unsupported);
        }

        let ack_min = (ack.msg0 & 0xFFFF) as u16;
        let ack_max = ((ack.msg0 >> 16) & 0xFFFF) as u16;
        let negotiated = ack_max.min(RTKIT_MAX_VERSION);
        if negotiated < RTKIT_MIN_VERSION || negotiated < ack_min {
            return Err(HalError::Unsupported);
        }

        self.protocol_version = negotiated;
        self.state = RtkitState::HelloAcked;

        // Step 3: Start system telemetry/crash endpoints + AGX GPU firmware endpoint (0x20).
        let endpoints = [
            RtkitEndpoint::Crashlog,
            RtkitEndpoint::Syslog,
            RtkitEndpoint::IoReporter,
            RtkitEndpoint::OsLog,
            RtkitEndpoint::AgxFirmware,
        ];
        for ep in endpoints {
            self.send_msg(RtkitMsg::mgmt_start_ep(ep.as_u8()));
            self.started_endpoints_mask |= 1u64 << (ep.as_u8() as u32);
        }
        self.state = RtkitState::EndpointsStarted;

        // Step 4: Power on ASC IOP and finalize Ready state.
        self.send_msg(RtkitMsg::mgmt_power_state(RTKIT_PWR_ON));
        self.state = RtkitState::Ready;
        self.booted = true;

        Ok(self.protocol_version)
    }

    /// Legacy convenience wrapper around `boot_rtkit_handshake`.
    pub fn handshake(&mut self) {
        let _ = self.boot_rtkit_handshake();
    }

    /// Allocates the next monotonically increasing AGX hardware stamp value.
    pub fn alloc_stamp(&mut self) -> u64 {
        let stamp = self.next_stamp;
        self.next_stamp = self.next_stamp.saturating_add(1);
        stamp
    }

    /// Computes the per-queue hardware stamp GPUVA in TTB1 space.
    #[inline]
    pub const fn stamp_gpuva_for_queue(queue_id: u16) -> u64 {
        0x0010_0000_0000 + ((queue_id as u64) << 14)
    }

    /// Submits a typed AGX work queue entry (`ComputeCdm`, `VertexTa`, or `Fragment3d`) into the
    /// DMA-backed work queue ring (when bound) and rings the `AgxFirmware` (`0x20`) RTKit doorbell.
    pub fn enqueue_work_typed(
        &mut self,
        queue_id: u16,
        kind: AgxWorkQueueKind,
        cmd_gpuva: u64,
        cmd_len: u32,
        stamp_value: u64,
    ) -> Result<(), HalError> {
        if !self.booted {
            self.boot_rtkit_handshake()?;
        }
        let slot = self.write_idx % AGX_RING_DEPTH;
        let entry = AgxWorkQueueEntry {
            queue_id,
            flags: kind.as_u16(),
            cmd_len,
            cmd_gpuva,
            stamp_gpuva: if self.stamp_phys != 0 {
                self.stamp_phys
            } else {
                Self::stamp_gpuva_for_queue(queue_id)
            },
            stamp_value,
            reserved: [0; 4],
        };

        // Write real 64-byte AgxWorkQueueEntry into DMA ring memory when bound!
        if self.dma_ring_va != 0 {
            let slot_ptr = (self.dma_ring_va + (slot * size_of::<AgxWorkQueueEntry>()) as u64)
                as *mut AgxWorkQueueEntry;
            unsafe { core::ptr::write_volatile(slot_ptr, entry) };
            fence(Ordering::Release);
        }
        self.last_entry = Some(entry);
        self.write_idx = self.write_idx.wrapping_add(1);
        if stamp_value >= self.next_stamp {
            self.next_stamp = stamp_value.saturating_add(1);
        }
        self.send_msg(RtkitMsg::agx_doorbell(queue_id, cmd_gpuva));
        if !self.core_mailbox.is_live_mmio() {
            // Host / offline simulation mode advances hardware stamp immediately
            self.completed_stamp.fetch_max(stamp_value, Ordering::Release);
            if self.stamp_va != 0 {
                unsafe { core::ptr::write_volatile(self.stamp_va as *mut u64, stamp_value) };
            }
        }
        Ok(())
    }

    pub fn enqueue_work(
        &mut self,
        queue_id: u16,
        cmd_gpuva: u64,
        cmd_len: u32,
        stamp_value: u64,
    ) -> Result<(), HalError> {
        self.enqueue_work_typed(
            queue_id,
            AgxWorkQueueKind::ComputeCdm,
            cmd_gpuva,
            cmd_len,
            stamp_value,
        )
    }

    /// Polls both DMA hardware stamp memory AND incoming `I2A` mailbox completion notifications
    /// (`MBOX_I2A_CONTROL` / `MBOX_I2A_RECV0` / `MBOX_I2A_RECV1`), updating DMA stamp memory and
    /// `completed_stamp` so `poll_stamp()` genuinely completes on real ASC hardware!
    pub fn poll_stamp(&self, target: u64) -> bool {
        // 1. Check direct DMA stamp memory if bound (ASC firmware may stamp LPDDR5X directly).
        if self.stamp_va != 0 {
            fence(Ordering::Acquire);
            let dma_val = unsafe { core::ptr::read_volatile(self.stamp_va as *const u64) };
            if dma_val > 0 {
                self.completed_stamp.fetch_max(dma_val, Ordering::Release);
            }
        }

        // 2. Drain pending ASC -> AP `I2A` mailbox messages for AGX completion stamps.
        if self.core_mailbox.is_live_mmio() {
            for _ in 0..16 {
                let Some(msg) = self.try_recv_msg() else {
                    break;
                };
                if msg.endpoint() == RtkitEndpoint::AgxFirmware.as_u8() {
                    let op = (msg.msg0 >> 56) & 0xFF;
                    let stamp = if op == AGX_MSG_STAMP_COMPLETE {
                        msg.msg0 & 0x0000_FFFF_FFFF_FFFF
                    } else {
                        0
                    };
                    if stamp > 0 {
                        self.completed_stamp.fetch_max(stamp, Ordering::Release);
                        if self.stamp_va != 0 {
                            let cur = unsafe { core::ptr::read_volatile(self.stamp_va as *const u64) };
                            if stamp > cur {
                                unsafe { core::ptr::write_volatile(self.stamp_va as *mut u64, stamp) };
                            }
                        }
                    }
                }
            }
        }

        self.completed_stamp.load(Ordering::Acquire) >= target
    }

    pub fn completed_stamp(&self) -> u64 {
        self.completed_stamp.load(Ordering::Acquire)
    }

    pub const fn last_entry(&self) -> Option<&AgxWorkQueueEntry> {
        self.last_entry.as_ref()
    }
}
