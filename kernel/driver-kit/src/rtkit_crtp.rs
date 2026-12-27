//! Shared Apple Silicon ASC / AKF RTKit v12 Mailbox CRTP Base Core (`RtkitEngine<H: RtkitHw>`).
//!
//! Unifies the Apple Silicon System Coprocessor (ASC) and AKF mailbox transport & RTKit v12
//! boot/endpoint state machine across all Apple Silicon coprocessors:
//! - AGX GPU (M5 Max), SEP Secure Enclave, ANS2 NVMe, DCP Display, SMC, ANE NPU, and ISP.
//!
//! Zero `alloc`, zero `dyn` vtables, arch-neutral (`#![no_std]`).

use crate::DriverMeta;
use crate::mmio::MmioRegion;
use core::sync::atomic::{Ordering, fence};
use kernel_hal::{HalError, PhysAddr};

/// Apple Silicon ASC / AKF Mailbox MMIO register offsets.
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

const MAILBOX_RING_DEPTH: usize = 32;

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

/// Dual-mode Apple Silicon ASC/AKF mailbox transport supporting both live MMIO registers and
/// deterministic detached/mock FIFO queues for host tests and bring-up.
pub struct RtkitMailbox {
    mmio: Option<MmioRegion>,
    emulate_doorbell: bool,
    auto_reply: bool,
    tx_log: [RtkitMsg; MAILBOX_RING_DEPTH],
    tx_count: usize,
    rx_queue: [RtkitMsg; MAILBOX_RING_DEPTH],
    rx_head: usize,
    rx_len: usize,
}

impl RtkitMailbox {
    /// Creates a live hardware MMIO mailbox backed by `mmio_base`.
    pub const fn new_mmio(mmio_base: u64) -> Self {
        Self {
            mmio: Some(MmioRegion::new(mmio_base)),
            emulate_doorbell: false,
            auto_reply: false,
            tx_log: [RtkitMsg::EMPTY; MAILBOX_RING_DEPTH],
            tx_count: 0,
            rx_queue: [RtkitMsg::EMPTY; MAILBOX_RING_DEPTH],
            rx_head: 0,
            rx_len: 0,
        }
    }

    /// Creates a detached/mock mailbox with automatic RTKit v12 synthesis enabled by default.
    pub const fn new_detached() -> Self {
        Self {
            mmio: None,
            emulate_doorbell: false,
            auto_reply: true,
            tx_log: [RtkitMsg::EMPTY; MAILBOX_RING_DEPTH],
            tx_count: 0,
            rx_queue: [RtkitMsg::EMPTY; MAILBOX_RING_DEPTH],
            rx_head: 0,
            rx_len: 0,
        }
    }

    /// Creates either a live MMIO mailbox (`Some(base)`) or a detached mailbox (`None`).
    pub const fn from_optional_mmio(mmio_base: Option<u64>) -> Self {
        match mmio_base {
            Some(base) => Self::new_mmio(base),
            None => Self::new_detached(),
        }
    }

    pub const fn is_live_mmio(&self) -> bool {
        self.mmio.is_some()
    }

    /// Enables software doorbell latch emulation for RAM-backed mock MMIO windows.
    pub fn set_emulate_doorbell(&mut self, emulate: bool) {
        self.emulate_doorbell = emulate;
    }

    /// Controls whether detached mode automatically synthesizes handshake replies when `rx_queue`
    /// is empty. Disable this in unit tests that manually inject scripted `I2A` replies.
    pub fn set_auto_reply(&mut self, enabled: bool) {
        self.auto_reply = enabled;
    }

    pub const fn auto_reply(&self) -> bool {
        self.auto_reply
    }

    /// Enqueues an incoming `I2A` message into the detached mock receive FIFO.
    pub fn inject_rx(&mut self, msg: RtkitMsg) -> Result<(), HalError> {
        if self.rx_len >= MAILBOX_RING_DEPTH {
            return Err(HalError::Exhausted);
        }
        let tail = (self.rx_head + self.rx_len) % MAILBOX_RING_DEPTH;
        self.rx_queue[tail] = msg;
        self.rx_len += 1;
        Ok(())
    }

    pub const fn rx_pending(&self) -> usize {
        self.rx_len
    }

    pub const fn tx_count(&self) -> usize {
        self.tx_count
    }

    pub fn tx_history(&self) -> &[RtkitMsg] {
        let len = if self.tx_count < MAILBOX_RING_DEPTH {
            self.tx_count
        } else {
            MAILBOX_RING_DEPTH
        };
        &self.tx_log[..len]
    }

    /// Sends one `RtkitMsg` over the `A2I` channel and records it in the TX ring log.
    pub fn send(&mut self, msg: RtkitMsg, poll_limit: u32) -> Result<(), HalError> {
        if let Some(m) = self.mmio {
            let mut ready = false;
            for _ in 0..poll_limit.max(1) {
                if (m.read32(A2I_CONTROL) & CTRL_FULL) == 0 {
                    ready = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !ready {
                return Err(HalError::Exhausted);
            }
            m.write64_lo_hi(A2I_SEND0, msg.msg0);
            fence(Ordering::Release);
            m.write32(A2I_SEND1, msg.msg1);
            fence(Ordering::SeqCst);
            if self.emulate_doorbell {
                m.write32(A2I_CONTROL, CTRL_FULL);
                fence(Ordering::SeqCst);
            }
        }
        let slot = self.tx_count % MAILBOX_RING_DEPTH;
        self.tx_log[slot] = msg;
        self.tx_count = self.tx_count.wrapping_add(1);
        Ok(())
    }

    /// Attempts to pop one `RtkitMsg` from the `I2A` hardware FIFO or mock RX queue.
    pub fn try_recv(&mut self) -> Option<RtkitMsg> {
        if let Some(m) = self.mmio {
            if (m.read32(I2A_CONTROL) & CTRL_EMPTY) != 0 {
                return None;
            }
            fence(Ordering::Acquire);
            let msg0 = m.read64_lo_hi(I2A_RECV0);
            let msg1 = m.read32(I2A_RECV1);
            if self.emulate_doorbell {
                m.write32(I2A_CONTROL, CTRL_EMPTY);
                fence(Ordering::SeqCst);
            }
            return Some(RtkitMsg { msg0, msg1 });
        }

        if self.rx_len == 0 {
            return None;
        }
        let msg = self.rx_queue[self.rx_head];
        self.rx_head = (self.rx_head + 1) % MAILBOX_RING_DEPTH;
        self.rx_len -= 1;
        Some(msg)
    }

    /// Spins up to `poll_limit` iterations waiting for one `I2A` message.
    pub fn recv_blocking(&mut self, poll_limit: u32) -> Result<RtkitMsg, HalError> {
        for _ in 0..poll_limit.max(1) {
            if let Some(msg) = self.try_recv() {
                return Ok(msg);
            }
            core::hint::spin_loop();
        }
        Err(HalError::Exhausted)
    }
}

/// Silicon-specific CRTP leaf trait implemented by each Apple Silicon RTKit coprocessor driver
/// (AGX GPU, SEP, ANS2 NVMe, DCP Display, SMC, ANE NPU, ISP).
pub trait RtkitHw: DriverMeta {
    fn hw_mailbox(&mut self) -> &mut RtkitMailbox;
    fn hw_mailbox_ref(&self) -> &RtkitMailbox;
    fn hw_endpoints(&self) -> &'static [RtkitEndpointDesc];

    /// Allocates or provides a DMA/IOVA buffer for a system endpoint `BUFFER_REQUEST`.
    fn hw_alloc_buffer(&mut self, endpoint: u8, size_pages: u8) -> Result<PhysAddr, HalError> {
        let _ = (endpoint, size_pages);
        Err(HalError::Unsupported)
    }

    /// Hook invoked whenever `RtkitEngine::poll_once` receives a non-system application message.
    fn hw_on_app_msg(&mut self, _msg: RtkitMsg) {}

    /// Hardware polling budget per blocking mailbox exchange.
    fn hw_poll_limit(&self) -> u32 {
        100_000
    }
}

/// Zero-cost CRTP Apple Silicon RTKit v12 Protocol & Endpoint Engine (`RtkitEngine<H>`).
pub struct RtkitEngine<H: RtkitHw> {
    pub hw: H,
    state: RtkitState,
    protocol_version: u16,
    epmap_bitmap: u64,
    started_mask: u64,
    iop_power_state: u16,
    buffers_provisioned: u32,
    crashlog_phys: PhysAddr,
    syslog_phys: PhysAddr,
    ioreport_phys: PhysAddr,
    rx_handled: u64,
}

impl<H: RtkitHw> RtkitEngine<H> {
    pub const fn new(hw: H) -> Self {
        Self {
            hw,
            state: RtkitState::Reset,
            protocol_version: 0,
            epmap_bitmap: 0,
            started_mask: 0,
            iop_power_state: RTKIT_PWR_STATE_SLEEP,
            buffers_provisioned: 0,
            crashlog_phys: PhysAddr::new(0),
            syslog_phys: PhysAddr::new(0),
            ioreport_phys: PhysAddr::new(0),
            rx_handled: 0,
        }
    }

    pub const fn state(&self) -> RtkitState {
        self.state
    }

    pub const fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    pub const fn epmap_bitmap(&self) -> u64 {
        self.epmap_bitmap
    }

    pub const fn started_mask(&self) -> u64 {
        self.started_mask
    }

    pub const fn is_endpoint_started(&self, ep: u8) -> bool {
        if ep >= 64 {
            return false;
        }
        (self.started_mask & (1u64 << (ep as u32))) != 0
    }

    pub const fn iop_power_state(&self) -> u16 {
        self.iop_power_state
    }

    pub const fn buffers_provisioned(&self) -> u32 {
        self.buffers_provisioned
    }

    pub const fn crashlog_phys(&self) -> PhysAddr {
        self.crashlog_phys
    }

    pub const fn syslog_phys(&self) -> PhysAddr {
        self.syslog_phys
    }

    pub const fn ioreport_phys(&self) -> PhysAddr {
        self.ioreport_phys
    }

    pub const fn rx_handled(&self) -> u64 {
        self.rx_handled
    }

    fn is_system_buffer_ep(ep: u8) -> bool {
        matches!(ep, EP_CRASHLOG | EP_SYSLOG | EP_IOREPORT | EP_OSLOG)
    }

    fn handle_buffer_request(&mut self, msg: RtkitMsg) -> Result<(), HalError> {
        let ep = msg.endpoint();
        let pages = msg.buffer_size_pages().max(1);
        let phys = self.hw.hw_alloc_buffer(ep, pages)?;
        match ep {
            EP_CRASHLOG => self.crashlog_phys = phys,
            EP_SYSLOG => self.syslog_phys = phys,
            EP_IOREPORT => self.ioreport_phys = phys,
            _ => {}
        }
        let limit = self.hw.hw_poll_limit();
        self.hw
            .hw_mailbox()
            .send(RtkitMsg::buffer_response(ep, pages, phys.as_u64()), limit)?;
        self.buffers_provisioned = self.buffers_provisioned.wrapping_add(1);
        Ok(())
    }

    fn use_auto_reply(&self) -> bool {
        let mbox = self.hw.hw_mailbox_ref();
        !mbox.is_live_mmio() && mbox.auto_reply() && mbox.rx_pending() == 0
    }

    /// Executes the full Apple Silicon RTKit v12 boot handshake:
    /// 1. `HELLO` -> `HELLO_ACK` (version negotiation `11..=12`)
    /// 2. `EPMAP` -> `EPMAP_ACK` (endpoint bitmap discovery)
    /// 3. `STARTEP` for system endpoints + leaf `auto_start` endpoints, servicing any
    ///    interleaved `BUFFER_REQUEST` -> `BUFFER_RESPONSE` exchanges
    /// 4. `IOP_PWR_STATE(ON)` -> `IOP_PWR_STATE_ACK(ON)`
    pub fn boot_handshake(&mut self) -> Result<u16, HalError> {
        if self.state == RtkitState::Running {
            return Ok(self.protocol_version);
        }

        let poll_limit = self.hw.hw_poll_limit();

        // 1. HELLO -> HELLO_ACK
        self.hw
            .hw_mailbox()
            .send(RtkitMsg::hello(RTKIT_MIN_VERSION, RTKIT_MAX_VERSION), poll_limit)?;
        self.state = RtkitState::HelloSent;

        let hello_ack = if self.use_auto_reply() {
            RtkitMsg::hello_ack(RTKIT_MIN_VERSION, RTKIT_MAX_VERSION)
        } else {
            let mut found = None;
            for _ in 0..poll_limit.max(1) {
                if let Some(m) = self.hw.hw_mailbox().try_recv() {
                    self.rx_handled = self.rx_handled.wrapping_add(1);
                    if m.endpoint() == EP_MGMT && m.msg_type() == HELLO_ACK {
                        found = Some(m);
                        break;
                    }
                }
                core::hint::spin_loop();
            }
            found.ok_or(HalError::Exhausted)?
        };

        let ack_min = (hello_ack.msg0 & 0xFFFF) as u16;
        let ack_max = ((hello_ack.msg0 >> 16) & 0xFFFF) as u16;
        let negotiated = ack_max.min(RTKIT_MAX_VERSION);
        if negotiated < RTKIT_MIN_VERSION || negotiated < ack_min {
            return Err(HalError::Unsupported);
        }
        self.protocol_version = negotiated;
        self.state = RtkitState::HelloAcked;

        // 2. EPMAP discovery -> EPMAP_ACK
        let mut bitmap: u64 = 1u64 << EP_MGMT;
        if self.use_auto_reply() {
            bitmap |= (1u64 << EP_CRASHLOG) | (1u64 << EP_SYSLOG) | (1u64 << EP_IOREPORT);
            for ep in self.hw.hw_endpoints() {
                if ep.id < 64 {
                    bitmap |= 1u64 << (ep.id as u32);
                }
            }
            self.hw
                .hw_mailbox()
                .send(RtkitMsg::epmap_ack(0, false), poll_limit)?;
        } else {
            let mut done = false;
            for _ in 0..8u32 {
                let mut chunk_msg = None;
                for _ in 0..poll_limit.max(1) {
                    if let Some(m) = self.hw.hw_mailbox().try_recv() {
                        self.rx_handled = self.rx_handled.wrapping_add(1);
                        if m.endpoint() == EP_MGMT && m.msg_type() == EPMAP {
                            chunk_msg = Some(m);
                            break;
                        }
                    }
                    core::hint::spin_loop();
                }
                let msg = chunk_msg.ok_or(HalError::Exhausted)?;
                let base_chunk = ((msg.msg0 >> 32) & 0x7) as u8;
                let chunk_bits = (msg.msg0 & 0xFFFF_FFFF) as u32;
                let is_last = ((msg.msg0 >> 51) & 1) != 0;
                if base_chunk < 2 {
                    bitmap |= (chunk_bits as u64) << ((base_chunk as u32) * 32);
                }
                self.hw
                    .hw_mailbox()
                    .send(RtkitMsg::epmap_ack(base_chunk, !is_last), poll_limit)?;
                if is_last {
                    done = true;
                    break;
                }
            }
            if !done {
                return Err(HalError::Exhausted);
            }
        }
        self.epmap_bitmap = bitmap;
        self.state = RtkitState::EpMapDone;

        // 3. STARTEP for discovered system endpoints + auto_start leaf endpoints
        self.started_mask = 1u64 << EP_MGMT;
        let sys_eps = [EP_CRASHLOG, EP_SYSLOG, EP_IOREPORT, EP_OSLOG];
        for ep in sys_eps {
            if (bitmap & (1u64 << (ep as u32))) != 0 {
                self.hw
                    .hw_mailbox()
                    .send(RtkitMsg::start_ep(ep, true), poll_limit)?;
                self.started_mask |= 1u64 << (ep as u32);
            }
        }
        let leaf_eps = self.hw.hw_endpoints();
        for ep in leaf_eps {
            if ep.auto_start && ep.id < 64 && (bitmap & (1u64 << (ep.id as u32))) != 0 {
                self.hw
                    .hw_mailbox()
                    .send(RtkitMsg::start_ep(ep.id, true), poll_limit)?;
                self.started_mask |= 1u64 << (ep.id as u32);
            }
        }
        self.state = RtkitState::EndpointsStarted;

        // 4. IOP_PWR_STATE(ON) -> IOP_PWR_STATE_ACK(ON) (servicing any BUFFER_REQUESTs)
        self.hw
            .hw_mailbox()
            .send(RtkitMsg::iop_pwr_state(RTKIT_PWR_STATE_ON), poll_limit)?;

        if self.use_auto_reply() {
            self.iop_power_state = RTKIT_PWR_STATE_ON;
        } else {
            let mut got_pwr_ack = false;
            for _ in 0..32u32 {
                let msg = self.hw.hw_mailbox().recv_blocking(poll_limit)?;
                self.rx_handled = self.rx_handled.wrapping_add(1);
                if Self::is_system_buffer_ep(msg.endpoint()) && msg.msg_type() == BUFFER_REQUEST {
                    self.handle_buffer_request(msg)?;
                    continue;
                }
                if msg.endpoint() == EP_MGMT && msg.msg_type() == IOP_PWR_STATE_ACK {
                    self.iop_power_state = (msg.msg0 & 0xFFFF) as u16;
                    got_pwr_ack = true;
                    break;
                }
            }
            if !got_pwr_ack {
                return Err(HalError::Exhausted);
            }
        }

        self.state = RtkitState::Running;
        Ok(self.protocol_version)
    }

    /// Manually starts a discovered RTKit endpoint after `EpMapDone`.
    pub fn start_endpoint(&mut self, ep: u8) -> Result<(), HalError> {
        if ep >= 64 || (self.epmap_bitmap & (1u64 << (ep as u32))) == 0 {
            return Err(HalError::Unsupported);
        }
        let limit = self.hw.hw_poll_limit();
        self.hw
            .hw_mailbox()
            .send(RtkitMsg::start_ep(ep, true), limit)?;
        self.started_mask |= 1u64 << (ep as u32);
        Ok(())
    }

    /// Sends an application message to an active started RTKit endpoint.
    pub fn send_app_msg(&mut self, ep: u8, payload: u64) -> Result<(), HalError> {
        if self.state != RtkitState::Running || !self.is_endpoint_started(ep) {
            return Err(HalError::Unsupported);
        }
        let limit = self.hw.hw_poll_limit();
        self.hw.hw_mailbox().send(RtkitMsg::new(ep, payload), limit)
    }

    /// Transitions the coprocessor IOP into `RTKIT_PWR_STATE_SLEEP`.
    pub fn sleep(&mut self) -> Result<(), HalError> {
        if self.state != RtkitState::Running {
            return Err(HalError::Unsupported);
        }
        let limit = self.hw.hw_poll_limit();
        self.hw
            .hw_mailbox()
            .send(RtkitMsg::iop_pwr_state(RTKIT_PWR_STATE_SLEEP), limit)?;
        self.iop_power_state = RTKIT_PWR_STATE_SLEEP;
        self.state = RtkitState::Sleeping;
        Ok(())
    }

    /// Wakes a sleeping coprocessor IOP back to `RTKIT_PWR_STATE_ON`.
    pub fn wake(&mut self) -> Result<(), HalError> {
        if self.state != RtkitState::Sleeping {
            return Err(HalError::Unsupported);
        }
        let limit = self.hw.hw_poll_limit();
        self.hw
            .hw_mailbox()
            .send(RtkitMsg::iop_pwr_state(RTKIT_PWR_STATE_ON), limit)?;
        self.iop_power_state = RTKIT_PWR_STATE_ON;
        self.state = RtkitState::Running;
        Ok(())
    }

    /// Polls one incoming `I2A` mailbox message, automatically handling system `BUFFER_REQUEST`
    /// and `EP_CRASHLOG` transitions while forwarding application frames to `hw_on_app_msg`.
    pub fn poll_once(&mut self) -> Result<Option<RtkitMsg>, HalError> {
        let Some(msg) = self.hw.hw_mailbox().try_recv() else {
            return Ok(None);
        };
        self.rx_handled = self.rx_handled.wrapping_add(1);

        if Self::is_system_buffer_ep(msg.endpoint()) && msg.msg_type() == BUFFER_REQUEST {
            self.handle_buffer_request(msg)?;
            return Ok(Some(msg));
        }

        if msg.endpoint() == EP_CRASHLOG {
            self.state = RtkitState::Crashed;
            return Ok(Some(msg));
        }

        if msg.endpoint() == EP_MGMT && msg.msg_type() == PING {
            let seq = msg.msg0 & 0xFFFF_FFFF;
            let limit = self.hw.hw_poll_limit();
            self.hw
                .hw_mailbox()
                .send(RtkitMsg::mgmt(PING_ACK, seq), limit)?;
            return Ok(Some(msg));
        }

        self.hw.hw_on_app_msg(msg);
        Ok(Some(msg))
    }
}
