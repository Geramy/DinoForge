//! Shared Apple Silicon ASC / AKF RTKit v12 Mailbox CRTP Base Core (`RtkitEngine<H: RtkitHw>`).
//!
//! Unifies the Apple Silicon System Coprocessor (ASC) and AKF mailbox transport & RTKit v12
//! boot/endpoint state machine across all Apple Silicon coprocessors:
//! - AGX GPU (M5 Max), SEP Secure Enclave, ANS2 NVMe, DCP Display, SMC, ANE NPU, and ISP.
//!
//! Zero `alloc`, zero `dyn` vtables, arch-neutral (`#![no_std]`).

use crate::DriverMeta;

pub mod mailbox;
pub mod msg;
pub use mailbox::RtkitMailbox;
pub use msg::*;

use kernel_hal::{HalError, PhysAddr};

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
