//! Apple Silicon SEP AKF MMIO mailbox transport and RTKit v12 boot handshake.

use super::protocol::{
    AKF_CTRL_EMPTY, AKF_CTRL_FULL, EP_ATTEST, EP_KEYSTORE, RTKIT_EP_CRASHLOG, RTKIT_EP_IOREPORT,
    RTKIT_EP_MGMT, RTKIT_EP_SYSLOG, RTKIT_MGMT_EPMAP, RTKIT_MGMT_HELLO, RTKIT_MGMT_HELLO_ACK,
    RTKIT_MGMT_IOP_PWR_STATE, RTKIT_MGMT_IOP_PWR_STATE_ACK, RTKIT_OP_BUFFER_REQUEST,
    RTKIT_PWR_STATE_ON, RTKIT_VERSION_12, RtkitHandshakeState, SEP_AKF_A2I_CONTROL,
    SEP_AKF_A2I_SEND0, SEP_AKF_A2I_SEND1, SEP_AKF_I2A_CONTROL, SEP_AKF_I2A_RECV0,
    SEP_AKF_I2A_RECV1, SEP_OP_GET_RANDOM, SepBuf32, SepRtkitMsg,
};
use crate::crypto::SepCsprng;
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::sec_crtp::{SecurityEngine, hash_256};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// Maximum AKF mailbox polling iterations before timing out with `HalError::Exhausted`.
const AKF_POLL_LIMIT: u32 = 10_000_000;

#[repr(C, align(64))]
struct SepSyslogRing {
    buf: [u8; 256],
}

pub struct AppleSepHw {
    pub(crate) mailbox: Option<MmioRegion>,
    pub(crate) hw_present: bool,
    handshake: RtkitHandshakeState,
    pub(crate) huk_hw_derived: bool,
    pub(crate) last_quote_hw: bool,
    next_tag: u8,
    emulate_akf_doorbell: bool,
    pub(crate) csprng: SepCsprng,
    pub(crate) sw_attest_key: [u8; 32],
    syslog_ring: SepSyslogRing,
}

pub type AppleSepDevice = SecurityEngine<AppleSepHw>;

impl AppleSepHw {
    /// Constructs an `AppleSepHw` instance without running the RTKit handshake yet.
    ///
    /// `hw_present` stays `false` until `boot_rtkit_handshake()` succeeds against real SEP silicon.
    pub fn new(sep_mbox_virt: Option<u64>) -> Self {
        let mut csprng = SepCsprng::new(b"dinoforge-apple-sep-csprng");
        let sw_attest_key = csprng.next_32();
        Self {
            mailbox: sep_mbox_virt.map(MmioRegion::new),
            hw_present: false,
            handshake: RtkitHandshakeState::default(),
            huk_hw_derived: false,
            last_quote_hw: false,
            next_tag: 1,
            emulate_akf_doorbell: false,
            csprng,
            sw_attest_key,
            syslog_ring: SepSyslogRing { buf: [0u8; 256] },
        }
    }

    /// Probes the SEP AKF mailbox and executes the full RTKit v12 boot handshake when mapped.
    pub fn probe(sep_mbox_virt: Option<u64>) -> Self {
        let mut hw = Self::new(sep_mbox_virt);
        if hw.mailbox.is_some() {
            let _ = hw.boot_rtkit_handshake();
        }
        hw
    }

    /// Enables or disables software emulation of the AKF hardware A2I/I2A FIFO doorbell latch
    /// for RAM-backed mock mailboxes. Must remain `false` (the default) on real Apple Silicon MMIO.
    pub fn set_emulate_akf_doorbell(&mut self, emulate: bool) {
        self.emulate_akf_doorbell = emulate;
    }

    /// Probes a RAM-backed mock AKF mailbox with software doorbell latch emulation enabled.
    pub fn probe_emulated(sep_mbox_virt: Option<u64>) -> Self {
        let mut hw = Self::new(sep_mbox_virt);
        hw.emulate_akf_doorbell = true;
        if hw.mailbox.is_some() {
            let _ = hw.boot_rtkit_handshake();
        }
        hw
    }

    pub const fn is_hw_present(&self) -> bool {
        self.hw_present
    }

    pub const fn handshake_state(&self) -> RtkitHandshakeState {
        self.handshake
    }

    pub const fn huk_was_hw_derived(&self) -> bool {
        self.huk_hw_derived
    }

    pub const fn last_quote_was_hw(&self) -> bool {
        self.last_quote_hw
    }

    pub const fn is_rng_seeded(&self) -> bool {
        self.csprng.is_seeded()
    }

    /// Mixes external boot/timer/CPU entropy into the fallback CSPRNG.
    pub fn seed_entropy(&mut self, seed: &[u8]) {
        self.csprng.seed_entropy(seed);
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&self.sw_attest_key);
        let sh = hash_256(seed, b"apple-sep-sw-attest-rekey");
        buf[32..64].copy_from_slice(&sh);
        self.sw_attest_key = hash_256(&buf, b"apple-sep-sw-attest-key");
    }

    pub(crate) fn alloc_tag(&mut self) -> u8 {
        let t = self.next_tag;
        self.next_tag = self.next_tag.wrapping_add(1);
        if self.next_tag == 0 {
            self.next_tag = 1;
        }
        t
    }

    /// Writes a 128-bit `SepRtkitMsg` to the SEP AKF A2I mailbox registers after polling `A2I_CONTROL`.
    pub fn send_rtkit_msg(&self, msg: SepRtkitMsg) -> Result<(), HalError> {
        let m = self.mailbox.ok_or(HalError::Unsupported)?;
        let mut ready = false;
        for _ in 0..AKF_POLL_LIMIT {
            if (m.read32(SEP_AKF_A2I_CONTROL) & AKF_CTRL_FULL) == 0 {
                ready = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !ready {
            return Err(HalError::Exhausted);
        }
        m.write64_lo_hi(SEP_AKF_A2I_SEND0, msg.msg0);
        m.write64_lo_hi(SEP_AKF_A2I_SEND1, msg.msg1);
        fence(Ordering::SeqCst);
        if self.emulate_akf_doorbell {
            // Emulate hardware A2I doorbell latching FULL until mock responder pops the slot.
            m.write32(SEP_AKF_A2I_CONTROL, AKF_CTRL_FULL);
            fence(Ordering::SeqCst);
        }
        Ok(())
    }

    /// Reads a 128-bit `SepRtkitMsg` from `SEP_AKF_I2A_RECV0`/`1` after polling `I2A_CONTROL`.
    pub fn recv_rtkit_msg(&self) -> Result<SepRtkitMsg, HalError> {
        let m = self.mailbox.ok_or(HalError::Unsupported)?;
        let mut available = false;
        for _ in 0..AKF_POLL_LIMIT {
            if (m.read32(SEP_AKF_I2A_CONTROL) & AKF_CTRL_EMPTY) == 0 {
                available = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !available {
            return Err(HalError::Exhausted);
        }
        fence(Ordering::SeqCst);
        let msg0 = m.read64_lo_hi(SEP_AKF_I2A_RECV0);
        let msg1 = m.read64_lo_hi(SEP_AKF_I2A_RECV1);
        if self.emulate_akf_doorbell {
            // Emulate hardware I2A FIFO pop on reading RECV1.
            m.write32(SEP_AKF_I2A_CONTROL, AKF_CTRL_EMPTY);
            fence(Ordering::SeqCst);
        }
        Ok(SepRtkitMsg { msg0, msg1 })
    }

    /// Sends a request to SEP and waits for the matching `(endpoint, tag)` response,
    /// transparently servicing any interleaved system `BUFFER_REQUEST` messages.
    pub fn send_and_recv_rtkit(&mut self, msg: SepRtkitMsg) -> Result<SepRtkitMsg, HalError> {
        self.send_rtkit_msg(msg)?;
        for _ in 0..32u32 {
            let reply = self.recv_rtkit_msg()?;
            if (reply.endpoint() == RTKIT_EP_SYSLOG
                || reply.endpoint() == RTKIT_EP_CRASHLOG
                || reply.endpoint() == RTKIT_EP_IOREPORT)
                && reply.opcode() == RTKIT_OP_BUFFER_REQUEST
            {
                self.respond_buffer_request(reply)?;
                continue;
            }
            if reply.endpoint() == msg.endpoint() && reply.tag() == msg.tag() {
                return Ok(reply);
            }
        }
        Err(HalError::Exhausted)
    }

    fn respond_buffer_request(&mut self, req: SepRtkitMsg) -> Result<(), HalError> {
        let requested_size = req.data_lo().min(self.syslog_ring.buf.len() as u32);
        let iova = (self.syslog_ring.buf.as_mut_ptr() as usize) as u64;
        let resp = SepRtkitMsg::rtkit_buffer(req.endpoint(), req.tag(), requested_size, iova);
        self.send_rtkit_msg(resp)?;
        self.handshake.buffers_provisioned = self.handshake.buffers_provisioned.wrapping_add(1);
        Ok(())
    }

    /// Executes the full bidirectional Apple RTKit v12 boot & endpoint handshake:
    ///
    /// 1. `HELLO` (from SEP) -> `HELLO_ACK` (version 12)
    /// 2. `EPMAP` endpoint bitmap discovery & `EPMAP_ACK` until `done`
    /// 3. `STARTEP` for management/syslog and SEP application endpoints (`EP_KEYSTORE`, `EP_ATTEST`)
    /// 4. `BUFFER_REQUEST` servicing (syslog/crashlog shared ring)
    /// 5. `IOP_PWR_STATE(ON)` -> `IOP_PWR_STATE_ACK(ON)`
    pub fn boot_rtkit_handshake(&mut self) -> Result<RtkitHandshakeState, HalError> {
        if self.mailbox.is_none() {
            return Err(HalError::Unsupported);
        }

        // 1. HELLO -> HELLO_ACK
        let hello = self.recv_rtkit_msg()?;
        if hello.endpoint() != RTKIT_EP_MGMT || hello.opcode() != RTKIT_MGMT_HELLO {
            return Err(HalError::Unsupported);
        }
        let min_ver = (hello.data_lo() & 0xFFFF) as u16;
        let max_ver = ((hello.data_lo() >> 16) & 0xFFFF) as u16;
        if min_ver > RTKIT_VERSION_12 || max_ver < RTKIT_VERSION_12 {
            return Err(HalError::Unsupported);
        }
        let negotiated = RTKIT_VERSION_12;
        self.send_rtkit_msg(SepRtkitMsg::rtkit_hello(
            RTKIT_MGMT_HELLO_ACK,
            negotiated,
            negotiated,
        ))?;

        // 2. EPMAP discovery & ack
        let mut ep_bitmap: u64 = 0;
        let mut epmap_done = false;
        for _ in 0..8u32 {
            let epmap = self.recv_rtkit_msg()?;
            if epmap.endpoint() != RTKIT_EP_MGMT || epmap.opcode() != RTKIT_MGMT_EPMAP {
                return Err(HalError::Unsupported);
            }
            let chunk = epmap.param();
            let done = (epmap.data_lo() & 1) != 0;
            if chunk == 0 {
                ep_bitmap |= epmap.data_hi();
            }
            self.send_rtkit_msg(SepRtkitMsg::rtkit_epmap(chunk, done, 0))?;
            if done {
                epmap_done = true;
                break;
            }
        }
        if !epmap_done {
            return Err(HalError::Exhausted);
        }

        // 3. STARTEP (management/syslog + SEP keystore & attest endpoints)
        let mut started_mask: u64 = 1u64 << RTKIT_EP_MGMT;
        let endpoints_to_start = [RTKIT_EP_SYSLOG, EP_KEYSTORE, EP_ATTEST];
        for ep in endpoints_to_start {
            if ep < 64 && (ep_bitmap & (1u64 << ep)) != 0 {
                let tag = self.alloc_tag();
                self.send_rtkit_msg(SepRtkitMsg::rtkit_startep(tag, ep, true))?;
                started_mask |= 1u64 << ep;
            }
        }

        // 4 & 5. Send IOP_PWR_STATE(ON) and service BUFFER_REQUEST(s) until IOP_PWR_STATE_ACK(ON)
        let pwr_tag = self.alloc_tag();
        self.send_rtkit_msg(SepRtkitMsg::rtkit_iop_pwr_state(
            RTKIT_MGMT_IOP_PWR_STATE,
            pwr_tag,
            RTKIT_PWR_STATE_ON,
        ))?;

        let mut iop_on = false;
        for _ in 0..32u32 {
            let msg = self.recv_rtkit_msg()?;
            if (msg.endpoint() == RTKIT_EP_SYSLOG
                || msg.endpoint() == RTKIT_EP_CRASHLOG
                || msg.endpoint() == RTKIT_EP_IOREPORT)
                && msg.opcode() == RTKIT_OP_BUFFER_REQUEST
            {
                self.respond_buffer_request(msg)?;
                continue;
            }
            if msg.endpoint() == RTKIT_EP_MGMT
                && msg.opcode() == RTKIT_MGMT_IOP_PWR_STATE_ACK
                && (msg.data_lo() as u16) == RTKIT_PWR_STATE_ON
            {
                iop_on = true;
                break;
            }
        }
        if !iop_on {
            return Err(HalError::Exhausted);
        }

        self.handshake = RtkitHandshakeState {
            negotiated_version: negotiated,
            endpoint_bitmap: ep_bitmap,
            started_endpoints_mask: started_mask,
            buffers_provisioned: self.handshake.buffers_provisioned,
            iop_power_on: true,
        };
        self.hw_present = true;

        // Seed internal CSPRNG from SEP TRNG once hardware handshake succeeds
        if let Ok(seed) = self.get_random_hw() {
            self.csprng.seed_entropy(&seed);
        }

        Ok(self.handshake)
    }

    /// Requests 32 hardware TRNG bytes from SEP via `SEP_OP_GET_RANDOM`.
    pub fn get_random_hw(&mut self) -> Result<[u8; 32], HalError> {
        if !self.hw_present || self.mailbox.is_none() {
            return Err(HalError::Unsupported);
        }
        let mut buf = SepBuf32 { bytes: [0u8; 32] };
        let iova = (&mut buf as *mut SepBuf32 as usize) as u64;
        let tag = self.alloc_tag();
        let req = SepRtkitMsg::new(EP_KEYSTORE, tag, SEP_OP_GET_RANDOM, 32, 32, iova);
        let reply = self.send_and_recv_rtkit(req)?;
        if reply.param() != 0 {
            return Err(HalError::Unsupported);
        }
        let mut out = [0u8; 32];
        for (i, dst) in out.iter_mut().enumerate() {
            *dst = unsafe { core::ptr::read_volatile(&buf.bytes[i]) };
        }
        if out.iter().all(|&b| b == 0) {
            return Err(HalError::Unsupported);
        }
        Ok(out)
    }
}

impl DriverMeta for AppleSepHw {
    const NAME: &'static str = "apple-sep";
    const KIND: DriverKind = DriverKind::Security;
}

pub fn new_apple_sep_engine(sep_mbox_virt: Option<u64>) -> AppleSepDevice {
    SecurityEngine::new(AppleSepHw::probe(sep_mbox_virt))
}
