//! Apple Silicon SEP AKF mailbox transport, RTKit v12 framing & boot handshake, and `AppleSepHw`.

use crate::crypto::SepCsprng;
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::rtkit_crtp::{self, RtkitEndpointDesc};
use kernel_driver_kit::sec_crtp::{SecurityEngine, hash_256};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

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

/// Maximum AKF mailbox polling iterations before timing out with `HalError::Exhausted`.
const AKF_POLL_LIMIT: u32 = 10_000_000;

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
