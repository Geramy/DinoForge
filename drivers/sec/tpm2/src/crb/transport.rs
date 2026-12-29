//! TCG TPM 2.0 Command Response Buffer (CRB) MMIO transport and `Tpm2Hw` probe logic.

use super::csprng::{ChaChaShaCsprng, sha256_chunks};
use crate::commands::Tpm2CmdHeader;
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::sec_crtp::SecurityEngine;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// Standard x86/ACPI TPM 2.0 CRB physical MMIO base address.
pub const TPM2_CRB_PHYS_BASE: u64 = 0xFED4_0000;

/// TCG PC Client Platform TPM Profile (PTP) CRB register offsets (Locality 0).
pub const CRB_LOC_STATE: u64 = 0x00;
pub const CRB_LOC_CTRL: u64 = 0x08;
pub const CRB_INTF_ID: u64 = 0x30;
pub const CRB_CTRL_REQ: u64 = 0x40;
pub const CRB_CTRL_STS: u64 = 0x44;
pub const CRB_CTRL_CANCEL: u64 = 0x48;
pub const CRB_CTRL_START: u64 = 0x4C;
pub const CRB_DATA_BUFFER: u64 = 0x80;
pub const CRB_DATA_BUFFER_LEN: usize = 0xF80;

/// CRB register bit masks.
pub const CRB_LOC_STATE_VALID: u32 = 1 << 7;
pub const CRB_LOC_STATE_ASSIGNED: u32 = 1 << 1;
pub const CRB_LOC_CTRL_REQUEST_ACCESS: u32 = 1 << 0;
pub const CRB_CTRL_REQ_CMD_READY: u32 = 1 << 0;
pub const CRB_CTRL_STS_ERROR: u32 = 1 << 0;
pub const CRB_CTRL_START_EXEC: u32 = 1 << 0;

/// Maximum CRB polling iterations before timing out with `HalError::Exhausted`.
const CRB_POLL_LIMIT: u32 = 10_000_000;

pub struct Tpm2Hw {
    crb: Option<MmioRegion>,
    pub(super) hw_present: bool,
    startup_ok: bool,
    self_test_ok: bool,
    pub(super) huk_hw_derived: bool,
    pub(super) last_quote_hw: bool,
    pub(super) csprng: ChaChaShaCsprng,
    pub(super) sw_ak_key: [u8; 32],
}

pub type Tpm2Device = SecurityEngine<Tpm2Hw>;

impl Tpm2Hw {
    /// Probes the TPM 2.0 CRB MMIO interface at `crb_virt`.
    ///
    /// When a valid CRB interface responds, runs `TPM2_Startup(TPM_SU_CLEAR)` (tolerating
    /// `TPM_RC_INITIALIZE` if firmware already started the TPM) followed by
    /// `TPM2_SelfTest(full=1)` and seeds the internal CSPRNG from `TPM2_GetRandom(32)`.
    pub fn probe(crb_virt: Option<u64>) -> Self {
        let mut csprng = ChaChaShaCsprng::new(b"dinoforge-tpm2-csprng");
        let sw_ak_key = csprng.next_32();
        let (crb, intf_ok) = match crb_virt {
            Some(va) => {
                let r = MmioRegion::new(va);
                let id = r.read32(CRB_INTF_ID);
                let ok = id != 0 && id != 0xFFFF_FFFF && (id & 0xF) == 1;
                (Some(r), ok)
            }
            None => (None, false),
        };

        let mut hw = Self {
            crb,
            hw_present: intf_ok,
            startup_ok: false,
            self_test_ok: false,
            huk_hw_derived: false,
            last_quote_hw: false,
            csprng,
            sw_ak_key,
        };

        if intf_ok {
            if hw.startup().is_ok() && hw.self_test(true).is_ok() {
                hw.startup_ok = true;
                hw.self_test_ok = true;
                if let Ok(seed) = hw.get_random_hw() {
                    hw.csprng.seed_entropy(&seed);
                }
            } else {
                hw.hw_present = false;
            }
        }

        hw
    }

    pub const fn is_hw_present(&self) -> bool {
        self.hw_present
    }

    pub const fn is_startup_ok(&self) -> bool {
        self.startup_ok
    }

    pub const fn is_self_test_ok(&self) -> bool {
        self.self_test_ok
    }

    pub const fn is_rng_seeded(&self) -> bool {
        self.csprng.is_seeded()
    }

    pub const fn huk_was_hw_derived(&self) -> bool {
        self.huk_hw_derived
    }

    pub const fn last_quote_was_hw(&self) -> bool {
        self.last_quote_hw
    }

    /// Mixes external boot, timer, CPU, or hardware entropy into the CSPRNG fallback.
    pub fn seed_entropy(&mut self, seed: &[u8]) {
        self.csprng.seed_entropy(seed);
        self.sw_ak_key = sha256_chunks(&[b"vtpm2-sw-ak-rekey", &self.sw_ak_key, seed]);
    }

    /// Submits a raw TCG TPM 2.0 command over the CRB MMIO interface and reads the response.
    pub fn submit_crb_command(&mut self, cmd: &[u8], resp: &mut [u8]) -> Result<usize, HalError> {
        if !self.hw_present {
            return Err(HalError::Unsupported);
        }
        let crb = self.crb.ok_or(HalError::Unsupported)?;
        if cmd.len() < Tpm2CmdHeader::SIZE
            || cmd.len() > CRB_DATA_BUFFER_LEN
            || resp.len() < Tpm2CmdHeader::SIZE
        {
            return Err(HalError::InvalidAlignment);
        }

        // Ensure Locality 0 is assigned.
        let loc_state = crb.read32(CRB_LOC_STATE);
        if (loc_state & (CRB_LOC_STATE_VALID | CRB_LOC_STATE_ASSIGNED))
            != (CRB_LOC_STATE_VALID | CRB_LOC_STATE_ASSIGNED)
        {
            crb.write32(CRB_LOC_CTRL, CRB_LOC_CTRL_REQUEST_ACCESS);
            fence(Ordering::SeqCst);
            let mut ready = false;
            for _ in 0..CRB_POLL_LIMIT {
                let st = crb.read32(CRB_LOC_STATE);
                if (st & (CRB_LOC_STATE_VALID | CRB_LOC_STATE_ASSIGNED))
                    == (CRB_LOC_STATE_VALID | CRB_LOC_STATE_ASSIGNED)
                {
                    ready = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !ready {
                return Err(HalError::Exhausted);
            }
        }

        // Transition CRB to Command Ready state.
        crb.write32(CRB_CTRL_REQ, CRB_CTRL_REQ_CMD_READY);
        fence(Ordering::SeqCst);
        let mut cmd_ready = false;
        for _ in 0..CRB_POLL_LIMIT {
            if (crb.read32(CRB_CTRL_REQ) & CRB_CTRL_REQ_CMD_READY) == 0 {
                cmd_ready = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !cmd_ready {
            return Err(HalError::Exhausted);
        }

        if (crb.read32(CRB_CTRL_STS) & CRB_CTRL_STS_ERROR) != 0 {
            return Err(HalError::Unsupported);
        }

        // Copy command payload into CRB data buffer (32-bit words + tail bytes).
        let mut off = 0usize;
        while off + 4 <= cmd.len() {
            let word = u32::from_ne_bytes([cmd[off], cmd[off + 1], cmd[off + 2], cmd[off + 3]]);
            crb.write32(CRB_DATA_BUFFER + off as u64, word);
            off += 4;
        }
        while off < cmd.len() {
            crb.write8(CRB_DATA_BUFFER + off as u64, cmd[off]);
            off += 1;
        }

        // Trigger command execution and wait for Start bit to clear.
        fence(Ordering::SeqCst);
        crb.write32(CRB_CTRL_START, CRB_CTRL_START_EXEC);
        fence(Ordering::SeqCst);
        let mut done = false;
        for _ in 0..CRB_POLL_LIMIT {
            if (crb.read32(CRB_CTRL_START) & CRB_CTRL_START_EXEC) == 0 {
                done = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !done {
            return Err(HalError::Exhausted);
        }
        fence(Ordering::SeqCst);

        if (crb.read32(CRB_CTRL_STS) & CRB_CTRL_STS_ERROR) != 0 {
            return Err(HalError::Unsupported);
        }

        // Read 10-byte response header first to determine total response length.
        let mut hdr_bytes = [0u8; Tpm2CmdHeader::SIZE];
        for (i, b) in hdr_bytes.iter_mut().enumerate() {
            *b = crb.read8(CRB_DATA_BUFFER + i as u64);
        }
        let resp_hdr =
            Tpm2CmdHeader::from_be_bytes(&hdr_bytes).ok_or(HalError::InvalidAlignment)?;
        let resp_len = resp_hdr.size as usize;
        if resp_len < Tpm2CmdHeader::SIZE
            || resp_len > CRB_DATA_BUFFER_LEN
            || resp_len > resp.len()
        {
            return Err(HalError::InvalidAlignment);
        }

        resp[..Tpm2CmdHeader::SIZE].copy_from_slice(&hdr_bytes);
        let mut roff = Tpm2CmdHeader::SIZE;
        while roff < resp_len {
            resp[roff] = crb.read8(CRB_DATA_BUFFER + roff as u64);
            roff += 1;
        }

        Ok(resp_len)
    }
}

impl DriverMeta for Tpm2Hw {
    const NAME: &'static str = "tpm2-crb";
    const KIND: DriverKind = DriverKind::Security;
}

pub fn new_tpm2_engine(crb_virt: Option<u64>) -> Tpm2Device {
    SecurityEngine::new(Tpm2Hw::probe(crb_virt))
}
