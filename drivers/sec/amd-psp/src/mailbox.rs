//! AMD PSP C2P mailbox registers, opcodes, 64-byte aligned command payloads, and CCP TRNG access.

use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::HalError;

/// AMD Cryptographic Coprocessor (CCP v5) hardware TRNG 32-bit output register offset.
pub const CCP_TRNG_OUT_REG: u64 = 0x0000C;

/// AMD PSP CPU-to-PSP mailbox registers.
pub const PSP_C2PMSG_32: u64 = 0x10580;
pub const PSP_C2PMSG_33: u64 = 0x10584;
pub const PSP_C2PMSG_34: u64 = 0x10588;

/// Common AMD PSP C2P mailbox command opcodes.
pub const PSP_CMD_GET_RANDOM: u8 = 0x01;
pub const PSP_CMD_DERIVE_KEY: u8 = 0x02;
pub const PSP_CMD_DERIVE_HUK: u8 = 0x02;
pub const PSP_CMD_PCR_EXTEND: u8 = 0x03;
pub const PSP_CMD_SEV_SNP_REPORT: u8 = 0x05;

/// PSP C2P status codes and control bits.
pub const PSP_STATUS_SUCCESS: u16 = 0x0000;
pub const PSP_C2P_READY_BIT: u32 = 1 << 31;

const PSP_POLL_LIMIT: u32 = 10_000_000;

/// AMD PSP CPU-to-PSP (`C2PMSG_32` / `C2PMSG_33`) mailbox command packet.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PspC2pCmd {
    /// PSP mailbox opcode (`C2PMSG_32[23:16]`).
    pub cmd_id: u8,
    /// Optional command flags (`C2PMSG_32[30:24]`, 7 bits).
    pub flags: u8,
    /// Low 16-bit argument / sub-code (`C2PMSG_32[15:0]`).
    pub arg: u16,
    /// 32-bit parameter or physical buffer address low word (`C2PMSG_33`).
    pub param: u32,
}

impl PspC2pCmd {
    pub const fn new(cmd_id: u8, flags: u8, arg: u16, param: u32) -> Self {
        Self {
            cmd_id,
            flags: flags & 0x7F,
            arg,
            param,
        }
    }

    /// Encodes the command word written to `C2PMSG_32` (bit 31 cleared to trigger PSP).
    pub const fn encode_c2pmsg32(&self) -> u32 {
        (((self.flags as u32) & 0x7F) << 24)
            | ((self.cmd_id as u32) << 16)
            | (self.arg as u32)
    }

    /// Encodes the parameter/buffer word written to `C2PMSG_33`.
    pub const fn encode_c2pmsg33(&self) -> u32 {
        self.param
    }

    /// Decodes a `C2PMSG_32` response register into `(ready, status_code)`.
    pub const fn decode_response(c2pmsg32: u32) -> (bool, u16) {
        ((c2pmsg32 & PSP_C2P_READY_BIT) != 0, (c2pmsg32 & 0xFFFF) as u16)
    }
}

/// 64-byte aligned PSP payload buffer for `PSP_CMD_PCR_EXTEND`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy)]
pub struct PspPcrExtendPayload {
    pub size: u32,
    pub pcr_index: u32,
    pub digest: [u8; 32],
}

/// 64-byte aligned PSP payload buffer for `PSP_CMD_DERIVE_HUK`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy)]
pub struct PspDeriveHukPayload {
    pub size: u32,
    pub key_selector: u32,
    pub huk_out: [u8; 32],
}

/// 64-byte aligned PSP payload buffer for `PSP_CMD_GET_RANDOM`.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy)]
pub struct PspGetRandomPayload {
    pub size: u32,
    pub requested_bytes: u32,
    pub random_out: [u8; 32],
}

/// 64-byte aligned PSP payload buffer for `PSP_CMD_SEV_SNP_REPORT` (`SNP_GUEST_REQUEST`).
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy)]
pub struct PspSnpReportPayload {
    pub size: u32,
    pub guest_svn: u32,
    pub policy: u64,
    pub measurement: [u8; 48],
    pub report_data: [u8; 64],
    pub vcek_sig_out: [u8; 64],
}

/// Submits a `PspC2pCmd` over `C2PMSG_33`/`C2PMSG_32` at `mmio_base` and polls until READY.
pub fn submit_c2p_cmd_mmio(mmio_base: u64, cmd: PspC2pCmd) -> Result<u16, HalError> {
    let m = MmioRegion::new(mmio_base);
    m.write32(PSP_C2PMSG_33, cmd.encode_c2pmsg33());
    fence(Ordering::SeqCst);
    m.write32(PSP_C2PMSG_32, cmd.encode_c2pmsg32());
    fence(Ordering::SeqCst);
    for _ in 0..PSP_POLL_LIMIT {
        let reg = m.read32(PSP_C2PMSG_32);
        let (ready, status) = PspC2pCmd::decode_response(reg);
        if ready {
            fence(Ordering::SeqCst);
            return Ok(status);
        }
        core::hint::spin_loop();
    }
    Err(HalError::Exhausted)
}

/// Stages the high 32 bits of a 64-bit payload pointer into `C2PMSG_34`, then invokes
/// `submit_c2p_cmd_mmio()` with the low 32 bits in `C2PMSG_33` and triggers `C2PMSG_32`.
pub fn submit_c2p_cmd_buf_mmio(
    mmio_base: u64,
    cmd_id: u8,
    flags: u8,
    arg: u16,
    buf_addr: u64,
) -> Result<u16, HalError> {
    let m = MmioRegion::new(mmio_base);
    m.write32(PSP_C2PMSG_34, (buf_addr >> 32) as u32);
    fence(Ordering::SeqCst);
    submit_c2p_cmd_mmio(mmio_base, PspC2pCmd::new(cmd_id, flags, arg, buf_addr as u32))
}

/// Reads 32 bytes directly from the AMD CCP hardware TRNG MMIO register, enforcing a continuous
/// repetition health test (rejecting stuck/constant registers).
pub fn read_ccp_trng_32_mmio(mmio_base: u64, clear_on_read: bool) -> Option<[u8; 32]> {
    let m = MmioRegion::new(mmio_base);
    let mut out = [0u8; 32];
    let mut first_word = 0u32;
    let mut all_identical = true;
    let max_tries: u32 = if clear_on_read { 100_000 } else { 256 };

    for word_idx in 0..8usize {
        let mut val = 0u32;
        for _ in 0..max_tries {
            let v = m.read32(CCP_TRNG_OUT_REG);
            if v != 0 && v != 0xFFFF_FFFF {
                val = v;
                if clear_on_read {
                    m.write32(CCP_TRNG_OUT_REG, 0);
                    fence(Ordering::SeqCst);
                }
                break;
            }
            core::hint::spin_loop();
        }
        if val == 0 {
            return None;
        }
        if word_idx == 0 {
            first_word = val;
        } else if val != first_word {
            all_identical = false;
        }
        out[word_idx * 4..word_idx * 4 + 4].copy_from_slice(&val.to_le_bytes());
    }
    if all_identical {
        return None;
    }
    Some(out)
}
