//! Real Linux `linux-firmware/amdgpu/*.bin` parser & AMD PSP boot command builder (`#![no_std]`).
//!
//! Supports RDNA 3.5 (`gc_11_5_1` Strix Halo) and RDNA 4 (`gc_12_0_1`) microcode containers
//! (`struct common_firmware_header`) plus extended Linux headers (`gfx_firmware_header_v2_0`,
//! `mes_firmware_header_v1_0`, `rlc_firmware_header_v2_2`, `psp_firmware_header_v2_0`),
//! IEEE 802.3 CRC32 verification, and authentic AMD Platform Security Processor (PSP)
//! C2P/ring commands (`LOAD_TOC`, `SETUP_TMR`, `LOAD_IP_FW`).


mod parsers;
mod types;
pub use parsers::*;
pub use types::*;

use core::mem::size_of;
use kernel_hal::{HalError, PhysAddr};

/// AMD PSP GFX ring command IDs (`enum psp_gfx_cmd_id` from `psp_gfx_if.h`).
pub const PSP_CMD_SETUP_TMR: u32 = 0x0000_0005;
pub const PSP_CMD_LOAD_IP_FW: u32 = 0x0000_0006;
pub const PSP_CMD_DESTROY_TMR: u32 = 0x0000_0007;
pub const PSP_CMD_LOAD_TOC: u32 = 0x0000_0020;

/// PSP C2P mailbox MMIO byte offsets relative to BAR5 / MP0 base (GFX11/GFX12).
/// `MP0_C2PMSG_35` = command/response register, `36` = addr lo, `37` = addr hi.
pub const MP0_C2PMSG_35_OFF: u64 = 0x0001_6083 * 4;
pub const MP0_C2PMSG_36_OFF: u64 = 0x0001_6084 * 4;
pub const MP0_C2PMSG_37_OFF: u64 = 0x0001_6085 * 4;

/// Relative dword offsets of `MP0_C2PMSG_35/36/37` from the discovered `HW_ID_PSP` base segment.
pub const PSP_C2PMSG_35_REL_OFF: u64 = 0x83 * 4;
pub const PSP_C2PMSG_36_REL_OFF: u64 = 0x84 * 4;
pub const PSP_C2PMSG_37_REL_OFF: u64 = 0x85 * 4;

/// Bit 31 set by PSP firmware in `MP0_C2PMSG_35` when the C2P command completes.
pub const PSP_C2P_RESP_READY: u32 = 0x8000_0000;
/// Bit 16..23 command-id shift in `MP0_C2PMSG_35`.
pub const PSP_C2P_CMD_SHIFT: u32 = 16;

pub const MP0_C2PMSG_64_OFF: u64 = 0x0001_60A0 * 4;
pub const MP0_C2PMSG_69_OFF: u64 = 0x0001_60A5 * 4;
pub const MP0_C2PMSG_70_OFF: u64 = 0x0001_60A6 * 4;
pub const MP0_C2PMSG_71_OFF: u64 = 0x0001_60A7 * 4;

/// Maximum number of commands staged in a single `PspBootSequence`.
pub const MAX_PSP_BOOT_CMDS: usize = 16;

/// Hardware AMD PSP GFX command descriptor written to DMA command buffer memory.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PspGfxCmd {
    pub cmd_id: u32,
    pub buf_phy_addr_lo: u32,
    pub buf_phy_addr_hi: u32,
    pub buf_size: u32,
    pub fw_type: u32,
    pub flags: u32,
    pub fence_value: u32,
    pub status: u32,
}

/// Hardware 32-byte AMD PSP ring buffer frame (`struct psp_gfx_rb_frame`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PspRingEntry {
    pub cmd_buf_addr_lo: u32,
    pub cmd_buf_addr_hi: u32,
    pub fence_value: u32,
    pub fence_addr_lo: u32,
    pub fence_addr_hi: u32,
    pub reserved: [u32; 3],
}

const _: () = assert!(size_of::<PspGfxCmd>() == 32);
const _: () = assert!(size_of::<PspRingEntry>() == 32);

/// Staged AMD PSP boot command sequence (`LOAD_TOC` -> `SETUP_TMR` -> `LOAD_IP_FW`...).
///
/// Builds hardware-exact PSP commands to authenticate and launch `gc_11_5_1` (Strix Halo)
/// or `gc_12_0_1` (RDNA 4) firmware from physical DMA buffers.
#[derive(Debug, Clone, Copy)]
pub struct PspBootSequence {
    cmds: [PspGfxCmd; MAX_PSP_BOOT_CMDS],
    len: usize,
    next_fence: u32,
}

impl Default for PspBootSequence {
    fn default() -> Self {
        Self::new()
    }
}

impl PspBootSequence {
    pub const fn new() -> Self {
        Self {
            cmds: [PspGfxCmd {
                cmd_id: 0,
                buf_phy_addr_lo: 0,
                buf_phy_addr_hi: 0,
                buf_size: 0,
                fw_type: 0,
                flags: 0,
                fence_value: 0,
                status: 0,
            }; MAX_PSP_BOOT_CMDS],
            len: 0,
            next_fence: 1,
        }
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn commands(&self) -> &[PspGfxCmd] {
        &self.cmds[..self.len]
    }

    fn push_cmd(
        &mut self,
        cmd_id: u32,
        phys: PhysAddr,
        size: u32,
        fw_type: u32,
        flags: u32,
    ) -> Result<u32, HalError> {
        if self.len >= MAX_PSP_BOOT_CMDS {
            return Err(HalError::Exhausted);
        }
        if size == 0 {
            return Err(HalError::InvalidAlignment);
        }
        let fence = self.next_fence;
        self.next_fence = self.next_fence.wrapping_add(1);

        let pa = phys.as_u64();
        self.cmds[self.len] = PspGfxCmd {
            cmd_id,
            buf_phy_addr_lo: pa as u32,
            buf_phy_addr_hi: (pa >> 32) as u32,
            buf_size: size,
            fw_type,
            flags,
            fence_value: fence,
            status: 0,
        };
        self.len += 1;
        Ok(fence)
    }

    /// Appends `PSP_CMD_LOAD_TOC` to load the PSP Table of Contents from `toc_phys`.
    pub fn push_load_toc(&mut self, toc_phys: PhysAddr, toc_size: u32) -> Result<u32, HalError> {
        self.push_cmd(PSP_CMD_LOAD_TOC, toc_phys, toc_size, 0, 0)
    }

    /// Appends `PSP_CMD_SETUP_TMR` to allocate and protect the Trusted Memory Region.
    pub fn push_setup_tmr(&mut self, tmr_phys: PhysAddr, tmr_size: u32) -> Result<u32, HalError> {
        // TMR physical base must be 1 MiB aligned on AMD PSP v13/v14.
        if (tmr_phys.as_u64() & 0xF_FFFF) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        self.push_cmd(PSP_CMD_SETUP_TMR, tmr_phys, tmr_size, 0, 0)
    }

    /// Appends `PSP_CMD_LOAD_IP_FW` for an IP firmware blob (`GcPfp`, `GcMe`, `GcMec`, `GcRlc`, `GcMes`, `Sdma`).
    pub fn push_load_ip_fw(
        &mut self,
        kind: AmdFwKind,
        fw_phys: PhysAddr,
        fw_size: u32,
    ) -> Result<u32, HalError> {
        if matches!(kind, AmdFwKind::PspToc) {
            return self.push_load_toc(fw_phys, fw_size);
        }
        self.push_cmd(PSP_CMD_LOAD_IP_FW, fw_phys, fw_size, kind.psp_fw_type(), 0)
    }

    /// Builds a hardware 32-byte `PspRingEntry` pointing at command `index` in DMA memory.
    pub fn build_ring_entry(
        &self,
        index: usize,
        cmd_buf_phys: PhysAddr,
        fence_phys: PhysAddr,
    ) -> Option<PspRingEntry> {
        let cmd = self.cmds.get(index)?;
        if index >= self.len {
            return None;
        }
        let cb = cmd_buf_phys.as_u64();
        let fp = fence_phys.as_u64();
        Some(PspRingEntry {
            cmd_buf_addr_lo: cb as u32,
            cmd_buf_addr_hi: (cb >> 32) as u32,
            fence_value: cmd.fence_value,
            fence_addr_lo: fp as u32,
            fence_addr_hi: (fp >> 32) as u32,
            reserved: [0; 3],
        })
    }

    /// Builds the full standard GFX11.5 / GFX12 PSP boot sequence:
    /// `LOAD_TOC` -> `SETUP_TMR` -> each `LOAD_IP_FW`.
    pub fn build_gfx_boot(
        toc_phys: PhysAddr,
        toc_size: u32,
        tmr_phys: PhysAddr,
        tmr_size: u32,
        ip_fws: &[(AmdFwKind, PhysAddr, u32)],
    ) -> Result<Self, HalError> {
        let mut seq = Self::new();
        seq.push_load_toc(toc_phys, toc_size)?;
        seq.push_setup_tmr(tmr_phys, tmr_size)?;
        for &(kind, phys, size) in ip_fws {
            seq.push_load_ip_fw(kind, phys, size)?;
        }
        Ok(seq)
    }
}
