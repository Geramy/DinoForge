use crate::types::{
    AbiSlice, EarlyUartKind, FingerprintMode, FirmwareTableKind, FramebufferInfo, MemoryRegion,
};

/// ASCII "DINOFORG" in big-endian byte order.
pub const BOOT_INFO_MAGIC: u64 = 0x4449_4E4F_464F_5247;
pub const BOOT_INFO_ABI_VERSION: u32 = 1;

/// Strictly `#[repr(C)]` POD boot handoff structure populated by `boot/` and passed to the
/// higher-half kernel entry point.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BootInfo {
    pub magic: u64,
    pub abi_version: u32,
    pub struct_size: u32,

    pub hw_fingerprint: [u8; 32],
    pub fingerprint_mode: FingerprintMode,
    pub fingerprint_matched: u8,
    pub _pad0: [u8; 3],

    pub page_size: u64,
    pub hhdm_offset: u64,
    pub kernel_phys_base: u64,
    pub kernel_virt_base: u64,
    pub kernel_size: u64,

    pub memory_map: AbiSlice<MemoryRegion>,
    pub firmware_table_kind: FirmwareTableKind,
    pub _pad1: u32,
    pub firmware_table_phys: u64,

    pub has_framebuffer: u8,
    pub _pad2: [u8; 7],
    pub framebuffer: FramebufferInfo,

    pub boot_volume_guid: [u8; 16],
    pub initrd_phys_base: u64,
    pub initrd_size: u64,
    pub binpack_phys_base: u64,
    pub binpack_size: u64,

    pub early_uart_base: u64,
    pub early_uart_kind: EarlyUartKind,
    pub _pad3: u32,
}

impl BootInfo {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.magic != BOOT_INFO_MAGIC {
            return Err("invalid BootInfo magic");
        }
        if self.abi_version != BOOT_INFO_ABI_VERSION {
            return Err("unsupported BootInfo ABI version");
        }
        if self.struct_size as usize != core::mem::size_of::<Self>() {
            return Err("BootInfo struct_size mismatch");
        }
        Ok(())
    }

    pub fn framebuffer(&self) -> Option<&FramebufferInfo> {
        if self.has_framebuffer != 0 && self.framebuffer.virt_base != 0 {
            Some(&self.framebuffer)
        } else {
            None
        }
    }

    pub const fn has_boot_log_handoff(&self) -> bool {
        (self._pad3 & crate::boot_log::BOOT_INFO_FLAG_BOOT_LOG) != 0
    }

    pub fn set_boot_log_handoff(&mut self) {
        self._pad3 |= crate::boot_log::BOOT_INFO_FLAG_BOOT_LOG;
    }

    pub const fn has_dram_opp_handoff(&self) -> bool {
        (self._pad3 & crate::dram_opp::BOOT_INFO_FLAG_DRAM_OPP) != 0
    }

    pub fn set_dram_opp_handoff(&mut self) {
        self._pad3 |= crate::dram_opp::BOOT_INFO_FLAG_DRAM_OPP;
    }
}
