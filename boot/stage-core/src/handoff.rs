//! `runtime_abi::BootInfo` and `BootVerifyHandoff` builders and kernel jump helpers.

use runtime_abi::{
    AbiSlice, BOOT_INFO_ABI_VERSION, BOOT_INFO_MAGIC, BOOT_LOG_HANDOFF_PAGES,
    BOOT_LOG_HANDOFF_VADDR, BootInfo, DRAM_OPP_HANDOFF_PAGES, DRAM_OPP_HANDOFF_VADDR,
    EarlyUartKind, FingerprintMode, FirmwareTableKind, FramebufferInfo, MemoryRegion,
};

use crate::board::{BoardMemoryRegion, KernelJumpArgs, PhysSlice, PlatformBootBoard};
use crate::elf_load::ElfLoadLayout;
use crate::paging::{PTE_NO_EXECUTE, PageTableBuilder};
use crate::pki_verify::{BOOT_VERIFY_HANDOFF_VADDR, BootVerifyHandoff, BootVerifyOutcome};

/// Inputs required to construct a validated [`BootInfo`] handoff record.
pub struct BootInfoParams<'a> {
    pub hw_fingerprint: [u8; 32],
    pub fingerprint_mode: FingerprintMode,
    pub fingerprint_matched: bool,
    pub verify_outcome: &'a BootVerifyOutcome,
    pub page_size: u64,
    pub hhdm_offset: u64,
    pub kernel_layout: ElfLoadLayout,
    pub memory_map_virt: u64,
    pub memory_map_len: usize,
    pub firmware_table: (FirmwareTableKind, u64),
    pub framebuffer: Option<FramebufferInfo>,
    pub boot_volume_guid: [u8; 16],
    pub initrd: Option<PhysSlice>,
    pub binpack: Option<PhysSlice>,
    pub early_uart: (u64, EarlyUartKind),
    pub has_boot_log_handoff: bool,
    pub has_dram_opp_handoff: bool,
}

/// Maps the board's 64 KiB (`BOOT_LOG_HANDOFF_PAGES`) `DFBLOG01` early boot-log ring read-only
/// (`R--`, NX) at [`BOOT_LOG_HANDOFF_VADDR`] when supplied by the board.
pub fn stage_boot_log_handoff<B: PlatformBootBoard>(
    board: &B,
    pt: &mut PageTableBuilder,
) -> Result<bool, &'static str> {
    let Some(phys_base) = board.early_boot_log_phys() else {
        return Ok(false);
    };
    let page_size = board.page_size();
    for i in 0..BOOT_LOG_HANDOFF_PAGES {
        let off = (i as u64) * page_size;
        pt.map_4k(BOOT_LOG_HANDOFF_VADDR + off, phys_base + off, PTE_NO_EXECUTE)?;
    }
    Ok(true)
}

/// Maps the board's 64 KiB (`DRAM_OPP_HANDOFF_PAGES`) `DFEMC001` DRAM OPP table read-only
/// (`R--`, NX) at [`DRAM_OPP_HANDOFF_VADDR`] when supplied by the board.
pub fn stage_dram_opp_handoff<B: PlatformBootBoard>(
    board: &B,
    pt: &mut PageTableBuilder,
) -> Result<bool, &'static str> {
    let Some(phys_base) = board.dram_opp_handoff_phys() else {
        return Ok(false);
    };
    let page_size = board.page_size();
    for i in 0..DRAM_OPP_HANDOFF_PAGES {
        let off = (i as u64) * page_size;
        pt.map_4k(DRAM_OPP_HANDOFF_VADDR + off, phys_base + off, PTE_NO_EXECUTE)?;
    }
    Ok(true)
}

/// Allocates one page, writes [`BootVerifyHandoff`], and maps it read-only (`R--`) at
/// [`BOOT_VERIFY_HANDOFF_VADDR`].
pub fn stage_verify_handoff<B: PlatformBootBoard>(
    board: &mut B,
    pt: &mut PageTableBuilder,
    outcome: &BootVerifyOutcome,
) -> Result<u64, &'static str> {
    let phys = board.alloc_zeroed_pages(1)?;
    let handoff = BootVerifyHandoff::from_outcome(outcome);
    unsafe {
        let ptr = board.phys_to_ptr(phys) as *mut BootVerifyHandoff;
        core::ptr::write(ptr, handoff);
    }
    pt.map_4k(BOOT_VERIFY_HANDOFF_VADDR, phys, PTE_NO_EXECUTE)?;
    Ok(phys)
}

/// Converts board memory descriptors into [`MemoryRegion`] records at `regions_phys`.
pub fn write_exit_memory_map<B: PlatformBootBoard>(
    board: &B,
    regions_phys: u64,
    max_regions: usize,
    final_map: &[BoardMemoryRegion],
) -> usize {
    let count = final_map.len().min(max_regions);
    let out = unsafe {
        core::slice::from_raw_parts_mut(board.phys_to_ptr(regions_phys) as *mut MemoryRegion, count)
    };
    for (dst, src) in out.iter_mut().zip(final_map.iter()) {
        *dst = MemoryRegion {
            base: src.base,
            len: src.len,
            kind: src.kind,
            _pad: 0,
        };
    }
    count
}

/// Constructs and validates [`BootInfo`], then writes it to `boot_info_phys`.
pub fn build_and_write_boot_info<B: PlatformBootBoard>(
    board: &B,
    boot_info_phys: u64,
    params: &BootInfoParams<'_>,
) -> Result<BootInfo, &'static str> {
    let (initrd_phys_base, initrd_size) = match params.initrd {
        Some(s) => (s.phys_addr, s.len as u64),
        None => (0, 0),
    };
    let (binpack_phys_base, binpack_size) = match params.binpack {
        Some(s) => (s.phys_addr, s.len as u64),
        None => (0, 0),
    };

    let mut boot_info = BootInfo {
        magic: BOOT_INFO_MAGIC,
        abi_version: BOOT_INFO_ABI_VERSION,
        struct_size: core::mem::size_of::<BootInfo>() as u32,
        hw_fingerprint: params.hw_fingerprint,
        fingerprint_mode: params.fingerprint_mode,
        fingerprint_matched: u8::from(params.fingerprint_matched),
        _pad0: [
            params.verify_outcome.status as u8,
            u8::from(params.verify_outcome.signature_present),
            params.verify_outcome.policy as u8,
        ],
        page_size: params.page_size,
        hhdm_offset: params.hhdm_offset,
        kernel_phys_base: params.kernel_layout.first_phys,
        kernel_virt_base: params.kernel_layout.min_va,
        kernel_size: params
            .kernel_layout
            .max_va
            .saturating_sub(params.kernel_layout.min_va),
        memory_map: AbiSlice::from_raw(params.memory_map_virt, params.memory_map_len as u64),
        firmware_table_kind: params.firmware_table.0,
        _pad1: 0,
        firmware_table_phys: params.firmware_table.1,
        has_framebuffer: u8::from(params.framebuffer.is_some()),
        _pad2: [0; 7],
        framebuffer: params.framebuffer.unwrap_or_else(FramebufferInfo::empty),
        boot_volume_guid: params.boot_volume_guid,
        initrd_phys_base,
        initrd_size,
        binpack_phys_base,
        binpack_size,
        early_uart_base: params.early_uart.0,
        early_uart_kind: params.early_uart.1,
        _pad3: 0,
    };
    if params.has_boot_log_handoff {
        boot_info.set_boot_log_handoff();
    }
    if params.has_dram_opp_handoff {
        boot_info.set_dram_opp_handoff();
    }
    boot_info.validate()?;

    unsafe {
        let ptr = board.phys_to_ptr(boot_info_phys) as *mut BootInfo;
        core::ptr::write(ptr, boot_info);
    }
    Ok(boot_info)
}

/// Transfers control to the loaded kernel entry point `_start(boot_info: *const BootInfo)`.
pub fn jump_to_kernel_entry<B: PlatformBootBoard>(
    board: &mut B,
    args: &KernelJumpArgs,
) -> Result<(), &'static str> {
    board.jump_to_kernel(args)
}
