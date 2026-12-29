//! Final Tegra210 handoff map. Later entries take precedence over earlier ones.

use alloc::vec::Vec;
use boot_stage_core::board::BoardMemoryRegion;
use runtime_abi::MemoryKind;

use super::Tegra210Board;

const LOW_DRAM_RESERVE_BYTES: u64 = 0x8_0000;
const LINKED_STAGE1_PHYS_BASE: u64 = 0x8008_0000;
const MMIO_APERTURE_BYTES: u64 = 0x1_0000;

fn add_region(
    regions: &mut Vec<BoardMemoryRegion>,
    base: u64,
    len: u64,
    kind: MemoryKind,
    is_ram_backed: bool,
    is_mmio: bool,
) -> Result<(), &'static str> {
    if len == 0 {
        return Ok(());
    }
    base.checked_add(len).ok_or("Tegra memory range overflows physical address")?;
    regions.push(BoardMemoryRegion {
        base, len, kind,
        is_usable_ram: kind == MemoryKind::Usable,
        is_ram_backed, is_mmio,
    });
    Ok(())
}

pub(super) fn snapshot(
    board: &Tegra210Board<'_>,
    out: &mut [BoardMemoryRegion],
) -> Result<usize, &'static str> {
    let mut regions = Vec::with_capacity(16);
    if board.dram_size_bytes != 0 {
        let dram_end = board.dram_base.checked_add(board.dram_size_bytes)
            .ok_or("Tegra DRAM range overflows physical address")?;
        add_region(&mut regions, board.dram_base, board.dram_size_bytes, MemoryKind::Usable, true, false)?;
        add_region(&mut regions, board.dram_base, board.dram_size_bytes.min(LOW_DRAM_RESERVE_BYTES),
            MemoryKind::Reserved, true, false)?;

        // Stage-1, its heap/stack, firmware tables, and other boot scratch remain reserved.
        // The page pool holds the kernel ELF segments, initrd, page tables and BootInfo.
        let fallback_stage1_base =
            board.dram_base.checked_add(LOW_DRAM_RESERVE_BYTES)
                .ok_or("Tegra Stage-1 fallback address overflows")?;
        let stage1_base = if (board.dram_base..board.aux.pool_phys_base).contains(&LINKED_STAGE1_PHYS_BASE) {
            LINKED_STAGE1_PHYS_BASE
        } else {
            fallback_stage1_base
        };
        let pool_size = u64::try_from(board.aux.pool_bytes)
            .map_err(|_| "Tegra page pool size overflows u64")?;
        let pool_end = board.aux.pool_phys_base.checked_add(pool_size)
            .ok_or("Tegra page pool end overflows physical address")?;
        if pool_size == 0 || stage1_base < board.dram_base || stage1_base >= board.aux.pool_phys_base
            || pool_end > dram_end {
            return Err("Tegra Stage-1 or page pool lies outside DRAM");
        }
        add_region(&mut regions, stage1_base, board.aux.pool_phys_base - stage1_base,
            MemoryKind::Reserved, true, false)?;
        add_region(&mut regions, board.aux.pool_phys_base, pool_size,
            MemoryKind::KernelAndModules, true, false)?;
    }

    if let Some(fb) = board.framebuffer {
        add_region(&mut regions, fb.phys_base, fb.size_bytes.max(0x20_0000),
            MemoryKind::Framebuffer, true, false)?;
    }
    for base in [
        board.cfg.car_base, board.cfg.pmc_base, board.cfg.mc_base, board.cfg.emc_base,
        board.cfg.sdmmc_base, board.cfg.dc_base, board.cfg.dsi_base,
        board.aux.gicd_base, board.aux.gicc_base, board.aux.uart_base,
    ] {
        if base != 0 {
            add_region(&mut regions, base & !0xFFF, MMIO_APERTURE_BYTES,
                MemoryKind::Mmio, false, true)?;
        }
    }

    let mut boundaries = Vec::with_capacity(regions.len() * 2);
    for region in &regions {
        boundaries.push(region.base);
        boundaries.push(region.base + region.len);
    }
    boundaries.sort_unstable();
    boundaries.dedup();

    let mut count = 0;
    for window in boundaries.windows(2) {
        let (base, end) = (window[0], window[1]);
        let Some(chosen) = regions.iter().rev()
            .find(|r| r.base <= base && end <= r.base + r.len) else { continue };
        if count != 0 {
            let prior: &mut BoardMemoryRegion = &mut out[count - 1];
            if prior.base + prior.len == base && prior.kind == chosen.kind
                && prior.is_ram_backed == chosen.is_ram_backed
                && prior.is_mmio == chosen.is_mmio {
                prior.len += end - base;
                continue;
            }
        }
        if count == out.len() {
            return Err("Tegra memory map output buffer too small");
        }
        out[count] = BoardMemoryRegion { base, len: end - base, ..*chosen };
        count += 1;
    }
    Ok(count)
}
