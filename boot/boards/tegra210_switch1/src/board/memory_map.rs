//! Switch 1 final physical handoff map. The recovery page remains reserved.

use super::{BoardMemoryRegion, Tegra210Board};
use crate::el3_psci::{RESIDENT_EL3_MONITOR_BASE, RESIDENT_EL3_RESERVED_SIZE};
use crate::recovery_mailbox::{MAILBOX_PHYS, MAILBOX_RESERVED_BYTES};
use runtime_abi::MemoryKind;

pub(super) fn snapshot(
    board: &Tegra210Board<'_>,
    out: &mut [BoardMemoryRegion],
) -> Result<usize, &'static str> {
    let mut idx = 0usize;
    let push =
        |out: &mut [BoardMemoryRegion], i: &mut usize, base, len, kind, usable, ram, mmio| {
            if len > 0 && *i < out.len() {
                out[*i] = BoardMemoryRegion {
                    base,
                    len,
                    kind,
                    is_usable_ram: usable,
                    is_ram_backed: ram,
                    is_mmio: mmio,
                };
                *i += 1;
            }
        };
    let fb_span = board.framebuffer.map(|fb| {
        let start = fb.phys_base & !0x1F_FFFF;
        let end =
            (fb.phys_base.saturating_add(fb.size_bytes.max(0x20_0000)) + 0x1F_FFFF) & !0x1F_FFFF;
        (start, end)
    });
    let push_usable = |out: &mut [BoardMemoryRegion], i: &mut usize, base: u64, end: u64| {
        if let Some((fb_s, fb_e)) = fb_span
            && fb_s < end
            && fb_e > base
        {
            if fb_s > base {
                push(
                    out,
                    i,
                    base,
                    fb_s - base,
                    MemoryKind::Usable,
                    true,
                    true,
                    false,
                );
            }
            if end > fb_e {
                push(
                    out,
                    i,
                    fb_e,
                    end - fb_e,
                    MemoryKind::Usable,
                    true,
                    true,
                    false,
                );
            }
        } else if end > base {
            push(
                out,
                i,
                base,
                end - base,
                MemoryKind::Usable,
                true,
                true,
                false,
            );
        }
    };

    const TEGRA_STAGE1_POOL_END_OFF: u64 = 0x0800_0000;
    const MIN_MONITOR_RESERVE: u64 = 0x0001_0000;
    if board.dram_size_bytes > 0 {
        let dram_end = board.dram_base.saturating_add(board.dram_size_bytes);
        if board.dram_base == RESIDENT_EL3_MONITOR_BASE
            && board.dram_size_bytes > TEGRA_STAGE1_POOL_END_OFF
        {
            let mailbox = u64::from(MAILBOX_PHYS);
            let mailbox_end = mailbox + u64::from(MAILBOX_RESERVED_BYTES);
            let reserved_end = board.dram_base + RESIDENT_EL3_RESERVED_SIZE;
            if board.dram_base <= mailbox && mailbox_end <= reserved_end {
                push(
                    out,
                    &mut idx,
                    board.dram_base,
                    mailbox - board.dram_base,
                    MemoryKind::Reserved,
                    false,
                    true,
                    false,
                );
                push(
                    out,
                    &mut idx,
                    mailbox,
                    u64::from(MAILBOX_RESERVED_BYTES),
                    MemoryKind::Reserved,
                    false,
                    true,
                    false,
                );
                push(
                    out,
                    &mut idx,
                    mailbox_end,
                    reserved_end - mailbox_end,
                    MemoryKind::Reserved,
                    false,
                    true,
                    false,
                );
            } else {
                push(
                    out,
                    &mut idx,
                    board.dram_base,
                    RESIDENT_EL3_RESERVED_SIZE,
                    MemoryKind::Reserved,
                    false,
                    true,
                    false,
                );
            }
            push(
                out,
                &mut idx,
                board.dram_base + RESIDENT_EL3_RESERVED_SIZE,
                TEGRA_STAGE1_POOL_END_OFF - RESIDENT_EL3_RESERVED_SIZE,
                MemoryKind::BootloaderReclaimable,
                false,
                true,
                false,
            );
            push_usable(
                out,
                &mut idx,
                board.dram_base + TEGRA_STAGE1_POOL_END_OFF,
                dram_end,
            );
        } else if board.dram_size_bytes > MIN_MONITOR_RESERVE {
            push(
                out,
                &mut idx,
                board.dram_base,
                MIN_MONITOR_RESERVE,
                MemoryKind::Reserved,
                false,
                true,
                false,
            );
            push_usable(
                out,
                &mut idx,
                board.dram_base + MIN_MONITOR_RESERVE,
                dram_end,
            );
        } else {
            push(
                out,
                &mut idx,
                board.dram_base,
                board.dram_size_bytes,
                MemoryKind::Reserved,
                false,
                true,
                false,
            );
        }
    }
    if let Some((fb_s, fb_e)) = fb_span {
        push(
            out,
            &mut idx,
            fb_s,
            fb_e - fb_s,
            MemoryKind::Framebuffer,
            false,
            true,
            false,
        );
    }
    for base in [
        board.cfg.car_base,
        board.cfg.pmc_base,
        board.cfg.mc_base,
        board.cfg.emc_base,
        board.cfg.sdmmc_base,
        board.cfg.dc_base,
        board.cfg.dsi_base,
        board.aux.gicd_base,
        board.aux.gicc_base,
        board.aux.uart_base,
    ] {
        if base != 0 {
            push(
                out,
                &mut idx,
                base & !0xFFF,
                0x1_0000,
                MemoryKind::Mmio,
                false,
                false,
                true,
            );
        }
    }
    for i in 1..idx {
        let (key, mut j) = (out[i], i);
        while j > 0 && out[j - 1].base > key.base {
            out[j] = out[j - 1];
            j -= 1;
        }
        out[j] = key;
    }
    let mut w = 0usize;
    for r in 0..idx {
        let cur = out[r];
        if w > 0
            && cur.is_mmio
            && out[w - 1].is_mmio
            && cur.base <= out[w - 1].base.saturating_add(out[w - 1].len)
        {
            let end = out[w - 1]
                .base
                .saturating_add(out[w - 1].len)
                .max(cur.base.saturating_add(cur.len));
            out[w - 1].len = end - out[w - 1].base;
            continue;
        }
        out[w] = cur;
        w += 1;
    }
    Ok(w)
}
