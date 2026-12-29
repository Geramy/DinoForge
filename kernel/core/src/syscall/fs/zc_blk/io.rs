//! Zero-copy RX page-flip reads for `VmoMapFile`, demand faults, and page-aligned `FsRead`.

use core::sync::atomic::Ordering;

use drv_nvme::NvmeZcError;
use drv_virtio_blk::VirtioBlkZcError;
use kernel_dino_fs::{
    BLOCK_SIZE, DinoCrc32cStream, DinoExtentPlan, SECTORS_PER_BLOCK, crc32c,
};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{ZC_PAGE_SIZE, ZcBlockReadCompletion, ZeroCopyBlockChannel};
use kernel_hal::{Arch, FrameAllocator, HalError, PageFlags, PageTable, PhysAddr, VirtAddr};

use super::{
    ActiveBlkKind, KernelZcIrqWakeSink, ZC_BLK_RUNTIME, ZC_BLK_RX_WAKE_BASE, ZC_CRC_CHECKS_TOTAL,
    ZC_RX_SEQ, ZcBlkRuntime, wait_for_zc_ipc,
};
use crate::state::ProcessMm;
use crate::sync::SpinLock;

struct RxInFlightGuard {
    channel_id: u32,
    active: bool,
}

impl Drop for RxInFlightGuard {
    fn drop(&mut self) {
        if self.active {
            ZC_BLK_RUNTIME.lock().rx_in_flight = false;
            KernelZcIrqWakeSink.wake_rx_waiters(self.channel_id as usize);
        }
    }
}

fn stage_one_rx<B: ZeroCopyBlockChannel>(
    ch: &mut B,
    cursor: &mut usize,
    lba: u64,
    sectors_per_block: u16,
) -> Result<(), HalError> {
    let cap = ch.ring_capacity().max(1);
    let slot_idx = *cursor % cap;
    ch.stage_read_lba(slot_idx, lba, sectors_per_block)
        .map_err(|_| HalError::Unsupported)?;
    *cursor = (slot_idx + 1) % cap;
    Ok(())
}

fn poll_one_rx<B, PT, FA>(
    ch: &mut B,
    iommu: &mut B::IommuDev,
    hhdm: u64,
    user_va: VirtAddr,
    user_flags: PageFlags,
    pt: &mut PT,
    alloc: &mut FA,
) -> Result<Option<ZcBlockReadCompletion>, HalError>
where
    B: ZeroCopyBlockChannel,
    PT: PageTable,
    FA: FrameAllocator,
{
    ch.complete_read_to_vmo_page(0, user_va, user_flags, hhdm, None, crc32c, pt, alloc, iommu)
        .map_err(|_| HalError::Unsupported)
}

fn recycle_or_free_rx_frame<FA: FrameAllocator>(
    kind: ActiveBlkKind,
    pa: PhysAddr,
    alloc: &mut FA,
) {
    let recycled = {
        let mut rt = ZC_BLK_RUNTIME.lock();
        let hhdm = rt.hhdm_offset;
        match kind {
            ActiveBlkKind::Nvme => rt
                .nvme
                .as_mut()
                .is_some_and(|ch| ch.inner.recycle_page_to_rx_pool(pa, hhdm)),
            ActiveBlkKind::VirtioBlk => rt
                .virtio_blk
                .as_mut()
                .is_some_and(|ch| ch.inner.recycle_page_to_rx_pool(pa, hhdm)),
            ActiveBlkKind::None => false,
        }
    };
    if !recycled {
        alloc.dealloc_frame(pa);
    }
}

/// Zero-copy 4 KiB page-in into `user_va` from a pre-resolved `DinoExtentPlan`.
/// Caller MUST NOT hold `SYSCALL_STATE`, `FS_IO_STATE`, or `proc_mm` locks.
/// When `replace_existing_pte` is `false` (demand faults / `VmoMapFile`), an already-mapped PTE
/// at `user_va` is NEVER overwritten, zeroed, recycled, or freed (`Ok(None)` is returned instead).
/// Returns `(flipped_phys_addr, plaintext_crc32c)` on zero-copy completion.
#[allow(clippy::too_many_arguments)]
pub(crate) fn try_zc_read_page_from_plan<A: Arch, PT: PageTable, FA: FrameAllocator>(
    plan: &DinoExtentPlan,
    file_off: u64,
    user_va: VirtAddr,
    user_flags: PageFlags,
    pt: &mut PT,
    alloc: &mut FA,
    crc_stream: Option<&mut DinoCrc32cStream>,
    proc_mm: Option<&SpinLock<ProcessMm>>,
    replace_existing_pte: bool,
) -> Result<Option<(PhysAddr, u32)>, HalError> {
    if (file_off & 0xFFF) != 0 || (user_va.as_u64() & 0xFFF) != 0 {
        return Ok(None);
    }
    if plan.protection_class == 4
        || file_off.saturating_add(BLOCK_SIZE as u64) > plan.size_bytes as u64
    {
        return Ok(None);
    }
    if !replace_existing_pte {
        let _mm_g = proc_mm.map(|m| m.lock());
        if pt.translate(user_va).is_some() {
            return Ok(None);
        }
    }
    let Some(phys_block) = plan.logical_to_physical_block(file_off / (BLOCK_SIZE as u64)) else {
        return Ok(None);
    };
    let lba = phys_block * SECTORS_PER_BLOCK;

    let (kind, irq_wait, seq_before) = loop {
        let seq_now = ZC_RX_SEQ.load(Ordering::Acquire);
        let (wait_chan, irq_wait_now) = {
            let mut rt = ZC_BLK_RUNTIME.lock();
            if !rt.io_ready {
                return Ok(None);
            }
            let kind = rt.active_kind();
            if kind == ActiveBlkKind::None {
                return Ok(None);
            }
            let chan = if kind == ActiveBlkKind::Nvme { 0 } else { 1 };
            if !rt.rx_in_flight {
                rt.rx_in_flight = true;
                let stage_res = match kind {
                    ActiveBlkKind::Nvme => {
                        let mut cur = rt.nvme_rx_cursor;
                        let res = rt.nvme.as_mut().map(|ch| {
                            let s = (ZC_PAGE_SIZE / ch.sector_size_bytes().max(512) as usize) as u16;
                            stage_one_rx(ch, &mut cur, lba, s)
                        });
                        rt.nvme_rx_cursor = cur;
                        res
                    }
                    ActiveBlkKind::VirtioBlk => {
                        let mut cur = rt.virtio_rx_cursor;
                        let res = rt.virtio_blk.as_mut().map(|ch| {
                            let s = (ZC_PAGE_SIZE / ch.sector_size_bytes().max(512) as usize) as u16;
                            stage_one_rx(ch, &mut cur, lba, s)
                        });
                        rt.virtio_rx_cursor = cur;
                        res
                    }
                    ActiveBlkKind::None => None,
                };
                if !matches!(stage_res, Some(Ok(()))) {
                    rt.rx_in_flight = false;
                    return Ok(None);
                }
                break (kind, rt.irq_wait_enabled, seq_now);
            }
            (chan, rt.irq_wait_enabled)
        };
        if !irq_wait_now
            || !wait_for_zc_ipc::<A>(ZC_BLK_RX_WAKE_BASE | wait_chan, &ZC_RX_SEQ, seq_now, proc_mm)
        {
            return Ok(None);
        }
    };

    let channel_id = if kind == ActiveBlkKind::Nvme { 0 } else { 1 };
    let _rx_guard = RxInFlightGuard {
        channel_id,
        active: true,
    };
    let mut seq_cursor = seq_before;
    let comp = loop {
        let (poll_res, discarded_va) = {
            let _mm_g = proc_mm.map(|m| m.lock());
            let already_mapped = !replace_existing_pte && pt.translate(user_va).is_some();
            let target_va = if already_mapped {
                let mut found = None;
                for i in 0..16u64 {
                    let cand = VirtAddr::new(0x0000_7DFF_FFFF_F000u64 - i * (BLOCK_SIZE as u64));
                    if pt.translate(cand).is_none() {
                        found = Some(cand);
                        break;
                    }
                }
                let Some(scratch_va) = found else {
                    return Ok(None);
                };
                scratch_va
            } else {
                user_va
            };
            let mut rt = ZC_BLK_RUNTIME.lock();
            let ZcBlkRuntime {
                ref mut nvme,
                ref mut virtio_blk,
                ref mut iommu,
                hhdm_offset,
                ..
            } = *rt;
            let res = match kind {
                ActiveBlkKind::Nvme => match nvme.as_mut() {
                    Some(ch) => poll_one_rx(ch, iommu, hhdm_offset, target_va, user_flags, pt, alloc),
                    None => Ok(None),
                },
                ActiveBlkKind::VirtioBlk => match virtio_blk.as_mut() {
                    Some(ch) => poll_one_rx(ch, iommu, hhdm_offset, target_va, user_flags, pt, alloc),
                    None => Ok(None),
                },
                ActiveBlkKind::None => Ok(None),
            };
            (res, already_mapped.then_some(target_va))
        };
        match poll_res {
            Ok(Some(c)) => {
                if let Some(scratch_va) = discarded_va {
                    {
                        let _mm_g = proc_mm.map(|m| m.lock());
                        let _ = pt.unmap(scratch_va);
                        A::PageTable::flush_page_local(scratch_va);
                        A::flush_tlb_shootdown_ipi();
                    }
                    // Preserve existing `user_va` PTE intact; recycle our new RX frame cleanly.
                    recycle_or_free_rx_frame(kind, c.dma.phys_addr, alloc);
                    return Ok(None);
                }
                break c;
            }
            Ok(None) => {
                if !irq_wait
                    || !wait_for_zc_ipc::<A>(
                        ZC_BLK_RX_WAKE_BASE | channel_id,
                        &ZC_RX_SEQ,
                        seq_cursor,
                        proc_mm,
                    )
                {
                    return Ok(None);
                }
                seq_cursor = ZC_RX_SEQ.load(Ordering::Acquire);
            }
            Err(e) => return Err(e),
        }
    };

    if replace_existing_pte && let Some(old_pa) = comp.dma.replaced_user_pa {
        A::PageTable::flush_page_local(user_va);
        A::flush_tlb_shootdown_ipi();
        recycle_or_free_rx_frame(kind, old_pa, alloc);
    }
    let hhdm = ZC_BLK_RUNTIME.lock().hhdm_offset;

    let page_ptr = hhdm.wrapping_add(comp.dma.phys_addr.as_u64()) as *mut u8;
    let page_slice = unsafe { core::slice::from_raw_parts_mut(page_ptr, BLOCK_SIZE) };
    if !plan.is_fbe_plain() {
        plan.decrypt_dma_block(phys_block, page_slice)?;
    }
    if user_flags.executable {
        A::flush_icache_range(user_va.as_u64(), BLOCK_SIZE);
    }
    let page_crc = if plan.is_fbe_plain() {
        comp.crc32c
    } else {
        crc32c(page_slice)
    };
    if let Some(stream) = crc_stream {
        stream.update(page_slice);
    }

    ZC_CRC_CHECKS_TOTAL.fetch_add(1, Ordering::Relaxed);
    let _ = (NvmeZcError::LbaOutOfBounds, VirtioBlkZcError::LbaOutOfBounds);
    Ok(Some((comp.dma.phys_addr, page_crc)))
}

pub(crate) fn record_zc_vmo_read_hit() {
    super::ZC_VMO_READS_TOTAL.fetch_add(1, Ordering::Relaxed);
}
