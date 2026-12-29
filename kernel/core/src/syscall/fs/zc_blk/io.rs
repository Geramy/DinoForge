//! Zero-copy RX page-flip reads for `VmoMapFile`, demand faults, and page-aligned `FsRead`.

use core::sync::atomic::Ordering;

use drv_nvme::NvmeZcError;
use drv_virtio_blk::VirtioBlkZcError;
use kernel_dino_fs::{
    BLOCK_SIZE, DinoCrc32cStream, DinoExtentPlan, DinoFs, SECTORS_PER_BLOCK, crc32c,
};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    ZC_PAGE_SIZE, ZC_USER_RW_FLAGS, ZcBlockReadCompletion, ZeroCopyBlockChannel,
};
use kernel_hal::{Arch, FrameAllocator, HalError, PageFlags, PageTable, PhysAddr, VirtAddr};

use super::{
    ActiveBlkKind, KernelZcIrqWakeSink, ZC_BLK_RUNTIME, ZC_BLK_RX_WAKE_BASE, ZC_CRC_CHECKS_TOTAL,
    ZC_FS_READS_TOTAL, ZC_FS_READ_MAPPED_FN, ZC_RX_SEQ, ZC_VMO_READS_TOTAL, ZcBlkRuntime,
    wait_for_zc_ipc,
};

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

/// Zero-copy 4 KiB page-in into `user_va` from a pre-resolved `DinoExtentPlan`.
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
) -> Result<Option<(PhysAddr, u32)>, HalError> {
    if (file_off & 0xFFF) != 0 || (user_va.as_u64() & 0xFFF) != 0 {
        return Ok(None);
    }
    if plan.protection_class == 4
        || file_off.saturating_add(BLOCK_SIZE as u64) > plan.size_bytes as u64
    {
        return Ok(None);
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
            || !wait_for_zc_ipc::<A>(ZC_BLK_RX_WAKE_BASE | wait_chan, &ZC_RX_SEQ, seq_now)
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
        let poll_res = {
            let mut rt = ZC_BLK_RUNTIME.lock();
            let ZcBlkRuntime {
                ref mut nvme,
                ref mut virtio_blk,
                ref mut iommu,
                hhdm_offset,
                ..
            } = *rt;
            match kind {
                ActiveBlkKind::Nvme => match nvme.as_mut() {
                    Some(ch) => poll_one_rx(ch, iommu, hhdm_offset, user_va, user_flags, pt, alloc),
                    None => Ok(None),
                },
                ActiveBlkKind::VirtioBlk => match virtio_blk.as_mut() {
                    Some(ch) => poll_one_rx(ch, iommu, hhdm_offset, user_va, user_flags, pt, alloc),
                    None => Ok(None),
                },
                ActiveBlkKind::None => Ok(None),
            }
        };
        match poll_res {
            Ok(Some(c)) => break c,
            Ok(None) => {
                if !irq_wait
                    || !wait_for_zc_ipc::<A>(ZC_BLK_RX_WAKE_BASE | channel_id, &ZC_RX_SEQ, seq_cursor)
                {
                    return Ok(None);
                }
                seq_cursor = ZC_RX_SEQ.load(Ordering::Acquire);
            }
            Err(e) => return Err(e),
        }
    };

    if comp.dma.replaced_user_pa.is_some() {
        A::PageTable::flush_page_local(user_va);
        A::flush_tlb_shootdown_ipi();
    }
    let (hhdm, recycled) = {
        let mut rt = ZC_BLK_RUNTIME.lock();
        let hhdm = rt.hhdm_offset;
        if let Some(old_pa) = comp.dma.replaced_user_pa {
            let pushed = match kind {
                ActiveBlkKind::Nvme => rt
                    .nvme
                    .as_mut()
                    .is_some_and(|ch| ch.inner.recycle_page_to_rx_pool(old_pa, hhdm)),
                ActiveBlkKind::VirtioBlk => rt
                    .virtio_blk
                    .as_mut()
                    .is_some_and(|ch| ch.inner.recycle_page_to_rx_pool(old_pa, hhdm)),
                ActiveBlkKind::None => false,
            };
            (hhdm, pushed)
        } else {
            (hhdm, true)
        }
    };
    if !recycled && let Some(old_pa) = comp.dma.replaced_user_pa {
        alloc.dealloc_frame(old_pa);
    }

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

/// Zero-copy 4 KiB page-in into `user_va` via active `ZeroCopyBlockChannel` + `DinoExtentPlan`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn try_zc_read_vmo_page<A: Arch, PT: PageTable, FA: FrameAllocator>(
    fs: &DinoFs,
    path: &str,
    file_off: u64,
    user_va: VirtAddr,
    user_flags: PageFlags,
    pt: &mut PT,
    alloc: &mut FA,
    crc_stream: Option<&mut DinoCrc32cStream>,
) -> Result<Option<PhysAddr>, HalError> {
    if (file_off & 0xFFF) != 0 || (user_va.as_u64() & 0xFFF) != 0 {
        return Ok(None);
    }
    let Ok(plan) = fs.file_extent_plan(path) else {
        return Ok(None);
    };
    let verify_whole = crc_stream.is_none() && plan.size_bytes as usize == BLOCK_SIZE && file_off == 0;
    let Some((pa, page_crc)) = try_zc_read_page_from_plan::<A, _, _>(
        &plan, file_off, user_va, user_flags, pt, alloc, crc_stream,
    )? else {
        return Ok(None);
    };
    if verify_whole {
        fs.mark_verified_if_crc_matches(&plan, page_crc)?;
    }
    Ok(Some(pa))
}

pub(crate) fn record_zc_vmo_read_hit() {
    ZC_VMO_READS_TOTAL.fetch_add(1, Ordering::Relaxed);
}

pub(super) fn try_zc_fs_read_mapped_for_arch<A: Arch>(
    fs: &DinoFs,
    name: &str,
    read_offset: usize,
    buf_va: u64,
    buf_len: usize,
    alloc_ptr: usize,
) -> Option<usize> {
    if buf_len < BLOCK_SIZE || (buf_va & 0xFFF) != 0 || (read_offset & 0xFFF) != 0 || alloc_ptr == 0
    {
        return None;
    }
    let plan = fs.file_extent_plan(name).ok()?;
    if plan.protection_class == 4 {
        return None;
    }
    let avail = (plan.size_bytes as usize).saturating_sub(read_offset);
    let full_pages = avail.min(buf_len) / BLOCK_SIZE;
    if full_pages == 0 {
        return None;
    }
    let mut pt = A::active_page_table();
    if !(0..full_pages)
        .all(|p| pt.translate(VirtAddr::new(buf_va + (p * BLOCK_SIZE) as u64)).is_some())
    {
        return None;
    }
    let alloc_ref = unsafe { &*(alloc_ptr as *const crate::mm::frame::BitmapFrameAllocator) };
    let mut alloc = crate::mm::frame::LockedFrameAllocator(alloc_ref);
    let mut crc_stream = DinoCrc32cStream::new();
    let mut zc_done = 0usize;
    for p in 0..full_pages {
        let off = read_offset + p * BLOCK_SIZE;
        let uva = VirtAddr::new(buf_va + (p * BLOCK_SIZE) as u64);
        match try_zc_read_vmo_page::<A, _, _>(
            fs,
            name,
            off as u64,
            uva,
            ZC_USER_RW_FLAGS,
            &mut pt,
            &mut alloc,
            Some(&mut crc_stream),
        ) {
            Ok(Some(_)) => zc_done += BLOCK_SIZE,
            _ => break,
        }
    }
    if zc_done == 0 {
        return None;
    }
    if read_offset == 0 && zc_done == plan.size_bytes as usize {
        let _ = fs.mark_verified_if_crc_matches(&plan, crc_stream.finalize());
    }
    ZC_FS_READS_TOTAL.fetch_add(1, Ordering::Relaxed);
    Some(zc_done)
}

pub(crate) fn try_zc_fs_read_mapped(
    fs: &DinoFs,
    name: &str,
    read_offset: usize,
    buf_va: u64,
    buf_len: usize,
    alloc_ptr: usize,
) -> Option<usize> {
    let addr = ZC_FS_READ_MAPPED_FN.load(Ordering::Acquire);
    if addr == 0 {
        return None;
    }
    let f: fn(&DinoFs, &str, usize, u64, usize, usize) -> Option<usize> =
        unsafe { core::mem::transmute(addr as usize) };
    f(fs, name, read_offset, buf_va, buf_len, alloc_ptr)
}

pub fn try_zc_fs_read_mapped_io(
    name: &str,
    read_offset: usize,
    buf_va: u64,
    buf_len: usize,
    alloc_ptr: usize,
) -> Option<usize> {
    if buf_len < BLOCK_SIZE || (buf_va & 0xFFF) != 0 || (read_offset & 0xFFF) != 0 || alloc_ptr == 0
    {
        return None;
    }
    let avail_pages = super::super::fs_io::fs_stat_file(name)
        .map(|(sz, _, _)| (sz as usize).saturating_sub(read_offset) / BLOCK_SIZE)
        .unwrap_or(0);
    let check_pages = (buf_len / BLOCK_SIZE).min(avail_pages);
    if check_pages == 0 {
        return None;
    }
    let task_mm = {
        let cpu = crate::state::current_cpu_id_u16();
        let sched = crate::state::SCHEDULER.lock();
        sched
            .current_task(cpu)
            .and_then(|idx| sched.task(idx))
            .and_then(|tcb| tcb.mm.clone())
    };
    let st = crate::state::SYSCALL_STATE.lock();
    let proc_mm = task_mm.or_else(|| st.active_mm.clone());
    let mm_g = proc_mm.as_ref().map(|m| m.lock());
    let (aspace, shared_ro, mapped_vmos) = if let Some(ref g) = mm_g {
        (&g.demand_aspace, &g.shared_ro_vas, &g.mapped_vmos)
    } else {
        (&st.demand_aspace, &st.shared_ro_va_map, &st.va_to_vmo)
    };
    for p in 0..check_pages {
        let page = buf_va.saturating_add((p * BLOCK_SIZE) as u64);
        let Some(vma) = aspace.find_vma(page) else {
            return None;
        };
        if (vma.flags & runtime_abi::syscall::PROT_W) == 0
            || vma.violates_wx()
            || vma.is_shared_ro
            || shared_ro.contains_key(&page)
            || mapped_vmos
                .iter()
                .any(|(&vbase, &(_, vlen, _))| page >= vbase && page < vbase.saturating_add(vlen))
        {
            return None;
        }
    }
    super::super::fs_io::with_fs_ref(|fs_opt| {
        let fs = fs_opt?;
        try_zc_fs_read_mapped(fs, name, read_offset, buf_va, buf_len, alloc_ptr)
    })
}
