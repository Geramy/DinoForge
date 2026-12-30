//! Zero-copy `FsWrite` TX COW-pin submission, completion reclamation, and COW fault handler.

use core::sync::atomic::Ordering;

use crate::state::ProcessMm;
use crate::sync::SpinLock;
use kernel_dino_fs::{BLOCK_SIZE, DinoCrc32cStream, DinoExtentPlan, crc32c};
use kernel_driver_kit::zc_dma_crtp::ZC_USER_RW_FLAGS;
use kernel_hal::{Arch, FrameAllocator, HalError, PageFlags, PageTable, VirtAddr};

use super::{
    ActiveBlkKind, ZC_BLK_RUNTIME, ZC_BLK_TX_WAKE_BASE, ZC_COW_FAULTS_TOTAL,
    ZC_CRC_CHECKS_TOTAL, ZC_FS_WRITES_TOTAL, ZC_TX_SEQ, ZcBlkRuntime, wait_for_zc_ipc,
};

/// Resolves a user write fault against a page actively TX COW-pinned in `ZC_BLK_RUNTIME`.
pub(crate) fn try_handle_blk_tx_cow_fault<PT: PageTable, FA: FrameAllocator>(
    caller_pid: u32,
    fault_va: VirtAddr,
    user_rw_flags: PageFlags,
    hhdm_offset: u64,
    pt: &mut PT,
    alloc: &mut FA,
) -> bool {
    let mut rt = ZC_BLK_RUNTIME.lock();
    if let Some(tx_pid) = rt.active_tx_pid
        && tx_pid != caller_pid
    {
        return false;
    }
    let resolved = if let Some(ref mut ch) = rt.nvme {
        ch.handle_write_cow_fault(0, fault_va, user_rw_flags, hhdm_offset, pt, alloc)
            .is_ok()
    } else if let Some(ref mut ch) = rt.virtio_blk {
        ch.handle_write_cow_fault(0, fault_va, user_rw_flags, hhdm_offset, pt, alloc)
            .is_ok()
    } else {
        false
    };
    if resolved {
        ZC_COW_FAULTS_TOTAL.fetch_add(1, Ordering::Relaxed);
        rt.stats.zc_cow_faults = rt.stats.zc_cow_faults.saturating_add(1);
    }
    resolved
}

/// Submits and completes a zero-copy page-aligned `FsWrite` using TX COW-pin (`0` bounce copies)
/// over `plan`, returning `(whole_file_crc32c, aead_tag)` when all blocks complete cleanly.
/// Caller MUST NOT hold `SYSCALL_STATE`, `FS_IO_STATE`, or `proc_mm` locks.
pub(crate) fn try_zc_write_plan<A: Arch, PT: PageTable, FA: FrameAllocator>(
    caller_pid: u32,
    plan: &DinoExtentPlan,
    user_buf_va: u64,
    pt: &mut PT,
    alloc: &mut FA,
    proc_mm: Option<&SpinLock<ProcessMm>>,
) -> Result<Option<(u32, [u8; 16])>, HalError> {
    let len = plan.size_bytes as usize;
    if len == 0 || (len & 0xFFF) != 0 || (user_buf_va & 0xFFF) != 0 {
        return Ok(None);
    }
    let blocks = len / BLOCK_SIZE;
    {
        let _mm_g = proc_mm.map(|m| m.lock());
        for b in 0..blocks {
            if pt.translate(VirtAddr::new(user_buf_va + (b * BLOCK_SIZE) as u64)).is_none() {
                return Ok(None);
            }
        }
    }
    let start_block = plan.logical_to_physical_block(0).unwrap_or(0);
    let mut aead = kernel_dino_fs::crypto::init_file_aead(
        plan.protection_class,
        plan.owner_id,
        start_block,
        plan.size_bytes,
        plan.write_epoch,
    )?;
    let mut crc_stream = DinoCrc32cStream::new();
    struct StoragePendingGuard;
    impl Drop for StoragePendingGuard {
        fn drop(&mut self) {
            kernel_driver_kit::power_crtp::record_pending_queue_hint(
                kernel_driver_kit::power_crtp::ClockDomain::Storage,
                0,
                0,
            );
        }
    }
    kernel_driver_kit::power_crtp::record_pending_queue_hint(
        kernel_driver_kit::power_crtp::ClockDomain::Storage,
        blocks.min(u32::MAX as usize) as u32,
        len.min(u32::MAX as usize) as u32,
    );
    let _pending_guard = StoragePendingGuard;

    for b in 0..blocks {
        let Some(lba) = plan.logical_to_physical_lba(b as u64) else {
            return Ok(None);
        };
        let uva = VirtAddr::new(user_buf_va + (b * BLOCK_SIZE) as u64);
        let (kind, irq_wait, seq_before, pinned_pa, hhdm) = {
            let _mm_g = proc_mm.map(|m| m.lock());
            let mut rt = ZC_BLK_RUNTIME.lock();
            if !rt.io_ready {
                return Ok(None);
            }
            let kind = rt.active_kind();
            let seq = ZC_TX_SEQ.load(Ordering::Acquire);
            rt.active_tx_pid = Some(caller_pid);
            let ZcBlkRuntime {
                ref mut nvme,
                ref mut virtio_blk,
                ref mut iommu,
                hhdm_offset,
                irq_wait_enabled,
                ..
            } = *rt;
            let sub_pa = match kind {
                ActiveBlkKind::Nvme => nvme
                    .as_mut()
                    .and_then(|ch| {
                        ch.submit_write_vmo_cow_pin(
                            0, lba, uva, 0, BLOCK_SIZE, hhdm_offset, crc32c, pt, alloc, iommu,
                        )
                        .ok()
                    })
                    .map(|s| s.dma.pinned_pa),
                ActiveBlkKind::VirtioBlk => virtio_blk
                    .as_mut()
                    .and_then(|ch| {
                        ch.submit_write_vmo_cow_pin(
                            0, lba, uva, 0, BLOCK_SIZE, hhdm_offset, crc32c, pt, alloc, iommu,
                        )
                        .ok()
                    })
                    .map(|s| s.dma.pinned_pa),
                ActiveBlkKind::None => None,
            };
            let Some(pa) = sub_pa else {
                rt.active_tx_pid = None;
                return Ok(None);
            };
            (kind, irq_wait_enabled, seq, pa, hhdm_offset)
        };

        let pinned_slice = unsafe {
            core::slice::from_raw_parts(
                hhdm.wrapping_add(pinned_pa.as_u64()) as *const u8,
                BLOCK_SIZE,
            )
        };
        aead.update_ciphertext(pinned_slice);
        crc_stream.update(pinned_slice);

        let chan_id = if kind == ActiveBlkKind::Nvme { 0 } else { 1 };
        let mut seq_cursor = seq_before;
        loop {
            let done_cnt = {
                let _mm_g = proc_mm.map(|m| m.lock());
                let mut rt = ZC_BLK_RUNTIME.lock();
                let ZcBlkRuntime {
                    ref mut nvme,
                    ref mut virtio_blk,
                    ref mut iommu,
                    ..
                } = *rt;
                match kind {
                    ActiveBlkKind::Nvme => nvme
                        .as_mut()
                        .and_then(|ch| {
                            ch.reclaim_write_completions(ZC_USER_RW_FLAGS, pt, alloc, iommu).ok()
                        })
                        .map(|s| s.completed_count)
                        .unwrap_or(0),
                    ActiveBlkKind::VirtioBlk => virtio_blk
                        .as_mut()
                        .and_then(|ch| {
                            ch.reclaim_write_completions(ZC_USER_RW_FLAGS, pt, alloc, iommu).ok()
                        })
                        .map(|s| s.completed_count)
                        .unwrap_or(0),
                    ActiveBlkKind::None => 0,
                }
            };
            if done_cnt > 0 {
                break;
            }
            if !irq_wait
                || !wait_for_zc_ipc::<A>(ZC_BLK_TX_WAKE_BASE | chan_id, &ZC_TX_SEQ, seq_cursor, proc_mm)
            {
                let mut rt = ZC_BLK_RUNTIME.lock();
                rt.active_tx_pid = None;
                return Err(HalError::Exhausted);
            }
            seq_cursor = ZC_TX_SEQ.load(Ordering::Acquire);
        }
        ZC_CRC_CHECKS_TOTAL.fetch_add(1, Ordering::Relaxed);
        let mut rt = ZC_BLK_RUNTIME.lock();
        rt.active_tx_pid = None;
        rt.stats.zc_crc_checks = rt.stats.zc_crc_checks.saturating_add(1);
    }

    ZC_FS_WRITES_TOTAL.fetch_add(1, Ordering::Relaxed);
    let mut rt = ZC_BLK_RUNTIME.lock();
    rt.stats.zc_fs_writes = rt.stats.zc_fs_writes.saturating_add(1);
    Ok(Some((crc_stream.finalize(), aead.finalize())))
}
