use alloc::vec::Vec;
use kernel_hal::{Arch, FrameAllocator, PageSize, PageTable, PhysAddr, VirtAddr};
use runtime_abi::syscall::{Errno, PROT_W, PROT_X};

use super::aspace::DemandAddressSpace;
use super::fault::{map_demand_fault_page, resolve_demand_page_fault_ex};
use super::pager::ZramPager;
use super::types::{
    DEMAND_PAGE_SIZE, EvictAnonOutcome, FaultInOutcome, FaultSource, PageBacking, ZHandle,
};
use crate::mm::zram::{
    CompressOutcome, SlabBackend, ZRAM_PAGE_SIZE, ZramSimdBackend, compress_page, decompress_page,
};

/// Evicts a clean read-only file-backed page (`VmoMapFile` / RO `PT_LOAD`) with **0 write I/O**.
///
/// Refuses eviction (`Err(Errno::Perm)`) when `is_shared_page == true` (e.g. present in
/// `ProcessMm::shared_ro_vas` / `SharedVmoRegistry`) so shared `.text`/`.rodata` frames mapped
/// by sibling processes can never be single-freed prematurely.
pub fn evict_clean_file_page_checked<
    A: Arch,
    FA: FrameAllocator,
    S: ZramSimdBackend,
    B: SlabBackend,
>(
    aspace: &mut DemandAddressSpace,
    pt: &mut A::PageTable,
    alloc: &mut FA,
    pager: &mut ZramPager<S, B>,
    va: u64,
    is_shared_page: bool,
) -> Result<PhysAddr, i64> {
    if is_shared_page {
        return Err(Errno::Perm as i64);
    }
    let page_va = va & !(DEMAND_PAGE_SIZE - 1);
    let Some(vma) = aspace.find_vma(page_va).copied() else {
        return Err(Errno::Fault as i64);
    };
    if vma.file_id == 0
        || (vma.flags & PROT_W) != 0
        || vma.was_writable
        || vma.flags == 0
        || vma.violates_wx()
    {
        return Err(Errno::Perm as i64);
    }

    let pa = pt
        .unmap(VirtAddr::new(page_va))
        .map_err(|_| Errno::Fault as i64)?;
    A::flush_tlb_shootdown_ipi();
    pager.stats.tlb_shootdowns += 1;
    alloc.dealloc_frame(pa);

    aspace.set_page_backing(page_va, PageBacking::CleanFileBacked);
    pager.stats.clean_file_evictions += 1;
    Ok(pa)
}

/// Evicts an unshared clean read-only file-backed page (`VmoMapFile` / RO `PT_LOAD`) with
/// **0 write I/O**. Callers tracking `ProcessMm::shared_ro_vas` should use
/// [`evict_clean_file_page_checked`].
pub fn evict_clean_file_page<A: Arch, FA: FrameAllocator, S: ZramSimdBackend, B: SlabBackend>(
    aspace: &mut DemandAddressSpace,
    pt: &mut A::PageTable,
    alloc: &mut FA,
    pager: &mut ZramPager<S, B>,
    va: u64,
) -> Result<PhysAddr, i64> {
    evict_clean_file_page_checked::<A, FA, S, B>(aspace, pt, alloc, pager, va, false)
}

/// Evicts a cold anonymous (or writable private) page by compressing it into ZRAM `ZPool`
/// (with fast zero-page elision and authenticated swap bypass for `> 3584` B pages), unmapping
/// its PTE with SMP TLB shootdown, and freeing its physical frame immediately.
pub fn evict_cold_anon_page<A: Arch, FA: FrameAllocator, S: ZramSimdBackend, B: SlabBackend>(
    aspace: &mut DemandAddressSpace,
    pt: &mut A::PageTable,
    alloc: &mut FA,
    hhdm_offset: u64,
    pager: &mut ZramPager<S, B>,
    va: u64,
) -> Result<EvictAnonOutcome, i64> {
    let page_va = va & !(DEMAND_PAGE_SIZE - 1);
    let Some(vma) = aspace.find_vma(page_va).copied() else {
        return Err(Errno::Fault as i64);
    };
    if vma.flags == 0 || vma.violates_wx() {
        return Err(Errno::Perm as i64);
    }
    if vma.file_id != 0 && (vma.flags & PROT_W) == 0 && !vma.was_writable {
        return Err(Errno::Perm as i64);
    }

    let pa = pt
        .translate(VirtAddr::new(page_va))
        .ok_or(Errno::Fault as i64)?;
    let page_ref = unsafe { &*((hhdm_offset + pa.as_u64()) as *const [u8; ZRAM_PAGE_SIZE]) };

    pager.sync_policy_from_sysconfig();

    let (backing, outcome) = if !pager.policy.enabled || pager.policy.max_pct == 0 {
        let extent = pager.store_encrypted_swap(page_va, page_ref)?;
        (
            PageBacking::EncryptedSwap(extent),
            EvictAnonOutcome::EncryptedSwapBypass,
        )
    } else {
        match compress_page::<S>(page_ref, &mut pager.staging, &mut pager.scratch) {
            CompressOutcome::Zero => (
                PageBacking::Compressed(ZHandle::Zero),
                EvictAnonOutcome::ZeroElided,
            ),
            CompressOutcome::Compressed(len) => {
                if let Ok(handle) = pager.zpool.store(&pager.staging[..len]) {
                    (
                        PageBacking::Compressed(ZHandle::Pool(handle)),
                        EvictAnonOutcome::Compressed {
                            compressed_bytes: len,
                        },
                    )
                } else {
                    let extent = pager.store_encrypted_swap(page_va, page_ref)?;
                    (
                        PageBacking::EncryptedSwap(extent),
                        EvictAnonOutcome::EncryptedSwapBypass,
                    )
                }
            }
            CompressOutcome::Incompressible => {
                let extent = pager.store_encrypted_swap(page_va, page_ref)?;
                (
                    PageBacking::EncryptedSwap(extent),
                    EvictAnonOutcome::EncryptedSwapBypass,
                )
            }
        }
    };

    let unmapped_pa = match pt.unmap(VirtAddr::new(page_va)) {
        Ok(p) => p,
        Err(_) => {
            match backing {
                PageBacking::Compressed(ZHandle::Pool(h)) => {
                    let _ = pager.zpool.free(h);
                }
                PageBacking::EncryptedSwap(ext) => pager.free_encrypted_swap(ext),
                _ => {}
            }
            return Err(Errno::Fault as i64);
        }
    };

    A::flush_tlb_shootdown_ipi();
    pager.stats.tlb_shootdowns += 1;
    alloc.dealloc_frame(unmapped_pa);

    aspace.set_page_backing(page_va, backing);
    match outcome {
        EvictAnonOutcome::ZeroElided => pager.stats.zero_evictions += 1,
        EvictAnonOutcome::Compressed { .. } => pager.stats.compressed_evictions += 1,
        EvictAnonOutcome::EncryptedSwapBypass => pager.stats.swap_evictions += 1,
    }
    Ok(outcome)
}

/// Evicts up to `pager.swap_batch_pages()` cold anonymous pages in a single bounded swap batch.
pub fn evict_cold_anon_batch<A: Arch, FA: FrameAllocator, S: ZramSimdBackend, B: SlabBackend>(
    aspace: &mut DemandAddressSpace,
    pt: &mut A::PageTable,
    alloc: &mut FA,
    hhdm_offset: u64,
    pager: &mut ZramPager<S, B>,
    candidate_vas: &[u64],
) -> Result<Vec<EvictAnonOutcome>, i64> {
    let batch_limit = pager.swap_batch_pages();
    let mut outcomes = Vec::new();
    for &va in candidate_vas.iter().take(batch_limit) {
        let out = evict_cold_anon_page::<A, FA, S, B>(aspace, pt, alloc, hhdm_offset, pager, va)?;
        outcomes.push(out);
    }
    Ok(outcomes)
}

/// Transparent `#PF` / EL0 Data Abort fault-in resolver supporting [`PageBacking::Compressed`],
/// [`PageBacking::CleanFileBacked`], [`PageBacking::EncryptedSwap`], and first-touch demand pages.
#[allow(clippy::too_many_arguments)]
pub fn resolve_user_fault<A, FA, S, B, F>(
    aspace: &mut DemandAddressSpace,
    pt: &mut A::PageTable,
    alloc: &mut FA,
    hhdm_offset: u64,
    pager: &mut ZramPager<S, B>,
    fault_va: u64,
    is_write: bool,
    is_exec: bool,
    mut read_page_fn: F,
) -> Result<FaultInOutcome, i64>
where
    A: Arch,
    FA: FrameAllocator,
    S: ZramSimdBackend,
    B: SlabBackend,
    F: FnMut(u32, u64, &mut [u8]) -> Result<usize, i64>,
{
    let Some(vma) = aspace.find_vma(fault_va).copied() else {
        return Err(Errno::Fault as i64);
    };
    if vma.flags == 0 || vma.violates_wx() {
        return Err(Errno::Perm as i64);
    }
    if is_write && (vma.flags & PROT_W) == 0 {
        return Err(Errno::Perm as i64);
    }
    if is_exec && (vma.flags & PROT_X) == 0 {
        return Err(Errno::Perm as i64);
    }

    let page_va = fault_va & !(DEMAND_PAGE_SIZE - 1);
    let page_flags = vma.to_page_flags();
    let backing = aspace.page_backing(page_va);

    match backing {
        Some(PageBacking::Compressed(ZHandle::Zero)) => {
            let pa = alloc.alloc_frame().ok_or(Errno::NoMem as i64)?;
            let dst_ptr = (hhdm_offset + pa.as_u64()) as *mut u8;
            unsafe { S::zero_page(dst_ptr) };

            if pt
                .map(VirtAddr::new(page_va), pa, page_flags, PageSize::Base, alloc)
                .is_err()
            {
                alloc.dealloc_frame(pa);
                return Err(Errno::NoMem as i64);
            }
            if page_flags.executable {
                A::flush_icache_range(page_va, DEMAND_PAGE_SIZE as usize);
            }
            aspace.set_page_backing(page_va, PageBacking::Resident);
            pager.stats.zero_fault_ins += 1;
            Ok(FaultInOutcome {
                page_va,
                phys_addr: pa,
                page_flags,
                source: FaultSource::ZramZero,
            })
        }
        Some(PageBacking::Compressed(ZHandle::Pool(handle))) => {
            let compressed = pager
                .zpool
                .get_slice(handle)
                .map_err(|_| Errno::Fault as i64)?;
            let pa = alloc.alloc_frame().ok_or(Errno::NoMem as i64)?;
            let dst = unsafe { &mut *((hhdm_offset + pa.as_u64()) as *mut [u8; ZRAM_PAGE_SIZE]) };

            if decompress_page::<S>(compressed, dst).is_err() {
                alloc.dealloc_frame(pa);
                return Err(Errno::Fault as i64);
            }
            if pt
                .map(VirtAddr::new(page_va), pa, page_flags, PageSize::Base, alloc)
                .is_err()
            {
                alloc.dealloc_frame(pa);
                return Err(Errno::NoMem as i64);
            }
            if page_flags.executable {
                A::flush_icache_range(page_va, DEMAND_PAGE_SIZE as usize);
            }
            let _ = pager.zpool.free(handle);
            aspace.set_page_backing(page_va, PageBacking::Resident);
            pager.stats.compressed_fault_ins += 1;
            Ok(FaultInOutcome {
                page_va,
                phys_addr: pa,
                page_flags,
                source: FaultSource::ZramCompressed,
            })
        }
        Some(PageBacking::EncryptedSwap(extent)) => {
            let pa = alloc.alloc_frame().ok_or(Errno::NoMem as i64)?;
            let dst = unsafe { &mut *((hhdm_offset + pa.as_u64()) as *mut [u8; ZRAM_PAGE_SIZE]) };
            if let Err(e) = pager.read_encrypted_swap(page_va, extent, dst) {
                alloc.dealloc_frame(pa);
                return Err(e);
            }
            if pt
                .map(VirtAddr::new(page_va), pa, page_flags, PageSize::Base, alloc)
                .is_err()
            {
                alloc.dealloc_frame(pa);
                return Err(Errno::NoMem as i64);
            }
            if page_flags.executable {
                A::flush_icache_range(page_va, DEMAND_PAGE_SIZE as usize);
            }
            pager.free_encrypted_swap(extent);
            aspace.set_page_backing(page_va, PageBacking::Resident);
            pager.stats.swap_fault_ins += 1;
            Ok(FaultInOutcome {
                page_va,
                phys_addr: pa,
                page_flags,
                source: FaultSource::EncryptedSwap,
            })
        }
        Some(PageBacking::CleanFileBacked) | None | Some(PageBacking::Resident) => {
            let was_evicted_file = matches!(backing, Some(PageBacking::CleanFileBacked));
            let page = resolve_demand_page_fault_ex(
                aspace,
                fault_va,
                is_write,
                is_exec,
                &mut read_page_fn,
            )?;
            let pa = map_demand_fault_page::<A, _>(pt, alloc, hhdm_offset, &page)
                .map_err(|_| Errno::NoMem as i64)?;
            let source = if was_evicted_file {
                pager.stats.file_refault_ins += 1;
                FaultSource::CleanFileRefault
            } else {
                pager.stats.first_touch_faults += 1;
                FaultSource::DemandFirstTouch
            };
            Ok(FaultInOutcome {
                page_va,
                phys_addr: pa,
                page_flags,
                source,
            })
        }
    }
}
