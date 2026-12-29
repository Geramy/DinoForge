//! Single-page prefault helper for `VmoMapFile` (zero-copy DMA or DinoFS fallback) with lock-safe wait.

use super::unmap_ops::unmap_va_range;
use crate::demand_elf::{DemandVma, PageBacking};
use crate::mm::frame::{BitmapFrameAllocator, LockedFrameAllocator};
use crate::state::{ActiveSyscallState, ProcessMm, SYSCALL_STATE, SharedVmoKey};
use crate::sync::{SpinLock, SpinLockGuard};
use alloc::string::String;
use alloc::sync::Arc;
use kernel_hal::{Arch, FrameAllocator, PageSize, PageTable, PlatformDevices, VirtAddr};
use runtime_abi::syscall::Errno;

#[allow(clippy::too_many_arguments)]
pub(super) fn prefault_single_file_page<A: Arch, P: PlatformDevices>(
    mut st: SpinLockGuard<'_, ActiveSyscallState>,
    proc_mm: Option<&Arc<SpinLock<ProcessMm>>>,
    caller_pid: u32,
    caller_tid: u32,
    va_base: u64,
    mapped_len: u64,
    file_offset: u64,
    vma: DemandVma,
    vma_file_size: u64,
    name: &String,
    alloc_ptr: usize,
    dev_ptr: usize,
    hhdm: u64,
    placed_via_bump: bool,
) -> isize {
    let ps = A::PAGE_SIZE as u64;
    let page_flags = vma.to_page_flags();
    let mut pt = A::active_page_table();
    let mut alloc = LockedFrameAllocator(unsafe { &*(alloc_ptr as *const BitmapFrameAllocator) });

    let shared_key = if vma.is_shared_ro {
        Some(SharedVmoKey {
            file_path: name.clone(),
            file_page_offset: file_offset,
        })
    } else {
        None
    };

    if let Some(ref skey) = shared_key
        && let Some(shared_pa) = st.shared_ro_vmos.retain(skey)
    {
        let map_res = {
            let _mm_g = proc_mm.map(|m| m.lock());
            pt.map(VirtAddr::new(va_base), shared_pa, page_flags, PageSize::Base, &mut alloc)
        };
        if map_res.is_err() {
            let _ = st.shared_ro_vmos.release(skey);
            if let Some(mm) = proc_mm {
                mm.lock().demand_aspace.remove_range(va_base, va_base + mapped_len);
            } else {
                st.demand_aspace.remove_range(va_base, va_base + mapped_len);
            }
            return Errno::NoMem as isize;
        }
        if let Some(mm) = proc_mm {
            mm.lock().shared_ro_vas.insert(va_base, skey.clone());
        } else {
            st.shared_ro_va_map.insert(va_base, skey.clone());
        }
        if page_flags.executable {
            A::flush_icache_range(va_base, A::PAGE_SIZE);
        }
    } else {
        let mut zc_pa: Option<kernel_hal::PhysAddr> = None;
        if vma_file_size >= ps
            && (file_offset & (ps - 1)) == 0
            && crate::syscall::fs::zc_blk_io_active()
            && let Ok(plan) = crate::syscall::fs::fs_extent_plan(name)
        {
            // Release SYSCALL_STATE / ProcessMm / FS_IO_STATE BEFORE wait_for_zc_ipc inside ZC read.
            drop(st);
            let zc_res = crate::syscall::fs::try_zc_read_page_from_plan::<A, _, _>(
                &plan,
                file_offset,
                VirtAddr::new(va_base),
                page_flags,
                &mut pt,
                &mut alloc,
                None,
                proc_mm.map(|m| &**m),
                false,
            );
            st = SYSCALL_STATE.lock();
            if let Ok(Some((pa, page_crc))) = zc_res {
                let vma_still_ok = if let Some(mm) = proc_mm {
                    mm.lock().demand_aspace.find_vma(va_base).copied() == Some(vma)
                } else {
                    st.demand_aspace.find_vma(va_base).copied() == Some(vma)
                };
                if !vma_still_ok {
                    let _mm_g = proc_mm.map(|m| m.lock());
                    let _ = pt.unmap(VirtAddr::new(va_base));
                    A::PageTable::flush_page_local(VirtAddr::new(va_base));
                    A::flush_tlb_shootdown_ipi();
                    alloc.dealloc_frame(pa);
                    return Errno::Fault as isize;
                }
                if plan.size_bytes as usize == kernel_dino_fs::BLOCK_SIZE && file_offset == 0 {
                    let _ = crate::syscall::fs::with_fs_ref(|fs_opt| {
                        fs_opt.map(|fs| fs.mark_verified_if_crc_matches(&plan, page_crc))
                    });
                }
                crate::syscall::fs::record_zc_vmo_read_hit();
                zc_pa = Some(pa);
            }
        }

        let pa = if let Some(flipped_pa) = zc_pa {
            flipped_pa
        } else {
            let Some(pa) = alloc.alloc_frame() else {
                if let Some(mm) = proc_mm {
                    mm.lock().demand_aspace.remove_range(va_base, va_base + mapped_len);
                } else {
                    st.demand_aspace.remove_range(va_base, va_base + mapped_len);
                }
                return Errno::NoMem as isize;
            };
            let frame_ptr = (hhdm + pa.as_u64()) as *mut u8;
            unsafe { A::fast_zero(frame_ptr, A::PAGE_SIZE) };

            if vma_file_size > 0 && dev_ptr != 0 {
                let want = (vma_file_size as usize).min(A::PAGE_SIZE);
                let dst_slice = unsafe { core::slice::from_raw_parts_mut(frame_ptr, want) };
                let read_ok = matches!(
                    crate::syscall::fs::fs_read_file_range::<P>(
                        dev_ptr,
                        name,
                        file_offset as usize,
                        dst_slice,
                    ),
                    Ok(got) if got >= want
                );
                if !read_ok {
                    alloc.dealloc_frame(pa);
                    if let Some(mm) = proc_mm {
                        mm.lock().demand_aspace.remove_range(va_base, va_base + mapped_len);
                    } else {
                        st.demand_aspace.remove_range(va_base, va_base + mapped_len);
                    }
                    return Errno::Fault as isize;
                }
            }

            let map_res = {
                let _mm_g = proc_mm.map(|m| m.lock());
                pt.map(VirtAddr::new(va_base), pa, page_flags, PageSize::Base, &mut alloc)
            };
            if map_res.is_err() {
                alloc.dealloc_frame(pa);
                if let Some(mm) = proc_mm {
                    mm.lock().demand_aspace.remove_range(va_base, va_base + mapped_len);
                } else {
                    st.demand_aspace.remove_range(va_base, va_base + mapped_len);
                }
                return Errno::NoMem as isize;
            }
            if page_flags.executable {
                A::flush_icache_range(va_base, A::PAGE_SIZE);
            }
            pa
        };

        if let Some(skey) = shared_key {
            let (actual_pa, inserted) = st.shared_ro_vmos.insert_or_retain(skey.clone(), pa);
            if !inserted && actual_pa != pa {
                let _mm_g = proc_mm.map(|m| m.lock());
                if pt.unmap(VirtAddr::new(va_base)).is_ok() {
                    A::PageTable::flush_page_local(VirtAddr::new(va_base));
                    A::flush_tlb_shootdown_ipi();
                    let _ = pt.map(
                        VirtAddr::new(va_base),
                        actual_pa,
                        page_flags,
                        PageSize::Base,
                        &mut alloc,
                    );
                    if page_flags.executable {
                        A::flush_icache_range(va_base, A::PAGE_SIZE);
                    }
                }
                alloc.dealloc_frame(pa);
            }
            if let Some(mm) = proc_mm {
                let mut mg = mm.lock();
                if mg.shared_ro_vas.contains_key(&va_base) {
                    let _ = st.shared_ro_vmos.release(&skey);
                } else {
                    mg.shared_ro_vas.insert(va_base, skey);
                }
            } else if st.shared_ro_va_map.contains_key(&va_base) {
                let _ = st.shared_ro_vmos.release(&skey);
            } else {
                st.shared_ro_va_map.insert(va_base, skey);
            }
        }
    }

    if let Some(mm) = proc_mm {
        mm.lock().demand_aspace.set_page_backing(va_base, PageBacking::Resident);
    } else {
        st.demand_aspace.set_page_backing(va_base, PageBacking::Resident);
    }

    let _ = (caller_pid, caller_tid, unmap_va_range::<A>);
    if placed_via_bump {
        if let Some(mm) = proc_mm {
            mm.lock().next_user_mmap_va = va_base + mapped_len;
        } else {
            st.next_user_mmap_va = va_base + mapped_len;
        }
    }
    va_base as isize
}
