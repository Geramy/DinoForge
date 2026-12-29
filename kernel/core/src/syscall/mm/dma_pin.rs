//! `VmoPinDma` and device table discovery (`DevList`, `DevLookup`) syscalls.

use crate::cap::CapObject;
use crate::mm::frame::BitmapFrameAllocator;
use crate::state::{SYSCALL_STATE, valid_user_range};
use alloc::vec::Vec;
use kernel_hal::{FrameAllocator, Iommu, PhysAddr, PlatformDevices};
use runtime_abi::syscall::{CapId, CapRights, DeviceId, DeviceRecord, Errno};

pub(crate) fn handle_vmo_pin_dma(a0: u64, a1: u64) -> isize {
    // a0 = vmo_cap, a1 = optional device_id (0 = direct physical address, non-zero = IOMMU IOVA)
    let caller_pid = crate::state::current_caller_pid_registered();
    let mut st = SYSCALL_STATE.lock();
    if st.is_revoked_for(caller_pid) {
        return Errno::Perm as isize;
    }
    let cap_id = CapId(a0 as u32);
    let (phys_base, size_bytes) = match st.caps.get(cap_id, CapRights::DMA) {
        Some(e) => match e.object {
            CapObject::Vmo {
                phys_base,
                size_bytes,
            } => (phys_base, size_bytes),
            _ => return Errno::BadCap as isize,
        },
        None => return Errno::BadCap as isize,
    };

    if a1 != 0 {
        let dev_id = DeviceId(a1 as u32);
        if !st.sandbox_for(caller_pid).allows_device(dev_id) {
            return Errno::Perm as isize;
        }
        let aligned_size = (size_bytes + 4095) & !4095;
        let iova = ((dev_id.0 as u64) << 36) | (st.next_dma_iova & 0xF_FFFF_FFFF);
        st.next_dma_iova = st.next_dma_iova.saturating_add(aligned_size);

        let Some(backing) = st.vmo_store.get(&phys_base).cloned() else {
            return Errno::NoEnt as isize;
        };
        let ps = backing.page_size;
        for (idx, slot) in backing.pages.iter().enumerate() {
            if let Some(pa) = slot {
                let _ = st.iommu.map_dma(
                    dev_id.0,
                    iova + (idx * ps) as u64,
                    *pa,
                    ps,
                    true,
                );
            }
        }
        st.iommu.flush_iotlb(dev_id.0);
        return iova as isize;
    }

    // Direct physical DMA requested (`a1 == 0`): return contiguous PA directly if already
    // contiguous, otherwise flatten scatter-gather pages into a single contiguous DMA buffer.
    let alloc_ptr = st.alloc_ptr;
    let hhdm = st.hhdm_offset;
    let Some(backing) = st.vmo_store.get(&phys_base).cloned() else {
        return Errno::NoEnt as isize;
    };
    if let Some(contig) = backing.contiguous_phys {
        return contig.as_u64() as isize;
    }
    if backing.is_physically_contiguous()
        && let Some(Some(first)) = backing.pages.first()
    {
        return first.as_u64() as isize;
    }
    if alloc_ptr == 0 {
        return Errno::NoMem as isize;
    }
    let ps = backing.page_size;
    let count = backing.pages.len();
    let alloc = unsafe { &mut *(alloc_ptr as *mut BitmapFrameAllocator) };
    let Some(contig_pa) = alloc.alloc_contiguous(count) else {
        return Errno::NoMem as isize;
    };
    let mut new_pages = Vec::with_capacity(count);
    let has_live_mappings = backing.map_refcount > 0;
    for (i, slot) in backing.pages.iter().enumerate() {
        let dst_pa = contig_pa.as_u64() + (i * ps) as u64;
        let dst_ptr = (hhdm + dst_pa) as *mut u8;
        if let Some(src_pa) = slot {
            let src_ptr = (hhdm + src_pa.as_u64()) as *const u8;
            unsafe { core::ptr::copy_nonoverlapping(src_ptr, dst_ptr, ps) };
            if !has_live_mappings {
                alloc.dealloc_frame(*src_pa);
            }
        } else {
            unsafe { core::ptr::write_bytes(dst_ptr, 0, ps) };
        }
        new_pages.push(Some(PhysAddr::new(dst_pa)));
    }
    if has_live_mappings {
        // Keep existing scatter-gather pages & key intact while active virtual PTEs exist,
        // and track the contiguous DMA shadow buffer so `release_vmo_mapping` frees both.
        let mut updated = backing;
        updated.contiguous_phys = Some(contig_pa);
        updated.contig_page_count = count;
        st.vmo_store.insert(phys_base, updated);
        return contig_pa.as_u64() as isize;
    }
    // Keep `phys_base` key constant in `vmo_store` so any duplicated `CapId`s stay valid.
    let mut updated = backing;
    updated.pages = new_pages;
    updated.contiguous_phys = Some(contig_pa);
    updated.contig_page_count = 0;
    st.vmo_store.insert(phys_base, updated);
    contig_pa.as_u64() as isize
}

pub(crate) fn handle_dev_list<P: PlatformDevices>(a0: u64, a1: u64) -> isize {
    let max_count = (a1 as usize).min(32);
    let byte_len = (max_count * core::mem::size_of::<DeviceRecord>()) as u64;
    if max_count == 0 || !valid_user_range(a0, byte_len, 8192) {
        return Errno::Inval as isize;
    }
    let st = SYSCALL_STATE.lock();
    if st.devices_ptr == 0 {
        return 0;
    }
    let devs = unsafe { &*(st.devices_ptr as *const P) };
    let tbl = devs.device_table();
    let n = tbl.len().min(max_count);
    for (i, rec) in tbl.iter().take(n).enumerate() {
        unsafe {
            core::ptr::write_unaligned((a0 as *mut DeviceRecord).add(i), *rec);
        }
    }
    n as isize
}

pub(crate) fn handle_dev_lookup<P: PlatformDevices>(a0: u64, a1: u64) -> isize {
    if !valid_user_range(a0, a1, 64) {
        return Errno::Inval as isize;
    }
    let raw = unsafe { core::slice::from_raw_parts(a0 as *const u8, a1 as usize) };
    let Ok(query) = core::str::from_utf8(raw) else {
        return Errno::Inval as isize;
    };
    let st = SYSCALL_STATE.lock();
    if st.devices_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let devs = unsafe { &*(st.devices_ptr as *const P) };
    for rec in devs.device_table() {
        let nlen = rec.name.iter().position(|&b| b == 0).unwrap_or(rec.name.len());
        let name = core::str::from_utf8(&rec.name[..nlen]).unwrap_or("");
        let mlen = rec
            .mount_or_iface
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(rec.mount_or_iface.len());
        let mount = core::str::from_utf8(&rec.mount_or_iface[..mlen]).unwrap_or("");
        if name == query || (!mount.is_empty() && mount == query) {
            return rec.id.0 as isize;
        }
    }
    Errno::NoEnt as isize
}
