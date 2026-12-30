//! Accelerator / Loom compute queue and File -> GPU DMA syscall handlers.

use crate::cap::CapObject;
use crate::mm::frame::BitmapFrameAllocator;
use crate::state::{DMA_STAGING_SLOTS, SYSCALL_STATE, normalize_path, valid_user_range};
use kernel_hal::{Arch, FrameAllocator, PhysAddr, PlatformDevices};
use runtime_abi::syscall::{AccelDesc, CapId, CapRights, DmaReportAbi, Errno};

pub(crate) fn handle_accel_query<P: PlatformDevices>(a0: u64) -> isize {
    if !valid_user_range(a0, core::mem::size_of::<AccelDesc>() as u64, 128) {
        return Errno::Inval as isize;
    }
    let st = SYSCALL_STATE.lock();
    if st.devices_ptr != 0 {
        let devices = unsafe { &*(st.devices_ptr as *const P) };
        if let Some((vendor, isa_str, compute_units, vram_bytes)) = devices.gpu_telemetry_info() {
            let mut isa = [0u8; 32];
            let mut pos = 0usize;
            for part in [vendor.as_bytes(), b" ", isa_str.as_bytes()] {
                let take = part.len().min(isa.len().saturating_sub(pos));
                isa[pos..pos + take].copy_from_slice(&part[..take]);
                pos += take;
            }
            let desc = AccelDesc {
                compute_units: compute_units as u32,
                max_queues: 8,
                unified_memory: 1,
                rebar_supported: 0,
                vram_bytes,
                isa_name: isa,
            };
            unsafe { core::ptr::write_unaligned(a0 as *mut AccelDesc, desc) };
            return 0;
        }
    }
    let info = if let Some(ref gpu) = st.amd_gpu_hw {
        gpu.info()
    } else if let Some(ref accel) = st.accel {
        accel.info()
    } else {
        return Errno::NoEnt as isize;
    };
    let mut isa = [0u8; 32];
    let nb = info.isa_name.as_bytes();
    let n = nb.len().min(32);
    isa[..n].copy_from_slice(&nb[..n]);
    let desc = AccelDesc {
        compute_units: info.compute_units,
        max_queues: info.max_queues,
        unified_memory: info.unified_memory as u8,
        rebar_supported: info.rebar_supported as u8,
        vram_bytes: info.vram_bytes,
        isa_name: isa,
    };
    unsafe { core::ptr::write_unaligned(a0 as *mut AccelDesc, desc) };
    0
}

pub(crate) fn handle_accel_create_queue() -> isize {
    let mut st = SYSCALL_STATE.lock();
    let max_queues = if let Some(ref gpu) = st.amd_gpu_hw {
        gpu.info().max_queues
    } else if let Some(ref accel) = st.accel {
        accel.info().max_queues
    } else {
        return Errno::NoEnt as isize;
    };
    let limit = (max_queues as u32).min(32);
    for q in 0..limit {
        if (st.accel_queues_mask & (1u32 << q)) == 0 {
            st.accel_queues_mask |= 1u32 << q;
            return q as isize;
        }
    }
    Errno::NoMem as isize
}

pub(crate) fn handle_accel_map_vmo(a0: u64, a1: u64) -> isize {
    let mut st = SYSCALL_STATE.lock();
    let (phys_base, size_bytes) = match st.caps.get(CapId(a0 as u32), CapRights::MAP) {
        Some(e) => match e.object {
            CapObject::Vmo {
                phys_base,
                size_bytes,
            } => (phys_base, size_bytes),
            _ => return Errno::BadCap as isize,
        },
        None => return Errno::BadCap as isize,
    };
    let Some(base_pa) = st
        .vmo_store
        .get(&phys_base)
        .and_then(|b| b.contiguous_phys.or_else(|| b.pages.first().copied().flatten()))
    else {
        return Errno::NoEnt as isize;
    };
    let res = if let Some(ref mut gpu) = st.amd_gpu_hw {
        gpu.map_vmo(base_pa, size_bytes as usize, a1 != 0)
    } else if let Some(ref mut accel) = st.accel {
        accel.map_vmo(base_pa, size_bytes as usize, a1 != 0)
    } else {
        return Errno::NoEnt as isize;
    };
    match res {
        Ok(iova) => iova as isize,
        Err(_) => Errno::NoMem as isize,
    }
}

pub(crate) fn handle_accel_submit(a0: u64, a1: u64, a2: u64) -> isize {
    let mut st = SYSCALL_STATE.lock();
    let res = if let Some(ref mut gpu) = st.amd_gpu_hw {
        gpu.submit_and_wait(a0 as u16, a1, a2 as u32)
    } else if let Some(ref mut accel) = st.accel {
        accel.submit_and_wait(a0 as u16, a1, a2 as u32)
    } else {
        return Errno::NoEnt as isize;
    };
    match res {
        Ok(fence) => fence as isize,
        Err(_) => Errno::Inval as isize,
    }
}

pub(crate) fn handle_dma_file_to_gpu<A: Arch, P: PlatformDevices>(
    a0: u64,
    a1: u64,
    a2: u64,
) -> isize {
    if !valid_user_range(a0, a1, 64)
        || !valid_user_range(a2, core::mem::size_of::<DmaReportAbi>() as u64, 64)
    {
        return Errno::Inval as isize;
    }
    let raw = unsafe { core::slice::from_raw_parts(a0 as *const u8, a1 as usize) };
    let name = match core::str::from_utf8(raw).ok().and_then(normalize_path) {
        Some(n) => n,
        None => return Errno::Inval as isize,
    };
    let mut st = SYSCALL_STATE.lock();
    if !st.active_sandbox.allows_path(name, false) {
        return Errno::Perm as isize;
    }
    let dev_ptr = st.devices_ptr;
    let alloc_ptr = st.alloc_ptr;
    let hhdm = st.hhdm_offset;
    if dev_ptr == 0 || alloc_ptr == 0 {
        return Errno::NoEnt as isize;
    }
    let (size_bytes, crc) = match crate::syscall::fs::fs_stat_file(name) {
        Some((sz, c, _)) => (sz as usize, c),
        None => return Errno::NoEnt as isize,
    };
    let alloc_bytes = size_bytes.max(1);
    if alloc_bytes > 16 * 1024 * 1024 {
        return Errno::NoMem as isize;
    }
    if !st.active_sandbox.allows_vmo_bytes(alloc_bytes as u64) {
        return Errno::Perm as isize;
    }
    let pages = alloc_bytes.div_ceil(A::PAGE_SIZE).max(1);
    let vmo_phys = unsafe {
        let alloc = &mut *(alloc_ptr as *mut BitmapFrameAllocator);
        match alloc.alloc_contiguous(pages) {
            Some(p) => p,
            None => return Errno::NoMem as isize,
        }
    };
    let total_alloc_bytes = pages * A::PAGE_SIZE;
    unsafe {
        A::fast_zero((hhdm + vmo_phys.as_u64()) as *mut u8, total_alloc_bytes);
    }
    // Read the full multi-page DinoFS file directly into the shared GPU-visible VMO frames!
    let dst_slice = unsafe {
        core::slice::from_raw_parts_mut((hhdm + vmo_phys.as_u64()) as *mut u8, size_bytes)
    };
    let read_ok = if size_bytes == 0 {
        true
    } else {
        crate::syscall::fs::fs_read_file::<P>(dev_ptr, name, dst_slice).is_ok()
    };
    if !read_ok {
        let alloc = unsafe { &mut *(alloc_ptr as *mut BitmapFrameAllocator) };
        for p in 0..pages {
            alloc.dealloc_frame(PhysAddr::new(
                vmo_phys.as_u64() + (p * A::PAGE_SIZE) as u64,
            ));
        }
        return Errno::NoEnt as isize;
    }
    let mapped = if let Some(ref mut gpu) = st.amd_gpu_hw {
        let info = gpu.info();
        gpu.map_vmo(vmo_phys, alloc_bytes, true).map(|iova| {
            let pk = if info.unified_memory {
                0u32
            } else if info.rebar_supported {
                1u32
            } else {
                2u32
            };
            (iova, pk)
        })
    } else if let Some(ref mut accel) = st.accel {
        let info = accel.info();
        accel.map_vmo(vmo_phys, alloc_bytes, true).map(|iova| {
            let pk = if info.unified_memory {
                0u32
            } else if info.rebar_supported {
                1u32
            } else {
                2u32
            };
            (iova, pk)
        })
    } else {
        let alloc = unsafe { &mut *(alloc_ptr as *mut BitmapFrameAllocator) };
        for p in 0..pages {
            alloc.dealloc_frame(PhysAddr::new(
                vmo_phys.as_u64() + (p * A::PAGE_SIZE) as u64,
            ));
        }
        return Errno::NoEnt as isize;
    };
    let Ok((iova, path_kind)) = mapped else {
        let alloc = unsafe { &mut *(alloc_ptr as *mut BitmapFrameAllocator) };
        for p in 0..pages {
            alloc.dealloc_frame(PhysAddr::new(
                vmo_phys.as_u64() + (p * A::PAGE_SIZE) as u64,
            ));
        }
        return Errno::NoMem as isize;
    };
    // Track DMA staging frames so displaced / finished transfers are reclaimed without leaking!
    let slot_idx = st.dma_staging_next % DMA_STAGING_SLOTS;
    st.dma_staging_next = st.dma_staging_next.wrapping_add(1);
    st.reclaim_dma_staging_slot(slot_idx, A::PAGE_SIZE);
    st.dma_staging_bufs[slot_idx] = Some((vmo_phys.as_u64(), pages));
    let rep = DmaReportAbi {
        gpu_iova: iova,
        bytes: size_bytes as u64,
        path_kind,
        crc32c: crc,
    };
    unsafe { core::ptr::write_unaligned(a2 as *mut DmaReportAbi, rep) };
    0
}
