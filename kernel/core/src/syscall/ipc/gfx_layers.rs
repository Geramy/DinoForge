//! Compositor layer syscalls (`gfx_create_layer`, `gfx_destroy_layer`, `gfx_set_layer_props`).

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use crate::cap::CapObject;
use crate::mm::frame::BitmapFrameAllocator;
use crate::state::{GfxLayerSlot, MAX_GFX_LAYERS, SYSCALL_STATE, union_damage};
use crate::sync::SpinLock;
use kernel_hal::{Arch, FrameAllocator, PhysAddr};
use runtime_abi::syscall::{CapId, Errno};

pub(super) static HEAP_LAYER_BUFS: SpinLock<[Option<Vec<u32>>; MAX_GFX_LAYERS]> =
    SpinLock::new([const { None }; MAX_GFX_LAYERS]);
static LAYER_PINNED_VMO_KEYS: SpinLock<[Option<u64>; MAX_GFX_LAYERS]> =
    SpinLock::new([None; MAX_GFX_LAYERS]);

pub(crate) fn handle_gfx_create_layer<A: Arch>(
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
) -> isize {
    let width = a0 as u32;
    let height = a1 as u32;
    let vmo_cap = CapId(a2 as u32);
    let flags = a3 as u32;
    if width == 0 || height == 0 || width > 4096 || height > 4096 {
        return Errno::Inval as isize;
    }
    let Some(need_bytes) = (width as usize)
        .checked_mul(height as usize)
        .and_then(|p| p.checked_mul(4))
    else {
        return Errno::Inval as isize;
    };

    let mut st = SYSCALL_STATE.lock();
    let Some(idx) = st
        .gfx_layers
        .iter()
        .position(|s| !s.valid && s.width == 0 && s.height == 0)
    else {
        return Errno::NoMem as isize;
    };

    let mut pinned_vmo_key: Option<u64> = None;
    let vmo_backing = if vmo_cap.0 != 0 {
        match st.caps.get_any(vmo_cap) {
            Some(e) => match e.object {
                CapObject::Vmo {
                    phys_base,
                    size_bytes,
                } => {
                    if (size_bytes as usize) < need_bytes {
                        return Errno::Inval as isize;
                    }
                    let Some(backing) = st.vmo_store.get_mut(&phys_base) else {
                        return Errno::NoEnt as isize;
                    };
                    let Some(resolved_pa) = backing
                        .contiguous_phys
                        .or_else(|| backing.pages.first().copied().flatten())
                    else {
                        return Errno::NoEnt as isize;
                    };
                    backing.map_refcount = backing.map_refcount.saturating_add(1);
                    pinned_vmo_key = Some(phys_base);
                    Some((st.hhdm_offset + resolved_pa.as_u64(), size_bytes as usize))
                }
                _ => return Errno::BadCap as isize,
            },
            None => return Errno::BadCap as isize,
        }
    } else {
        None
    };

    let (buf_virt, buf_cap_bytes, owned_contig) = if let Some((virt, cap)) = vmo_backing {
        LAYER_PINNED_VMO_KEYS.lock()[idx] = pinned_vmo_key;
        (virt, cap, None)
    } else if st.alloc_ptr != 0 {
        let pages = need_bytes.div_ceil(A::PAGE_SIZE);
        let alloc = unsafe { &mut *(st.alloc_ptr as *mut BitmapFrameAllocator) };
        let Some(pa) = alloc.alloc_contiguous(pages) else {
            return Errno::NoMem as isize;
        };
        let virt = st.hhdm_offset + pa.as_u64();
        unsafe { core::ptr::write_bytes(virt as *mut u8, 0, need_bytes) };
        LAYER_PINNED_VMO_KEYS.lock()[idx] = None;
        (virt, pages * A::PAGE_SIZE, Some((pa.as_u64(), pages, A::PAGE_SIZE)))
    } else {
        let px_count = (width as usize) * (height as usize);
        let mut hbufs = HEAP_LAYER_BUFS.lock();
        let mut vec_buf = vec![0u32; px_count];
        let virt = vec_buf.as_mut_ptr() as u64;
        hbufs[idx] = Some(vec_buf);
        LAYER_PINNED_VMO_KEYS.lock()[idx] = None;
        (virt, need_bytes, None)
    };

    let slot = &mut st.gfx_layers[idx];
    slot.buf_virt = buf_virt;
    slot.buf_cap_bytes = buf_cap_bytes;
    slot.vmo_key = pinned_vmo_key.unwrap_or(0);
    if let Some((phys, pages, ps)) = owned_contig {
        slot.owned_contig_phys = phys;
        slot.owned_contig_pages = pages;
        slot.owned_page_size = ps;
    } else {
        slot.owned_contig_phys = 0;
        slot.owned_contig_pages = 0;
        slot.owned_page_size = 0;
    }
    slot.width = width;
    slot.height = height;
    slot.screen_x = 0;
    slot.screen_y = 0;
    slot.prev_x = 0;
    slot.prev_y = 0;
    slot.prev_w = width;
    slot.prev_h = height;
    slot.visible = true;
    slot.prev_visible = false;
    slot.z_order = (flags & 0xFF) as u8;
    slot.valid = true;

    let info = st.gfx_info;
    let max_w = if info.width > 0 { info.width } else { width };
    let max_h = if info.height > 0 { info.height } else { height };
    st.gfx_damage = union_damage(st.gfx_damage, 0, 0, width, height, max_w, max_h);
    (idx + 1) as isize
}

pub(crate) fn handle_gfx_destroy_layer(a0: u64) -> isize {
    let lid = a0 as usize;
    if !(1..=MAX_GFX_LAYERS).contains(&lid) {
        return Errno::Inval as isize;
    }
    let idx = lid - 1;
    let mut st = SYSCALL_STATE.lock();
    if !st.gfx_layers[idx].valid && st.gfx_layers[idx].width == 0 {
        return Errno::NoEnt as isize;
    }
    let info = st.gfx_info;
    let max_w = if info.width > 0 { info.width } else { 4096 };
    let max_h = if info.height > 0 { info.height } else { 4096 };
    let slot = st.gfx_layers[idx];
    if slot.visible {
        st.gfx_damage = union_damage(
            st.gfx_damage,
            slot.screen_x,
            slot.screen_y,
            slot.width,
            slot.height,
            max_w,
            max_h,
        );
    }
    st.gfx_layers[idx] = GfxLayerSlot::empty();
    if st.gfx_active_layer as usize == lid {
        st.gfx_active_layer = 0;
    }
    HEAP_LAYER_BUFS.lock()[idx] = None;
    let pinned_vmo_key = LAYER_PINNED_VMO_KEYS.lock()[idx].take();
    if let Some(vmo_key) = pinned_vmo_key {
        st.release_vmo_mapping(vmo_key);
    } else if slot.owned_contig_pages > 0 && slot.owned_contig_phys != 0 && st.alloc_ptr != 0 {
        let alloc = unsafe { &mut *(st.alloc_ptr as *mut BitmapFrameAllocator) };
        let ps = slot.owned_page_size.max(1) as u64;
        for i in 0..slot.owned_contig_pages {
            alloc.dealloc_frame(PhysAddr::new(slot.owned_contig_phys + (i as u64) * ps));
        }
        st.reclaimed_frames_total =
            st.reclaimed_frames_total.saturating_add(slot.owned_contig_pages);
    }
    0
}

pub(crate) fn handle_gfx_set_layer_props(a0: u64, a1: u64, a2: u64, a3: u64) -> isize {
    let lid = a0 as usize;
    if !(1..=MAX_GFX_LAYERS).contains(&lid) {
        return Errno::Inval as isize;
    }
    let idx = lid - 1;
    let raw_x = (a1 & 0xFFFF_FFFF) as u32 as i32;
    let raw_y = ((a1 >> 32) & 0xFFFF_FFFF) as u32 as i32;
    let nx = raw_x.max(0) as u32;
    let ny = raw_y.max(0) as u32;
    let z_order = (a2 & 0xFF) as u8;
    let visible = a3 != 0;

    let mut st = SYSCALL_STATE.lock();
    if !st.gfx_layers[idx].valid {
        return Errno::NoEnt as isize;
    }
    let info = st.gfx_info;
    let max_w = if info.width > 0 { info.width } else { 4096 };
    let max_h = if info.height > 0 { info.height } else { 4096 };
    let old = st.gfx_layers[idx];
    if old.visible {
        st.gfx_damage = union_damage(
            st.gfx_damage,
            old.screen_x,
            old.screen_y,
            old.width,
            old.height,
            max_w,
            max_h,
        );
    }
    st.gfx_layers[idx].screen_x = nx;
    st.gfx_layers[idx].screen_y = ny;
    st.gfx_layers[idx].z_order = z_order;
    st.gfx_layers[idx].visible = visible;
    if visible {
        let lw = st.gfx_layers[idx].width;
        let lh = st.gfx_layers[idx].height;
        st.gfx_damage = union_damage(st.gfx_damage, nx, ny, lw, lh, max_w, max_h);
    }
    0
}
