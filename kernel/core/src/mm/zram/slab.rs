use alloc::alloc::{Layout, alloc, dealloc};
use core::ptr;

use kernel_hal::{FrameAllocator, PhysAddr};

use super::zpool::ZPool;
use super::{ZRAM_NUM_SIZE_CLASSES, ZRAM_PAGE_SIZE};

pub(super) const NONE_SLAB: u32 = u32::MAX;
pub(super) const NONE_SLOT: u16 = u16::MAX;

/// Backing page-slab provider for [`ZPool`] and uncompressed swap-bypass slabs.
pub trait SlabBackend {
    /// Allocates `pages` contiguous 4 KiB pages (`pages * 4096` bytes, 4 KiB aligned).
    fn alloc_slab(&mut self, pages: usize) -> Option<*mut u8>;

    /// Frees a slab previously allocated with `alloc_slab(pages)`.
    ///
    /// # Safety
    /// `ptr` must have been returned by `alloc_slab(pages)` on this backend and not yet freed.
    unsafe fn free_slab(&mut self, ptr: *mut u8, pages: usize);
}

/// Default `#![no_std]` slab backend backed by the global `alloc` allocator.
#[derive(Debug, Default, Clone, Copy)]
pub struct AllocSlabBackend;

impl SlabBackend for AllocSlabBackend {
    fn alloc_slab(&mut self, pages: usize) -> Option<*mut u8> {
        if pages == 0 {
            return None;
        }
        let bytes = pages.checked_mul(ZRAM_PAGE_SIZE)?;
        let layout = Layout::from_size_align(bytes, ZRAM_PAGE_SIZE).ok()?;
        let ptr = unsafe { alloc(layout) };
        if ptr.is_null() { None } else { Some(ptr) }
    }

    unsafe fn free_slab(&mut self, ptr: *mut u8, pages: usize) {
        if ptr.is_null() || pages == 0 {
            return;
        }
        if let Some(bytes) = pages.checked_mul(ZRAM_PAGE_SIZE)
            && let Ok(layout) = Layout::from_size_align(bytes, ZRAM_PAGE_SIZE)
        {
            unsafe { dealloc(ptr, layout) };
        }
    }
}

/// Physical-frame slab backend backed by any [`kernel_hal::FrameAllocator`] + HHDM offset.
pub struct FrameSlabBackend<F: FrameAllocator> {
    alloc: F,
    hhdm_offset: u64,
}

impl<F: FrameAllocator> FrameSlabBackend<F> {
    /// Wraps a [`FrameAllocator`] mapped linearly at `hhdm_offset`.
    pub const fn new(alloc: F, hhdm_offset: u64) -> Self {
        Self { alloc, hhdm_offset }
    }

    pub fn allocator(&self) -> &F {
        &self.alloc
    }

    pub fn allocator_mut(&mut self) -> &mut F {
        &mut self.alloc
    }

    pub fn into_inner(self) -> F {
        self.alloc
    }
}

impl<F: FrameAllocator> SlabBackend for FrameSlabBackend<F> {
    fn alloc_slab(&mut self, pages: usize) -> Option<*mut u8> {
        if pages == 0 {
            return None;
        }
        let pa = self.alloc.alloc_contiguous(pages)?;
        let va = self.hhdm_offset.checked_add(pa.as_u64())?;
        Some(va as *mut u8)
    }

    unsafe fn free_slab(&mut self, ptr: *mut u8, pages: usize) {
        if ptr.is_null() || pages == 0 {
            return;
        }
        let va = ptr as u64;
        if va < self.hhdm_offset {
            return;
        }
        let base_pa = va - self.hhdm_offset;
        for i in 0..pages {
            let pa = base_pa + (i * ZRAM_PAGE_SIZE) as u64;
            self.alloc.dealloc_frame(PhysAddr::new(pa));
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct SizeClassLayout {
    pub(super) slot_size: u16,
    pub(super) slab_pages: u8,
    pub(super) slots_per_slab: u16,
}

const fn build_size_classes() -> [SizeClassLayout; ZRAM_NUM_SIZE_CLASSES] {
    let mut classes = [SizeClassLayout {
        slot_size: 64,
        slab_pages: 1,
        slots_per_slab: 64,
    }; ZRAM_NUM_SIZE_CLASSES];

    let mut i = 0usize;
    while i < ZRAM_NUM_SIZE_CLASSES {
        let slot_size = if i < 8 {
            (i + 1) * 64
        } else {
            512 + (i - 7) * 128
        };
        let one_page_slots = ZRAM_PAGE_SIZE / slot_size;
        let one_page_waste = (ZRAM_PAGE_SIZE % slot_size) * 10_000 / ZRAM_PAGE_SIZE;
        let mut best_pages = 1usize;
        if one_page_slots == 0 || one_page_waste > 2000 {
            let two_page_bytes = 2 * ZRAM_PAGE_SIZE;
            let two_page_waste = (two_page_bytes % slot_size) * 10_000 / two_page_bytes;
            if two_page_waste < one_page_waste {
                best_pages = 2;
            }
        }
        let slots = (best_pages * ZRAM_PAGE_SIZE) / slot_size;
        classes[i] = SizeClassLayout {
            slot_size: slot_size as u16,
            slab_pages: best_pages as u8,
            slots_per_slab: slots as u16,
        };
        i += 1;
    }
    classes
}

pub(super) static SIZE_CLASSES: [SizeClassLayout; ZRAM_NUM_SIZE_CLASSES] = build_size_classes();

#[derive(Clone, Copy)]
pub(super) struct SlabMeta {
    pub(super) data: *mut u8,
    pub(super) class_idx: u8,
    pub(super) slab_pages: u8,
    pub(super) used_slots: u16,
    pub(super) bump_next: u16,
    pub(super) free_head: u16,
    pub(super) generation: u32,
    pub(super) prev_partial: u32,
    pub(super) next_partial: u32,
    pub(super) occupied: [u64; 2],
}

impl SlabMeta {
    pub(super) const fn empty() -> Self {
        Self {
            data: ptr::null_mut(),
            class_idx: 0,
            slab_pages: 0,
            used_slots: 0,
            bump_next: 0,
            free_head: NONE_SLOT,
            generation: 1,
            prev_partial: NONE_SLAB,
            next_partial: NONE_SLAB,
            occupied: [0; 2],
        }
    }

    #[inline]
    pub(super) fn is_occupied(&self, slot_idx: u16) -> bool {
        let word = (slot_idx as usize) >> 6;
        let bit = (slot_idx as usize) & 63;
        (self.occupied[word] & (1u64 << bit)) != 0
    }

    #[inline]
    pub(super) fn set_occupied(&mut self, slot_idx: u16) {
        let word = (slot_idx as usize) >> 6;
        let bit = (slot_idx as usize) & 63;
        self.occupied[word] |= 1u64 << bit;
    }

    #[inline]
    pub(super) fn clear_occupied(&mut self, slot_idx: u16) {
        let word = (slot_idx as usize) >> 6;
        let bit = (slot_idx as usize) & 63;
        self.occupied[word] &= !(1u64 << bit);
    }
}

/// Opaque handle referencing a packed compressed chunk inside [`ZPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZPoolHandle {
    pub(super) slab_id: u32,
    pub(super) slot_idx: u16,
    pub(super) len: u16,
    pub(super) generation: u32,
}

impl ZPoolHandle {
    /// Exact compressed payload length in bytes (`1..=3584`).
    #[inline]
    pub const fn compressed_len(&self) -> usize {
        self.len as usize
    }

    /// Size-class index into [`ZPool`].
    #[inline]
    pub fn size_class(&self) -> usize {
        ZPool::<AllocSlabBackend>::class_for_size(self.len as usize).unwrap_or(0)
    }

    /// Rounded slot size in bytes occupied inside the slab.
    #[inline]
    pub fn slot_bytes(&self) -> usize {
        SIZE_CLASSES[self.size_class()].slot_size as usize
    }
}

/// Telemetry snapshot for [`ZPool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ZPoolStats {
    pub live_objects: usize,
    pub used_bytes: usize,
    pub allocated_slab_bytes: usize,
    pub live_slabs: usize,
    pub total_allocs: u64,
    pub total_frees: u64,
    pub peak_slab_bytes: usize,
    pub peak_slabs: usize,
}
