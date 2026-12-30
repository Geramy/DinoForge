//! `#![no_std]` single-core bump `#[global_allocator]` backed by a 16 MiB NOLOAD DRAM scratch pool.
//!
//! Uses plain aligned loads/stores (zero `ldaxr`/`stlxr` exclusive monitors) so allocations are
//! 100% safe on real ARMv8.0-A Cortex-A57 silicon while the MMU (`SCTLR_EL1.M`) is still disabled.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;

/// 16 MiB scratch heap for `boot-stage-core` (`alloc`, `kernel-crypto-pki`, FAT32, FDT, ELF64).
pub const STAGE1_HEAP_BYTES: usize = 16 * 1024 * 1024;

#[repr(align(4096))]
struct HeapArena(UnsafeCell<MaybeUninit<[u8; STAGE1_HEAP_BYTES]>>);
struct HeapOffset(UnsafeCell<usize>);

unsafe impl Sync for HeapArena {}
unsafe impl Sync for HeapOffset {}

#[unsafe(link_section = ".heap")]
static HEAP_ARENA: HeapArena = HeapArena(UnsafeCell::new(MaybeUninit::uninit()));
static HEAP_OFFSET: HeapOffset = HeapOffset(UnsafeCell::new(0));

/// Simple bump allocator for single-core Stage-1 bootloader execution (MMU-off safe).
pub struct Stage1BumpAllocator;

unsafe impl GlobalAlloc for Stage1BumpAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(16);
        let size = layout.size();
        let offset_ptr = HEAP_OFFSET.0.get();
        let cur = unsafe { *offset_ptr };
        let Some(padded) = cur.checked_add(align - 1) else {
            return core::ptr::null_mut();
        };
        let aligned = padded & !(align - 1);
        let Some(next) = aligned.checked_add(size) else {
            return core::ptr::null_mut();
        };
        if next > STAGE1_HEAP_BYTES {
            return core::ptr::null_mut();
        }
        unsafe {
            *offset_ptr = next;
            (HEAP_ARENA.0.get() as *mut u8).add(aligned)
        }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static GLOBAL_ALLOC: Stage1BumpAllocator = Stage1BumpAllocator;
