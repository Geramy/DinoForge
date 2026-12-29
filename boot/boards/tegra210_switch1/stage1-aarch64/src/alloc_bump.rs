//! `#![no_std]` bump `#[global_allocator]` backed by a 16 MiB NOLOAD DRAM scratch pool.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicUsize, Ordering};

/// 16 MiB scratch heap for `boot-stage-core` (`alloc`, `kernel-crypto-pki`, FAT32, FDT, ELF64).
pub const STAGE1_HEAP_BYTES: usize = 16 * 1024 * 1024;

#[repr(align(4096))]
struct HeapArena(UnsafeCell<MaybeUninit<[u8; STAGE1_HEAP_BYTES]>>);

unsafe impl Sync for HeapArena {}

#[unsafe(link_section = ".heap")]
static HEAP_ARENA: HeapArena = HeapArena(UnsafeCell::new(MaybeUninit::uninit()));
static HEAP_OFFSET: AtomicUsize = AtomicUsize::new(0);

/// Simple lock-free bump allocator for single-core Stage-1 bootloader execution.
pub struct Stage1BumpAllocator;

unsafe impl GlobalAlloc for Stage1BumpAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(16);
        let size = layout.size();
        let mut cur = HEAP_OFFSET.load(Ordering::Relaxed);
        loop {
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
            match HEAP_OFFSET.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    let base = HEAP_ARENA.0.get() as *mut u8;
                    return unsafe { base.add(aligned) };
                }
                Err(actual) => cur = actual,
            }
        }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static GLOBAL_ALLOC: Stage1BumpAllocator = Stage1BumpAllocator;
