use core::alloc::{GlobalAlloc, Layout};
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU64, Ordering};

use super::freelist::{FreeListHeap, HeapStats};
use crate::sync::{SpinLock, SpinLockGuard};

pub type HeapIrqDisableFn = fn() -> u64;
pub type HeapIrqRestoreFn = fn(u64);

static HEAP_IRQ_DISABLE_FN: AtomicU64 = AtomicU64::new(0);
static HEAP_IRQ_RESTORE_FN: AtomicU64 = AtomicU64::new(0);

/// Registers architecture-neutral IRQ save/disable and restore hooks for [`KernelHeap`].
pub fn set_heap_irq_hooks(disable_fn: HeapIrqDisableFn, restore_fn: HeapIrqRestoreFn) {
    HEAP_IRQ_RESTORE_FN.store(restore_fn as usize as u64, Ordering::Release);
    HEAP_IRQ_DISABLE_FN.store(disable_fn as usize as u64, Ordering::Release);
}

/// Clears any registered IRQ save/restore hooks for [`KernelHeap`].
pub fn clear_heap_irq_hooks() {
    HEAP_IRQ_DISABLE_FN.store(0, Ordering::Release);
    HEAP_IRQ_RESTORE_FN.store(0, Ordering::Release);
}

struct KernelHeapGuard<'a> {
    guard: Option<SpinLockGuard<'a, FreeListHeap>>,
    saved_irq: u64,
    restore_addr: u64,
}

impl<'a> Deref for KernelHeapGuard<'a> {
    type Target = FreeListHeap;
    fn deref(&self) -> &FreeListHeap {
        self.guard.as_ref().expect("heap guard active")
    }
}

impl<'a> DerefMut for KernelHeapGuard<'a> {
    fn deref_mut(&mut self) -> &mut FreeListHeap {
        self.guard.as_mut().expect("heap guard active")
    }
}

impl Drop for KernelHeapGuard<'_> {
    fn drop(&mut self) {
        self.guard.take();
        if self.restore_addr != 0 {
            let restore_fn: HeapIrqRestoreFn =
                unsafe { core::mem::transmute(self.restore_addr as usize) };
            restore_fn(self.saved_irq);
        }
    }
}

pub struct KernelHeap {
    inner: SpinLock<FreeListHeap>,
}

impl KernelHeap {
    pub const fn new() -> Self {
        Self {
            inner: SpinLock::new(FreeListHeap::empty()),
        }
    }

    fn lock_irqsave(&self) -> KernelHeapGuard<'_> {
        let disable_addr = HEAP_IRQ_DISABLE_FN.load(Ordering::Acquire);
        let restore_addr = HEAP_IRQ_RESTORE_FN.load(Ordering::Acquire);
        let (saved_irq, active_restore) = if disable_addr != 0 && restore_addr != 0 {
            let disable_fn: HeapIrqDisableFn =
                unsafe { core::mem::transmute(disable_addr as usize) };
            (disable_fn(), restore_addr)
        } else {
            (0, 0)
        };
        KernelHeapGuard {
            guard: Some(self.inner.lock()),
            saved_irq,
            restore_addr: active_restore,
        }
    }

    /// # Safety
    /// `[start, start + size)` must be mapped, writable, unused memory.
    pub unsafe fn init(&self, start: usize, size: usize) {
        unsafe { self.lock_irqsave().init(start, size) };
    }

    /// Dynamically adds a new memory arena `[base, base + size)` to the kernel heap.
    ///
    /// # Safety
    /// `[base, base + size)` must be mapped, writable, unused memory disjoint from existing arenas.
    pub unsafe fn grow(&self, base: usize, size: usize) {
        unsafe { self.lock_irqsave().grow(base, size) };
    }

    /// O(1) tuple stats `(used_bytes, total_bytes)`.
    pub fn stats(&self) -> (usize, usize) {
        let g = self.lock_irqsave();
        (g.used_bytes, g.total_bytes)
    }

    /// Full fragmentation and utilization telemetry.
    pub fn heap_stats(&self) -> HeapStats {
        self.lock_irqsave().stats()
    }
}

unsafe impl GlobalAlloc for KernelHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.lock_irqsave().alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { self.lock_irqsave().dealloc(ptr, layout) }
    }
}

#[cfg_attr(all(not(test), target_os = "none"), global_allocator)]
pub static KERNEL_HEAP: KernelHeap = KernelHeap::new();
