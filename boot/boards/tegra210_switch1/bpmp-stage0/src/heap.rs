//! Fixed, single-threaded allocation arena for the Tier-0 P-384 verifier.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;

const HEAP_BYTES: usize = 16 * 1024;

struct Stage0Heap {
    next: UnsafeCell<usize>,
    bytes: UnsafeCell<[u8; HEAP_BYTES]>,
}

// BPMP Stage0 executes on one ARM7TDMI core without concurrent tasks.
unsafe impl Sync for Stage0Heap {}

unsafe impl GlobalAlloc for Stage0Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let base = self.bytes.get().cast::<u8>() as usize;
        let cursor = unsafe { &mut *self.next.get() };
        let Some(start) = base
            .checked_add(*cursor)
            .and_then(|v| v.checked_add(layout.align() - 1))
            .map(|v| v & !(layout.align() - 1))
        else {
            return core::ptr::null_mut();
        };
        let Some(end) = start.checked_add(layout.size()) else {
            return core::ptr::null_mut();
        };
        if end > base + HEAP_BYTES {
            return core::ptr::null_mut();
        }
        *cursor = end - base;
        start as *mut u8
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static HEAP: Stage0Heap = Stage0Heap {
    next: UnsafeCell::new(0),
    bytes: UnsafeCell::new([0; HEAP_BYTES]),
};

#[alloc_error_handler]
fn alloc_error(_layout: Layout) -> ! {
    panic!("Stage0 verifier allocator exhausted")
}
