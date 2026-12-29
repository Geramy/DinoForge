//! Bare-metal AArch64 `dinoforge-android-stub` executable entry point wrapping `BootStageCore`.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
mod bare_metal {
    use boot_board_android_abl::{
        AndroidAblBoard, parse_abl_fdt_from_ptr, parse_android_arm64_image_stub,
    };
    use boot_stage_core::{BootStageConfig, BootStageCore};
    use core::alloc::{GlobalAlloc, Layout};
    use core::arch::global_asm;
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicUsize, Ordering};

    const STUB_HEAP_BYTES: usize = 1024 * 1024;

    #[repr(align(16))]
    struct StubArena(UnsafeCell<[u8; STUB_HEAP_BYTES]>);
    unsafe impl Sync for StubArena {}

    static ARENA: StubArena = StubArena(UnsafeCell::new([0u8; STUB_HEAP_BYTES]));
    static OFFSET: AtomicUsize = AtomicUsize::new(0);

    struct StubBumpAllocator;

    unsafe impl GlobalAlloc for StubBumpAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let align = layout.align().max(16);
            let size = layout.size();
            let mut cur = OFFSET.load(Ordering::Relaxed);
            loop {
                let aligned = (cur + align - 1) & !(align - 1);
                let Some(next) = aligned.checked_add(size) else {
                    return core::ptr::null_mut();
                };
                if next > STUB_HEAP_BYTES {
                    return core::ptr::null_mut();
                }
                match OFFSET.compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::Relaxed) {
                    Ok(_) => return unsafe { (ARENA.0.get() as *mut u8).add(aligned) },
                    Err(actual) => cur = actual,
                }
            }
        }

        unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
    }

    #[global_allocator]
    static GLOBAL: StubBumpAllocator = StubBumpAllocator;

    global_asm!(
        ".section .text.boot, \"ax\"",
        ".global _start",
        "_start:",
        "b 1f",
        ".word 0",
        ".quad 0x00080000",
        ".quad 0x00200000",
        ".quad 0x0A",
        ".quad 0",
        ".quad 0",
        ".quad 0",
        ".ascii \"ARM\\x64\"",
        ".word 0",
        "1:",
        "msr daifset, #0xf",
        "mov x19, x0",
        "adrp x9, __stub_stack_top",
        "add x9, x9, :lo12:__stub_stack_top",
        "mov sp, x9",
        "adrp x0, _start",
        "add x0, x0, :lo12:_start",
        "mov x1, x19",
        "bl {entry}",
        "2: wfe",
        "b 2b",
        ".bss",
        ".balign 16",
        "__stub_stack:",
        ".space 65536",
        "__stub_stack_top:",
        entry = sym rust_stub_main,
    );

    extern "C" fn rust_stub_main(image_base: u64, dtb_phys: u64) -> ! {
        launch_with_config(image_base, dtb_phys, &BootStageConfig::DEFAULT)
    }

    pub fn launch_with_config(
        image_base: u64,
        dtb_phys: u64,
        config: &'static BootStageConfig,
    ) -> ! {
        let img_slice =
            unsafe { core::slice::from_raw_parts(image_base as *const u8, 64 * 1024 * 1024) };
        let payload = match parse_android_arm64_image_stub(img_slice) {
            Ok(p) => p,
            Err(_) => halt_forever(),
        };
        let fdt = match unsafe { parse_abl_fdt_from_ptr(dtb_phys) } {
            Ok(f) => f,
            Err(_) => halt_forever(),
        };
        let Some(ram) = fdt.memory_slice().first().copied() else {
            halt_forever();
        };
        let arena_phys = (ram.base + 0x0400_0000) & !0xfff;
        let arena_bytes = 64 * 1024 * 1024;
        let board = match unsafe {
            AndroidAblBoard::from_dtb_ptr(dtb_phys, config, Some(payload), arena_phys, arena_bytes)
        } {
            Ok(b) => b,
            Err(_) => halt_forever(),
        };
        let mut core = BootStageCore::new(board);
        let _ = core.boot();
        halt_forever()
    }

    fn halt_forever() -> ! {
        loop {
            unsafe { core::arch::asm!("wfe", options(nomem, nostack)) };
        }
    }

    #[panic_handler]
    fn panic(_info: &core::panic::PanicInfo) -> ! {
        halt_forever()
    }
}

#[cfg(not(target_os = "none"))]
fn main() {}
