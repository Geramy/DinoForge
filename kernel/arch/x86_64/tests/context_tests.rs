use kernel_arch_x86_64::arch::X86_64Arch;
use kernel_arch_x86_64::context::X86_64Context;
use kernel_arch_x86_64::syscall;
use kernel_hal::{Arch, TaskContext};

#[test]
fn empty_context_sets_nonzero_cpu0_syscall_stack_top() {
    let ctx = X86_64Context::empty();
    let expected = syscall::cpu_syscall_stack_top(0);
    assert_ne!(expected, 0);
    assert_eq!(expected & 15, 0);
    assert_eq!(ctx.kstack_top, expected);
}

#[test]
fn x86_64_arch_zram_simd_primitives_work() {
    let mut page = [0u8; 4096];
    assert!(X86_64Arch::simd_is_zero_4k(&page));
    page[4095] = 1;
    assert!(!X86_64Arch::simd_is_zero_4k(&page));

    let a = [0x5Au8; 96];
    let mut b = [0x5Au8; 96];
    b[41] = 0x11;
    assert_eq!(
        unsafe { X86_64Arch::simd_common_prefix_len(a.as_ptr(), b.as_ptr(), 96) },
        41
    );

    let mut out = [0u8; 128];
    out[0..2].copy_from_slice(&[0xDE, 0xAD]);
    unsafe { X86_64Arch::simd_copy_match(out.as_mut_ptr().add(2), 2, 37) };
    for i in 0..39 {
        assert_eq!(out[i], if i % 2 == 0 { 0xDE } else { 0xAD });
    }
}

#[test]
fn x86_64_user_tls_and_thread_contexts_isolate_per_thread() {
    extern "C" fn dummy_entry(_arg: usize) -> ! {
        loop {
            core::hint::spin_loop();
        }
    }
    fn entry(arg: usize) -> ! {
        dummy_entry(arg)
    }

    let mut stack_a = [0u8; 4096];
    let mut stack_b = [0u8; 4096];
    let top_a = (stack_a.as_mut_ptr() as u64 + 4096) & !15;
    let top_b = (stack_b.as_mut_ptr() as u64 + 4096) & !15;
    let ctx_a = X86_64Context::new_kernel_thread(entry, 1, top_a);
    let ctx_b = X86_64Context::new_kernel_thread(entry, 2, top_b);
    assert_ne!(ctx_a.kstack_top, 0);
    assert_ne!(ctx_b.kstack_top, 0);
    assert_ne!(ctx_a.kstack_top, ctx_b.kstack_top);

    X86_64Arch::set_user_tls(0x7000_0001_0008);
    assert_eq!(X86_64Arch::get_user_tls(), 0x7000_0001_0008);
    X86_64Arch::set_user_tls(0x7000_0002_0008);
    assert_eq!(X86_64Arch::get_user_tls(), 0x7000_0002_0008);
    X86_64Arch::set_user_tls(0);
}
