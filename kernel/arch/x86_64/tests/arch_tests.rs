use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use kernel_arch_x86_64::arch::X86_64Arch;
use kernel_arch_x86_64::idt::{
    self, XSAVE_AREA_SIZE, XSAVE_MODE_XSAVE, configure_xsave, dinoforge_irq_dispatch,
    dinoforge_timer_isr, register_irq_handler, register_timer_hook, unregister_irq_handler,
    xsave_mode, xsave_xcr0_mask,
};
use kernel_arch_x86_64::paging::X86_64PageTable;
use kernel_arch_x86_64::smp::{
    AP_TRAMPOLINE_CR3_OFF, AP_TRAMPOLINE_ENTRY_OFF, AP_TRAMPOLINE_GDTR_OFF,
    AP_TRAMPOLINE_STACK_OFF, build_ap_trampoline_page,
};
use kernel_hal::platform::CoreClass;
use kernel_hal::{
    Arch, FrameAllocator, HalError, PageFlags, PageSize, PageTable, PhysAddr, VirtAddr,
};

static LAST_IRQ_VEC: AtomicU8 = AtomicU8::new(0);
static TIMER_HOOK_COUNT: AtomicU32 = AtomicU32::new(0);

fn sample_msi_irq(vec: u8) {
    LAST_IRQ_VEC.store(vec, Ordering::SeqCst);
}

fn sample_timer_hook() {
    TIMER_HOOK_COUNT.fetch_add(1, Ordering::SeqCst);
}

#[test]
fn idt_irq_dispatch_timer_hook_and_xsave_config() {
    register_irq_handler(0x45, sample_msi_irq);
    dinoforge_irq_dispatch(0x45);
    assert_eq!(LAST_IRQ_VEC.load(Ordering::SeqCst), 0x45);
    unregister_irq_handler(0x45);

    let before = TIMER_HOOK_COUNT.load(Ordering::SeqCst);
    register_timer_hook(sample_timer_hook);
    dinoforge_timer_isr();
    assert_eq!(TIMER_HOOK_COUNT.load(Ordering::SeqCst), before + 1);

    configure_xsave(XSAVE_MODE_XSAVE, 0xE7); // x87 + SSE + AVX + AVX-512
    assert_eq!(xsave_mode(), XSAVE_MODE_XSAVE);
    assert_eq!(xsave_xcr0_mask(), 0xE7);
    assert_eq!(XSAVE_AREA_SIZE, 2688);
}

#[test]
fn cpuid_hybrid_decoding_and_honest_host_pmu_none_fallback() {
    assert_eq!(
        X86_64Arch::cpuid_hybrid_to_core_class(0x40),
        CoreClass::Performance
    );
    assert_eq!(
        X86_64Arch::cpuid_hybrid_to_core_class(0x20),
        CoreClass::Efficiency
    );
    assert_eq!(
        X86_64Arch::cpuid_hybrid_to_core_class(0x00),
        CoreClass::Symmetric
    );
    assert!(!X86_64Arch::pmu_supported());
    assert_eq!(X86_64Arch::read_pmu_llc_stall(), None);
}

#[test]
fn ap_trampoline_encodes_real_protected_and_long_mode_transitions() {
    let mut page = [0u8; 4096];
    let phys_page = 0x8000u64;
    let cr3 = 0x0010_2000u64;
    let stack_top = 0xffff_8000_0123_4000u64;
    let entry_fn = 0xffff_ffff_8000_9abc_u64;

    build_ap_trampoline_page(&mut page, phys_page, cr3, stack_top, entry_fn).unwrap();

    // Real-mode prologue: cli; cld; mov ax, cs
    assert_eq!(&page[0x00..0x04], &[0xFA, 0xFC, 0x8C, 0xC8]);
    // Far jump to 32-bit protected mode at phys_page + 0x20, selector 0x0008
    assert_eq!(page[0x18], 0x66);
    assert_eq!(page[0x19], 0xEA);
    assert_eq!(
        u32::from_le_bytes(page[0x1A..0x1E].try_into().unwrap()),
        0x8020
    );
    assert_eq!(
        u16::from_le_bytes(page[0x1E..0x20].try_into().unwrap()),
        0x0008
    );
    // Far jump to 64-bit long mode at phys_page + 0x68, selector 0x0018
    assert_eq!(page[0x5E], 0xEA);
    assert_eq!(
        u32::from_le_bytes(page[0x5F..0x63].try_into().unwrap()),
        0x8068
    );
    assert_eq!(
        u16::from_le_bytes(page[0x63..0x65].try_into().unwrap()),
        0x0018
    );

    // Verify GDTR & boot parameter slots
    assert_eq!(
        u16::from_le_bytes(
            page[AP_TRAMPOLINE_GDTR_OFF..AP_TRAMPOLINE_GDTR_OFF + 2]
                .try_into()
                .unwrap()
        ),
        31
    );
    assert_eq!(
        u32::from_le_bytes(
            page[AP_TRAMPOLINE_GDTR_OFF + 2..AP_TRAMPOLINE_GDTR_OFF + 6]
                .try_into()
                .unwrap()
        ),
        0x8100
    );
    assert_eq!(
        u64::from_le_bytes(
            page[AP_TRAMPOLINE_CR3_OFF..AP_TRAMPOLINE_CR3_OFF + 8]
                .try_into()
                .unwrap()
        ),
        cr3
    );
    assert_eq!(
        u64::from_le_bytes(
            page[AP_TRAMPOLINE_STACK_OFF..AP_TRAMPOLINE_STACK_OFF + 8]
                .try_into()
                .unwrap()
        ),
        stack_top
    );
    assert_eq!(
        u64::from_le_bytes(
            page[AP_TRAMPOLINE_ENTRY_OFF..AP_TRAMPOLINE_ENTRY_OFF + 8]
                .try_into()
                .unwrap()
        ),
        entry_fn
    );

    // Reject invalid alignment / > 1 MiB page
    assert_eq!(
        build_ap_trampoline_page(&mut page, 0x8001, cr3, stack_top, entry_fn),
        Err(HalError::InvalidAlignment)
    );
    assert_eq!(
        build_ap_trampoline_page(&mut page, 0x10_0000, cr3, stack_top, entry_fn),
        Err(HalError::InvalidAlignment)
    );
    let _ = idt::VECTOR_TIMER;
}

#[repr(align(4096))]
struct PagePool([u8; 4096 * 32]);

struct PoolAlloc {
    hhdm: u64,
    next_idx: usize,
    max_pages: usize,
    deallocs: usize,
}

impl PoolAlloc {
    fn new(buf: &mut PagePool) -> Self {
        let sim_phys = 0x0010_0000u64;
        Self {
            hhdm: (buf.0.as_mut_ptr() as u64).wrapping_sub(sim_phys),
            next_idx: 0,
            max_pages: buf.0.len() / 4096,
            deallocs: 0,
        }
    }
}

impl FrameAllocator for PoolAlloc {
    fn alloc_frame(&mut self) -> Option<PhysAddr> {
        if self.next_idx >= self.max_pages {
            return None;
        }
        let pa = 0x0010_0000u64 + (self.next_idx * 4096) as u64;
        self.next_idx += 1;
        Some(PhysAddr::new(pa))
    }
    fn alloc_contiguous(&mut self, count: usize) -> Option<PhysAddr> {
        if self.next_idx + count > self.max_pages {
            return None;
        }
        let pa = 0x0010_0000u64 + (self.next_idx * 4096) as u64;
        self.next_idx += count;
        Some(PhysAddr::new(pa))
    }
    fn dealloc_frame(&mut self, _frame: PhysAddr) {
        self.deallocs += 1;
    }
}

#[test]
fn reclaim_lower_half_reclaims_1gib_huge_pages() {
    let mut pool = Box::new(PagePool([0u8; 4096 * 32]));
    let mut alloc = PoolAlloc::new(&mut pool);
    let pml4 = alloc.alloc_frame().unwrap();
    let mut pt = X86_64PageTable::from_root_with_hhdm(pml4, alloc.hhdm);

    let va1g = VirtAddr::new(0x0000_0000_4000_0000);
    let pa1g = PhysAddr::new(0x0000_0001_0000_0000);
    pt.map(va1g, pa1g, PageFlags::KERNEL_RW, PageSize::Huge, &mut alloc)
        .unwrap();
    assert_eq!(
        pt.translate(VirtAddr::new(va1g.as_u64() + 0x1234_5678)),
        Some(PhysAddr::new(pa1g.as_u64() + 0x1234_5678))
    );

    let reclaimed = pt.reclaim_lower_half(&mut alloc);
    // 512*512 data frames (262144) + 1 PDPT + 1 PML4 = 262146
    assert_eq!(reclaimed, 512 * 512 + 2);
    assert_eq!(alloc.deallocs, 512 * 512 + 2);
}

#[test]
fn x86_64_registers_sev_snp_cpuid_and_resched_ipi_handler() {
    X86_64Arch::early_init();
    let info = drv_sec_amd_psp::probe_cpuid_8000_001f();
    assert_eq!(info, kernel_arch_x86_64::cpu::probe_sev_snp_cpuid());

    let seen = core::sync::atomic::AtomicU8::new(0);
    assert_eq!(idt::VECTOR_RESCHED_IPI, 0xFC);
    static RESCHED_HIT: AtomicU8 = AtomicU8::new(0);
    fn test_resched(vec: u8) {
        RESCHED_HIT.store(vec, Ordering::SeqCst);
    }
    register_irq_handler(idt::VECTOR_RESCHED_IPI, test_resched);
    dinoforge_irq_dispatch(idt::VECTOR_RESCHED_IPI);
    assert_eq!(RESCHED_HIT.load(Ordering::SeqCst), idt::VECTOR_RESCHED_IPI);
    unregister_irq_handler(idt::VECTOR_RESCHED_IPI);

    static RESCHED_HOOK_HITS: AtomicU32 = AtomicU32::new(0);
    fn test_resched_hook() {
        RESCHED_HOOK_HITS.fetch_add(1, Ordering::SeqCst);
    }
    idt::init();
    X86_64Arch::register_resched_hook(test_resched_hook);
    let ticks_before = X86_64Arch::timer_ticks();
    dinoforge_irq_dispatch(idt::VECTOR_RESCHED_IPI);
    assert_eq!(RESCHED_HOOK_HITS.load(Ordering::SeqCst), 1);
    assert_eq!(X86_64Arch::timer_ticks(), ticks_before);
    let _ = seen;
}

#[test]
fn x86_64_subtick_lapic_timer_math_and_hook_dispatch() {
    use kernel_arch_x86_64::apic::compute_subtick_lapic_ticks;

    assert_eq!(compute_subtick_lapic_ticks(0, 100_000, 1_000_000), None);
    assert_eq!(compute_subtick_lapic_ticks(15_000, 0, 1_000_000), None);
    assert_eq!(compute_subtick_lapic_ticks(15_000, 100_000, 1_000_000), Some(1_500));
    assert_eq!(compute_subtick_lapic_ticks(1, 100, 1_000_000), Some(1));
    assert_eq!(compute_subtick_lapic_ticks(50_000_000, 100_000, 1_000_000), Some(1_000_000));

    // Safe no-op on uninitialized host without panicking.
    X86_64Arch::arm_subtick_timer_ns(15_000);
}

#[test]
fn x86_64_fault_handler_register_delivers_illegal_and_aligns_sysv_stack() {
    use core::sync::atomic::AtomicU64;
    use idt::{
        EXCEPTION_DE, EXCEPTION_GP, EXCEPTION_PF, EXCEPTION_UD, ExceptionFrame, ExceptionSavedRegs,
        UserFaultContext, UserFaultTrampolineOut, dinoforge_exception_dispatch,
        register_user_page_fault_hook,
    };

    static LAST_FLAGS: AtomicU64 = AtomicU64::new(0);
    #[repr(align(16))]
    struct AltStack([u8; 4096]);
    static mut ALT_STACK: AltStack = AltStack([0u8; 4096]);

    fn fault_hook(_cr2: u64, _rip: u64, flags: u64, out: &mut UserFaultTrampolineOut) -> isize {
        LAST_FLAGS.store(flags, Ordering::SeqCst);
        out.handler_va = 0x0040_9900;
        out.alt_stack_top = unsafe { (&raw const ALT_STACK.0 as usize as u64) + 4096 };
        1
    }

    register_user_page_fault_hook(Some(fault_hook));
    for (vec, expected_bit3) in [
        (EXCEPTION_UD, 8),
        (EXCEPTION_GP, 8),
        (EXCEPTION_DE, 8),
        (EXCEPTION_PF, 0),
    ] {
        let mut frame = ExceptionFrame {
            vector: vec,
            err_code: 0xDEAD,
            rip: 0x0040_1234,
            cs: 0x23,
            rflags: 0x202,
            rsp: 0x0000_7000_0000_1000,
            ss: 0x1B,
        };
        let mut regs = ExceptionSavedRegs {
            r11: 0,
            r10: 0,
            r9: 0,
            r8: 0,
            rdi: 0,
            rsi: 0,
            rdx: 0,
            rcx: 0,
            rax: 0,
        };
        dinoforge_exception_dispatch(&mut frame, &mut regs);
        assert_eq!(LAST_FLAGS.load(Ordering::SeqCst) & 8, expected_bit3);
        assert_eq!(frame.rip, 0x0040_9900);
        assert_eq!(frame.rsp % 16, 8);
        assert_eq!(regs.rsi, 0xDEAD);
        assert_eq!(regs.rdx, 0x0040_1234);
        assert_eq!(regs.rcx, frame.rsp + 8);
        assert_eq!(core::mem::size_of::<UserFaultContext>(), 48);
        let ctx = unsafe { *(regs.rcx as *const UserFaultContext) };
        assert_eq!(ctx.fault_code, 0xDEAD);
        assert_eq!(ctx.pc, 0x0040_1234);
        assert_eq!(ctx.sp, 0x0000_7000_0000_1000);
    }

    // alt_stack_top == 0 uses interrupted Ring-3 RSP with SysV rsp % 16 == 8 alignment.
    fn no_alt_hook(_cr2: u64, _rip: u64, _flags: u64, out: &mut UserFaultTrampolineOut) -> isize {
        out.handler_va = 0x0040_9900;
        out.alt_stack_top = 0;
        1
    }
    register_user_page_fault_hook(Some(no_alt_hook));
    let mut stack_buf = AltStack([0u8; 4096]);
    let orig_rsp = (stack_buf.0.as_mut_ptr() as u64) + 2048;
    let mut frame = ExceptionFrame {
        vector: EXCEPTION_UD,
        err_code: 0,
        rip: 0x0040_5555,
        cs: 0x23,
        rflags: 0x202,
        rsp: orig_rsp,
        ss: 0x1B,
    };
    let mut regs = ExceptionSavedRegs {
        r11: 0, r10: 0, r9: 0, r8: 0, rdi: 0, rsi: 0, rdx: 0, rcx: 0, rax: 0,
    };
    assert!(idt::try_resolve_user_fault(&mut frame, &mut regs, 0));
    assert_eq!(frame.rsp % 16, 8);
    assert_eq!(regs.rcx, frame.rsp + 8);
    assert_eq!(unsafe { (*(regs.rcx as *const UserFaultContext)).sp }, orig_rsp);

    // Invalid kernel-range alt_stack_top must be rejected safely.
    fn bad_alt_hook(_cr2: u64, _rip: u64, _flags: u64, out: &mut UserFaultTrampolineOut) -> isize {
        out.handler_va = 0x0040_9900;
        out.alt_stack_top = 0xffff_8000_0000_1000;
        1
    }
    register_user_page_fault_hook(Some(bad_alt_hook));
    assert!(!idt::try_resolve_user_fault(&mut frame, &mut regs, 0));
    register_user_page_fault_hook(None);
}
