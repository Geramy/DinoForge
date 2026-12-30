use core::sync::atomic::{AtomicU32, Ordering};
use kernel_arch_aarch64::apple::{
    AppleDart, DART_PAGE_SIZE, DART_PTE_NO_WRITE, DART_PTE_VALID,
};
use kernel_arch_aarch64::gic::{
    dispatch_registered_irq, invoke_resched_hook, invoke_timer_hook, register_irq_handler,
    register_resched_hook, register_timer_hook, unregister_irq_handler,
};
use kernel_arch_aarch64::smp::psci_uses_smc;
use kernel_arch_aarch64::{
    Aarch64Arch, mmio_read8, mmio_read16, mmio_read32, mmio_read64, mmio_read64_lo_hi,
    mmio_write8, mmio_write16, mmio_write32, mmio_write64, mmio_write64_lo_hi,
};
use kernel_hal::platform::CoreClass;
use kernel_hal::{Arch, HalError, Iommu, PageTable, PhysAddr};

#[test]
fn aarch64_arch_4k_and_16k_const_geometry() {
    assert_eq!(<Aarch64Arch<4096> as Arch>::PAGE_SIZE, 4096);
    assert_eq!(<Aarch64Arch<4096> as Arch>::CACHE_LINE, 64);
    assert_eq!(<<Aarch64Arch<4096> as Arch>::PageTable as PageTable>::LEVELS, 4);

    assert_eq!(<Aarch64Arch<16384> as Arch>::PAGE_SIZE, 16384);
    assert_eq!(<Aarch64Arch<16384> as Arch>::CACHE_LINE, 128);
    assert_eq!(<<Aarch64Arch<16384> as Arch>::PageTable as PageTable>::LEVELS, 3);
}

#[test]
fn switch_profile_selects_smc_without_changing_default_hvc() {
    <Aarch64Arch<4096, true, true> as Arch>::early_init();
    assert!(psci_uses_smc());

    <Aarch64Arch<4096> as Arch>::early_init();
    assert!(!psci_uses_smc());
}

#[repr(C, align(64))]
struct AlignedMmioBacking([u64; 8]);

#[test]
fn isv_safe_single_register_mmio_8_16_32_64_bit_roundtrip() {
    let mut backing = AlignedMmioBacking([0xAAAA_AAAA_AAAA_AAAA; 8]);
    let base = backing.0.as_mut_ptr() as u64;

    unsafe {
        // 8-bit single-register ldrb / strb preserves neighboring bytes.
        mmio_write8(base + 1, 0x42);
        mmio_write8(base + 6, 0x7F);
        assert_eq!(mmio_read8(base + 0), 0xAA);
        assert_eq!(mmio_read8(base + 1), 0x42);
        assert_eq!(mmio_read8(base + 6), 0x7F);
        assert_eq!(mmio_read8(base + 7), 0xAA);

        // 16-bit single-register ldrh / strh preserves adjacent halfwords.
        mmio_write16(base + 8 + 2, 0xBEEF);
        assert_eq!(mmio_read16(base + 8), 0xAAAA);
        assert_eq!(mmio_read16(base + 8 + 2), 0xBEEF);
        assert_eq!(mmio_read16(base + 8 + 4), 0xAAAA);

        // 32-bit single-register ldr w / str w and adjacent register writes (no ldp/stp fusion).
        mmio_write32(base + 16, 0x1122_3344);
        mmio_write32(base + 20, 0x5566_7788);
        assert_eq!(mmio_read32(base + 16), 0x1122_3344);
        assert_eq!(mmio_read32(base + 20), 0x5566_7788);

        // 64-bit lo/hi split helper & 64-bit single-register ldr x / str x.
        assert_eq!(mmio_read64_lo_hi(base + 16), 0x5566_7788_1122_3344);
        mmio_write64(base + 24, 0x0123_ABCD_4567_EF89);
        assert_eq!(mmio_read64(base + 24), 0x0123_ABCD_4567_EF89);
        mmio_write64_lo_hi(base + 24, 0xCAFE_BABE_DEAD_F00D);
        assert_eq!(mmio_read32(base + 24), 0xDEAD_F00D);
        assert_eq!(mmio_read32(base + 28), 0xCAFE_BABE);
        assert_eq!(mmio_read64(base + 24), 0xCAFE_BABE_DEAD_F00D);

        // Direct Aarch64Arch wrappers across 8/16/32/64 widths.
        Aarch64Arch::<4096>::mmio_write8(base + 32, 0x9C);
        assert_eq!(Aarch64Arch::<4096>::mmio_read8(base + 32), 0x9C);
        Aarch64Arch::<4096>::mmio_write16(base + 34, 0x5A3C);
        assert_eq!(Aarch64Arch::<4096>::mmio_read16(base + 34), 0x5A3C);
        Aarch64Arch::<4096>::mmio_write32(base + 40, 0xA55A_1234);
        assert_eq!(Aarch64Arch::<4096>::mmio_read32(base + 40), 0xA55A_1234);
        Aarch64Arch::<16384>::mmio_write64(base + 48, 0x0123_4567_89AB_CDEF);
        assert_eq!(Aarch64Arch::<16384>::mmio_read64(base + 48), 0x0123_4567_89AB_CDEF);
    }
}

#[repr(C, align(64))]
struct AlignedBuf([u8; 4096]);

#[test]
fn neon_quad_vector_ram_and_framebuffer_burst_copies_remain_wide_and_exact() {
    assert_eq!(<Aarch64Arch<4096> as Arch>::simd_move_width_bytes(), 64);

    let mut src = AlignedBuf([0u8; 4096]);
    let mut dst = AlignedBuf([0x5Au8; 4096]);
    for (i, b) in src.0.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(37)) ^ 0xA3) as u8;
    }

    // Unaligned non-overlapping fast_copy exercising prologue + 64B NEON loop + 16B + tail.
    let copy_len = 2500 + 19;
    unsafe {
        Aarch64Arch::<4096>::fast_copy(
            dst.0.as_mut_ptr().add(3),
            src.0.as_ptr().add(7),
            copy_len,
        );
    }
    assert_eq!(&dst.0[3..3 + copy_len], &src.0[7..7 + copy_len]);
    assert_eq!(&dst.0[..3], &[0x5A; 3]);

    // Streaming framebuffer/DMA copy (stnp + dsb ishst) + tail.
    dst.0.fill(0);
    unsafe {
        Aarch64Arch::<16384>::fast_stream_copy(dst.0.as_mut_ptr(), src.0.as_ptr(), 4093);
    }
    assert_eq!(&dst.0[..4093], &src.0[..4093]);

    // Overlapping backward fast_move.
    let mut overlap = src.0;
    unsafe {
        Aarch64Arch::<4096>::fast_move(overlap.as_mut_ptr().add(64), overlap.as_ptr(), 1024);
    }
    assert_eq!(&overlap[64..64 + 1024], &src.0[..1024]);

    // Wide fast_zero preserving surrounding sentinels.
    unsafe {
        Aarch64Arch::<4096>::fast_zero(dst.0.as_mut_ptr().add(17), 533);
    }
    assert!(dst.0[17..17 + 533].iter().all(|&b| b == 0));
    assert_eq!(dst.0[17 + 533], src.0[17 + 533]);
}

#[test]
fn neon_zram_zero_check_prefix_match_and_overlapping_copy() {
    let mut page = AlignedBuf([0u8; 4096]);
    assert!(Aarch64Arch::<4096>::simd_is_zero_4k(&page.0));

    for probe in [0usize, 15, 16, 63, 64, 2048, 4095] {
        page.0[probe] = 0x80;
        assert!(!Aarch64Arch::<4096>::simd_is_zero_4k(&page.0));
        page.0[probe] = 0;
    }

    let a = [0x42u8; 128];
    let mut b = [0x42u8; 128];
    assert_eq!(
        unsafe { Aarch64Arch::<4096>::simd_common_prefix_len(a.as_ptr(), b.as_ptr(), 128) },
        128
    );
    for diff_idx in [0usize, 1, 7, 15, 16, 31, 67, 127] {
        b[diff_idx] = 0x99;
        assert_eq!(
            unsafe { Aarch64Arch::<4096>::simd_common_prefix_len(a.as_ptr(), b.as_ptr(), 128) },
            diff_idx
        );
        b[diff_idx] = 0x42;
    }

    // RLE offset=1, offset=3, offset=19, and non-overlapping copy_match.
    let mut out = [0u8; 256];
    out[0] = 0xAB;
    unsafe { Aarch64Arch::<4096>::simd_copy_match(out.as_mut_ptr().add(1), 1, 73) };
    assert!(out[..74].iter().all(|&x| x == 0xAB));

    out[0..3].copy_from_slice(&[0x11, 0x22, 0x33]);
    unsafe { Aarch64Arch::<4096>::simd_copy_match(out.as_mut_ptr().add(3), 3, 65) };
    for i in 0..68 {
        assert_eq!(out[i], [0x11, 0x22, 0x33][i % 3]);
    }
}

#[test]
fn midr_pe_core_decoding_and_honest_host_pmu_none_fallback() {
    assert_eq!(
        Aarch64Arch::<4096>::midr_to_core_class((0x41u64 << 24) | (0xD46u64 << 4)),
        CoreClass::Efficiency
    );
    assert_eq!(
        Aarch64Arch::<4096>::midr_to_core_class((0x41u64 << 24) | (0xD82u64 << 4)),
        CoreClass::Performance
    );
    assert_eq!(
        Aarch64Arch::<16384>::midr_to_core_class((0x61u64 << 24) | (0x022u64 << 4)),
        CoreClass::Efficiency
    );
    assert_eq!(
        Aarch64Arch::<16384>::midr_to_core_class((0x61u64 << 24) | (0x023u64 << 4)),
        CoreClass::Performance
    );
    assert!(!Aarch64Arch::<4096>::pmu_supported());
    assert_eq!(Aarch64Arch::<4096>::read_pmu_llc_stall(), None);
}

static TEST_IRQ_SEEN: AtomicU32 = AtomicU32::new(0);
static TEST_TICK_COUNT: AtomicU32 = AtomicU32::new(0);

fn sample_irq_handler(id: u32) {
    TEST_IRQ_SEEN.store(id, Ordering::SeqCst);
}

fn sample_timer_hook() {
    TEST_TICK_COUNT.fetch_add(1, Ordering::SeqCst);
}

#[test]
fn register_and_dispatch_irq_and_timer_hook() {
    TEST_IRQ_SEEN.store(0, Ordering::SeqCst);
    register_irq_handler(48, sample_irq_handler);
    assert!(dispatch_registered_irq(48));
    assert_eq!(TEST_IRQ_SEEN.load(Ordering::SeqCst), 48);
    unregister_irq_handler(48);
    assert!(!dispatch_registered_irq(48));

    let before = TEST_TICK_COUNT.load(Ordering::SeqCst);
    register_timer_hook(sample_timer_hook);
    invoke_timer_hook();
    assert_eq!(TEST_TICK_COUNT.load(Ordering::SeqCst), before + 1);

    static RESCHED_COUNT: AtomicU32 = AtomicU32::new(0);
    fn sample_resched_hook() {
        RESCHED_COUNT.fetch_add(1, Ordering::SeqCst);
    }
    let ticks_before = <Aarch64Arch<4096> as Arch>::timer_ticks();
    register_resched_hook(sample_resched_hook);
    invoke_resched_hook();
    assert_eq!(RESCHED_COUNT.load(Ordering::SeqCst), 1);
    assert_eq!(<Aarch64Arch<4096> as Arch>::timer_ticks(), ticks_before);
}

#[repr(align(16384))]
struct DartPool([u8; DART_PAGE_SIZE * 8]);

#[test]
fn apple_dart_rejects_unconfigured_pool() {
    let mut dart = AppleDart::new(0);
    assert_eq!(
        dart.map_dma(0, 0x4000, PhysAddr::new(0x1_0000_4000), DART_PAGE_SIZE, true),
        Err(HalError::OutOfMemory)
    );
}

#[test]
fn apple_dart_two_level_16k_map_translate_and_unmap() {
    let mut pool = Box::new(DartPool([0u8; DART_PAGE_SIZE * 8]));
    let base_ptr = pool.0.as_mut_ptr() as u64;

    let mut dart = AppleDart::new(0);
    // Simulate physical pool starting at 0x0001_0000 with hhdm_offset = base_ptr - 0x0001_0000
    let sim_phys_start = 0x0001_0000u64;
    let sim_hhdm = base_ptr.wrapping_sub(sim_phys_start);
    dart.configure_table_pool(sim_phys_start, sim_hhdm, 8)
        .unwrap();

    // Map 3 contiguous 16 KiB pages (read-write) in stream 2
    let iova0 = 0x0000_0000_0200_4000u64; // L1=1, L2=1
    let pa0 = PhysAddr::new(0x0000_0008_1000_0000);
    dart.map_dma(2, iova0, pa0, DART_PAGE_SIZE * 3, true)
        .unwrap();

    assert!(dart.stream_l1_root(2).is_some());
    assert_eq!(
        dart.translate_iova(2, iova0 + 0x123),
        Some(PhysAddr::new(pa0.as_u64() + 0x123))
    );
    assert_eq!(
        dart.translate_iova(2, iova0 + (DART_PAGE_SIZE as u64) * 2 + 0x3FFF),
        Some(PhysAddr::new(
            pa0.as_u64() + (DART_PAGE_SIZE as u64) * 2 + 0x3FFF
        ))
    );
    let pte_rw = dart.lookup_l2_pte(2, iova0).unwrap();
    assert_eq!(pte_rw & DART_PTE_VALID, DART_PTE_VALID);
    assert_eq!(pte_rw & DART_PTE_NO_WRITE, 0);

    // Map a read-only 16 KiB page in another L1 entry (L1=2, L2=0)
    let iova_ro = 0x0000_0000_0400_0000u64;
    let pa_ro = PhysAddr::new(0x0000_0008_2000_0000);
    dart.map_dma(2, iova_ro, pa_ro, DART_PAGE_SIZE, false)
        .unwrap();
    let pte_ro = dart.lookup_l2_pte(2, iova_ro).unwrap();
    assert_ne!(pte_ro & DART_PTE_NO_WRITE, 0);
    assert_eq!(dart.translate_iova(2, iova_ro), Some(pa_ro));

    // Unmap middle page and verify remaining pages stay mapped
    dart.unmap_dma(2, iova0 + DART_PAGE_SIZE as u64, DART_PAGE_SIZE)
        .unwrap();
    assert_eq!(dart.translate_iova(2, iova0), Some(pa0));
    assert_eq!(
        dart.translate_iova(2, iova0 + DART_PAGE_SIZE as u64),
        None
    );
    assert_eq!(
        dart.translate_iova(2, iova0 + (DART_PAGE_SIZE as u64) * 2),
        Some(PhysAddr::new(pa0.as_u64() + (DART_PAGE_SIZE as u64) * 2))
    );
}

#[test]
fn hal_mmio_bus8_and_hooks_route_through_isv_safe_aarch64_ops() {
    use kernel_hal::{
        MmioBus8, RegBus8, clear_mmio_ops, mmio_read8, mmio_read16, mmio_read32, mmio_read64,
        mmio_write8, mmio_write16, mmio_write32, mmio_write64,
    };

    Aarch64Arch::<4096>::register_isv_mmio_ops();
    let mut backing = [0u64; 8];
    let base = backing.as_mut_ptr() as u64;

    let bus = MmioBus8::new(base);
    bus.write8(1, 0xA5);
    bus.write8(6, 0x5A);
    assert_eq!(bus.read8(1), 0xA5);
    assert_eq!(bus.read8(6), 0x5A);

    unsafe {
        mmio_write8(base + 3, 0x3C);
        assert_eq!(mmio_read8(base + 3), 0x3C);
        mmio_write16(base + 8, 0xBEEF);
        assert_eq!(mmio_read16(base + 8), 0xBEEF);
        mmio_write32(base + 16, 0xDEAD_C0DE);
        assert_eq!(mmio_read32(base + 16), 0xDEAD_C0DE);
        mmio_write64(base + 24, 0x0123_4567_89AB_CDEF);
        assert_eq!(mmio_read64(base + 24), 0x0123_4567_89AB_CDEF);
    }

    clear_mmio_ops();
    bus.write8(0, 0x77);
    assert_eq!(bus.read8(0), 0x77);
}

#[test]
fn lazy_simd_ec07_trap_disarms_trap_and_resumes_without_user_fault() {
    use core::sync::atomic::{AtomicU64, Ordering};
    use kernel_arch_aarch64::syscall;
    use kernel_hal::Arch;

    static HOOK_HITS: AtomicU64 = AtomicU64::new(0);
    fn on_simd_wake() {
        HOOK_HITS.fetch_add(1, Ordering::Relaxed);
    }

    syscall::register_lazy_simd_hook(Some(on_simd_wake));
    Aarch64Arch::<4096>::arm_lazy_simd_trap();
    assert!(Aarch64Arch::<4096>::is_lazy_simd_trap_armed());

    let user_faults_before = syscall::user_fault_count();
    let simd_traps_before = syscall::lazy_simd_trap_count();
    let hook_before = HOOK_HITS.load(Ordering::Relaxed);

    let esr_ec07 = (syscall::EC_FP_ASIMD_TRAP as u64) << 26;
    unsafe {
        syscall::dinoforge_aarch64_el0_sync_fault(
            esr_ec07,
            0,
            0x0040_1000,
            core::ptr::null_mut(),
        );
    }

    assert!(!Aarch64Arch::<4096>::is_lazy_simd_trap_armed());
    assert_eq!(syscall::lazy_simd_trap_count(), simd_traps_before + 1);
    assert_eq!(HOOK_HITS.load(Ordering::Relaxed), hook_before + 1);
    assert_eq!(syscall::user_fault_count(), user_faults_before);
    syscall::register_lazy_simd_hook(None);
}

#[test]
fn flush_icache_range_uses_ctr_el0_strides_cleanly_on_host_buffer() {
    assert_eq!(kernel_arch_aarch64::decode_ctr_el0_strides(0), (16, 16));
    assert_eq!(kernel_arch_aarch64::decode_ctr_el0_strides((4 << 16) | 4), (64, 64));
    assert_eq!(kernel_arch_aarch64::decode_ctr_el0_strides((5 << 16) | 4), (128, 64));
    let mut code_buf = [0xD503_201Fu32; 64]; // NOPs
    let ptr = code_buf.as_mut_ptr() as u64;
    Aarch64Arch::<4096>::flush_icache_range(ptr, core::mem::size_of_val(&code_buf));
    Aarch64Arch::<4096>::flush_icache_range(ptr, 0);
}
