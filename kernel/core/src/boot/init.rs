use super::trap::kernel_trap_and_syscall_entry;
use super::{heap_simd, init_launch, net_init, pcie, security_fs};
use crate::mm;
use crate::mm::frame::BitmapFrameAllocator;
use crate::sched::{self, CoreTopology, KernelSchedCtx};
use crate::state::{
    KernelCoherentDma, SCHEDULER, on_kernel_resched_ipi, on_kernel_timer_tick,
    register_preempt_ops, timer_hook_ticks,
};
use core::fmt::Write;
use core::panic::PanicInfo;
use drv_pci::rebar::{SparseRebarAllocator, VirtualMmioBridge};
use drv_pci::{EcamSpace, PciDevice};
use kernel_hal::{
    Arch, CpuId, HalError, PageTable as _, PlatformConsole, PlatformDevices, PlatformInfo,
    VirtAddr,
};
use runtime_abi::elf_sig::BOOT_VERIFY_HANDOFF_VADDR;
use runtime_abi::{BootInfo, MemoryKind};

fn total_usable_bytes(regions: &[runtime_abi::MemoryRegion]) -> u64 {
    let mut sum = 0u64;
    for r in regions {
        if r.kind == MemoryKind::Usable {
            sum = sum.saturating_add(r.len);
        }
    }
    sum
}

pub fn panic_halt<A: Arch>(_info: &PanicInfo) -> ! {
    A::halt_loop()
}

/// Architecture-independent kernel entry point invoked from generated `kernel_image`.
pub fn boot_main<A, P, F, N>(
    boot_info_ptr: *const BootInfo,
    bind_fixed_pci: F,
    probe_net0: N,
) -> !
where
    A: Arch,
    P: PlatformDevices,
    F: FnOnce(
        &mut P,
        &EcamSpace,
        &[Option<PciDevice>],
        u64,
        &mut VirtualMmioBridge,
        &mut A::PageTable,
        &mut BitmapFrameAllocator,
    ) -> Result<bool, HalError>,
    N: FnOnce(&mut P) -> Option<([u8; 6], u32, bool)>,
{
    A::disable_irqs();
    A::early_init();
    kernel_dino_fs::set_crc32c_accelerator(A::crc32c);
    kernel_dino_fs::set_fbe_cipher(crate::state::kernel_fbe_cipher);

    if boot_info_ptr.is_null() {
        A::halt_loop();
    }

    let boot_info = unsafe { &*boot_info_ptr };
    if boot_info.validate().is_err() {
        A::halt_loop();
    }

    super::boot_log::import_early_boot_log(boot_info);

    let mut devices = P::init(boot_info);
    {
        let mut con = PlatformConsole(&mut devices);
        let _ = writeln!(con, "============================================================");
        let _ = writeln!(con, "  DinoForgeOS v2.1  (CRTP + DinoFS + Rust/C++/Loom SDKs)");
        let _ = writeln!(con, "============================================================");
        let _ = writeln!(
            con,
            "[manifest] id={} arch={} target_cpu={} cores={} page={}B",
            P::Info::MACHINE_ID,
            A::NAME,
            P::Info::TARGET_CPU,
            P::Info::NUM_CORES,
            P::Info::PAGE_SIZE
        );
        if boot_info.fingerprint_matched == 0 {
            let _ = writeln!(
                con,
                "[manifest] WARNING: hardware fingerprint mismatch (mode={:?}) — running in reforge/fallback mode!",
                boot_info.fingerprint_mode
            );
        } else {
            let _ = writeln!(
                con,
                "[manifest] hardware fingerprint VERIFIED (mode={:?}, fp={:02x}{:02x}{:02x}{:02x})",
                boot_info.fingerprint_mode,
                boot_info.hw_fingerprint[0],
                boot_info.hw_fingerprint[1],
                boot_info.hw_fingerprint[2],
                boot_info.hw_fingerprint[3],
            );
        }
    }

    // 0b. Multi-Domain DVFS Governor + Bootloader-Trained DramOppTable (`DFEMC001`) Handoff
    crate::power::init_from_boot_info::<P>(boot_info, &mut devices);

    // 1. Physical Frame Allocator (parameterized by A::PAGE_SIZE)
    let regions = unsafe { boot_info.memory_map.as_slice() };
    let mut frame_alloc =
        match unsafe { BitmapFrameAllocator::init(regions, boot_info.hhdm_offset, A::PAGE_SIZE) } {
            Some(a) => a,
            None => {
                let mut con = PlatformConsole(&mut devices);
                let _ = writeln!(con, "[mm] FATAL: failed to initialize frame allocator");
                A::halt_loop();
            }
        };

    // 2. Global Kernel Heap (scaled >= 64 MiB on >= 512 MiB RAM, >= 128 MiB on >= 2 GiB RAM)
    let usable_bytes = total_usable_bytes(regions);
    heap_simd::init_scaled_kernel_heap::<A>(boot_info, &mut frame_alloc, usable_bytes);
    mm::heap::set_heap_irq_hooks(A::save_and_disable_irqs, A::restore_irqs);

    let usable_mib = usable_bytes / (1024 * 1024);
    heap_simd::verify_simd_memory_engine::<A, P>(&mut devices, &frame_alloc, usable_mib);

    // 3. Virtual Memory Manager + Clear Temporary Bootloader Identity Map
    let mut pt = A::active_page_table();
    A::clear_lower_half(&mut pt);
    match mm::vmm_self_test::<A>(&mut pt, &mut frame_alloc) {
        Ok((va, pa)) => {
            let mut con = PlatformConsole(&mut devices);
            let _ = writeln!(
                con,
                "[vmm]      OK va=0x{:016x} -> pa=0x{:x} (lower half cleared)",
                va.as_u64(),
                pa.as_u64()
            );
        }
        Err(e) => {
            let mut con = PlatformConsole(&mut devices);
            let _ = writeln!(con, "[vmm]      FAIL: {:?}", e);
        }
    }

    // 4. GDT/TSS + IDT + x2APIC/LAPIC + Periodic Timer IRQ + Global Timer Hook + SYSCALL/SYSRET
    {
        let mut sched = SCHEDULER.lock();
        sched.reset_with_topology(CoreTopology::from_platform::<P::Info>());
        // Pin PID 1 (`tasks[0]`) to CPU 0 only: it boots on CPU 0's stack and `SYSCALL_STACKS[0][0]`,
        // so blocking (`TaskWait`, `FutexWait`, `EpollWait`) and resuming must stay on CPU 0.
        let _ = sched.spawn_task(
            128,
            sched::DEFAULT_QUANTUM_TICKS,
            1u64,
            KernelSchedCtx::empty_const(),
        );
        let _ = sched.pick_next(0);
    }
    let timer_info = A::init_traps_and_timer(100);
    register_preempt_ops::<A>();
    A::register_timer_hook(on_kernel_timer_tick::<A>);
    A::register_resched_hook(on_kernel_resched_ipi::<A>);
    A::init_syscalls(kernel_trap_and_syscall_entry::<A, P>);
    let msi_sample = A::allocate_msi(CpuId(0), 0x40);
    A::enable_irqs();
    {
        let mut con = PlatformConsole(&mut devices);
        let _ = writeln!(
            con,
            "[irq]      chip={} timer={} hz={} cal={} ticks/ms msi0=(0x{:x}, vec=0x{:x}) timer_hook=live",
            timer_info.irq_chip_name,
            timer_info.timer_name,
            timer_info.tick_hz,
            timer_info.ticks_per_ms,
            msi_sample.address,
            msi_sample.data
        );
    }

    // 5. Core-Partitioned Scheduler + Exclusive CoreLease + XSAVE/SIMD Context Switch Test
    let sched_rep = sched::run_scheduler_self_test::<A, P::Info>();
    {
        let mut con = PlatformConsole(&mut devices);
        let _ = writeln!(
            con,
            "[sched]    switches={} timer_ticks={} hook_ticks={} simd_xsave_ok={} leased_core={} roles=(kern={},user={},pinned={})",
            sched_rep.switches,
            sched_rep.timer_ticks_observed,
            timer_hook_ticks(),
            sched_rep.simd_fp_ok,
            sched_rep.leased_core,
            sched_rep.kernel_cores,
            sched_rep.shared_user_cores,
            sched_rep.pinned_cores
        );
    }

    let vm = A::vm_regions();
    let mut mmio_bridge = VirtualMmioBridge::new(vm.mmio_base, A::PAGE_SIZE);

    // 5b. Hardware Security Engine (TPM 2.0 CRB MMIO / AMD PSP SEV-SNP / Apple SEP) + Measured Boot PCRs
    let handoff_va = pt
        .translate(VirtAddr::new(BOOT_VERIFY_HANDOFF_VADDR))
        .map(|_| BOOT_VERIFY_HANDOFF_VADDR);
    let bv_state = crate::state::init_boot_verify_from_boot_info(boot_info, handoff_va);
    {
        let mut con = PlatformConsole(&mut devices);
        let _ = writeln!(
            con,
            "[boot/pki] BootVerifyHandoff handoff={} verified={} sig_present={} policy={:?} dev_mode={}",
            bv_state.handoff_present,
            bv_state.boot_verified,
            bv_state.signature_present,
            bv_state.boot_policy,
            bv_state.developer_mode
        );
    }
    let syscfg_handoff_va = pt
        .translate(VirtAddr::new(crate::sysconfig_rt::SYSCONFIG_BOOT_HANDOFF_VADDR))
        .map(|_| crate::sysconfig_rt::SYSCONFIG_BOOT_HANDOFF_VADDR);
    let syscfg_rep = crate::sysconfig_rt::init_from_boot_handoff::<A>(
        syscfg_handoff_va,
        (&mut frame_alloc as *mut BitmapFrameAllocator) as usize,
        boot_info.hhdm_offset,
        usable_bytes,
    );
    {
        let mut con = PlatformConsole(&mut devices);
        let _ = writeln!(
            con,
            "[sysconfig] Boot handoff={} gen={} fallback_used={} signed={} r--_va=0x{:x}",
            syscfg_rep.handoff_present,
            syscfg_rep.generation,
            syscfg_rep.fallback_used,
            syscfg_rep.signed_verified,
            syscfg_rep.kernel_ro_va
        );
    }
    let provisioned_vol_key = security_fs::init_security_engine::<A, P>(
        boot_info,
        &mut mmio_bridge,
        &mut pt,
        &mut frame_alloc,
        &mut devices,
    );

    // 6. ACPI MCFG -> PCIe ECAM + Sparse Max-ReBAR Allocator + Virtual MMIO Bridge
    let mut rebar_alloc = SparseRebarAllocator::new(0x0040_0000_0000, 0x1000_0000_0000);
    let mut accel_engine = drv_accel_rocjitsu::new_strix_halo_engine::<KernelCoherentDma>();
    accel_engine.hw.set_hhdm_offset(boot_info.hhdm_offset);

    let (mut mounted_fs, mut bound_virtio_gpu, mut next_msi_vec) =
        pcie::probe_pcie_and_storage::<A, P, F, N>(
            boot_info,
            &mut devices,
            &mut pt,
            &mut frame_alloc,
            &mut mmio_bridge,
            &mut rebar_alloc,
            &mut accel_engine,
            provisioned_vol_key,
            bind_fixed_pci,
            probe_net0,
        );

    if let Some(ref fs) = mounted_fs
        && let Some((pk_size, _, _)) = fs.stat_file("etc/dinoforge/keys/sysconfig.pub")
        && pk_size > 0
        && pk_size <= 256
        && let Some(blk) = devices.boot_block_mut()
    {
        let mut pk_buf = [0u8; 256];
        if let Ok(n) = fs.read_file(blk, "etc/dinoforge/keys/sysconfig.pub", &mut pk_buf)
            && let Some(vk) = crate::sysconfig_rt::parse_root_verifying_key(&pk_buf[..n])
        {
            crate::sysconfig_rt::set_root_verifying_key(Some(vk));
        }
    }

    net_init::init_vpp_and_netstack::<A, P>(&mut devices);
    init_launch::init_accel_and_usb4::<A, P>(
        &mut accel_engine,
        &mut frame_alloc,
        &mut rebar_alloc,
        &mut next_msi_vec,
        &mut devices,
    );

    // 9. Load & execute real Ring-3 Pure Rust `user/init` (`INIT.ELF`) via SYSCALL/SYSRET
    init_launch::load_and_enter_init_phase::<A, P>(
        boot_info,
        &mut devices,
        &mut pt,
        &mut frame_alloc,
        &mut mounted_fs,
        accel_engine,
        &mut bound_virtio_gpu,
        next_msi_vec,
    );

    {
        let mut con = PlatformConsole(&mut devices);
        let _ = writeln!(
            con,
            "[kernel]   v2.1 bring-up complete (ticks={}) — halting cleanly.",
            A::timer_ticks()
        );
    }

    A::halt_loop()
}
