use crate::cap::{CapObject, CapTable};
use crate::compositor::init_display_surfaces;
use crate::mm::frame::BitmapFrameAllocator;
use crate::sandbox::SandboxContext;
use crate::sched::{self, CoreTopology, OpaquePageTable};
use crate::state::{
    IRQ_WAKE_REGISTRY, IrqSourceKind, KernelCoherentDma, ProcessControlBlock, SCHEDULER,
    SYSCALL_STATE,
};
use crate::user_elf;
use alloc::sync::Arc;
use core::fmt::Write;
use drv_accel_rocjitsu::RocjitsuSimDevice;
use drv_pci::PciBdf;
use drv_pci::rebar::SparseRebarAllocator;
use drv_virtio_gpu::VirtioGpuHw;
use kernel_dino_fs::DinoFs;
use kernel_hal::{Arch, CpuId, FrameAllocator, PlatformConsole, PlatformDevices, PlatformInfo, PhysAddr};
use runtime_abi::BootInfo;
use runtime_abi::syscall::CapRights;

pub(super) fn init_accel_and_usb4<A: Arch, P: PlatformDevices>(
    accel_engine: &mut RocjitsuSimDevice<KernelCoherentDma>,
    frame_alloc: &mut BitmapFrameAllocator,
    rebar_alloc: &mut SparseRebarAllocator,
    next_msi_vec: &mut u8,
    devices: &mut P,
) {
    let ainfo = accel_engine.info();
    let vmo_pa = frame_alloc
        .alloc_contiguous((64 * 1024) / A::PAGE_SIZE)
        .unwrap_or(PhysAddr::new(0x4200_0000));
    let iova = accel_engine.map_vmo(vmo_pa, 64 * 1024, true);
    let fence = iova.and_then(|va| accel_engine.submit_and_wait(0, va, 64));

    let mut usb4 = drv_usb4::new_tb5_manager();
    let egpu_bdf = PciBdf {
        segment: 0,
        bus: 12,
        device: 0,
        function: 0,
    };
    let tunnel =
        usb4.attach_pcie_tunnel(1, egpu_bdf, Some(32 * 1024 * 1024 * 1024), rebar_alloc);

    let mut con = PlatformConsole(devices);
    if let (Ok(va), Ok(f)) = (iova, fence) {
        let _ = writeln!(
            con,
            "[accel]    CRTP {} ({}, {}CU, unified={}) vmo_iova=0x{:x} fence={}",
            ainfo.vendor, ainfo.isa_name, ainfo.compute_units, ainfo.unified_memory, va, f
        );
    }
    if let Ok(path) = tunnel {
        let tunnel_vec = *next_msi_vec;
        *next_msi_vec = if *next_msi_vec < 0xEF {
            *next_msi_vec + 1
        } else {
            0x41
        };
        let tunnel_msi = A::allocate_msi(CpuId(0), tunnel_vec);
        let _ = IRQ_WAKE_REGISTRY.lock().register(
            tunnel_vec as u32,
            IrqSourceKind::TunneledPcie,
            Some(egpu_bdf),
            Some(tunnel_msi),
        );
        let slot_base = path.sparse_slot.map(|s| s.bus_base).unwrap_or(0);
        let slot_gib = path
            .sparse_slot
            .map(|s| s.reserved_max_bytes / (1024 * 1024 * 1024))
            .unwrap_or(0);
        let _ = writeln!(
            con,
            "[usb4/tb5] CRTP hop={} speed={:?} egpu_sparse_rebar=0x{:x} ({}GiB aligned) msi_vec=0x{:x}",
            path.hop_id, path.speed, slot_base, slot_gib, tunnel_vec
        );
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) fn load_and_enter_init_phase<A: Arch, P: PlatformDevices>(
    boot_info: &BootInfo,
    devices: &mut P,
    pt: &mut A::PageTable,
    frame_alloc: &mut BitmapFrameAllocator,
    mounted_fs: &mut Option<DinoFs>,
    accel_engine: RocjitsuSimDevice<KernelCoherentDma>,
    bound_virtio_gpu: &mut Option<VirtioGpuHw>,
    next_msi_vec: u8,
) {
    if boot_info.initrd_phys_base != 0 && boot_info.initrd_size > 0 {
        let init_bytes = unsafe {
            core::slice::from_raw_parts(
                (boot_info.hhdm_offset + boot_info.initrd_phys_base) as *const u8,
                boot_info.initrd_size as usize,
            )
        };
        if let Ok(idle_pt) = kernel_hal::PageTable::clone_kernel_half(pt, frame_alloc) {
            crate::state::set_kernel_idle_pt::<A>(idle_pt);
        }
        match user_elf::load_user_elf::<A, _>(init_bytes, boot_info.hhdm_offset, pt, frame_alloc) {
            Ok(img) => {
                {
                    let mut con = PlatformConsole(devices);
                    let _ = writeln!(
                        con,
                        "[user]     Loaded INIT.ELF entry=0x{:x} sp=0x{:x} pages={} -> entering Ring 3...",
                        img.entry_va, img.user_stack_top, img.mapped_pages
                    );
                }
                crate::syscall::fs::set_fs_mount(mounted_fs.take(), (devices as *mut P) as usize);
                {
                    let mut st = SYSCALL_STATE.lock();
                    st.devices_ptr = (devices as *mut P) as usize;
                    st.alloc_ptr = (frame_alloc as *mut BitmapFrameAllocator) as usize;
                    st.hhdm_offset = boot_info.hhdm_offset;
                    st.caps = CapTable::new();
                    let _ = st.caps.insert(CapObject::Console, CapRights::WRITE);
                    st.topo = Some(CoreTopology::from_platform::<P::Info>());
                    st.accel = Some(accel_engine);
                    let mut init_sandbox = SandboxContext::unrestricted_root();
                    init_sandbox.consent_policy = crate::sandbox::ConsentPolicy::InteractivePromptRequired;
                    st.active_sandbox = init_sandbox;
                    st.active_app_id = [0u8; 24];
                    st.active_app_id[..4].copy_from_slice(b"init");
                    st.active_app_id_len = 4;
                    st.reclaimed_frames_total = 0;
                    let mut init_pcb = ProcessControlBlock::new(1, 0, 0);
                    init_pcb.app_id = alloc::string::String::from("init");
                    init_pcb.sandbox.consent_policy =
                        crate::sandbox::ConsentPolicy::InteractivePromptRequired;
                    {
                        let mut mm_g = init_pcb.mm.lock();
                        mm_g.pt = Some(OpaquePageTable::new::<A>(A::active_page_table()));
                        mm_g.user_stack_top = img.user_stack_top;
                        mm_g.user_stack_guard_va = img.stack_guard_va;
                    }
                    let init_mm = Arc::clone(&init_pcb.mm);
                    st.processes.insert(1, init_pcb);
                    st.active_pid = 1;
                    st.active_mm = Some(Arc::clone(&init_mm));
                    {
                        let mut sched = SCHEDULER.lock();
                        let _ = sched.attach_arch_ctx::<A>(0, None, 0);
                        if let Some(tcb) = sched.task_mut(0) {
                            tcb.mm = Some(init_mm);
                        }
                        sched.set_preemptive_mode(true);
                    }
                    if let Some(hw_mac) = devices.net_mac() {
                        st.net_status.mac = hw_mac;
                    }
                    let net0_vec = next_msi_vec;
                    let net0_msi = A::allocate_msi(CpuId(0), net0_vec);
                    let _ = IRQ_WAKE_REGISTRY.lock().register(
                        net0_vec as u32,
                        IrqSourceKind::EthernetNic,
                        None,
                        Some(net0_msi),
                    );
                    init_display_surfaces::<A, P>(
                        &mut st,
                        boot_info,
                        frame_alloc,
                        bound_virtio_gpu.take(),
                        devices,
                    );
                }
                let mut smp_online = 1usize;
                for core in 1..P::Info::NUM_CORES.min(sched::MAX_CORES) {
                    if A::start_secondary_core(CpuId(core as u32), 0).is_ok() {
                        smp_online += 1;
                    }
                }
                {
                    let mut con = PlatformConsole(devices);
                    let _ = writeln!(
                        con,
                        "[smp]      cores_online={}/{} preemptive_threads=enabled",
                        smp_online,
                        P::Info::NUM_CORES
                    );
                }
                devices.init_platform_input();
                {
                    let mut diag = [0u8; 160];
                    let dlen = devices.format_input_diag(&mut diag);
                    if dlen > 0
                        && let Ok(s) = core::str::from_utf8(&diag[..dlen])
                    {
                        kernel_hal::boot_log::append_diag(b"[bootdiag] input ");
                        kernel_hal::boot_log::append_diag(s.as_bytes());
                        kernel_hal::boot_log::append_diag(b"\n");
                        let mut con = PlatformConsole(devices);
                        let _ = writeln!(con, "[input]    {}", s);
                    }
                }
                let (bl_stats, bl_fs, bl_fat32, blk_diag) =
                    super::boot_log::flush_boot_log_mounted::<P>(devices);
                {
                    let mut con = PlatformConsole(devices);
                    let _ = writeln!(
                        con,
                        "[bootlog]  final flush bytes={} fs={} fat32_mirror={} diag=0x{:x} -> EL0",
                        bl_stats.total_bytes, bl_fs, bl_fat32, blk_diag
                    );
                }
                // Keep early FB console active into Ring-3 init until Loom UI presents its first frame.
                let exit_code = unsafe { A::enter_userspace(img.entry_va, img.user_stack_top) };
                kernel_hal::boot_log::set_early_fb_active(true);
                let (caps_total, reclaimed_total) = {
                    let st = SYSCALL_STATE.lock();
                    (st.caps.count(), st.reclaimed_frames_total)
                };
                let mut con = PlatformConsole(devices);
                let _ = writeln!(
                    con,
                    "[user]     Ring-3 init exited cleanly with code={} (caps_remaining={}, reclaimed_frames={})",
                    exit_code, caps_total, reclaimed_total
                );
            }
            Err(e) => {
                let mut con = PlatformConsole(devices);
                let _ = writeln!(con, "[user]     failed to load INIT.ELF: {:?}", e);
            }
        }
    }
}
