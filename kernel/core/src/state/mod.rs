//! Global kernel state, IRQ wake registry, scheduler/channel statics, and shared helpers.

mod boot_verify;
mod faults;
mod irq;
mod mm_pcb;
mod paths;
mod preempt;
mod state_accessors;
mod syscall_state;
mod test_support;

pub use boot_verify::{
    BootVerifyState, boot_verify_state, clear_exec_pki_verifier, elf_verify_policy,
    init_boot_verify_from_boot_info, is_developer_mode_enabled, set_elf_verify_policy,
    set_exec_pki_verifier,
};
pub(crate) use boot_verify::{BOOT_VERIFY_STATE, CUSTOM_EXEC_PKI, SECURITY_ENGINE, kernel_fbe_cipher};
pub use faults::{
    active_fault_handler, complete_user_thread, handle_user_fault_ex, handle_user_page_fault,
    record_child_exit,
};
pub(crate) use faults::resolve_device_by_name;
pub use irq::{
    IRQ_WAKE_REGISTRY, IrqDispatchReport, IrqRegistration, IrqSourceKind, IrqWakeRegistry,
    MAX_IRQ_REGISTRATIONS, on_hardware_irq, on_hardware_irq_with_nic,
};
pub(crate) use irq::{PlatformNicAdapter, take_self_irq_resched};
pub use mm_pcb::{
    MAX_PATH_LEN, ProcessControlBlock, ProcessMm, SharedRoFrame, SharedVmoKey,
    SharedVmoRegistry, UserFaultResolution, VMA_OP_MADVISE, VMA_OP_MAPFILE, VMA_OP_MMAP,
    VMA_OP_MPROTECT, VMA_OP_MUNMAP, VMA_OP_RING_LEN, VmaOpRecord, VmoBacking,
};
pub(crate) use mm_pcb::{
    DMA_STAGING_SLOTS, GRANTS_DB_PATH, GfxLayerSlot, MAX_GFX_LAYERS, USER_VA_LIMIT, union_damage,
};
pub(crate) use paths::{
    arm_current_net_rx_block, commit_current_net_rx_block, ensure_current_tid_on,
    finish_armed_net_rx_block, normalize_path, resolve_rel_path, valid_user_range,
};
pub use paths::{resolve_abs_cwd_string, resolve_rel_path_string};
pub use preempt::{
    ap_scheduler_loop, is_in_sched_user_thread, on_kernel_resched_ipi, on_kernel_timer_tick,
    register_preempt_ops, take_cpu_thread_launch, take_cpu_thread_launch_kind, timer_hook_ticks,
};
pub(crate) use preempt::{
    activate_kernel_idle_pt, current_caller_pid,
    current_caller_pid_registered, current_cpu_id_u16, ensure_cpu_idle_ctx,
    execute_plan_registered, execute_switch_plan, halt_once_registered,
    prepare_switch_ctx_registered, send_resched_ipi_registered, set_kernel_idle_pt,
    user_thread_trampoline,
};
pub(crate) use syscall_state::ActiveSyscallState;
pub use test_support::{
    DemandTelemetrySnapshot, TEST_DMA_STAGING_SLOTS, clear_runtime_test_pointers,
    configure_runtime_for_test, demand_telemetry_snapshot, test_active_socket_count,
    test_alloc_udp_socket, test_consent_pending_count, test_ensure_current_tid_on,
    test_find_demand_vma,
    test_init_rocjitsu_accel, test_pop_socket_rx, test_reclaim_all_dma_staging,
    test_register_demand_vma, test_reset_consent_queue, test_reset_net_for_irq, test_sandbox_for,
    test_seed_fs_file, test_seed_mock_security_engine, test_seed_vpp_route, test_set_topology,
    test_shared_ro_insert_or_retain, test_shared_ro_release, test_syscall_state_unlocked,
    test_topo_counts, test_vmo_page_count,
};

use crate::cap::{CapTable, ChannelTable};
use crate::demand_elf::DemandAddressSpace;
use crate::pipe::PipeTable;
use crate::sandbox::{PendingConsentQueue, SandboxContext};
use crate::sched::{CoreTopology, KernelSchedCtx, Scheduler};
use crate::sync::SpinLock;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use drv_iommu::AmdViIommu;
use kernel_hal::{DmaCoherency, VirtAddr};
use kernel_net::eth_arp::ArpTable;
use kernel_net::offload_compiler::FlexibleOffloadFabric;
use kernel_net::sockets::{MAX_SOCKETS, SocketTable};
use kernel_net::vpp::VppRouteTable;
use runtime_abi::syscall::{GfxSurfaceInfo, NetStatus, StdioSlotDesc, VppStatsAbi};

pub struct KernelCoherentDma;

impl DmaCoherency for KernelCoherentDma {
    const COHERENT: bool = true;
    fn clean_for_device(_: VirtAddr, _: usize) {}
    fn invalidate_from_device(_: VirtAddr, _: usize) {}
}

/// Global preemptive kernel scheduler driven by hardware timer interrupts (`on_kernel_timer_tick`)
/// and hardware IRQ wakeups (`on_hardware_irq`).
pub static SCHEDULER: SpinLock<Scheduler<KernelSchedCtx>> = SpinLock::new(Scheduler::new_const(
    CoreTopology::new_for_cores(1, 0, 1, false),
));

/// Global bounded kernel IPC channel table backing `SyscallNr::Channel{Create,Send,Recv}`.
pub static CHANNELS: SpinLock<ChannelTable> = SpinLock::new(ChannelTable::new());

/// Global bounded kernel ring-buffer pipe table backing `SyscallNr::PipeCreate` + `Fs{Read,Write,Close}`.
pub static PIPES: SpinLock<PipeTable> = SpinLock::new(PipeTable::new());

pub const MAX_CHILD_PROCS: usize = 64;
pub const MAX_USER_THREADS: usize = 256;

/// Recorded child process status for `SyscallNr::TaskSpawnEx` / `SyscallNr::TaskWait`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildProcRecord {
    pub pid: u32,
    pub parent_pid: u32,
    pub exited: bool,
    pub exit_code: isize,
}

/// Shared-address-space userspace thread record for `SyscallNr::ThreadCreate` / `ThreadJoin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserThreadRecord {
    pub tid: u32,
    pub entry_pc: u64,
    pub stack_top: u64,
    pub tls_ptr: u64,
    pub arg: u64,
    pub exited: bool,
    pub exit_value: isize,
}

/// Registered userspace fault/signal trampoline for `SyscallNr::FaultHandlerRegister`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultHandlerConfig {
    pub handler_va: u64,
    pub alt_stack_top: u64,
    pub fault_mask: u64,
}


pub(crate) static SYSCALL_STATE: SpinLock<ActiveSyscallState> = SpinLock::new(ActiveSyscallState {
    devices_ptr: 0,
    alloc_ptr: 0,
    hhdm_offset: 0,
    caps: CapTable::new(),
    topo: None,
    accel: None,
    amd_gpu_hw: None,
    accel_queues_mask: 0,
    iommu: AmdViIommu::new(None),
    virtio_gpu: None,
    nvme_hw: None,
    xhci_hw: None,
    eth_pci: None,
    e1000e_nic: None,
    virtio_net: None,
    wifi_pci: None,
    usb4_nhi: None,
    arp_table: ArpTable::new(),
    sockets: SocketTable::new(),
    socket_cap_slots: [None; MAX_SOCKETS],
    socket_cap_slots_ext: Vec::new(),
    socket_cap_aliases: BTreeMap::new(),
    socket_slot_refs: [0; MAX_SOCKETS],
    socket_slot_refs_ext: Vec::new(),
    sysconfig_net_epoch: 0,
    next_ephemeral_port: 49152,
    dhcp_dns_ip: [0, 0, 0, 0],
    net_status: NetStatus {
        mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
        link_up: 1,
        wifi_connected: 1,
        speed_mbps: 1000,
        ipv4: [0, 0, 0, 0],
        gateway: [0, 0, 0, 0],
        offloads: 0x20,
    },
    vpp_routes: VppRouteTable::new(),
    offload_fabric: FlexibleOffloadFabric::new(),
    vpp_stats: VppStatsAbi {
        total_packets: 0,
        routed_pool: 0,
        dropped_l7: 0,
        rate_limited: 0,
        short_messages: 0,
        rewritten_fields: 0,
    },
    proc_args: [0; 128],
    proc_args_len: 0,
    proc_args_ext: Vec::new(),
    proc_env: [0; 256],
    proc_env_len: 0,
    proc_env_ext: Vec::new(),
    stdio_handles: [0; 3],
    stdio_slots: [StdioSlotDesc::empty(); 3],
    extra_fds: Vec::new(),
    cwd: {
        let mut buf = [0u8; 64];
        buf[0] = b'/';
        buf
    },
    cwd_len: 1,
    cwd_ext: None,
    demand_aspace: DemandAddressSpace::new(),
    fault_handler: None,
    processes: BTreeMap::new(),
    active_pid: 1,
    active_mm: None,
    vmo_store: BTreeMap::new(),
    va_to_vmo: BTreeMap::new(),
    shared_ro_vmos: SharedVmoRegistry::new(),
    shared_ro_va_map: BTreeMap::new(),
    child_procs: [None; MAX_CHILD_PROCS],
    child_procs_ext: Vec::new(),
    next_child_pid: 2,
    threads: [None; MAX_USER_THREADS],
    threads_ext: Vec::new(),
    gfx_info: GfxSurfaceInfo {
        width: 0,
        height: 0,
        stride_pixels: 0,
        is_bgr: 1,
        backend_kind: 0,
        _pad: 0,
        fb_phys: 0,
    },
    gfx_fb_virt: 0,
    gfx_backbuf_virt: 0,
    gfx_rotation_deg: 0,
    gfx_phys_w: 0,
    gfx_phys_h: 0,
    gfx_phys_stride: 0,
    gfx_wallpaper_virt: 0,
    gfx_wallpaper_key: (0, 0, 0, 0),
    gfx_cursor_pos: None,
    gfx_layers: [GfxLayerSlot::empty(); MAX_GFX_LAYERS],
    gfx_active_layer: 0,
    gfx_damage: None,
    gfx_frames_rendered: 0,
    next_user_mmap_va: 0x1000_0000,
    next_dma_iova: 0x0002_0000_0000,
    active_sandbox: SandboxContext::unrestricted_root(),
    consent_queue: PendingConsentQueue::new(),
    active_app_id: [0; 24],
    active_app_id_len: 0,
    active_audit: None,
    active_has_manifest: true,
    active_revoked: false,
    virtio_inputs: [None, None],
    touch_engine: drv_touch_hid::new_goodix_engine(None, 1080, 2400),
    futex_wakes: 0,
    reclaimed_frames_total: 0,
    dma_staging_bufs: [None; DMA_STAGING_SLOTS],
    dma_staging_next: 0,
});

