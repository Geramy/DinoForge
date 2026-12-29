use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use drv_sec_tpm2::Tpm2Device;
use kernel_dino_fs::DinoFs;
use kernel_net::eth_arp::ArpTable;
use kernel_net::offload_compiler::FlexibleOffloadFabric;
use kernel_net::sockets::{MAX_SOCKETS, SocketTable};
use kernel_net::vpp::VppRouteTable;
use runtime_abi::syscall::{CapId, CapRights, StdioSlotDesc};

use crate::cap::CapTable;
use crate::sandbox::{PendingConsentQueue, SandboxContext};
use crate::sched::{CoreTopology, MAX_CORES};
use super::{
    BOOT_VERIFY_STATE, BootVerifyState, CUSTOM_EXEC_PKI, DMA_STAGING_SLOTS, KernelCoherentDma,
    MAX_CHILD_PROCS, MAX_USER_THREADS, SECURITY_ENGINE, SYSCALL_STATE, SharedVmoRegistry,
    preempt::{CPU_IN_SCHED_USER_THREAD, CPU_LAUNCH_KIND},
};

pub const TEST_DMA_STAGING_SLOTS: usize = DMA_STAGING_SLOTS;

/// Binds a test platform, frame allocator, HHDM offset, and optional mounted `DinoFs` into
/// `SYSCALL_STATE`, resetting per-process/VMO tables cleanly for integration tests.
pub fn configure_runtime_for_test(
    devices_ptr: usize,
    alloc_ptr: usize,
    hhdm_offset: u64,
    dinofs: Option<DinoFs>,
) {
    crate::syscall::fs::set_fs_mount(dinofs, devices_ptr);
    let mut st = SYSCALL_STATE.lock();
    st.devices_ptr = devices_ptr;
    st.alloc_ptr = alloc_ptr;
    st.hhdm_offset = hhdm_offset;
    st.caps = CapTable::new();
    st.active_sandbox = SandboxContext::unrestricted_root();
    st.next_user_mmap_va = 0x1000_0000;
    st.next_dma_iova = 0x0002_0000_0000;
    st.cwd = [0u8; 64];
    st.cwd[0] = b'/';
    st.cwd_len = 1;
    st.cwd_ext = None;
    st.demand_aspace.clear();
    st.fault_handler = None;
    st.processes.clear();
    st.active_pid = 1;
    st.active_mm = None;
    st.vmo_store.clear();
    st.va_to_vmo.clear();
    st.shared_ro_vmos = SharedVmoRegistry::new();
    st.shared_ro_va_map.clear();
    st.stdio_slots = [StdioSlotDesc::empty(); 3];
    st.extra_fds.clear();
    st.sockets = SocketTable::new();
    st.arp_table = ArpTable::new();
    st.vpp_routes = VppRouteTable::new();
    st.offload_fabric = FlexibleOffloadFabric::new();
    st.next_ephemeral_port = 49152;
    st.socket_cap_slots = [None; MAX_SOCKETS];
    st.socket_cap_slots_ext.clear();
    st.socket_cap_aliases.clear();
    st.socket_slot_refs = [0; MAX_SOCKETS];
    st.socket_slot_refs_ext.clear();
    st.sysconfig_net_epoch = 0;
    st.child_procs = [None; MAX_CHILD_PROCS];
    st.child_procs_ext.clear();
    st.next_child_pid = 2;
    st.threads = [None; MAX_USER_THREADS];
    st.threads_ext.clear();
    st.virtio_net = None;
    st.reclaimed_frames_total = 0;
    crate::mm::reclaim::reset_live_reclaim_for_test();
    crate::syscall::fs::clear_write_cache_for_test();
    *BOOT_VERIFY_STATE.lock() = BootVerifyState::default_dev();
    *CUSTOM_EXEC_PKI.lock() = None;
    for c in 0..MAX_CORES {
        CPU_IN_SCHED_USER_THREAD[c].store(false, Ordering::Release);
        CPU_LAUNCH_KIND[c].store(0, Ordering::Release);
    }
}

/// Clears raw platform/allocator pointers after an integration test completes.
pub fn clear_runtime_test_pointers() {
    crate::mm::reclaim::reset_live_reclaim_for_test();
    crate::syscall::fs::clear_fs_mount();
    let mut st = SYSCALL_STATE.lock();
    st.devices_ptr = 0;
    st.alloc_ptr = 0;
    st.virtio_net = None;
    st.demand_aspace.clear();
    st.fault_handler = None;
    st.processes.clear();
    st.active_mm = None;
    st.vmo_store.clear();
    st.va_to_vmo.clear();
    st.shared_ro_vmos = SharedVmoRegistry::new();
    st.shared_ro_va_map.clear();
    st.stdio_slots = [StdioSlotDesc::empty(); 3];
    st.extra_fds.clear();
    st.sockets = SocketTable::new();
    st.socket_cap_slots = [None; MAX_SOCKETS];
    st.socket_cap_slots_ext.clear();
    st.socket_cap_aliases.clear();
    st.socket_slot_refs = [0; MAX_SOCKETS];
    st.socket_slot_refs_ext.clear();
    st.sysconfig_net_epoch = 0;
    st.child_procs_ext.clear();
    st.threads_ext.clear();
    *crate::syscall::pty::PTY_TABLE.lock() = crate::syscall::pty::PtyTable::new();
    crate::syscall::fs::clear_write_cache_for_test();
    *BOOT_VERIFY_STATE.lock() = BootVerifyState::default_dev();
    *CUSTOM_EXEC_PKI.lock() = None;
    for c in 0..MAX_CORES {
        CPU_IN_SCHED_USER_THREAD[c].store(false, Ordering::Release);
        CPU_LAUNCH_KIND[c].store(0, Ordering::Release);
    }
}

/// Snapshot of active demand-paging & shared-RO VMO telemetry for diagnostics and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DemandTelemetrySnapshot {
    pub vma_count: usize,
    pub total_mapped_bytes: u64,
    pub demand_pages_faulted: u64,
    pub demand_bytes_faulted: u64,
    pub demand_bytes_saved: u64,
    pub shared_ro_frames: usize,
    pub shared_ro_refcount: usize,
    pub active_processes: usize,
    pub active_vmo_backings: usize,
}

pub fn demand_telemetry_snapshot() -> DemandTelemetrySnapshot {
    let st = SYSCALL_STATE.lock();
    DemandTelemetrySnapshot {
        vma_count: st.demand_aspace.vma_count(),
        total_mapped_bytes: st.demand_aspace.total_mapped_bytes,
        demand_pages_faulted: st.demand_aspace.demand_pages_faulted,
        demand_bytes_faulted: st.demand_aspace.demand_bytes_faulted,
        demand_bytes_saved: st.demand_aspace.demand_bytes_saved,
        shared_ro_frames: st.shared_ro_vmos.shared_frame_count(),
        shared_ro_refcount: st.shared_ro_vmos.total_refcount(),
        active_processes: st.processes.len(),
        active_vmo_backings: st.vmo_store.len(),
    }
}

/// Registers a [`DemandVma`] directly into the active process's `DemandAddressSpace` (for tests).
pub fn test_register_demand_vma(vma: crate::demand_elf::DemandVma, path: Option<&str>) -> Result<(), i64> {
    let mut st = SYSCALL_STATE.lock();
    if let Some(p) = path
        && vma.file_id != 0
    {
        st.demand_aspace.bind_file_path(vma.file_id, p);
    }
    st.demand_aspace.add_vma(vma)
}

/// Looks up the active [`DemandVma`] covering `va` (for tests).
pub fn test_find_demand_vma(va: u64) -> Option<crate::demand_elf::DemandVma> {
    SYSCALL_STATE.lock().demand_aspace.find_vma(va).copied()
}

/// Checks whether a scatter-gather VMO backing in `vmo_store` has `expected_pages` frames.
pub fn test_vmo_page_count(cap_phys_or_va: u64) -> Option<usize> {
    let st = SYSCALL_STATE.lock();
    if let Some(b) = st.vmo_store.get(&cap_phys_or_va) {
        return Some(b.pages.len());
    }
    if let Some((key, _, _)) = st.va_to_vmo.get(&cap_phys_or_va)
        && let Some(b) = st.vmo_store.get(key)
    {
        return Some(b.pages.len());
    }
    if let Some(ref mm) = st.active_mm
        && let Some((key, _, _)) = mm.lock().mapped_vmos.get(&cap_phys_or_va)
        && let Some(b) = st.vmo_store.get(key)
    {
        return Some(b.pages.len());
    }
    if let Ok(cap_id) = u32::try_from(cap_phys_or_va)
        && let Some(entry) = st.caps.get(CapId(cap_id), CapRights::NONE)
        && let crate::cap::CapObject::Vmo { phys_base, .. } = entry.object
        && let Some(b) = st.vmo_store.get(&phys_base)
    {
        return Some(b.pages.len());
    }
    None
}

/// Seeds a file (creating parent directories as needed) in the active test `DinoFs` mount.
pub fn test_seed_fs_file(
    blk: &mut impl kernel_hal::BlockDevice,
    path: &str,
    data: &[u8],
) -> Result<(), kernel_hal::HalError> {
    crate::syscall::fs::with_fs_mut(|fs_opt| {
        let fs = fs_opt.ok_or(kernel_hal::HalError::InvalidAlignment)?;
        let norm = path.trim_start_matches('/');
        let mut parts: Vec<&str> = norm.split('/').collect();
        parts.pop();
        let mut cur = alloc::string::String::new();
        for dir in parts {
            if !cur.is_empty() {
                cur.push('/');
            }
            cur.push_str(dir);
            let _ = fs.mkdir(blk, &cur);
        }
        fs.write_file(blk, norm, data, 0)
    })
}

/// Returns a snapshot of the `SandboxContext` bound to `pid` (for tests).
pub fn test_sandbox_for(pid: u32) -> SandboxContext {
    *SYSCALL_STATE.lock().sandbox_for(pid)
}

/// Seeds a software-mock `Tpm2Device` into `SECURITY_ENGINE` (for `SecAttest` integration tests).
pub fn test_seed_mock_security_engine() {
    let mut hw = drv_sec_tpm2::Tpm2Hw::probe(None);
    hw.seed_entropy(&[0x5Au8; 44]);
    let mut sec = Tpm2Device::new(hw);
    let _ = sec.measure_pcr(0, b"test-hw-fp");
    *SECURITY_ENGINE.lock() = Some(sec);
}

pub fn test_reset_net_for_irq(local_ip: [u8; 4]) {
    let mut st = SYSCALL_STATE.lock();
    st.sockets = SocketTable::new();
    st.socket_cap_slots = [None; MAX_SOCKETS];
    st.socket_cap_slots_ext.clear();
    st.socket_cap_aliases.clear();
    st.socket_slot_refs = [0; MAX_SOCKETS];
    st.socket_slot_refs_ext.clear();
    st.arp_table = ArpTable::new();
    st.net_status.ipv4 = local_ip;
    st.vpp_routes = VppRouteTable::new();
    st.offload_fabric = FlexibleOffloadFabric::new();
}

pub fn test_alloc_udp_socket(
    local_ip: [u8; 4],
    local_port: u16,
    remote_ip: [u8; 4],
    remote_port: u16,
) -> Option<usize> {
    SYSCALL_STATE
        .lock()
        .sockets
        .alloc_udp(local_ip, local_port, remote_ip, remote_port)
}

pub fn test_pop_socket_rx(slot_idx: usize, out: &mut [u8]) -> usize {
    SYSCALL_STATE
        .lock()
        .sockets
        .get_mut(slot_idx)
        .map_or(0, |s| s.pop_rx(out))
}

pub fn test_active_socket_count() -> usize {
    SYSCALL_STATE.lock().sockets.active_count()
}

pub fn test_set_topology(topo: CoreTopology) {
    SYSCALL_STATE.lock().topo = Some(topo);
}

pub fn test_topo_counts() -> Option<(usize, usize, usize)> {
    SYSCALL_STATE
        .lock()
        .topo
        .as_ref()
        .map(|t| t.count_by_role())
}

pub fn test_init_rocjitsu_accel(hhdm_offset: u64) {
    let mut accel = drv_accel_rocjitsu::new_strix_halo_engine::<KernelCoherentDma>();
    accel.hw.set_hhdm_offset(hhdm_offset);
    let mut st = SYSCALL_STATE.lock();
    st.accel = Some(accel);
    st.amd_gpu_hw = None;
    st.accel_queues_mask = 0;
}

pub fn test_reclaim_all_dma_staging(page_size: usize) {
    SYSCALL_STATE.lock().reclaim_all_dma_staging(page_size);
}

pub fn test_reset_consent_queue() {
    SYSCALL_STATE.lock().consent_queue = PendingConsentQueue::new();
}

pub fn test_consent_pending_count() -> usize {
    SYSCALL_STATE.lock().consent_queue.pending_count()
}

pub fn test_seed_vpp_route(prefix: u32, prefix_len: u8, pool_id: u32) {
    SYSCALL_STATE
        .lock()
        .vpp_routes
        .add_route(prefix, prefix_len, pool_id as u16);
}

/// Returns `true` if `SYSCALL_STATE` is currently unlocked (deterministic non-blocking check
/// used inside `BlockDevice` callbacks to prove disk I/O never holds `SYSCALL_STATE.lock()`).
pub fn test_syscall_state_unlocked() -> bool {
    SYSCALL_STATE.try_lock().is_some()
}

pub fn test_ensure_current_tid_on(cpu_id: u16) -> crate::sched::Tid {
    super::ensure_current_tid_on(cpu_id)
}

pub fn test_shared_ro_insert_or_retain(
    file_path: &str,
    file_page_offset: u64,
    pa: kernel_hal::PhysAddr,
) -> (kernel_hal::PhysAddr, bool) {
    let key = super::SharedVmoKey {
        file_path: alloc::string::String::from(file_path),
        file_page_offset,
    };
    SYSCALL_STATE.lock().shared_ro_vmos.insert_or_retain(key, pa)
}

pub fn test_shared_ro_release(
    file_path: &str,
    file_page_offset: u64,
) -> Option<kernel_hal::PhysAddr> {
    let key = super::SharedVmoKey {
        file_path: alloc::string::String::from(file_path),
        file_page_offset,
    };
    SYSCALL_STATE.lock().shared_ro_vmos.release(&key)
}
