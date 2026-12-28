//! Global kernel state, IRQ wake registry, scheduler/channel statics, and shared helpers.

use crate::cap::{CapTable, ChannelTable};
use crate::demand_elf::DemandAddressSpace;
use crate::elf_audit::StaticAuditReport;
use crate::mm::frame::BitmapFrameAllocator;
use crate::pipe::PipeTable;
use crate::sandbox::{PendingConsentQueue, SandboxContext};
use crate::sched::{CoreTopology, KernelSchedCtx, Scheduler, Tid};
use crate::sync::SpinLock;
use core::sync::atomic::{AtomicU64, Ordering};
use drv_accel_rocjitsu::RocjitsuSimDevice;
use drv_amdgpu::AmdGpuDevice;
use drv_eth_universal::EthPciDevice;
use drv_intel_e1000e::IntelE1000eDevice;
use drv_iommu::AmdViIommu;
use drv_nvme::NvmeDevice;
use drv_pci::PciBdf;
use drv_sec_tpm2::Tpm2Device;
use drv_touch_hid::{GoodixGt9xxHw, TouchEngine};
use drv_usb4::Usb4NhiHw;
use drv_usb_xhci::XhciController;
use drv_virtio_gpu::VirtioGpuHw;
use drv_virtio_input::VirtioInputHw;
use drv_wifi_universal::WifiPciDevice;
use kernel_dino_fs::DinoFs;
use kernel_driver_kit::sec_crtp::ProtectionClass;
use kernel_hal::{
    Arch, DmaCoherency, FrameAllocator, HalError, MsiConfig, PhysAddr, PlatformDevices, VirtAddr,
};
use kernel_net::eth_arp::ArpTable;
use kernel_net::nic::{NetDevice, NicOffloads};
use kernel_net::offload_compiler::FlexibleOffloadFabric;
use kernel_net::sockets::{MAX_SOCKETS, POLLIN, SocketTable};
use kernel_net::vpp::VppRouteTable;
use runtime_abi::syscall::{CapId, DeviceId, GfxSurfaceInfo, NetStatus, VppStatsAbi};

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

pub const MAX_CHILD_PROCS: usize = 32;
pub const MAX_USER_THREADS: usize = 32;

/// Recorded child process status for `SyscallNr::TaskSpawnEx` / `SyscallNr::TaskWait`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildProcRecord {
    pub pid: u32,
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

static TIMER_HOOK_TICKS: AtomicU64 = AtomicU64::new(0);

/// Returns the number of live hardware timer ticks delivered to `on_kernel_timer_tick`.
pub fn timer_hook_ticks() -> u64 {
    TIMER_HOOK_TICKS.load(Ordering::Relaxed)
}

/// Architecture-neutral hardware timer interrupt callback registered via `A::register_timer_hook`.
/// Uses `try_lock` to guarantee deadlock-free execution inside interrupt context.
pub fn on_kernel_timer_tick<A: Arch>() {
    TIMER_HOOK_TICKS.fetch_add(1, Ordering::Relaxed);
    let now_ns = A::timer_ticks().saturating_mul(10_000_000);
    if let Some(mut sched) = SCHEDULER.try_lock() {
        let _ = sched.on_timer_tick(now_ns);
    }
}

/// Hardware interrupt source classification for [`IrqWakeRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrqSourceKind {
    EthernetNic,
    WifiNic,
    Usb4Nhi,
    TunneledPcie,
    NvmeBlock,
    GpuAccel,
    InputTouch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrqRegistration {
    pub vector: u32,
    pub source: IrqSourceKind,
    pub bdf: Option<PciBdf>,
    pub msi: Option<MsiConfig>,
    pub irq_count: u64,
}

pub const MAX_IRQ_REGISTRATIONS: usize = 32;

/// Architecture-neutral registry mapping allocated MSI / MSI-X / SPI hardware IRQ vectors to
/// their owning driver subsystem for interrupt-driven scheduler wakeups.
pub struct IrqWakeRegistry {
    entries: [Option<IrqRegistration>; MAX_IRQ_REGISTRATIONS],
}

impl IrqWakeRegistry {
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_IRQ_REGISTRATIONS],
        }
    }

    pub fn register(
        &mut self,
        vector: u32,
        source: IrqSourceKind,
        bdf: Option<PciBdf>,
        msi: Option<MsiConfig>,
    ) -> bool {
        for slot in self.entries.iter_mut() {
            if let Some(reg) = slot
                && reg.vector == vector
            {
                reg.source = source;
                reg.bdf = bdf;
                reg.msi = msi;
                return true;
            }
        }
        for slot in self.entries.iter_mut() {
            if slot.is_none() {
                *slot = Some(IrqRegistration {
                    vector,
                    source,
                    bdf,
                    msi,
                    irq_count: 0,
                });
                return true;
            }
        }
        false
    }

    pub fn unregister(&mut self, vector: u32) -> bool {
        for slot in self.entries.iter_mut() {
            if let Some(reg) = slot
                && reg.vector == vector
            {
                *slot = None;
                return true;
            }
        }
        false
    }

    pub fn lookup(&self, vector: u32) -> Option<&IrqRegistration> {
        self.entries
            .iter()
            .flatten()
            .find(|reg| reg.vector == vector)
    }

    pub fn record_fire(&mut self, vector: u32) -> Option<IrqSourceKind> {
        for reg in self.entries.iter_mut().flatten() {
            if reg.vector == vector {
                reg.irq_count = reg.irq_count.saturating_add(1);
                return Some(reg.source);
            }
        }
        None
    }

    pub fn count(&self) -> usize {
        self.entries.iter().flatten().count()
    }
}

pub static IRQ_WAKE_REGISTRY: SpinLock<IrqWakeRegistry> = SpinLock::new(IrqWakeRegistry::new());

/// Telemetry returned by [`on_hardware_irq`] / [`on_hardware_irq_with_nic`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IrqDispatchReport {
    pub vector: u32,
    pub source: Option<IrqSourceKind>,
    pub irq_tasks_woken: usize,
    pub net_port_tasks_woken: usize,
    pub rx_frames_drained: u32,
}

pub(crate) struct PlatformNicAdapter<'a, P: PlatformDevices> {
    pub(crate) devs: &'a mut P,
    pub(crate) mac: [u8; 6],
    pub(crate) offloads: NicOffloads,
}

impl<P: PlatformDevices> NetDevice for PlatformNicAdapter<'_, P> {
    fn mac_addr(&self) -> [u8; 6] {
        self.mac
    }

    fn offloads(&self) -> NicOffloads {
        self.offloads
    }

    fn tx_frame(&mut self, frame: &[u8]) -> Result<(), HalError> {
        self.devs.net_tx_frame(frame)
    }

    fn rx_poll(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError> {
        self.devs.net_rx_poll(out)
    }
}

/// Hardware-interrupt-driven wakeup dispatcher for a supplied [`NetDevice`].
///
/// 1. Records the interrupt in [`IRQ_WAKE_REGISTRY`].
/// 2. Wakes every task blocked on `vector` via `SCHEDULER.wake_irq(vector)`.
/// 3. For `EthernetNic` / `WifiNic` interrupts, drains incoming frames through
///    `SYSCALL_STATE.sockets.drive_nic(...)` and wakes any task blocked on each destination
///    port that received data or an incoming connection via `SCHEDULER.wake_net_port(port)`.
pub fn on_hardware_irq_with_nic<N: NetDevice>(
    vector: u32,
    nic: Option<&mut N>,
    local_ip: [u8; 4],
    now_ns: u64,
) -> IrqDispatchReport {
    let source = IRQ_WAKE_REGISTRY
        .try_lock()
        .and_then(|mut reg| reg.record_fire(vector));

    let irq_tasks_woken = SCHEDULER
        .try_lock()
        .map(|mut sched| sched.wake_irq(vector))
        .unwrap_or(0);

    let mut ports_to_wake = [0u16; MAX_SOCKETS];
    let mut port_count = 0usize;
    let mut rx_frames_drained = 0u32;

    if matches!(
        source,
        Some(IrqSourceKind::EthernetNic | IrqSourceKind::WifiNic)
    ) && let Some(nic_dev) = nic
        && let Some(mut st) = SYSCALL_STATE.try_lock()
    {
        let mut prev_rx = [0usize; MAX_SOCKETS];
        let mut prev_pollin = [false; MAX_SOCKETS];
        for i in 0..MAX_SOCKETS {
            if let Some(slot) = st.sockets.get(i) {
                prev_rx[i] = slot.rx_available();
                prev_pollin[i] = (st.sockets.poll_events(i) & POLLIN) != 0;
            }
        }

        let ActiveSyscallState {
            ref mut sockets,
            ref mut arp_table,
            ..
        } = *st;
        let drive = sockets.drive_nic(nic_dev, local_ip, arp_table, now_ns);
        rx_frames_drained = drive.rx_frames;

        for i in 0..MAX_SOCKETS {
            if let Some(slot) = sockets.get(i) {
                let now_rx = slot.rx_available();
                let now_pollin = (sockets.poll_events(i) & POLLIN) != 0;
                if (now_rx > prev_rx[i] || (now_pollin && !prev_pollin[i]) || now_rx > 0)
                    && slot.conn.local_port != 0
                    && port_count < MAX_SOCKETS
                {
                    let port = slot.conn.local_port;
                    if !ports_to_wake[..port_count].contains(&port) {
                        ports_to_wake[port_count] = port;
                        port_count += 1;
                    }
                }
            }
        }
    }

    let mut net_port_tasks_woken = 0usize;
    if port_count > 0
        && let Some(mut sched) = SCHEDULER.try_lock()
    {
        for &port in &ports_to_wake[..port_count] {
            net_port_tasks_woken += sched.wake_net_port(port);
        }
    }

    IrqDispatchReport {
        vector,
        source,
        irq_tasks_woken,
        net_port_tasks_woken,
        rx_frames_drained,
    }
}

/// Platform-integrated hardware IRQ dispatcher for `PlatformDevices` (`net0` / bound NICs).
pub fn on_hardware_irq<P: PlatformDevices>(vector: u32, now_ns: u64) -> IrqDispatchReport {
    let source = IRQ_WAKE_REGISTRY
        .try_lock()
        .and_then(|mut reg| reg.record_fire(vector));

    let irq_tasks_woken = SCHEDULER
        .try_lock()
        .map(|mut sched| sched.wake_irq(vector))
        .unwrap_or(0);

    let mut ports_to_wake = [0u16; MAX_SOCKETS];
    let mut port_count = 0usize;
    let mut rx_frames_drained = 0u32;

    if matches!(
        source,
        Some(IrqSourceKind::EthernetNic | IrqSourceKind::WifiNic)
    ) && let Some(mut st) = SYSCALL_STATE.try_lock()
    {
        let dev_ptr = st.devices_ptr;
        let mac = st.net_status.mac;
        let local_ip = st.net_status.ipv4;
        let offloads = NicOffloads(st.net_status.offloads);
        if dev_ptr != 0 {
            let mut prev_rx = [0usize; MAX_SOCKETS];
            let mut prev_pollin = [false; MAX_SOCKETS];
            for i in 0..MAX_SOCKETS {
                if let Some(slot) = st.sockets.get(i) {
                    prev_rx[i] = slot.rx_available();
                    prev_pollin[i] = (st.sockets.poll_events(i) & POLLIN) != 0;
                }
            }
            let devs = unsafe { &mut *(dev_ptr as *mut P) };
            let mut adapter = PlatformNicAdapter {
                devs,
                mac,
                offloads,
            };
            let ActiveSyscallState {
                ref mut sockets,
                ref mut arp_table,
                ..
            } = *st;
            let drive = sockets.drive_nic(&mut adapter, local_ip, arp_table, now_ns);
            rx_frames_drained = drive.rx_frames;

            for i in 0..MAX_SOCKETS {
                if let Some(slot) = sockets.get(i) {
                    let now_rx = slot.rx_available();
                    let now_pollin = (sockets.poll_events(i) & POLLIN) != 0;
                    if (now_rx > prev_rx[i] || (now_pollin && !prev_pollin[i]) || now_rx > 0)
                        && slot.conn.local_port != 0
                        && port_count < MAX_SOCKETS
                    {
                        let port = slot.conn.local_port;
                        if !ports_to_wake[..port_count].contains(&port) {
                            ports_to_wake[port_count] = port;
                            port_count += 1;
                        }
                    }
                }
            }
        }
    }

    let mut net_port_tasks_woken = 0usize;
    if port_count > 0
        && let Some(mut sched) = SCHEDULER.try_lock()
    {
        for &port in &ports_to_wake[..port_count] {
            net_port_tasks_woken += sched.wake_net_port(port);
        }
    }

    IrqDispatchReport {
        vector,
        source,
        irq_tasks_woken,
        net_port_tasks_woken,
        rx_frames_drained,
    }
}

pub(crate) const DMA_STAGING_SLOTS: usize = 4;
pub(crate) const MAX_GFX_LAYERS: usize = 14;
pub(crate) const USER_VA_LIMIT: u64 = 0x0000_8000_0000_0000;
pub(crate) const GRANTS_DB_PATH: &str = "data/services/userd/grants.db";

#[derive(Clone, Copy)]
pub(crate) struct GfxLayerSlot {
    pub(crate) buf_virt: u64,
    pub(crate) buf_cap_bytes: usize,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) screen_x: u32,
    pub(crate) screen_y: u32,
    pub(crate) prev_x: u32,
    pub(crate) prev_y: u32,
    pub(crate) prev_w: u32,
    pub(crate) prev_h: u32,
    pub(crate) prev_visible: bool,
    pub(crate) visible: bool,
    pub(crate) z_order: u8,
    pub(crate) valid: bool,
}

impl GfxLayerSlot {
    pub(crate) const fn empty() -> Self {
        Self {
            buf_virt: 0,
            buf_cap_bytes: 0,
            width: 0,
            height: 0,
            screen_x: 0,
            screen_y: 0,
            prev_x: 0,
            prev_y: 0,
            prev_w: 0,
            prev_h: 0,
            prev_visible: false,
            visible: false,
            z_order: 0,
            valid: false,
        }
    }
}

#[inline]
pub(crate) fn union_damage(
    cur: Option<(u32, u32, u32, u32)>,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    max_w: u32,
    max_h: u32,
) -> Option<(u32, u32, u32, u32)> {
    if w == 0 || h == 0 || max_w == 0 || max_h == 0 {
        return cur;
    }
    let rx0 = x.min(max_w);
    let ry0 = y.min(max_h);
    let rx1 = x.saturating_add(w).min(max_w);
    let ry1 = y.saturating_add(h).min(max_h);
    if rx0 >= rx1 || ry0 >= ry1 {
        return cur;
    }
    match cur {
        None => Some((rx0, ry0, rx1, ry1)),
        Some((ax0, ay0, ax1, ay1)) => Some((ax0.min(rx0), ay0.min(ry0), ax1.max(rx1), ay1.max(ry1))),
    }
}

pub(crate) struct ActiveSyscallState {
    pub(crate) devices_ptr: usize,
    pub(crate) alloc_ptr: usize,
    pub(crate) hhdm_offset: u64,
    pub(crate) caps: CapTable,
    pub(crate) topo: Option<CoreTopology>,
    pub(crate) dinofs: Option<DinoFs>,
    pub(crate) accel: Option<RocjitsuSimDevice<KernelCoherentDma>>,
    pub(crate) amd_gpu_hw: Option<AmdGpuDevice<KernelCoherentDma>>,
    pub(crate) accel_queues_mask: u32,
    pub(crate) iommu: AmdViIommu,
    pub(crate) virtio_gpu: Option<(VirtioGpuHw, u32)>,
    pub(crate) nvme_hw: Option<NvmeDevice<KernelCoherentDma>>,
    pub(crate) xhci_hw: Option<XhciController>,
    pub(crate) eth_pci: Option<EthPciDevice>,
    pub(crate) e1000e_nic: Option<IntelE1000eDevice<KernelCoherentDma>>,
    pub(crate) wifi_pci: Option<WifiPciDevice>,
    pub(crate) usb4_nhi: Option<Usb4NhiHw>,
    pub(crate) arp_table: ArpTable,
    pub(crate) sockets: SocketTable,
    pub(crate) socket_cap_slots: [Option<CapId>; MAX_SOCKETS],
    pub(crate) next_ephemeral_port: u16,
    pub(crate) dhcp_dns_ip: [u8; 4],
    pub(crate) net_status: NetStatus,
    pub(crate) vpp_routes: VppRouteTable,
    pub(crate) offload_fabric: FlexibleOffloadFabric,
    pub(crate) vpp_stats: VppStatsAbi,
    pub(crate) proc_args: [u8; 128],
    pub(crate) proc_args_len: usize,
    pub(crate) proc_env: [u8; 256],
    pub(crate) proc_env_len: usize,
    pub(crate) stdio_handles: [u32; 3],
    pub(crate) cwd: [u8; 64],
    pub(crate) cwd_len: usize,
    pub(crate) demand_aspace: DemandAddressSpace,
    pub(crate) fault_handler: Option<FaultHandlerConfig>,
    pub(crate) child_procs: [Option<ChildProcRecord>; MAX_CHILD_PROCS],
    pub(crate) next_child_pid: u32,
    pub(crate) threads: [Option<UserThreadRecord>; MAX_USER_THREADS],
    pub(crate) gfx_info: GfxSurfaceInfo,
    pub(crate) gfx_fb_virt: u64,
    pub(crate) gfx_backbuf_virt: u64,
    pub(crate) gfx_wallpaper_virt: u64,
    pub(crate) gfx_wallpaper_key: (u32, u32, u32, u32),
    pub(crate) gfx_cursor_pos: Option<(u32, u32)>,
    pub(crate) gfx_layers: [GfxLayerSlot; MAX_GFX_LAYERS],
    pub(crate) gfx_active_layer: u8,
    pub(crate) gfx_damage: Option<(u32, u32, u32, u32)>,
    pub(crate) gfx_frames_rendered: u64,
    pub(crate) next_user_mmap_va: u64,
    pub(crate) next_dma_iova: u64,
    pub(crate) active_sandbox: SandboxContext,
    pub(crate) consent_queue: PendingConsentQueue,
    pub(crate) active_app_id: [u8; 24],
    pub(crate) active_app_id_len: usize,
    pub(crate) active_audit: Option<StaticAuditReport>,
    pub(crate) active_has_manifest: bool,
    pub(crate) active_revoked: bool,
    pub(crate) virtio_inputs: [Option<VirtioInputHw>; 2],
    pub(crate) touch_engine: TouchEngine<GoodixGt9xxHw>,
    pub(crate) futex_wakes: u64,
    pub(crate) reclaimed_frames_total: usize,
    pub(crate) dma_staging_bufs: [Option<(u64, usize)>; DMA_STAGING_SLOTS],
    pub(crate) dma_staging_next: usize,
}

impl ActiveSyscallState {
    pub(crate) fn alloc_ephemeral_port(&mut self) -> u16 {
        let port = self.next_ephemeral_port;
        self.next_ephemeral_port = if port >= 65500 { 49152 } else { port + 1 };
        port
    }

    pub(crate) fn find_socket_slot(&self, cap: CapId) -> Option<usize> {
        self.socket_cap_slots
            .iter()
            .position(|entry| *entry == Some(cap))
    }

    pub(crate) fn reclaim_dma_staging_slot(&mut self, slot_idx: usize, page_size: usize) {
        if self.alloc_ptr == 0 || slot_idx >= DMA_STAGING_SLOTS {
            return;
        }
        if let Some((phys_base, pages)) = self.dma_staging_bufs[slot_idx].take() {
            let alloc = unsafe { &mut *(self.alloc_ptr as *mut BitmapFrameAllocator) };
            for p in 0..pages {
                alloc.dealloc_frame(PhysAddr::new(phys_base + (p * page_size) as u64));
            }
            self.reclaimed_frames_total = self.reclaimed_frames_total.saturating_add(pages);
        }
    }

    pub(crate) fn reclaim_all_dma_staging(&mut self, page_size: usize) {
        for i in 0..DMA_STAGING_SLOTS {
            self.reclaim_dma_staging_slot(i, page_size);
        }
    }
}

pub(crate) static SECURITY_ENGINE: SpinLock<Option<Tpm2Device>> = SpinLock::new(None);

pub(crate) fn kernel_fbe_cipher(
    class: u8,
    owner_id: u16,
    file_nonce: u64,
    buf: &mut [u8],
) -> Result<(), HalError> {
    let guard = SECURITY_ENGINE.lock();
    let Some(ref sec) = *guard else {
        return Ok(());
    };
    sec.transform_fbe(ProtectionClass::from_u8(class), owner_id, file_nonce, buf)
}

pub(crate) static SYSCALL_STATE: SpinLock<ActiveSyscallState> = SpinLock::new(ActiveSyscallState {
    devices_ptr: 0,
    alloc_ptr: 0,
    hhdm_offset: 0,
    caps: CapTable::new(),
    topo: None,
    dinofs: None,
    accel: None,
    amd_gpu_hw: None,
    accel_queues_mask: 0,
    iommu: AmdViIommu::new(None),
    virtio_gpu: None,
    nvme_hw: None,
    xhci_hw: None,
    eth_pci: None,
    e1000e_nic: None,
    wifi_pci: None,
    usb4_nhi: None,
    arp_table: ArpTable::new(),
    sockets: SocketTable::new(),
    socket_cap_slots: [None; MAX_SOCKETS],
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
    proc_env: [0; 256],
    proc_env_len: 0,
    stdio_handles: [0; 3],
    cwd: {
        let mut buf = [0u8; 64];
        buf[0] = b'/';
        buf
    },
    cwd_len: 1,
    demand_aspace: DemandAddressSpace::new(),
    fault_handler: None,
    child_procs: [None; MAX_CHILD_PROCS],
    next_child_pid: 2,
    threads: [None; MAX_USER_THREADS],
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

pub(crate) fn ensure_current_tid_on(cpu_id: u16) -> Tid {
    let mut sched = SCHEDULER.lock();
    if let Some(tid) = sched.current_tid(cpu_id) {
        return tid;
    }
    if let Some(idx) = sched.pick_next(cpu_id)
        && let Some(tcb) = sched.task(idx)
    {
        return tcb.tid;
    }
    let mask = 1u64 << ((cpu_id as usize).min(63));
    if let Ok(pid) = sched.spawn_task(
        128,
        crate::sched::DEFAULT_QUANTUM_TICKS,
        mask,
        KernelSchedCtx::empty_const(),
    ) && let Some(idx) = sched.pick_next(cpu_id)
        && let Some(tcb) = sched.task(idx)
    {
        let _ = pid;
        return tcb.tid;
    }
    Tid(1)
}

#[inline]
pub(crate) fn valid_user_range(ptr: u64, len: u64, max_len: u64) -> bool {
    ptr != 0
        && len <= max_len
        && ptr
            .checked_add(len)
            .is_some_and(|end| end < USER_VA_LIMIT)
}

pub(crate) fn normalize_path(raw: &str) -> Option<&str> {
    let trimmed = raw.trim_start_matches('/');
    if trimmed.is_empty() || trimmed.len() > 48 {
        None
    } else {
        Some(trimmed)
    }
}

/// Normalizes an absolute or relative path against `cwd` into a canonical absolute path
/// starting with `'/'` (handling `.` and `..` components cleanly).
pub(crate) fn resolve_abs_cwd(cwd: &str, raw: &str, out: &mut [u8; 64]) -> Option<usize> {
    if raw.is_empty() || raw.contains('\0') {
        return None;
    }
    let mut parts: [&str; 16] = [""; 16];
    let mut depth = 0usize;

    if !raw.starts_with('/') {
        for comp in cwd.split('/') {
            if comp.is_empty() || comp == "." {
                continue;
            }
            if comp == ".." {
                depth = depth.saturating_sub(1);
            } else if depth < parts.len() {
                parts[depth] = comp;
                depth += 1;
            } else {
                return None;
            }
        }
    }

    for comp in raw.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            depth = depth.saturating_sub(1);
        } else if depth < parts.len() {
            parts[depth] = comp;
            depth += 1;
        } else {
            return None;
        }
    }

    if depth == 0 {
        out[0] = b'/';
        return Some(1);
    }

    let mut pos = 0usize;
    for comp in parts.iter().take(depth) {
        let cb = comp.as_bytes();
        if pos + 1 + cb.len() > out.len() {
            return None;
        }
        out[pos] = b'/';
        pos += 1;
        out[pos..pos + cb.len()].copy_from_slice(cb);
        pos += cb.len();
    }
    Some(pos)
}

/// Resolves an absolute or relative path against `cwd` into a DinoFS-relative path
/// (without leading `'/'`, max 48 bytes). Rejects root `"/"` or empty paths.
pub(crate) fn resolve_rel_path(cwd: &str, raw: &str, out: &mut [u8; 48]) -> Option<usize> {
    let mut abs = [0u8; 64];
    let abs_len = resolve_abs_cwd(cwd, raw, &mut abs)?;
    if abs_len <= 1 {
        return None;
    }
    let rel_len = abs_len - 1;
    if rel_len > out.len() {
        return None;
    }
    out[..rel_len].copy_from_slice(&abs[1..abs_len]);
    Some(rel_len)
}

/// Returns the currently registered userspace fault/signal handler trampoline, if any.
pub fn active_fault_handler() -> Option<FaultHandlerConfig> {
    SYSCALL_STATE.lock().fault_handler
}

/// Marks a shared-address-space userspace thread as exited with `exit_value` so `ThreadJoin`
/// can reap and return its exit value.
pub fn complete_user_thread(tid: u32, exit_value: isize) -> bool {
    let mut found = false;
    {
        let mut st = SYSCALL_STATE.lock();
        for rec in st.threads.iter_mut().flatten() {
            if rec.tid == tid {
                rec.exited = true;
                rec.exit_value = exit_value;
                found = true;
                break;
            }
        }
    }
    {
        let mut sched = SCHEDULER.lock();
        if let Some(idx) = sched.find_by_tid(Tid(tid))
            && let Some(tcb) = sched.task_mut(idx)
        {
            tcb.state = crate::sched::TaskState::Exited(exit_value);
            found = true;
        }
    }
    found
}

/// Records a child process exit code in the kernel child exit table so `TaskWait(pid)` can reap it.
pub fn record_child_exit(pid: u32, exit_code: isize) -> bool {
    let mut st = SYSCALL_STATE.lock();
    for rec in st.child_procs.iter_mut().flatten() {
        if rec.pid == pid {
            rec.exited = true;
            rec.exit_code = exit_code;
            return true;
        }
    }
    for slot in st.child_procs.iter_mut() {
        if slot.is_none() {
            *slot = Some(ChildProcRecord {
                pid,
                exited: true,
                exit_code,
            });
            return true;
        }
    }
    false
}

pub(crate) fn resolve_device_by_name<P: PlatformDevices>(devs: &P, query: &str) -> Option<DeviceId> {
    for rec in devs.device_table() {
        let nlen = rec.name.iter().position(|&b| b == 0).unwrap_or(rec.name.len());
        let name = core::str::from_utf8(&rec.name[..nlen]).unwrap_or("");
        let mlen = rec
            .mount_or_iface
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(rec.mount_or_iface.len());
        let mount = core::str::from_utf8(&rec.mount_or_iface[..mlen]).unwrap_or("");
        if name == query || (!mount.is_empty() && mount == query) {
            return Some(rec.id);
        }
    }
    None
}
