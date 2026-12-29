//! Zero-copy storage runtime (`ZC_BLK_RUNTIME`), `KernelZcIrqWakeSink`, and IRQ dispatch.

mod demand;
mod fs_read;
mod io;
mod sendfile_zc;
mod write_io;

pub(crate) use demand::try_zc_demand_fault_map;
pub use fs_read::{test_zc_read_page_from_plan_for_arch, try_zc_fs_read_mapped_io};
pub(crate) use io::{record_zc_vmo_read_hit, try_zc_read_page_from_plan};
pub(crate) use sendfile_zc::{read_chunk_for_sendfile, try_zc_file_to_file};
pub(crate) use write_io::{try_handle_blk_tx_cow_fault, try_zc_write_plan};

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::sched::{MAX_CORES, Tid};
use crate::state::{
    KernelCoherentDma, ProcessMm, SCHEDULER, SYSCALL_STATE, current_cpu_id_u16,
    ensure_cpu_idle_ctx, ensure_current_tid_on, execute_switch_plan,
};
use crate::sync::SpinLock;
use drv_iommu::AmdViIommu;
use drv_nvme::{NvmeZcQueueConfig, NvmeZeroCopyChannel};
use drv_virtio_blk::{VirtioBlkZcConfig, VirtioBlkZeroCopyChannel};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::pci_crtp::VirtQueueMem;
use kernel_driver_kit::zc_dma_crtp::{
    IovaDomainConfig, WakeTargetHint, ZcIrqStatus, ZcIrqWakeSink, ZeroCopyBlockChannel,
};
use kernel_hal::{Arch, FrameAllocator, HalError};

pub(super) const ZC_BLK_RX_WAKE_BASE: u32 = 0xFFFE_0000;
pub(super) const ZC_BLK_TX_WAKE_BASE: u32 = 0xFFFD_0000;

pub(super) static ZC_RX_SEQ: AtomicU64 = AtomicU64::new(0);
pub(super) static ZC_TX_SEQ: AtomicU64 = AtomicU64::new(0);
static ZC_WAKE_RX_TOTAL: AtomicU64 = AtomicU64::new(0);
static ZC_WAKE_TX_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(super) static ZC_VMO_READS_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(super) static ZC_FS_READS_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(super) static ZC_FS_WRITES_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(super) static ZC_CRC_CHECKS_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(super) static ZC_COW_FAULTS_TOTAL: AtomicU64 = AtomicU64::new(0);
static ZC_IRQS_HANDLED_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(super) static ZC_SENDFILE_OPS_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(super) static ZC_SENDFILE_BYTES_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(super) static ZC_FS_READ_MAPPED_FN: AtomicU64 = AtomicU64::new(0);
static ZC_BLK_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Registers the monomorphized active-page-table zero-copy `FsRead` handler for `<A: Arch>`.
pub fn register_zc_arch_ops<A: Arch>() {
    fn zc_fs_read_impl<A: Arch>(
        plan: &kernel_dino_fs::DinoExtentPlan,
        name: &str,
        read_offset: usize,
        buf_va: u64,
        buf_len: usize,
        alloc_ptr: usize,
        proc_mm_ptr: usize,
    ) -> Option<(usize, u32)> {
        fs_read::try_zc_fs_read_mapped_for_arch::<A>(
            plan,
            name,
            read_offset,
            buf_va,
            buf_len,
            alloc_ptr,
            proc_mm_ptr,
        )
    }
    ZC_FS_READ_MAPPED_FN.store(
        zc_fs_read_impl::<A> as *const () as usize as u64,
        Ordering::Release,
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ZcBlkRuntimeStats {
    pub zc_vmo_reads: u64,
    pub zc_fs_reads: u64,
    pub zc_fs_writes: u64,
    pub zc_crc_checks: u64,
    pub zc_cow_faults: u64,
    pub zc_irqs_handled: u64,
    pub zc_wake_rx: u64,
    pub zc_wake_tx: u64,
    pub zc_sendfile_ops: u64,
    pub zc_sendfile_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ActiveBlkKind {
    None,
    Nvme,
    VirtioBlk,
}

pub(crate) struct KernelZcIrqWakeSink;

impl IrqWakeSink for KernelZcIrqWakeSink {
    fn wake_rx_waiters(&self, iface_idx: usize) {
        ZC_RX_SEQ.fetch_add(1, Ordering::Release);
        ZC_WAKE_RX_TOTAL.fetch_add(1, Ordering::Release);
        if let Some(mut sched) = SCHEDULER.try_lock() {
            let _ = sched.wake_ipc_waiters(ZC_BLK_RX_WAKE_BASE | (iface_idx as u32 & 0xFFFF), 8);
        }
    }

    fn wake_tx_waiters(&self, iface_idx: usize) {
        ZC_TX_SEQ.fetch_add(1, Ordering::Release);
        ZC_WAKE_TX_TOTAL.fetch_add(1, Ordering::Release);
        if let Some(mut sched) = SCHEDULER.try_lock() {
            let _ = sched.wake_ipc_waiters(ZC_BLK_TX_WAKE_BASE | (iface_idx as u32 & 0xFFFF), 8);
        }
    }
}

impl ZcIrqWakeSink for KernelZcIrqWakeSink {
    fn select_soonest_release_core(&self, _channel_id: usize, owner_pid: u32) -> Option<u32> {
        let sched = SCHEDULER.try_lock()?;
        let num_cores = sched.topology().num_cores().max(1);
        for c in 0..num_cores {
            let cpu = c as u16;
            if sched.current_task(cpu).is_none() {
                return Some(c as u32);
            }
            if owner_pid != 0
                && let Some(idx) = sched.current_task(cpu)
                && sched.task(idx).is_some_and(|t| t.pid.0 == owner_pid)
            {
                return Some(c as u32);
            }
        }
        None
    }

    fn on_zc_completion(&self, hint: WakeTargetHint) {
        if hint.rx_completed > 0 {
            self.wake_rx_waiters(hint.channel_id);
        }
        if hint.tx_completed > 0 {
            self.wake_tx_waiters(hint.channel_id);
        }
    }
}

pub struct ZcBlkRuntime {
    pub nvme: Option<NvmeZeroCopyChannel<KernelCoherentDma, AmdViIommu>>,
    pub virtio_blk: Option<VirtioBlkZeroCopyChannel<KernelCoherentDma, AmdViIommu>>,
    pub iommu: AmdViIommu,
    pub hhdm_offset: u64,
    pub io_ready: bool,
    pub irq_wait_enabled: bool,
    pub rx_in_flight: bool,
    pub nvme_rx_cursor: usize,
    pub virtio_rx_cursor: usize,
    pub active_tx_pid: Option<u32>,
    pub stats: ZcBlkRuntimeStats,
}

impl ZcBlkRuntime {
    pub const fn empty() -> Self {
        Self {
            nvme: None,
            virtio_blk: None,
            iommu: AmdViIommu::new(None),
            hhdm_offset: 0,
            io_ready: false,
            irq_wait_enabled: false,
            rx_in_flight: false,
            nvme_rx_cursor: 0,
            virtio_rx_cursor: 0,
            active_tx_pid: None,
            stats: ZcBlkRuntimeStats {
                zc_vmo_reads: 0,
                zc_fs_reads: 0,
                zc_fs_writes: 0,
                zc_crc_checks: 0,
                zc_cow_faults: 0,
                zc_irqs_handled: 0,
                zc_wake_rx: 0,
                zc_wake_tx: 0,
                zc_sendfile_ops: 0,
                zc_sendfile_bytes: 0,
            },
        }
    }

    #[inline]
    pub(super) fn active_kind(&self) -> ActiveBlkKind {
        if self.nvme.is_some() {
            ActiveBlkKind::Nvme
        } else if self.virtio_blk.is_some() {
            ActiveBlkKind::VirtioBlk
        } else {
            ActiveBlkKind::None
        }
    }
}

pub static ZC_BLK_RUNTIME: SpinLock<ZcBlkRuntime> = SpinLock::new(ZcBlkRuntime::empty());

pub(crate) fn zc_blk_io_active() -> bool {
    ZC_BLK_ACTIVE.load(Ordering::Acquire)
}

pub fn init_nvme_zc_channel<FA: FrameAllocator>(
    cfg: NvmeZcQueueConfig,
    domain: IovaDomainConfig,
    hhdm_offset: u64,
    alloc: &mut FA,
    io_ready: bool,
    irq_wait_enabled: bool,
) -> Result<(), HalError> {
    let mut rt = ZC_BLK_RUNTIME.lock();
    rt.hhdm_offset = hhdm_offset;
    let mut ch = NvmeZeroCopyChannel::init(cfg, domain, hhdm_offset, alloc, &mut rt.iommu, 8)
        .map_err(|_| HalError::OutOfMemory)?;
    if irq_wait_enabled {
        ch.enable_interrupts();
    }
    rt.nvme = Some(ch);
    rt.nvme_rx_cursor = 0;
    rt.io_ready = io_ready;
    rt.irq_wait_enabled = irq_wait_enabled;
    ZC_BLK_ACTIVE.store(io_ready, Ordering::Release);
    Ok(())
}

pub fn init_virtio_blk_zc_channel<FA: FrameAllocator>(
    cfg: VirtioBlkZcConfig,
    vq: Option<VirtQueueMem>,
    isr_mmio_base: Option<u64>,
    domain: IovaDomainConfig,
    hhdm_offset: u64,
    alloc: &mut FA,
    io_ready: bool,
    irq_wait_enabled: bool,
) -> Result<(), HalError> {
    let mut rt = ZC_BLK_RUNTIME.lock();
    rt.hhdm_offset = hhdm_offset;
    let mut ch =
        VirtioBlkZeroCopyChannel::init(cfg, domain, hhdm_offset, alloc, &mut rt.iommu, 8)
            .map_err(|_| HalError::OutOfMemory)?;
    if let Some(mem) = vq {
        ch.attach_virtqueue(mem, isr_mmio_base);
    }
    if irq_wait_enabled {
        ch.enable_interrupts();
    }
    rt.virtio_blk = Some(ch);
    rt.virtio_rx_cursor = 0;
    rt.io_ready = io_ready;
    rt.irq_wait_enabled = irq_wait_enabled;
    ZC_BLK_ACTIVE.store(io_ready, Ordering::Release);
    Ok(())
}

pub fn reset_zc_blk_runtime_for_test() {
    ZC_BLK_ACTIVE.store(false, Ordering::Release);
    let mut rt = ZC_BLK_RUNTIME.lock();
    *rt = ZcBlkRuntime::empty();
    ZC_RX_SEQ.store(0, Ordering::Release);
    ZC_TX_SEQ.store(0, Ordering::Release);
    ZC_WAKE_RX_TOTAL.store(0, Ordering::Release);
    ZC_WAKE_TX_TOTAL.store(0, Ordering::Release);
    ZC_VMO_READS_TOTAL.store(0, Ordering::Release);
    ZC_FS_READS_TOTAL.store(0, Ordering::Release);
    ZC_FS_WRITES_TOTAL.store(0, Ordering::Release);
    ZC_CRC_CHECKS_TOTAL.store(0, Ordering::Release);
    ZC_COW_FAULTS_TOTAL.store(0, Ordering::Release);
    ZC_IRQS_HANDLED_TOTAL.store(0, Ordering::Release);
    ZC_SENDFILE_OPS_TOTAL.store(0, Ordering::Release);
    ZC_SENDFILE_BYTES_TOTAL.store(0, Ordering::Release);
}

pub fn zc_blk_stats() -> ZcBlkRuntimeStats {
    ZcBlkRuntimeStats {
        zc_vmo_reads: ZC_VMO_READS_TOTAL.load(Ordering::Acquire),
        zc_fs_reads: ZC_FS_READS_TOTAL.load(Ordering::Acquire),
        zc_fs_writes: ZC_FS_WRITES_TOTAL.load(Ordering::Acquire),
        zc_crc_checks: ZC_CRC_CHECKS_TOTAL.load(Ordering::Acquire),
        zc_cow_faults: ZC_COW_FAULTS_TOTAL.load(Ordering::Acquire),
        zc_irqs_handled: ZC_IRQS_HANDLED_TOTAL.load(Ordering::Acquire),
        zc_wake_rx: ZC_WAKE_RX_TOTAL.load(Ordering::Acquire),
        zc_wake_tx: ZC_WAKE_TX_TOTAL.load(Ordering::Acquire),
        zc_sendfile_ops: ZC_SENDFILE_OPS_TOTAL.load(Ordering::Acquire),
        zc_sendfile_bytes: ZC_SENDFILE_BYTES_TOTAL.load(Ordering::Acquire),
    }
}

/// Storage IRQ completion hook called by `state/irq.rs` or deterministic tests.
pub fn on_storage_zc_irq() -> ZcIrqStatus {
    let Some(mut rt) = ZC_BLK_RUNTIME.try_lock() else {
        return ZcIrqStatus::default();
    };
    let mut combined = ZcIrqStatus::default();
    if let Some(ref mut ch) = rt.nvme {
        let (st, _) = ch.on_irq_targeted(&KernelZcIrqWakeSink, 0);
        combined.rx_ready |= st.rx_ready;
        combined.tx_done |= st.tx_done;
        combined.iommu_fault |= st.iommu_fault;
        combined.raw_cause |= st.raw_cause;
    }
    if let Some(ref mut ch) = rt.virtio_blk {
        let (st, _) = ch.on_irq_targeted(&KernelZcIrqWakeSink, 1);
        combined.rx_ready |= st.rx_ready;
        combined.tx_done |= st.tx_done;
        combined.iommu_fault |= st.iommu_fault;
        combined.raw_cause |= st.raw_cause;
    }
    if combined.rx_ready || combined.tx_done || combined.raw_cause != 0 {
        ZC_IRQS_HANDLED_TOTAL.fetch_add(1, Ordering::Relaxed);
        rt.stats.zc_irqs_handled = rt.stats.zc_irqs_handled.saturating_add(1);
    }
    combined
}

pub(super) fn wait_for_zc_ipc<A: Arch>(
    wake_chan: u32,
    seq_ref: &AtomicU64,
    observed_seq: u64,
    proc_mm: Option<&SpinLock<ProcessMm>>,
) -> bool {
    if SYSCALL_STATE.is_locked()
        || super::fs_io::FS_IO_STATE.is_locked()
        || proc_mm.is_some_and(|m| m.is_locked())
    {
        return false;
    }
    let cpu_id = current_cpu_id_u16();
    let tid: Tid;
    {
        let sched = SCHEDULER.lock();
        if !sched.is_preemptive_mode() {
            return false;
        }
        let sync_active = sched
            .current_task(cpu_id)
            .and_then(|idx| sched.task(idx))
            .is_some_and(|t| t.sync_spawn_depth > 0);
        if sync_active {
            return false;
        }
    }
    let cur_tls = A::get_user_tls();
    let _ = ensure_cpu_idle_ctx::<A>(cpu_id as usize);
    tid = ensure_current_tid_on(cpu_id);
    if tid.0 == 0 || seq_ref.load(Ordering::Acquire) != observed_seq {
        return true;
    }
    let plan_opt = {
        let mut sched = SCHEDULER.lock();
        if seq_ref.load(Ordering::Acquire) != observed_seq {
            return true;
        }
        sched.commit_ipc_block(cpu_id, tid, wake_chan, cur_tls)
    };
    if let Some(plan) = plan_opt {
        execute_switch_plan::<A>(cpu_id, plan, 0);
    } else if seq_ref.load(Ordering::Acquire) == observed_seq {
        A::halt_once();
    }
    let _ = MAX_CORES;
    true
}
