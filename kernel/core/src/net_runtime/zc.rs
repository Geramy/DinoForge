//! Live Zero-Copy VirtIO-Net (`VirtioNetZeroCopyChannel`) runtime, Soonest-Release Core
//! `KernelZcIrqWakeSink`, TX COW-pin / COW-fault handling, and Header-Data Split RX page-flip.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

use drv_iommu::{AmdViIommu, ArmSmmuV3};
use drv_virtio_net::{
    VirtioNetFlowConsent, VirtioNetHdsRxCompletion, VirtioNetVppFlowRule, VirtioNetZcError,
    VirtioNetZeroCopyChannel,
};
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{
    IommuBackendKind, WakeTargetHint, ZC_USER_RW_FLAGS, ZcChannelState, ZcCowFaultResolution,
    ZcDmaError, ZcDmaStats, ZcIrqStatus, ZcIrqWakeSink, ZcTransportMode, ZcTxCompleteSummary,
    ZcTxFlags, ZcTxSubmission,
};
use kernel_hal::{Arch, HalError, Iommu, PageFlags, PhysAddr, VirtAddr};

use crate::mm::frame::{BitmapFrameAllocator, LockedFrameAllocator};
use crate::sched::{MAX_CORES, Pid};
use crate::state::{KernelCoherentDma, ProcessMm, SCHEDULER, SYSCALL_STATE};
use crate::sync::SpinLock;
use crate::syscall::ipc::notify_epoll_net_ready;

/// Architecture-neutral static IOMMU dispatch supporting `AMD-Vi` and `ARM SMMUv3` with zero `dyn`.
pub enum KernelZcIommu {
    AmdVi(AmdViIommu),
    SmmuV3(ArmSmmuV3),
}

impl KernelZcIommu {
    pub fn new(kind: IommuBackendKind) -> Self {
        match kind {
            IommuBackendKind::ArmSmmuV3 => Self::SmmuV3(ArmSmmuV3::new(None)),
            _ => Self::AmdVi(AmdViIommu::new(None)),
        }
    }
}

impl Iommu for KernelZcIommu {
    fn map_dma(
        &mut self,
        domain_id: u32,
        iova: u64,
        pa: PhysAddr,
        len: usize,
        writable: bool,
    ) -> Result<(), HalError> {
        match self {
            Self::AmdVi(dev) => dev.map_dma(domain_id, iova, pa, len, writable),
            Self::SmmuV3(dev) => dev.map_dma(domain_id, iova, pa, len, writable),
        }
    }

    fn unmap_dma(&mut self, domain_id: u32, iova: u64, len: usize) -> Result<(), HalError> {
        match self {
            Self::AmdVi(dev) => dev.unmap_dma(domain_id, iova, len),
            Self::SmmuV3(dev) => dev.unmap_dma(domain_id, iova, len),
        }
    }

    fn flush_iotlb(&mut self, domain_id: u32) {
        match self {
            Self::AmdVi(dev) => dev.flush_iotlb(domain_id),
            Self::SmmuV3(dev) => dev.flush_iotlb(domain_id),
        }
    }
}

/// Zero-`dyn`, IRQ-safe completion wake sink targeting Soonest-Release Core (`select_soonest_release_core`)
/// and waking both `BlockedNetRx`/`BlockedNetTx` tasks and `epoll` monitors without busy-spin.
pub struct KernelZcIrqWakeSink;

impl IrqWakeSink for KernelZcIrqWakeSink {
    fn wake_rx_waiters(&self, iface_idx: usize) {
        if let Some(mut sched) = SCHEDULER.try_lock() {
            let _ = sched.wake_net_rx(iface_idx);
        }
        notify_epoll_net_ready();
    }

    fn wake_tx_waiters(&self, iface_idx: usize) {
        ZC_TX_RECLAIM_PENDING.store(true, Ordering::Release);
        if let Some(mut sched) = SCHEDULER.try_lock() {
            let _ = sched.wake_net_tx(iface_idx);
        }
        notify_epoll_net_ready();
    }
}

impl ZcIrqWakeSink for KernelZcIrqWakeSink {
    fn select_soonest_release_core(&self, _channel_id: usize, owner_pid: u32) -> Option<u32> {
        let sched = SCHEDULER.try_lock()?;
        let task_idx = sched.find_by_pid(Pid(owner_pid))?;
        sched.select_soonest_release_core(task_idx).map(u32::from)
    }

    fn on_zc_completion(&self, hint: WakeTargetHint) {
        if hint.tx_completed > 0 {
            ZC_TX_RECLAIM_PENDING.store(true, Ordering::Release);
        }
        if let Some(mut sched) = SCHEDULER.try_lock() {
            if hint.rx_completed > 0 {
                let _ = sched.wake_net_rx(hint.channel_id);
            }
            if hint.tx_completed > 0 {
                let _ = sched.wake_net_tx(hint.channel_id);
            }
        }
        notify_epoll_net_ready();
    }
}

struct DeferredZcWakeSink {
    core_hint: SpinLock<Option<u32>>,
    wake_hint: SpinLock<Option<WakeTargetHint>>,
}

impl DeferredZcWakeSink {
    const fn new() -> Self {
        Self {
            core_hint: SpinLock::new(None),
            wake_hint: SpinLock::new(None),
        }
    }
}

impl IrqWakeSink for DeferredZcWakeSink {
    fn wake_rx_waiters(&self, iface_idx: usize) {
        *self.wake_hint.lock() = Some(WakeTargetHint {
            channel_id: iface_idx,
            owner_pid: 0,
            soonest_release_core: *self.core_hint.lock(),
            rx_completed: 1,
            tx_completed: 0,
        });
    }

    fn wake_tx_waiters(&self, iface_idx: usize) {
        *self.wake_hint.lock() = Some(WakeTargetHint {
            channel_id: iface_idx,
            owner_pid: 0,
            soonest_release_core: *self.core_hint.lock(),
            rx_completed: 0,
            tx_completed: 1,
        });
    }
}

impl ZcIrqWakeSink for DeferredZcWakeSink {
    fn select_soonest_release_core(&self, channel_id: usize, owner_pid: u32) -> Option<u32> {
        let chosen = KernelZcIrqWakeSink.select_soonest_release_core(channel_id, owner_pid);
        *self.core_hint.lock() = chosen;
        chosen
    }

    fn on_zc_completion(&self, hint: WakeTargetHint) {
        *self.wake_hint.lock() = Some(hint);
    }
}

pub struct ZcNetRuntime {
    pub channel: VirtioNetZeroCopyChannel<KernelCoherentDma, KernelZcIommu>,
    pub iommu: KernelZcIommu,
}

pub(super) static ZC_NET_RUNTIME: SpinLock<Option<ZcNetRuntime>> = SpinLock::new(None);
pub(super) static ZC_TX_RECLAIM_PENDING: AtomicBool = AtomicBool::new(false);

pub fn install_zc_virtio_net(
    channel: VirtioNetZeroCopyChannel<KernelCoherentDma, KernelZcIommu>,
    iommu: KernelZcIommu,
) {
    ZC_TX_RECLAIM_PENDING.store(false, Ordering::Release);
    *ZC_NET_RUNTIME.lock() = Some(ZcNetRuntime { channel, iommu });
}

pub fn has_zc_net_channel() -> bool {
    ZC_NET_RUNTIME.lock().is_some()
}

pub fn zc_channel_stats() -> Option<(ZcDmaStats, u64, ZcChannelState, ZcTransportMode)> {
    let guard = ZC_NET_RUNTIME.lock();
    let rt = guard.as_ref()?;
    Some((
        rt.channel.stats(),
        rt.channel.vpp_steered_packets(),
        rt.channel.state(),
        rt.channel.transport_mode(),
    ))
}

pub fn zc_register_vpp_flow(
    rule: VirtioNetVppFlowRule,
    consent: VirtioNetFlowConsent,
) -> Result<(), VirtioNetZcError> {
    let mut guard = ZC_NET_RUNTIME.lock();
    let rt = guard
        .as_mut()
        .ok_or(VirtioNetZcError::Dma(ZcDmaError::InvalidConfig))?;
    rt.channel.register_vpp_flow_with_consent(rule, consent)
}

pub(super) fn runtime_hhdm_and_alloc() -> Result<(u64, *const BitmapFrameAllocator), VirtioNetZcError> {
    let st = SYSCALL_STATE.lock();
    if st.alloc_ptr == 0 {
        return Err(VirtioNetZcError::Dma(ZcDmaError::InvalidConfig));
    }
    Ok((st.hhdm_offset, st.alloc_ptr as *const BitmapFrameAllocator))
}

fn current_task_mm_for_net<A: Arch>() -> Option<Arc<SpinLock<ProcessMm>>> {
    let cpu_id = (A::cpu_id().0 as usize % MAX_CORES) as u16;
    let sched = SCHEDULER.lock();
    sched
        .current_task(cpu_id)
        .and_then(|idx| sched.task(idx))
        .and_then(|tcb| tcb.mm.as_ref().map(Arc::clone))
}

fn with_locked_zc_net<A: Arch, T>(
    f: impl FnOnce(
        u64,
        &mut A::PageTable,
        &mut LockedFrameAllocator<'_>,
        &mut VirtioNetZeroCopyChannel<KernelCoherentDma, KernelZcIommu>,
        &mut KernelZcIommu,
    ) -> Result<T, VirtioNetZcError>,
) -> Result<T, VirtioNetZcError> {
    let task_mm = current_task_mm_for_net::<A>();
    let st = SYSCALL_STATE.lock();
    if st.alloc_ptr == 0 {
        return Err(VirtioNetZcError::Dma(ZcDmaError::InvalidConfig));
    }
    let hhdm_offset = st.hhdm_offset;
    let alloc_ref = unsafe { &*(st.alloc_ptr as *const BitmapFrameAllocator) };
    let mut alloc = LockedFrameAllocator(alloc_ref);
    let proc_mm = task_mm.or_else(|| st.active_mm.as_ref().map(Arc::clone));
    let _mm_g = proc_mm.as_ref().map(|m| m.lock());
    let mut pt = A::active_page_table();
    let mut guard = ZC_NET_RUNTIME.lock();
    let rt = guard
        .as_mut()
        .ok_or(VirtioNetZcError::Dma(ZcDmaError::InvalidConfig))?;
    f(hhdm_offset, &mut pt, &mut alloc, &mut rt.channel, &mut rt.iommu)
}

pub fn zc_submit_tx_cow_pin<A: Arch>(
    caller_pid: u32,
    socket_vmo_va: VirtAddr,
    offset: usize,
    len: usize,
    flags: ZcTxFlags,
) -> Result<ZcTxSubmission, VirtioNetZcError> {
    let res = with_locked_zc_net::<A, _>(|hhdm_offset, pt, alloc, channel, iommu| {
        channel.submit_tx_cow_pin(
            caller_pid,
            socket_vmo_va,
            offset,
            len,
            flags,
            hhdm_offset,
            pt,
            alloc,
            iommu,
        )
    });
    if res.is_ok() {
        A::flush_tlb_shootdown_ipi();
    }
    res
}

pub fn zc_poll_rx_hds_page_flip<A: Arch>(
    caller_pid: u32,
    socket_vmo_va: VirtAddr,
    user_flags: PageFlags,
) -> Result<Option<VirtioNetHdsRxCompletion>, VirtioNetZcError> {
    let res = with_locked_zc_net::<A, _>(|hhdm_offset, pt, alloc, channel, iommu| {
        channel.poll_rx_hds_page_flip(
            caller_pid,
            socket_vmo_va,
            user_flags,
            hhdm_offset,
            pt,
            alloc,
            iommu,
        )
    });
    if matches!(res, Ok(Some(_))) {
        A::flush_tlb_shootdown_ipi();
    }
    res
}

pub fn zc_reclaim_tx_completions<A: Arch>() -> Result<ZcTxCompleteSummary, VirtioNetZcError> {
    let summary = with_locked_zc_net::<A, _>(|_, pt, alloc, channel, iommu| {
        channel.reclaim_tx_completions(ZC_USER_RW_FLAGS, pt, alloc, iommu)
    })?;
    if summary.completed_count > 0 {
        A::flush_tlb_shootdown_ipi();
    }
    ZC_TX_RECLAIM_PENDING.store(false, Ordering::Release);
    Ok(summary)
}

pub(crate) fn zc_reclaim_pending_if_needed<A: Arch>() {
    if ZC_TX_RECLAIM_PENDING.load(Ordering::Acquire) {
        let _ = zc_reclaim_tx_completions::<A>();
    }
}

/// Fault-path TX COW helper called while `SYSCALL_STATE` (and `task_mm` when present) is held.
pub(crate) fn try_handle_tx_cow_fault_locked<A: Arch>(
    caller_pid: u32,
    fault_va: u64,
    user_rw_flags: PageFlags,
    hhdm_offset: u64,
    pt: &mut A::PageTable,
    alloc: &mut LockedFrameAllocator<'_>,
) -> Option<ZcCowFaultResolution> {
    let mut guard = ZC_NET_RUNTIME.try_lock()?;
    let rt = guard.as_mut()?;
    let out = rt
        .channel
        .handle_tx_cow_fault(
            caller_pid,
            VirtAddr::new(fault_va),
            user_rw_flags,
            hhdm_offset,
            pt,
            alloc,
        )
        .ok()?;
    A::flush_tlb_shootdown_ipi();
    Some(out)
}

/// Resolves a user write fault against a TX COW-pinned page without copying on the fast path.
pub fn try_handle_tx_cow_fault<A: Arch>(
    caller_pid: u32,
    fault_va: u64,
) -> Option<ZcCowFaultResolution> {
    let task_mm = {
        let cpu_id = (A::cpu_id().0 as usize % MAX_CORES) as u16;
        let sched = SCHEDULER.try_lock()?;
        sched
            .current_task(cpu_id)
            .and_then(|idx| sched.task(idx))
            .and_then(|tcb| tcb.mm.as_ref().map(Arc::clone))
    };
    let st = SYSCALL_STATE.try_lock()?;
    if st.alloc_ptr == 0 {
        return None;
    }
    let hhdm_offset = st.hhdm_offset;
    let alloc_ref = unsafe { &*(st.alloc_ptr as *const BitmapFrameAllocator) };
    let mut alloc = LockedFrameAllocator(alloc_ref);
    let proc_mm = task_mm.or_else(|| st.active_mm.as_ref().map(Arc::clone));
    let _mm_g = match proc_mm.as_ref() {
        Some(m) => Some(m.try_lock()?),
        None => None,
    };
    let mut pt = A::active_page_table();
    try_handle_tx_cow_fault_locked::<A>(
        caller_pid,
        fault_va,
        ZC_USER_RW_FLAGS,
        hhdm_offset,
        &mut pt,
        &mut alloc,
    )
}

/// IRQ-safe targeted completion dispatcher (`on_irq_targeted` -> `KernelZcIrqWakeSink`),
/// dropping `ZC_NET_RUNTIME` before waking `SCHEDULER` or `EPOLL_REGISTRY`.
pub fn handle_zc_nic_irq_targeted(iface_idx: usize) -> Option<(ZcIrqStatus, Option<u32>)> {
    let deferred = DeferredZcWakeSink::new();
    let out = {
        let mut guard = ZC_NET_RUNTIME.try_lock()?;
        let rt = guard.as_mut()?;
        rt.channel.on_irq_targeted(&deferred, iface_idx)
    };
    if let Some(hint) = *deferred.wake_hint.lock() {
        KernelZcIrqWakeSink.on_zc_completion(hint);
    }
    Some(out)
}
