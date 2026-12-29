//! Static `ZeroCopyBlockChannel` bridge wiring `mm/swap_dma` onto `hzc.4`'s `ZC_BLK_RUNTIME`
//! (`NvmeZeroCopyChannel` / `VirtioBlkZeroCopyChannel` + `AmdViIommu` + `SwapZcIrqWakeSink`).

use drv_iommu::AmdViIommu;
use drv_nvme::NvmeZeroCopyChannel;
use drv_virtio_blk::VirtioBlkZeroCopyChannel;
use kernel_driver_kit::net_crtp::IrqWakeSink;
use kernel_driver_kit::zc_dma_crtp::{WakeTargetHint, ZcIrqWakeSink, ZeroCopyBlockChannel};
use kernel_hal::{FrameAllocator, PageTable};

use super::key::SwapDmaError;
use super::slab::SwapSlabBuffer;
use super::transport::SwapBlockTransport;
use super::zc_ops::{zc_read_slab_64k, zc_write_slab_64k};
use crate::state::{KernelCoherentDma, SCHEDULER};
use crate::syscall::fs::{ZC_BLK_RUNTIME, ZcBlkRuntime};

const SWAP_ZC_RX_WAKE_BASE: u32 = 0xFFFE_0000;
const SWAP_ZC_TX_WAKE_BASE: u32 = 0xFFFD_0000;

struct SwapZcIrqWakeSink;

impl IrqWakeSink for SwapZcIrqWakeSink {
    fn wake_rx_waiters(&self, iface_idx: usize) {
        if let Some(mut sched) = SCHEDULER.try_lock() {
            let _ = sched.wake_ipc_waiters(SWAP_ZC_RX_WAKE_BASE | (iface_idx as u32 & 0xFFFF), 8);
        }
    }

    fn wake_tx_waiters(&self, iface_idx: usize) {
        if let Some(mut sched) = SCHEDULER.try_lock() {
            let _ = sched.wake_ipc_waiters(SWAP_ZC_TX_WAKE_BASE | (iface_idx as u32 & 0xFFFF), 8);
        }
    }
}

impl ZcIrqWakeSink for SwapZcIrqWakeSink {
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

/// Static zero-`dyn` completion/IRQ pump hook for [`ZcBlkRuntimeSwapTransport`].
pub trait ZcRuntimePump {
    fn pump_nvme(
        &mut self,
        ch: &mut NvmeZeroCopyChannel<KernelCoherentDma, AmdViIommu>,
        batch_pages: usize,
    );

    fn pump_virtio(
        &mut self,
        ch: &mut VirtioBlkZeroCopyChannel<KernelCoherentDma, AmdViIommu>,
        batch_pages: usize,
    );
}

/// Default live-kernel [`ZcRuntimePump`] firing `SwapZcIrqWakeSink` targeted completions.
#[derive(Debug, Clone, Copy, Default)]
pub struct ZcLiveRuntimePump;

impl ZcRuntimePump for ZcLiveRuntimePump {
    fn pump_nvme(
        &mut self,
        ch: &mut NvmeZeroCopyChannel<KernelCoherentDma, AmdViIommu>,
        _batch_pages: usize,
    ) {
        let _ = ch.on_msix_irq_targeted(&SwapZcIrqWakeSink, 0);
    }

    fn pump_virtio(
        &mut self,
        ch: &mut VirtioBlkZeroCopyChannel<KernelCoherentDma, AmdViIommu>,
        _batch_pages: usize,
    ) {
        let _ = ch.on_virtio_irq_targeted(&SwapZcIrqWakeSink, 1);
    }
}

/// Static zero-`dyn` [`SwapBlockTransport`] bridging 64 KiB encrypted swap slabs onto the
/// kernel's active `ZC_BLK_RUNTIME` (`NvmeZeroCopyChannel` or `VirtioBlkZeroCopyChannel`).
pub struct ZcBlkRuntimeSwapTransport<P: ZcRuntimePump = ZcLiveRuntimePump> {
    pub pump: P,
}

impl<P: ZcRuntimePump> ZcBlkRuntimeSwapTransport<P> {
    pub const fn new(pump: P) -> Self {
        Self { pump }
    }
}

impl ZcBlkRuntimeSwapTransport<ZcLiveRuntimePump> {
    pub const fn live() -> Self {
        Self {
            pump: ZcLiveRuntimePump,
        }
    }
}

impl<P, PT, FA> SwapBlockTransport<PT, FA> for ZcBlkRuntimeSwapTransport<P>
where
    P: ZcRuntimePump,
    PT: PageTable,
    FA: FrameAllocator,
{
    fn sector_size_bytes(&self) -> u32 {
        let rt = ZC_BLK_RUNTIME.lock();
        if let Some(ref ch) = rt.nvme {
            ch.sector_size_bytes()
        } else if let Some(ref ch) = rt.virtio_blk {
            ch.sector_size_bytes()
        } else {
            512
        }
    }

    fn capacity_sectors(&self) -> u64 {
        let rt = ZC_BLK_RUNTIME.lock();
        if let Some(ref ch) = rt.nvme {
            ch.capacity_sectors()
        } else if let Some(ref ch) = rt.virtio_blk {
            ch.capacity_sectors()
        } else {
            0
        }
    }

    fn write_slab_64k(
        &mut self,
        _caller_pid: u32,
        lba_start: u64,
        slab: &SwapSlabBuffer,
        pt: &mut PT,
        alloc: &mut FA,
        hhdm_offset: u64,
        slab_va: u64,
    ) -> Result<usize, SwapDmaError> {
        let mut rt = ZC_BLK_RUNTIME.lock();
        if !rt.io_ready {
            return Err(SwapDmaError::DmaFailed);
        }
        let eff_hhdm = if rt.hhdm_offset != 0 {
            rt.hhdm_offset
        } else {
            hhdm_offset
        };
        let ZcBlkRuntime {
            ref mut nvme,
            ref mut virtio_blk,
            ref mut iommu,
            ..
        } = *rt;

        if let Some(ch) = nvme.as_mut() {
            let owner_pid = ch.inner.domain().owner_pid;
            let pump = &mut self.pump;
            zc_write_slab_64k(
                ch,
                iommu,
                &SwapZcIrqWakeSink,
                0,
                owner_pid,
                eff_hhdm,
                lba_start,
                slab,
                pt,
                alloc,
                slab_va,
                &mut |c, n| pump.pump_nvme(c, n),
            )
        } else if let Some(ch) = virtio_blk.as_mut() {
            let owner_pid = ch.inner.domain().owner_pid;
            let pump = &mut self.pump;
            zc_write_slab_64k(
                ch,
                iommu,
                &SwapZcIrqWakeSink,
                1,
                owner_pid,
                eff_hhdm,
                lba_start,
                slab,
                pt,
                alloc,
                slab_va,
                &mut |c, n| pump.pump_virtio(c, n),
            )
        } else {
            Err(SwapDmaError::DmaFailed)
        }
    }

    fn read_slab_64k(
        &mut self,
        _caller_pid: u32,
        lba_start: u64,
        slab: &mut SwapSlabBuffer,
        pt: &mut PT,
        alloc: &mut FA,
        hhdm_offset: u64,
        slab_va: u64,
    ) -> Result<usize, SwapDmaError> {
        let mut rt = ZC_BLK_RUNTIME.lock();
        if !rt.io_ready {
            return Err(SwapDmaError::DmaFailed);
        }
        let eff_hhdm = if rt.hhdm_offset != 0 {
            rt.hhdm_offset
        } else {
            hhdm_offset
        };
        let ZcBlkRuntime {
            ref mut nvme,
            ref mut virtio_blk,
            ref mut iommu,
            ref mut nvme_rx_cursor,
            ref mut virtio_rx_cursor,
            ..
        } = *rt;

        if let Some(ch) = nvme.as_mut() {
            let owner_pid = ch.inner.domain().owner_pid;
            let pump = &mut self.pump;
            zc_read_slab_64k(
                ch,
                iommu,
                &SwapZcIrqWakeSink,
                0,
                nvme_rx_cursor,
                owner_pid,
                eff_hhdm,
                lba_start,
                slab,
                pt,
                alloc,
                slab_va,
                &mut |c, n| pump.pump_nvme(c, n),
            )
        } else if let Some(ch) = virtio_blk.as_mut() {
            let owner_pid = ch.inner.domain().owner_pid;
            let pump = &mut self.pump;
            zc_read_slab_64k(
                ch,
                iommu,
                &SwapZcIrqWakeSink,
                1,
                virtio_rx_cursor,
                owner_pid,
                eff_hhdm,
                lba_start,
                slab,
                pt,
                alloc,
                slab_va,
                &mut |c, n| pump.pump_virtio(c, n),
            )
        } else {
            Err(SwapDmaError::DmaFailed)
        }
    }
}
