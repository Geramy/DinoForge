//! Live MMIO binding, detach-to-mock, quiesce, IRQ dispatch, and DMA authorization.

use super::channel::ZeroCopyDmaChannel;
use super::types::*;
use crate::net_crtp::IrqWakeSink;
use crate::mmio::MmioRegion;
use kernel_hal::{DmaCoherency, Iommu, PhysAddr};

impl<Hw: ZeroCopyDmaHw, D: DmaCoherency, I: Iommu, const RING_CAP: usize>
    ZeroCopyDmaChannel<Hw, D, I, RING_CAP>
{
    /// Transitions from detached/quiesced state to live MMIO hardware binding.
    pub fn bind_live_mmio(&mut self, mmio_base: u64) -> Result<(), ZcDmaError> {
        if mmio_base == 0 {
            return Err(ZcDmaError::InvalidConfig);
        }
        if self.tx_in_flight_count != 0 {
            return Err(ZcDmaError::InFlightTransactionsActive);
        }
        let region = MmioRegion::new(mmio_base);
        self.hw.hw_bind_mmio(region)?;
        self.hw
            .hw_program_rings(self.tx_ring_iova, self.rx_ring_iova, self.ring_len as u16)?;
        self.hw.hw_ring_rx_doorbell((self.ring_len - 1) as u16);
        self.mmio = Some(region);
        self.mode = ZcTransportMode::LiveMmio { mmio_base };
        self.state = ZcChannelState::LiveBound;
        Ok(())
    }

    /// Quiesces IRQs and transitions from live MMIO binding into detached mock-DMA mode.
    pub fn detach_to_mock(&mut self) -> Result<(), ZcDmaError> {
        if self.tx_in_flight_count != 0 {
            return Err(ZcDmaError::InFlightTransactionsActive);
        }
        self.hw.hw_disable_irqs();
        self.irq_enabled = false;
        self.hw.hw_detach_mock();
        self.mmio = None;
        self.mode = ZcTransportMode::DetachedMock;
        self.state = ZcChannelState::DetachedActive;
        Ok(())
    }

    /// Quiesces the channel (masks hardware IRQs) once no TX buffers remain in flight.
    pub fn quiesce(&mut self) -> Result<(), ZcDmaError> {
        if self.tx_in_flight_count != 0 {
            return Err(ZcDmaError::InFlightTransactionsActive);
        }
        self.hw.hw_disable_irqs();
        self.irq_enabled = false;
        self.state = ZcChannelState::Quiesced;
        Ok(())
    }

    /// Unmasks hardware RX/TX completion interrupts.
    pub fn enable_interrupts(&mut self) {
        self.hw.hw_enable_irqs();
        self.irq_enabled = true;
    }

    /// Masks hardware RX/TX completion interrupts.
    pub fn disable_interrupts(&mut self) {
        self.hw.hw_disable_irqs();
        self.irq_enabled = false;
    }

    /// Enforces per-process / per-domain IOMMU IOVA isolation before any DMA operation.
    pub fn authorize_dma_access(
        &mut self,
        caller_pid: u32,
        domain_id: u32,
        iova: u64,
        len: usize,
        write: bool,
    ) -> Result<PhysAddr, ZcDmaError> {
        if caller_pid != self.domain.owner_pid {
            self.stats.iommu_rejections = self.stats.iommu_rejections.saturating_add(1);
            return Err(ZcDmaError::CrossProcessAccessDenied);
        }
        if domain_id != self.domain.domain_id {
            self.stats.iommu_rejections = self.stats.iommu_rejections.saturating_add(1);
            return Err(ZcDmaError::DomainMismatch);
        }
        if len == 0 {
            self.stats.iommu_rejections = self.stats.iommu_rejections.saturating_add(1);
            return Err(ZcDmaError::InvalidAlignment);
        }
        let Some(end) = iova.checked_add(len as u64) else {
            self.stats.iommu_rejections = self.stats.iommu_rejections.saturating_add(1);
            return Err(ZcDmaError::IovaOutOfDomain);
        };
        let window_end = self
            .domain
            .iova_base
            .saturating_add(self.domain.iova_window_bytes);
        if iova < self.domain.iova_base || end > window_end {
            self.stats.iommu_rejections = self.stats.iommu_rejections.saturating_add(1);
            return Err(ZcDmaError::IovaOutOfDomain);
        }

        let page_iova = iova & !ZC_PAGE_MASK;
        let page_offset = iova & ZC_PAGE_MASK;
        if page_offset + (len as u64) > ZC_PAGE_SIZE as u64 {
            self.stats.iommu_rejections = self.stats.iommu_rejections.saturating_add(1);
            return Err(ZcDmaError::IovaOutOfDomain);
        }

        let rel_page = ((page_iova - self.domain.iova_base) / (ZC_PAGE_SIZE as u64)) as usize;
        if rel_page < self.ring_len {
            if !self.rx_slot_mapped[rel_page] {
                self.stats.iommu_rejections = self.stats.iommu_rejections.saturating_add(1);
                return Err(ZcDmaError::IovaNotMapped);
            }
            return Ok(PhysAddr::new(self.rx_slot_pa[rel_page].as_u64() + page_offset));
        }

        let tx_idx = rel_page - self.ring_len;
        if tx_idx < self.ring_len {
            let slot = &self.tx_slots[tx_idx];
            if !slot.active {
                self.stats.iommu_rejections = self.stats.iommu_rejections.saturating_add(1);
                return Err(ZcDmaError::IovaNotMapped);
            }
            if write {
                // TX COW-pinned pages are strictly read-only to the device in the IOMMU!
                self.stats.iommu_rejections = self.stats.iommu_rejections.saturating_add(1);
                return Err(ZcDmaError::PermissionDenied);
            }
            return Ok(PhysAddr::new(slot.pinned_pa.as_u64() + page_offset));
        }

        if rel_page == self.ring_len * 2 {
            return Ok(PhysAddr::new(self.rx_ring_phys.as_u64() + page_offset));
        }
        if rel_page == self.ring_len * 2 + 1 {
            return Ok(PhysAddr::new(self.tx_ring_phys.as_u64() + page_offset));
        }

        self.stats.iommu_rejections = self.stats.iommu_rejections.saturating_add(1);
        Err(ZcDmaError::IovaOutOfDomain)
    }


    /// Non-blocking scan of ready RX and done TX descriptors (no busy-spin).
    pub fn pending_completions(&self) -> (u16, u16) {
        let mut rx_ready = 0u16;
        let rx_ring = unsafe {
            core::slice::from_raw_parts(self.rx_ring_virt as *const Hw::RxDesc, self.ring_len)
        };
        for step in 0..self.ring_len {
            let idx = (self.rx_head + step) % self.ring_len;
            let desc = unsafe { core::ptr::read_volatile(&rx_ring[idx]) };
            if Hw::decode_rx_desc(&desc).is_some() {
                rx_ready = rx_ready.saturating_add(1);
            } else {
                break;
            }
        }

        let mut tx_done = 0u16;
        let tx_ring = unsafe {
            core::slice::from_raw_parts(self.tx_ring_virt as *const Hw::TxDesc, self.ring_len)
        };
        for step in 0..self.tx_in_flight_count {
            let idx = (self.tx_head + step) % self.ring_len;
            let desc = unsafe { core::ptr::read_volatile(&tx_ring[idx]) };
            if Hw::tx_desc_done(&desc) {
                tx_done = tx_done.saturating_add(1);
            } else {
                break;
            }
        }

        (rx_ready, tx_done)
    }

    /// Acknowledges a hardware interrupt and dispatches completion wakeups through any standard
    /// `IrqWakeSink` (zero `dyn`, zero busy-spin).
    pub fn on_irq<W: IrqWakeSink>(&mut self, wake: &W, channel_id: usize) -> ZcIrqStatus {
        let status = self.hw.hw_ack_irq();
        if status.rx_ready {
            wake.wake_rx_waiters(channel_id);
        }
        if status.tx_done {
            wake.wake_tx_waiters(channel_id);
        }
        if status.rx_ready || status.tx_done {
            self.stats.irq_wakeups = self.stats.irq_wakeups.saturating_add(1);
        }
        status
    }

    /// Acknowledges a hardware interrupt and dispatches targeted completion wakeups through
    /// `ZcIrqWakeSink` with soonest-release core targeting (zero `dyn`, zero busy-spin).
    pub fn on_irq_targeted<W: ZcIrqWakeSink>(
        &mut self,
        wake: &W,
        channel_id: usize,
    ) -> (ZcIrqStatus, Option<u32>) {
        let status = self.hw.hw_ack_irq();
        let (rx_completed, tx_completed) = self.pending_completions();
        let effective_rx = if rx_completed > 0 {
            rx_completed
        } else {
            u16::from(status.rx_ready)
        };
        let effective_tx = if tx_completed > 0 {
            tx_completed
        } else {
            u16::from(status.tx_done)
        };
        if effective_rx == 0 && effective_tx == 0 {
            return (status, None);
        }

        let core_hint = wake.select_soonest_release_core(channel_id, self.domain.owner_pid);
        wake.on_zc_completion(WakeTargetHint {
            channel_id,
            owner_pid: self.domain.owner_pid,
            soonest_release_core: core_hint,
            rx_completed: effective_rx,
            tx_completed: effective_tx,
        });
        self.stats.irq_wakeups = self.stats.irq_wakeups.saturating_add(1);
        (status, core_hint)
    }

}
