//! Core `ZeroCopyDmaChannel` struct, initialization, pool management, and accessors.

use super::rx_flip::RxPageFlipPool;
use super::types::*;
use crate::mmio::MmioRegion;
use core::marker::PhantomData;
use core::sync::atomic::{Ordering, fence};
use kernel_hal::{DmaCoherency, FrameAllocator, Iommu, PhysAddr};

pub struct ZeroCopyDmaChannel<
    Hw: ZeroCopyDmaHw,
    D: DmaCoherency,
    I: Iommu,
    const RING_CAP: usize = 32,
> {
    pub hw: Hw,
    pub(super) domain: IovaDomainConfig,
    pub(super) mode: ZcTransportMode,
    pub(super) state: ZcChannelState,
    pub(super) mmio: Option<MmioRegion>,
    pub(super) irq_enabled: bool,
    pub(super) ring_len: usize,
    pub(super) tx_ring_phys: PhysAddr,
    pub(super) rx_ring_phys: PhysAddr,
    pub(super) tx_ring_virt: u64,
    pub(super) rx_ring_virt: u64,
    pub(super) tx_ring_iova: u64,
    pub(super) rx_ring_iova: u64,
    pub(super) rx_slot_pa: [PhysAddr; RING_CAP],
    pub(super) rx_slot_mapped: [bool; RING_CAP],
    pub(super) tx_slots: [TxSlotEntry; RING_CAP],
    pub(super) cow_pins: [CowPinEntry; RING_CAP],
    pub(super) rx_pool: RxPageFlipPool<ZC_RX_POOL_CAP>,
    pub(super) rx_head: usize,
    pub(super) tx_head: usize,
    pub(super) tx_tail: usize,
    pub(super) tx_in_flight_count: usize,
    pub(super) stats: ZcDmaStats,
    pub(super) _dma: PhantomData<D>,
    pub(super) _iommu: PhantomData<I>,
}


impl<Hw: ZeroCopyDmaHw, D: DmaCoherency, I: Iommu, const RING_CAP: usize>
    ZeroCopyDmaChannel<Hw, D, I, RING_CAP>
{
    /// Initializes a zero-copy DMA channel, allocating RX/TX descriptor rings and initial
    /// RX 4 KiB DMA pages, mapping them into the channel's isolated IOMMU domain, and
    /// programming the hardware leaf.
    pub fn init<FA: FrameAllocator>(
        mut hw: Hw,
        domain: IovaDomainConfig,
        hhdm_offset: u64,
        alloc: &mut FA,
        iommu: &mut I,
        initial_pool_pages: usize,
    ) -> Result<Self, ZcDmaError> {
        let ring_len = Hw::RING_LEN;
        if ring_len == 0
            || ring_len > RING_CAP
            || ring_len > ZC_MAX_RING_SLOTS
            || ring_len * core::mem::size_of::<Hw::TxDesc>() > ZC_PAGE_SIZE
            || ring_len * core::mem::size_of::<Hw::RxDesc>() > ZC_PAGE_SIZE
        {
            return Err(ZcDmaError::InvalidConfig);
        }
        if (domain.iova_base & ZC_PAGE_MASK) != 0 {
            return Err(ZcDmaError::InvalidAlignment);
        }
        // Layout inside [iova_base, iova_base + iova_window_bytes):
        //   [0 .. ring_len)                      : RX slot IOVAs
        //   [ring_len .. 2 * ring_len)           : TX slot IOVAs
        //   [2 * ring_len]                       : RX ring IOVA
        //   [2 * ring_len + 1]                   : TX ring IOVA
        let required_pages = ring_len * 2 + 2;
        let required_bytes = (required_pages as u64).saturating_mul(ZC_PAGE_SIZE as u64);
        if domain.iova_window_bytes < required_bytes
            || domain.iova_base.checked_add(domain.iova_window_bytes).is_none()
        {
            return Err(ZcDmaError::IovaOutOfDomain);
        }

        let tx_ring_phys = alloc.alloc_frame().ok_or(ZcDmaError::OutOfMemory)?;
        let Some(rx_ring_phys) = alloc.alloc_frame() else {
            alloc.dealloc_frame(tx_ring_phys);
            return Err(ZcDmaError::OutOfMemory);
        };
        let tx_ring_virt = hhdm_offset.wrapping_add(tx_ring_phys.as_u64());
        let rx_ring_virt = hhdm_offset.wrapping_add(rx_ring_phys.as_u64());
        unsafe {
            core::ptr::write_bytes(tx_ring_virt as *mut u8, 0, ZC_PAGE_SIZE);
            core::ptr::write_bytes(rx_ring_virt as *mut u8, 0, ZC_PAGE_SIZE);
        }

        let rx_ring_iova = domain.iova_base + ((ring_len * 2) as u64) * (ZC_PAGE_SIZE as u64);
        let tx_ring_iova = rx_ring_iova + ZC_PAGE_SIZE as u64;

        if let Err(err) = iommu.map_dma(
            domain.domain_id,
            rx_ring_iova,
            rx_ring_phys,
            ZC_PAGE_SIZE,
            true,
        ) {
            alloc.dealloc_frame(rx_ring_phys);
            alloc.dealloc_frame(tx_ring_phys);
            return Err(ZcDmaError::from(err));
        }
        if let Err(err) = iommu.map_dma(
            domain.domain_id,
            tx_ring_iova,
            tx_ring_phys,
            ZC_PAGE_SIZE,
            true,
        ) {
            let _ = iommu.unmap_dma(domain.domain_id, rx_ring_iova, ZC_PAGE_SIZE);
            alloc.dealloc_frame(rx_ring_phys);
            alloc.dealloc_frame(tx_ring_phys);
            return Err(ZcDmaError::from(err));
        }

        let mut rx_slot_pa = [PhysAddr(0); RING_CAP];
        let mut rx_slot_mapped = [false; RING_CAP];
        for i in 0..ring_len {
            let Some(pa) = alloc.alloc_frame() else {
                Self::rollback_rx_init(
                    domain.domain_id,
                    domain.iova_base,
                    i,
                    &rx_slot_pa,
                    rx_ring_iova,
                    tx_ring_iova,
                    rx_ring_phys,
                    tx_ring_phys,
                    alloc,
                    iommu,
                );
                return Err(ZcDmaError::OutOfMemory);
            };
            let va = hhdm_offset.wrapping_add(pa.as_u64());
            unsafe {
                core::ptr::write_bytes(va as *mut u8, 0, ZC_PAGE_SIZE);
            }
            let slot_iova = domain.iova_base + (i as u64) * (ZC_PAGE_SIZE as u64);
            if let Err(err) =
                iommu.map_dma(domain.domain_id, slot_iova, pa, ZC_PAGE_SIZE, true)
            {
                alloc.dealloc_frame(pa);
                Self::rollback_rx_init(
                    domain.domain_id,
                    domain.iova_base,
                    i,
                    &rx_slot_pa,
                    rx_ring_iova,
                    tx_ring_iova,
                    rx_ring_phys,
                    tx_ring_phys,
                    alloc,
                    iommu,
                );
                return Err(ZcDmaError::from(err));
            }
            rx_slot_pa[i] = pa;
            rx_slot_mapped[i] = true;
        }
        iommu.flush_iotlb(domain.domain_id);

        unsafe {
            let rx_ring =
                core::slice::from_raw_parts_mut(rx_ring_virt as *mut Hw::RxDesc, ring_len);
            for (i, slot) in rx_ring.iter_mut().enumerate() {
                let slot_iova = domain.iova_base + (i as u64) * (ZC_PAGE_SIZE as u64);
                core::ptr::write_volatile(slot, Hw::encode_rx_desc(slot_iova));
            }
        }
        fence(Ordering::Release);

        let mode = hw.hw_mode();
        let mmio = hw.hw_mmio();
        if let ZcTransportMode::LiveMmio { .. } = mode
            && let Some(region) = mmio
            && let Err(err) = hw.hw_bind_mmio(region)
        {
            Self::rollback_rx_init(
                domain.domain_id,
                domain.iova_base,
                ring_len,
                &rx_slot_pa,
                rx_ring_iova,
                tx_ring_iova,
                rx_ring_phys,
                tx_ring_phys,
                alloc,
                iommu,
            );
            return Err(ZcDmaError::from(err));
        }

        if let Err(err) = hw.hw_program_rings(tx_ring_iova, rx_ring_iova, ring_len as u16) {
            Self::rollback_rx_init(
                domain.domain_id,
                domain.iova_base,
                ring_len,
                &rx_slot_pa,
                rx_ring_iova,
                tx_ring_iova,
                rx_ring_phys,
                tx_ring_phys,
                alloc,
                iommu,
            );
            return Err(ZcDmaError::from(err));
        }
        hw.hw_ring_rx_doorbell((ring_len - 1) as u16);

        let mut rx_pool = RxPageFlipPool::<ZC_RX_POOL_CAP>::new();
        rx_pool.refill(initial_pool_pages, hhdm_offset, alloc);

        let state = match mode {
            ZcTransportMode::LiveMmio { .. } => ZcChannelState::LiveBound,
            ZcTransportMode::DetachedMock => ZcChannelState::DetachedActive,
        };

        Ok(Self {
            hw,
            domain,
            mode,
            state,
            mmio,
            irq_enabled: false,
            ring_len,
            tx_ring_phys,
            rx_ring_phys,
            tx_ring_virt,
            rx_ring_virt,
            tx_ring_iova,
            rx_ring_iova,
            rx_slot_pa,
            rx_slot_mapped,
            tx_slots: [TxSlotEntry::EMPTY; RING_CAP],
            cow_pins: [CowPinEntry::EMPTY; RING_CAP],
            rx_pool,
            rx_head: 0,
            tx_head: 0,
            tx_tail: 0,
            tx_in_flight_count: 0,
            stats: ZcDmaStats::default(),
            _dma: PhantomData,
            _iommu: PhantomData,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn rollback_rx_init<FA: FrameAllocator>(
        domain_id: u32,
        iova_base: u64,
        mapped_rx_slots: usize,
        rx_slot_pa: &[PhysAddr; RING_CAP],
        rx_ring_iova: u64,
        tx_ring_iova: u64,
        rx_ring_phys: PhysAddr,
        tx_ring_phys: PhysAddr,
        alloc: &mut FA,
        iommu: &mut I,
    ) {
        for (i, &pa) in rx_slot_pa.iter().take(mapped_rx_slots).enumerate() {
            let slot_iova = iova_base + (i as u64) * (ZC_PAGE_SIZE as u64);
            let _ = iommu.unmap_dma(domain_id, slot_iova, ZC_PAGE_SIZE);
            alloc.dealloc_frame(pa);
        }
        let _ = iommu.unmap_dma(domain_id, tx_ring_iova, ZC_PAGE_SIZE);
        let _ = iommu.unmap_dma(domain_id, rx_ring_iova, ZC_PAGE_SIZE);
        iommu.flush_iotlb(domain_id);
        alloc.dealloc_frame(rx_ring_phys);
        alloc.dealloc_frame(tx_ring_phys);
    }

    #[inline]
    pub const fn domain(&self) -> IovaDomainConfig {
        self.domain
    }

    #[inline]
    pub const fn transport_mode(&self) -> ZcTransportMode {
        self.mode
    }

    #[inline]
    pub const fn state(&self) -> ZcChannelState {
        self.state
    }

    #[inline]
    pub const fn mmio(&self) -> Option<MmioRegion> {
        self.mmio
    }

    #[inline]
    pub const fn ring_len(&self) -> usize {
        self.ring_len
    }

    #[inline]
    pub const fn ring_virts(&self) -> (u64, u64) {
        (self.tx_ring_virt, self.rx_ring_virt)
    }

    #[inline]
    pub const fn ring_iovas(&self) -> (u64, u64) {
        (self.tx_ring_iova, self.rx_ring_iova)
    }

    #[inline]
    pub const fn ring_phys_addrs(&self) -> (PhysAddr, PhysAddr) {
        (self.tx_ring_phys, self.rx_ring_phys)
    }

    #[inline]
    pub const fn rx_slot_iova(&self, idx: usize) -> u64 {
        self.domain.iova_base + (idx as u64) * (ZC_PAGE_SIZE as u64)
    }

    #[inline]
    pub const fn tx_slot_iova(&self, idx: usize) -> u64 {
        self.domain.iova_base + ((self.ring_len + idx) as u64) * (ZC_PAGE_SIZE as u64)
    }

    #[inline]
    pub fn rx_slot_phys(&self, idx: usize) -> Option<PhysAddr> {
        if idx < self.ring_len {
            Some(self.rx_slot_pa[idx])
        } else {
            None
        }
    }

    #[inline]
    pub const fn tx_in_flight(&self) -> usize {
        self.tx_in_flight_count
    }

    #[inline]
    pub const fn rx_pool_len(&self) -> usize {
        self.rx_pool.len()
    }

    #[inline]
    pub const fn stats(&self) -> ZcDmaStats {
        self.stats
    }

    #[inline]
    pub const fn is_irq_enabled(&self) -> bool {
        self.irq_enabled
    }

    /// Refills the RX pre-zeroed page-flip pool up to `target_len`.
    pub fn refill_rx_pool<FA: FrameAllocator>(
        &mut self,
        target_len: usize,
        hhdm_offset: u64,
        alloc: &mut FA,
    ) -> usize {
        self.rx_pool.refill(target_len, hhdm_offset, alloc)
    }

    /// Zeroes and returns a recycled 4 KiB page (such as `replaced_user_pa`) into the RX pool.
    pub fn recycle_page_to_rx_pool(&mut self, pa: PhysAddr, hhdm_offset: u64) -> bool {
        self.rx_pool.push_zeroed(pa, hhdm_offset)
    }

    /// Returns the total active COW pin count for `phys_addr` across in-flight TX slots.
    pub fn cow_pin_count(&self, phys_addr: PhysAddr) -> u16 {
        self.cow_pins
            .iter()
            .find(|e| e.active && e.phys_addr == phys_addr)
            .map(|e| e.pin_count)
            .unwrap_or(0)
    }

}
