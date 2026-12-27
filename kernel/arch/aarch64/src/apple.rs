//! Apple Silicon (M1–M5 Max) Platform Drivers:
//! - `AppleAic`: Apple Interrupt Controller (`IrqController` HAL implementation + timer/IRQ runtime)
//! - `AppleDart`: Apple Device Address Resolution Table (`Iommu` HAL implementation with real
//!   2-level 16 KiB L1/L2 physical page-table writer for PCIe/TB5/GPU DMA isolation)

#[cfg(target_os = "none")]
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use kernel_hal::{
    CpuId, FrameAllocator, HalError, Iommu, IrqController, IrqToken, MsiConfig, PhysAddr,
};

/// Apple Silicon DART granule (16 KiB pages, 2048 64-bit entries per L1/L2 table).
pub const DART_PAGE_SIZE: usize = 16384;
pub const DART_PAGE_MASK: u64 = (DART_PAGE_SIZE as u64) - 1;
pub const DART_ENTRIES_PER_TABLE: usize = DART_PAGE_SIZE / 8; // 2048
pub const DART_MAX_STREAMS: usize = 16;

/// Apple DART descriptor & register bit definitions (T8020 / T8110 / M-series).
pub const DART_PTE_VALID: u64 = 0b11;
pub const DART_PTE_NO_WRITE: u64 = 1 << 7;
pub const DART_PTE_NO_READ: u64 = 1 << 8;
pub const DART_ADDR_MASK: u64 = 0x0000_FFFF_FFFF_C000;
pub const DART_TTBR_VALID: u32 = 1 << 31;
pub const DART_TTBR_BASE_OFF: u64 = 0x200;
pub const DART_TLB_OP_OFF: u64 = 0x20;
pub const DART_TLB_OP_BUSY: u32 = 1 << 2;

/// Apple AIC event types in `AIC_EVENT` (`0x2004`).
const AIC_EVENT_NONE: u32 = 0;
const AIC_EVENT_HW_IRQ: u32 = 1;
const AIC_EVENT_IPI: u32 = 4;

const AIC_CFG_OFF: u64 = 0x0010;
const AIC_EVENT_OFF: u64 = 0x2004;
const AIC_IPI_SET_OFF: u64 = 0x2008;
const AIC_IPI_ACK_OFF: u64 = 0x200C;
const AIC_MASK_SET_OFF: u64 = 0x4100;
const AIC_MASK_CLR_OFF: u64 = 0x4180;

static AIC_BASE_VIRT: AtomicU64 = AtomicU64::new(0);
static AIC_ACTIVE: AtomicBool = AtomicBool::new(false);
static AIC_TIMER_TICKS: AtomicU64 = AtomicU64::new(0);
static AIC_TIMER_RELOAD: AtomicU64 = AtomicU64::new(240_000); // 24 MHz Apple Silicon / 100 Hz

/// Configures the mapped MMIO virtual base address of the Apple Interrupt Controller.
pub fn set_aic_base(base_virt: u64) {
    AIC_BASE_VIRT.store(base_virt, Ordering::Release);
}

#[inline]
pub fn is_aic_active() -> bool {
    AIC_ACTIVE.load(Ordering::Acquire)
}

#[inline]
pub fn aic_timer_ticks() -> u64 {
    AIC_TIMER_TICKS.load(Ordering::Relaxed)
}

/// Initializes the Apple Interrupt Controller (when MMIO base is configured) and arms the
/// ARM Generic Virtual Timer (`CNTV`, delivered as FIQ on Apple Silicon) at `tick_hz`.
pub fn init_aic_and_timer(tick_hz: u32) -> u64 {
    #[cfg(target_os = "none")]
    let freq: u64 = {
        let f: u64;
        unsafe { asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
        f
    };
    #[cfg(not(target_os = "none"))]
    let freq: u64 = 24_000_000;

    let reload = (freq / (tick_hz.max(1) as u64)).max(1000);
    AIC_TIMER_RELOAD.store(reload, Ordering::Release);

    let base = AIC_BASE_VIRT.load(Ordering::Acquire);
    if base != 0 {
        let aic = AppleAic::new(base);
        // Enable AIC interrupt delivery (AIC_CFG.ENABLE = bit 0)
        let cfg = aic.read32(AIC_CFG_OFF);
        aic.write32(AIC_CFG_OFF, cfg | 1);
    }

    #[cfg(target_os = "none")]
    unsafe {
        // Arm CNTV timer (CNTV_CTL_EL0.ENABLE=1, IMASK=0) and unmask FIQ (DAIF.F = 0)
        asm!(
            "msr cntv_tval_el0, {reload}",
            "mov x9, #1",
            "msr cntv_ctl_el0, x9",
            "msr daifclr, #1",
            "isb",
            reload = in(reg) reload,
            out("x9") _,
            options(nomem, nostack)
        );
    }

    AIC_ACTIVE.store(true, Ordering::Release);
    freq / 1000
}

/// Handles Apple Silicon FIQ/IRQ traps:
/// 1. Checks `CNTV_CTL_EL0.ISTATUS` for the ARM Generic Virtual Timer tick, re-arms, and invokes the
///    registered timer preemption hook.
/// 2. When AIC MMIO is mapped, acknowledges `AIC_EVENT`, masks, dispatches registered device IRQs,
///    and performs AIC EOI (or IPI ack).
pub fn handle_aic_irq() {
    // 1. Check ARM Generic Virtual Timer (FIQ on Apple Silicon)
    #[cfg(target_os = "none")]
    {
        let ctl: u64;
        unsafe { asm!("mrs {}, cntv_ctl_el0", out(reg) ctl, options(nomem, nostack)) };
        if (ctl & (1 << 2)) != 0 {
            AIC_TIMER_TICKS.fetch_add(1, Ordering::Relaxed);
            let reload = AIC_TIMER_RELOAD.load(Ordering::Relaxed);
            unsafe {
                asm!("msr cntv_tval_el0, {}; isb", in(reg) reload, options(nomem, nostack));
            }
            crate::gic::invoke_timer_hook();
        }
    }

    // 2. Drain Apple AIC hardware events (device IRQs & IPIs)
    let base = AIC_BASE_VIRT.load(Ordering::Acquire);
    if base != 0 {
        let mut aic = AppleAic::new(base);
        let event = aic.read32(AIC_EVENT_OFF);
        let event_type = (event >> 16) & 0xFFFF;
        let event_num = event & 0xFFFF;
        match event_type {
            AIC_EVENT_NONE => {}
            AIC_EVENT_HW_IRQ => {
                // AIC auto-masks the line on ack; keep masked during handler, then unmask on EOI
                aic.disable_irq(event_num);
                let _ = crate::gic::dispatch_registered_irq(event_num);
                aic.end_of_interrupt(IrqToken(event_num));
            }
            AIC_EVENT_IPI => {
                aic.write32(AIC_IPI_ACK_OFF, event_num);
            }
            _ => {}
        }
    }
}

/// Apple Interrupt Controller (AICv1/v2/v3 MMIO registers).
pub struct AppleAic {
    base_virt: u64,
}

impl AppleAic {
    pub const fn new(base_virt: u64) -> Self {
        Self { base_virt }
    }

    #[inline]
    fn read32(&self, off: u64) -> u32 {
        unsafe { core::ptr::read_volatile((self.base_virt + off) as *const u32) }
    }

    #[inline]
    fn write32(&self, off: u64, val: u32) {
        unsafe { core::ptr::write_volatile((self.base_virt + off) as *mut u32, val) }
    }
}

impl IrqController for AppleAic {
    fn enable_irq(&mut self, irq: u32) {
        let reg = AIC_MASK_CLR_OFF + ((irq / 32) as u64) * 4; // MASK_CLR
        self.write32(reg, 1u32 << (irq % 32));
    }

    fn disable_irq(&mut self, irq: u32) {
        let reg = AIC_MASK_SET_OFF + ((irq / 32) as u64) * 4; // MASK_SET
        self.write32(reg, 1u32 << (irq % 32));
    }

    fn acknowledge(&mut self) -> Option<IrqToken> {
        let event = self.read32(AIC_EVENT_OFF); // AIC_EVENT
        let event_type = (event >> 16) & 0xFFFF;
        if event_type == AIC_EVENT_NONE {
            None
        } else {
            Some(IrqToken(event & 0xFFFF))
        }
    }

    fn end_of_interrupt(&mut self, token: IrqToken) {
        // AIC re-enables the hardware IRQ line on EOI
        self.enable_irq(token.0);
    }

    fn allocate_msi(&mut self, target: CpuId) -> Result<MsiConfig, HalError> {
        Ok(MsiConfig {
            address: 0x0000_FFFF_F000, // Apple PCIe RC MSI doorbell
            data: target.0,
        })
    }

    fn send_ipi(&mut self, target: CpuId, _vector: u8) {
        let mask = 1u32 << (target.0 & 31);
        self.write32(AIC_IPI_SET_OFF, mask); // IPI_SET
    }
}

/// Apple Silicon DART IOMMU (2-level 16 KiB L1/L2 page-table writer for GPU, NVMe, and TB5).
pub struct AppleDart {
    base_virt: u64,
    page_size: usize,
    hhdm_offset: u64,
    pool_next_phys: u64,
    pool_end_phys: u64,
    l1_roots: [u64; DART_MAX_STREAMS],
}

impl AppleDart {
    pub const fn new(base_virt: u64) -> Self {
        Self {
            base_virt,
            page_size: DART_PAGE_SIZE,
            hhdm_offset: 0xffff_8000_0000_0000,
            pool_next_phys: 0,
            pool_end_phys: 0,
            l1_roots: [0; DART_MAX_STREAMS],
        }
    }

    pub const fn page_size(&self) -> usize {
        self.page_size
    }

    /// Configures a contiguous pool of 16 KiB physical frames used to allocate real DART L1/L2
    /// translation tables accessed via `hhdm_offset + phys`.
    pub fn configure_table_pool(
        &mut self,
        pool_phys: u64,
        hhdm_offset: u64,
        num_16k_pages: usize,
    ) -> Result<(), HalError> {
        if (pool_phys & DART_PAGE_MASK) != 0 || num_16k_pages == 0 {
            return Err(HalError::InvalidAlignment);
        }
        self.hhdm_offset = hhdm_offset;
        self.pool_next_phys = pool_phys;
        self.pool_end_phys =
            pool_phys.saturating_add((num_16k_pages as u64) * (DART_PAGE_SIZE as u64));
        Ok(())
    }

    /// Returns the physical address of the L1 table root for `domain_id`, if allocated.
    pub fn stream_l1_root(&self, domain_id: u32) -> Option<PhysAddr> {
        let sid = domain_id as usize;
        if sid < DART_MAX_STREAMS && self.l1_roots[sid] != 0 {
            Some(PhysAddr::new(self.l1_roots[sid]))
        } else {
            None
        }
    }

    #[inline]
    fn table_mut(&self, phys: PhysAddr) -> &mut [u64] {
        unsafe {
            core::slice::from_raw_parts_mut(
                (self.hhdm_offset + phys.as_u64()) as *mut u64,
                DART_ENTRIES_PER_TABLE,
            )
        }
    }

    #[inline]
    fn table_ref(&self, phys: PhysAddr) -> &[u64] {
        unsafe {
            core::slice::from_raw_parts(
                (self.hhdm_offset + phys.as_u64()) as *const u64,
                DART_ENTRIES_PER_TABLE,
            )
        }
    }

    fn alloc_pool_table(&mut self) -> Result<PhysAddr, HalError> {
        if self.pool_next_phys + (DART_PAGE_SIZE as u64) > self.pool_end_phys {
            return Err(HalError::OutOfMemory);
        }
        let phys = self.pool_next_phys;
        self.pool_next_phys += DART_PAGE_SIZE as u64;
        unsafe {
            core::ptr::write_bytes(
                (self.hhdm_offset + phys) as *mut u8,
                0,
                DART_PAGE_SIZE,
            );
        }
        Ok(PhysAddr::new(phys))
    }

    fn write_stream_ttbr(&self, sid: usize, l1_phys: PhysAddr) {
        if self.base_virt != 0 {
            let ttbr = DART_TTBR_VALID | ((l1_phys.as_u64() >> 12) as u32 & 0x7FFF_FFFF);
            let reg = self.base_virt + DART_TTBR_BASE_OFF + (sid as u64) * 16;
            unsafe { core::ptr::write_volatile(reg as *mut u32, ttbr) };
        }
    }

    #[inline]
    fn iova_indices(iova: u64) -> Option<(usize, usize)> {
        let l1 = ((iova >> 25) & 0x7FF) as usize;
        let l2 = ((iova >> 14) & 0x7FF) as usize;
        if (iova >> 36) != 0 {
            return None;
        }
        Some((l1, l2))
    }

    #[inline]
    pub const fn encode_l2_pte(pa: PhysAddr, writable: bool) -> u64 {
        let mut pte = (pa.as_u64() & DART_ADDR_MASK) | DART_PTE_VALID;
        if !writable {
            pte |= DART_PTE_NO_WRITE;
        }
        pte
    }

    /// Walks the real 2-level 16 KiB DART tables to inspect the raw L2 PTE for `(domain_id, iova)`.
    pub fn lookup_l2_pte(&self, domain_id: u32, iova: u64) -> Option<u64> {
        let sid = domain_id as usize;
        if sid >= DART_MAX_STREAMS || self.l1_roots[sid] == 0 {
            return None;
        }
        let (l1_i, l2_i) = Self::iova_indices(iova)?;
        let l1_e = self.table_ref(PhysAddr::new(self.l1_roots[sid]))[l1_i];
        if (l1_e & 1) == 0 {
            return None;
        }
        let l2_phys = PhysAddr::new(l1_e & DART_ADDR_MASK);
        let l2_e = self.table_ref(l2_phys)[l2_i];
        if (l2_e & 1) == 0 {
            return None;
        }
        Some(l2_e)
    }

    /// Translates `(domain_id, iova)` through the physical 2-level 16 KiB DART tables.
    pub fn translate_iova(&self, domain_id: u32, iova: u64) -> Option<PhysAddr> {
        let l2_e = self.lookup_l2_pte(domain_id, iova)?;
        Some(PhysAddr::new(
            (l2_e & DART_ADDR_MASK) | (iova & DART_PAGE_MASK),
        ))
    }

    /// Maps DMA pages using an explicit external 16 KiB `FrameAllocator` instead of the internal pool.
    pub fn map_dma_with_alloc(
        &mut self,
        domain_id: u32,
        iova: u64,
        pa: PhysAddr,
        len: usize,
        writable: bool,
        alloc: &mut impl FrameAllocator,
    ) -> Result<(), HalError> {
        let sid = domain_id as usize;
        if sid >= DART_MAX_STREAMS {
            return Err(HalError::Exhausted);
        }
        if (iova & DART_PAGE_MASK) != 0
            || (pa.as_u64() & DART_PAGE_MASK) != 0
            || len == 0
            || !len.is_multiple_of(DART_PAGE_SIZE)
        {
            return Err(HalError::InvalidAlignment);
        }

        if self.l1_roots[sid] == 0 {
            let l1 = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
            unsafe {
                core::ptr::write_bytes(
                    (self.hhdm_offset + l1.as_u64()) as *mut u8,
                    0,
                    DART_PAGE_SIZE,
                );
            }
            self.l1_roots[sid] = l1.as_u64();
            self.write_stream_ttbr(sid, l1);
        }
        let l1_phys = PhysAddr::new(self.l1_roots[sid]);

        let pages = len / DART_PAGE_SIZE;
        for p in 0..pages {
            let off = (p as u64) * (DART_PAGE_SIZE as u64);
            let cur_iova = iova.checked_add(off).ok_or(HalError::InvalidAlignment)?;
            let cur_pa = PhysAddr::new(pa.as_u64().checked_add(off).ok_or(HalError::InvalidAlignment)?);
            let (l1_i, l2_i) = Self::iova_indices(cur_iova).ok_or(HalError::InvalidAlignment)?;

            let l1_e = self.table_ref(l1_phys)[l1_i];
            let l2_phys = if (l1_e & 1) != 0 {
                PhysAddr::new(l1_e & DART_ADDR_MASK)
            } else {
                let l2 = alloc.alloc_frame().ok_or(HalError::OutOfMemory)?;
                unsafe {
                    core::ptr::write_bytes(
                        (self.hhdm_offset + l2.as_u64()) as *mut u8,
                        0,
                        DART_PAGE_SIZE,
                    );
                }
                self.table_mut(l1_phys)[l1_i] = (l2.as_u64() & DART_ADDR_MASK) | DART_PTE_VALID;
                l2
            };
            self.table_mut(l2_phys)[l2_i] = Self::encode_l2_pte(cur_pa, writable);
        }

        core::sync::atomic::fence(Ordering::Release);
        self.flush_iotlb(domain_id);
        Ok(())
    }
}

impl Iommu for AppleDart {
    fn map_dma(
        &mut self,
        domain_id: u32,
        iova: u64,
        pa: PhysAddr,
        len: usize,
        writable: bool,
    ) -> Result<(), HalError> {
        let sid = domain_id as usize;
        if sid >= DART_MAX_STREAMS {
            return Err(HalError::Exhausted);
        }
        if (iova & DART_PAGE_MASK) != 0
            || (pa.as_u64() & DART_PAGE_MASK) != 0
            || len == 0
            || !len.is_multiple_of(self.page_size)
        {
            return Err(HalError::InvalidAlignment);
        }

        if self.l1_roots[sid] == 0 {
            let l1 = self.alloc_pool_table()?;
            self.l1_roots[sid] = l1.as_u64();
            self.write_stream_ttbr(sid, l1);
        }
        let l1_phys = PhysAddr::new(self.l1_roots[sid]);

        let pages = len / DART_PAGE_SIZE;
        for p in 0..pages {
            let off = (p as u64) * (DART_PAGE_SIZE as u64);
            let cur_iova = iova.checked_add(off).ok_or(HalError::InvalidAlignment)?;
            let cur_pa = PhysAddr::new(pa.as_u64().checked_add(off).ok_or(HalError::InvalidAlignment)?);
            let (l1_i, l2_i) = Self::iova_indices(cur_iova).ok_or(HalError::InvalidAlignment)?;

            let l1_e = self.table_ref(l1_phys)[l1_i];
            let l2_phys = if (l1_e & 1) != 0 {
                PhysAddr::new(l1_e & DART_ADDR_MASK)
            } else {
                let l2 = self.alloc_pool_table()?;
                self.table_mut(l1_phys)[l1_i] = (l2.as_u64() & DART_ADDR_MASK) | DART_PTE_VALID;
                l2
            };
            self.table_mut(l2_phys)[l2_i] = Self::encode_l2_pte(cur_pa, writable);
        }

        core::sync::atomic::fence(Ordering::Release);
        self.flush_iotlb(domain_id);
        Ok(())
    }

    fn unmap_dma(&mut self, domain_id: u32, iova: u64, len: usize) -> Result<(), HalError> {
        let sid = domain_id as usize;
        if sid >= DART_MAX_STREAMS {
            return Err(HalError::Exhausted);
        }
        if (iova & DART_PAGE_MASK) != 0 || len == 0 || !len.is_multiple_of(self.page_size) {
            return Err(HalError::InvalidAlignment);
        }
        if self.l1_roots[sid] == 0 {
            return Err(HalError::NotMapped);
        }
        let l1_phys = PhysAddr::new(self.l1_roots[sid]);

        let pages = len / DART_PAGE_SIZE;
        let mut unmapped_any = false;
        for p in 0..pages {
            let off = (p as u64) * (DART_PAGE_SIZE as u64);
            let cur_iova = iova.checked_add(off).ok_or(HalError::InvalidAlignment)?;
            let (l1_i, l2_i) = Self::iova_indices(cur_iova).ok_or(HalError::InvalidAlignment)?;
            let l1_e = self.table_ref(l1_phys)[l1_i];
            if (l1_e & 1) == 0 {
                continue;
            }
            let l2_phys = PhysAddr::new(l1_e & DART_ADDR_MASK);
            let l2 = self.table_mut(l2_phys);
            if (l2[l2_i] & 1) != 0 {
                l2[l2_i] = 0;
                unmapped_any = true;
            }
        }
        if !unmapped_any {
            return Err(HalError::NotMapped);
        }

        core::sync::atomic::fence(Ordering::Release);
        self.flush_iotlb(domain_id);
        Ok(())
    }

    fn flush_iotlb(&mut self, domain_id: u32) {
        if self.base_virt != 0 {
            // DART_TLB_OP (0x20): invalidate stream TLB and wait for busy bit to clear
            let val = (1u32 << 20) | (domain_id & 0xFF);
            let reg = (self.base_virt + DART_TLB_OP_OFF) as *mut u32;
            unsafe {
                core::ptr::write_volatile(reg, val);
                for _ in 0..1_000_000u32 {
                    if (core::ptr::read_volatile(reg) & DART_TLB_OP_BUSY) == 0 {
                        break;
                    }
                    core::hint::spin_loop();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate std;
    use std::boxed::Box;

    #[repr(align(16384))]
    struct DartPool([u8; DART_PAGE_SIZE * 8]);

    #[test]
    fn apple_dart_rejects_unconfigured_pool() {
        let mut dart = AppleDart::new(0);
        assert_eq!(
            dart.map_dma(0, 0x4000, PhysAddr::new(0x1_0000_4000), DART_PAGE_SIZE, true),
            Err(HalError::OutOfMemory)
        );
    }

    #[test]
    fn apple_dart_two_level_16k_map_translate_and_unmap() {
        let mut pool = Box::new(DartPool([0u8; DART_PAGE_SIZE * 8]));
        let base_ptr = pool.0.as_mut_ptr() as u64;

        let mut dart = AppleDart::new(0);
        // Simulate physical pool starting at 0x0001_0000 with hhdm_offset = base_ptr - 0x0001_0000
        let sim_phys_start = 0x0001_0000u64;
        let sim_hhdm = base_ptr.wrapping_sub(sim_phys_start);
        dart.configure_table_pool(sim_phys_start, sim_hhdm, 8)
            .unwrap();

        // Map 3 contiguous 16 KiB pages (read-write) in stream 2
        let iova0 = 0x0000_0000_0200_4000u64; // L1=1, L2=1
        let pa0 = PhysAddr::new(0x0000_0008_1000_0000);
        dart.map_dma(2, iova0, pa0, DART_PAGE_SIZE * 3, true)
            .unwrap();

        assert!(dart.stream_l1_root(2).is_some());
        assert_eq!(
            dart.translate_iova(2, iova0 + 0x123),
            Some(PhysAddr::new(pa0.as_u64() + 0x123))
        );
        assert_eq!(
            dart.translate_iova(2, iova0 + (DART_PAGE_SIZE as u64) * 2 + 0x3FFF),
            Some(PhysAddr::new(
                pa0.as_u64() + (DART_PAGE_SIZE as u64) * 2 + 0x3FFF
            ))
        );
        let pte_rw = dart.lookup_l2_pte(2, iova0).unwrap();
        assert_eq!(pte_rw & DART_PTE_VALID, DART_PTE_VALID);
        assert_eq!(pte_rw & DART_PTE_NO_WRITE, 0);

        // Map a read-only 16 KiB page in another L1 entry (L1=2, L2=0)
        let iova_ro = 0x0000_0000_0400_0000u64;
        let pa_ro = PhysAddr::new(0x0000_0008_2000_0000);
        dart.map_dma(2, iova_ro, pa_ro, DART_PAGE_SIZE, false)
            .unwrap();
        let pte_ro = dart.lookup_l2_pte(2, iova_ro).unwrap();
        assert_ne!(pte_ro & DART_PTE_NO_WRITE, 0);
        assert_eq!(dart.translate_iova(2, iova_ro), Some(pa_ro));

        // Unmap middle page and verify remaining pages stay mapped
        dart.unmap_dma(2, iova0 + DART_PAGE_SIZE as u64, DART_PAGE_SIZE)
            .unwrap();
        assert_eq!(dart.translate_iova(2, iova0), Some(pa0));
        assert_eq!(
            dart.translate_iova(2, iova0 + DART_PAGE_SIZE as u64),
            None
        );
        assert_eq!(
            dart.translate_iova(2, iova0 + (DART_PAGE_SIZE as u64) * 2),
            Some(PhysAddr::new(pa0.as_u64() + (DART_PAGE_SIZE as u64) * 2))
        );
    }
}
