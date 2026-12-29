mod types;
pub use types::*;

use crate::tables::{
    CMD_RING_LEN, DomainRoot, FixedIovaTable, HW_CMD_RING_ENTRIES, MAX_HW_DOMAINS, PAGE_MASK_4K,
    PAGE_SIZE_4K, PT_POOL_CAPACITY, PtFramePool, alloc_zero_4k, find_domain_root,
    get_or_alloc_domain_root,
};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{FrameAllocator, HalError, Iommu, PhysAddr};

#[derive(Clone, Copy)]
struct AmdHwState {
    hhdm_offset: u64,
    dev_tab_phys: u64,
    cmd_buf_phys: u64,
    evt_log_phys: u64,
    hw_cmd_tail: usize,
    roots: [DomainRoot; MAX_HW_DOMAINS],
    pool: PtFramePool<PT_POOL_CAPACITY>,
}

/// AMD-Vi / IOMMUv2 CRTP hardware driver implementing `kernel_hal::Iommu`.
pub struct AmdViIommu {
    mmio: Option<MmioRegion>,
    hw: Option<AmdHwState>,
    table: FixedIovaTable,
    dtes: [AmdDte; 8],
    cmd_ring: [AmdCmdEntry; CMD_RING_LEN],
    cmd_tail: usize,
    flush_count: u64,
}

impl DriverMeta for AmdViIommu {
    const NAME: &'static str = "amd-vi-iommu";
    const KIND: DriverKind = DriverKind::Bus;
}

impl AmdViIommu {
    /// Creates a new AMD-Vi IOMMU controller. Pass `Some(mmio_virt)` on real silicon or `None`
    /// for offline/software verification.
    pub const fn new(mmio_base: Option<u64>) -> Self {
        let mmio = match mmio_base {
            Some(base) => Some(MmioRegion::new(base)),
            None => None,
        };
        Self {
            mmio,
            hw: None,
            table: FixedIovaTable::new(),
            dtes: [AmdDte { words: [0; 4] }; 8],
            cmd_ring: [AmdCmdEntry { words: [0; 2] }; CMD_RING_LEN],
            cmd_tail: 0,
            flush_count: 0,
        }
    }

    /// Binds live AMD-Vi MMIO registers + physical DMA backing memory for Device Table,
    /// Command Buffer, Event Log, and 4-level hardware I/O page tables.
    pub fn bind_hardware<FA: FrameAllocator>(
        &mut self,
        mmio_virt: u64,
        hhdm_offset: u64,
        alloc: &mut FA,
    ) -> Result<(), HalError> {
        let dev_tab_phys = alloc_zero_4k(hhdm_offset, alloc)?;
        let cmd_buf_phys = alloc_zero_4k(hhdm_offset, alloc)?;
        let evt_log_phys = alloc_zero_4k(hhdm_offset, alloc)?;

        let mut pool = PtFramePool::<PT_POOL_CAPACITY>::empty();
        for i in 0..PT_POOL_CAPACITY {
            if let Some(f) = alloc.alloc_frame() {
                pool.frames[i] = f.as_u64();
                pool.len += 1;
            } else {
                break;
            }
        }
        if pool.len < 4 {
            return Err(HalError::OutOfMemory);
        }

        let mmio = MmioRegion::new(mmio_virt);
        // Disable before programming base registers
        mmio.write64_lo_hi(AMD_MMIO_CTRL, 0);
        // Device Table Base (size field = 0 => 4 KiB = 128 DTEs)
        mmio.write64_lo_hi(AMD_MMIO_DEV_TAB_BASE, dev_tab_phys & AMD_PTE_ADDR_MASK);
        // Command Buffer Base: ComLen = 8 (2^8 = 256 entries = 4 KiB) in bits [59:56]
        mmio.write64_lo_hi(
            AMD_MMIO_CMD_BUF_BASE,
            (cmd_buf_phys & AMD_PTE_ADDR_MASK) | (8u64 << 56),
        );
        // Event Log Base: EventLen = 8 (256 entries = 4 KiB) in bits [59:56]
        mmio.write64_lo_hi(
            AMD_MMIO_EVT_LOG_BASE,
            (evt_log_phys & AMD_PTE_ADDR_MASK) | (8u64 << 56),
        );
        mmio.write64_lo_hi(AMD_MMIO_CMD_HEAD, 0);
        mmio.write64_lo_hi(AMD_MMIO_CMD_TAIL, 0);
        mmio.write64_lo_hi(AMD_MMIO_EVT_HEAD, 0);
        mmio.write64_lo_hi(AMD_MMIO_EVT_TAIL, 0);
        fence(Ordering::Release);
        mmio.write64_lo_hi(
            AMD_MMIO_CTRL,
            AMD_CTRL_IOMMU_EN | AMD_CTRL_CMD_BUF_EN | AMD_CTRL_EVT_LOG_EN | AMD_CTRL_COHERENT,
        );

        self.mmio = Some(mmio);
        self.hw = Some(AmdHwState {
            hhdm_offset,
            dev_tab_phys,
            cmd_buf_phys,
            evt_log_phys,
            hw_cmd_tail: 0,
            roots: [DomainRoot::EMPTY; MAX_HW_DOMAINS],
            pool,
        });
        Ok(())
    }

    pub fn is_hw_bound(&self) -> bool {
        self.hw.is_some()
    }

    pub fn event_log_phys(&self) -> Option<PhysAddr> {
        self.hw.as_ref().map(|h| PhysAddr::new(h.evt_log_phys))
    }

    pub fn domain_pt_root(&self, domain_id: u32) -> Option<PhysAddr> {
        let hw = self.hw.as_ref()?;
        find_domain_root(&hw.roots, domain_id).map(PhysAddr::new)
    }

    /// Walks the real 4-level AMD-Vi I/O page tables in physical DMA memory and returns the leaf PTE.
    pub fn walk_hw_pt(&self, domain_id: u32, iova: u64) -> Option<u64> {
        let hw = self.hw.as_ref()?;
        let mut table_phys = find_domain_root(&hw.roots, domain_id)?;
        let shifts = [39u32, 30, 21, 12];
        for (lvl_idx, &shift) in shifts.iter().enumerate() {
            let idx = ((iova >> shift) & 0x1FF) as usize;
            let entry_ptr = (hw.hhdm_offset + table_phys + (idx * 8) as u64) as *const u64;
            let entry = unsafe { core::ptr::read_volatile(entry_ptr) };
            if (entry & AMD_PTE_PR) == 0 {
                return None;
            }
            if lvl_idx == 3 {
                return Some(entry);
            }
            table_phys = entry & AMD_PTE_ADDR_MASK;
        }
        None
    }

    /// Programs a 256-bit Device Table Entry (both in-memory mirror and DMA Device Table if bound)
    /// and submits `CMD_INVALIDATE_DEVTAB_ENTRY` + `CMD_COMPLETION_WAIT`.
    pub fn install_dte(
        &mut self,
        slot: usize,
        device_id: u16,
        domain_id: u16,
        pt_root: PhysAddr,
        readable: bool,
        writable: bool,
    ) -> Result<AmdDte, HalError> {
        if slot >= self.dtes.len() {
            return Err(HalError::Exhausted);
        }
        let dte = AmdDte::new(domain_id, pt_root, readable, writable);
        self.dtes[slot] = dte;
        if let Some(hw) = &self.hw {
            let dte_idx = (device_id as usize).min(127);
            let dst = (hw.hhdm_offset + hw.dev_tab_phys + (dte_idx * 32) as u64) as *mut AmdDte;
            unsafe { core::ptr::write_volatile(dst, dte) };
            fence(Ordering::Release);
        }
        self.push_cmd(AmdCmdEntry::invalidate_devtab_entry(device_id));
        self.push_cmd(AmdCmdEntry::completion_wait(0, 0));
        Ok(dte)
    }

    pub fn dte(&self, slot: usize) -> Option<AmdDte> {
        self.dtes.get(slot).copied()
    }

    /// Translates an IOVA within `domain_id` to its mapped physical address.
    pub fn translate(&self, domain_id: u32, iova: u64) -> Option<PhysAddr> {
        self.table.translate(domain_id, iova)
    }

    /// Returns the encoded 64-bit AMD-Vi PTE backing `(domain_id, iova)`.
    pub fn lookup_pte(&self, domain_id: u32, iova: u64) -> Option<u64> {
        if let Some(hw_pte) = self.walk_hw_pt(domain_id, iova) {
            return Some(hw_pte);
        }
        self.table.lookup_pte(domain_id, iova)
    }

    pub fn active_mappings(&self) -> usize {
        self.table.count()
    }

    pub fn flush_count(&self) -> u64 {
        self.flush_count
    }

    pub fn last_command(&self) -> Option<AmdCmdEntry> {
        if self.cmd_tail == 0 {
            return None;
        }
        Some(self.cmd_ring[(self.cmd_tail - 1) % CMD_RING_LEN])
    }

    pub fn recent_command(&self, back: usize) -> Option<AmdCmdEntry> {
        if back >= self.cmd_tail || back >= CMD_RING_LEN {
            return None;
        }
        Some(self.cmd_ring[(self.cmd_tail - 1 - back) % CMD_RING_LEN])
    }

    fn map_hw_pages(
        &mut self,
        domain_id: u32,
        iova: u64,
        pa: PhysAddr,
        len: usize,
        writable: bool,
    ) -> Result<(), HalError> {
        let Some(hw) = &mut self.hw else {
            return Ok(());
        };
        let hhdm = hw.hhdm_offset;
        let root_phys = get_or_alloc_domain_root(
            &mut hw.roots,
            &mut hw.pool,
            hhdm,
            PAGE_SIZE_4K,
            domain_id,
        )?;
        let pages = len / PAGE_SIZE_4K;
        let shifts = [39u32, 30, 21, 12];
        for p in 0..pages {
            let off = (p * PAGE_SIZE_4K) as u64;
            let page_iova = iova + off;
            let page_pa = PhysAddr::new(pa.as_u64() + off);
            let mut table_phys = root_phys;
            for (lvl_idx, &shift) in shifts.iter().enumerate() {
                let idx = ((page_iova >> shift) & 0x1FF) as usize;
                let entry_ptr = (hhdm + table_phys + (idx * 8) as u64) as *mut u64;
                if lvl_idx == 3 {
                    let leaf = encode_amd_pte(page_pa, writable);
                    unsafe { core::ptr::write_volatile(entry_ptr, leaf) };
                } else {
                    let cur = unsafe { core::ptr::read_volatile(entry_ptr) };
                    if (cur & AMD_PTE_PR) != 0 {
                        table_phys = cur & AMD_PTE_ADDR_MASK;
                    } else {
                        let child = hw.pool.alloc_zeroed(hhdm, PAGE_SIZE_4K)?;
                        let next_level = (3 - lvl_idx) as u8;
                        let pde = encode_amd_pde(child, next_level);
                        unsafe { core::ptr::write_volatile(entry_ptr, pde) };
                        table_phys = child;
                    }
                }
            }
        }
        fence(Ordering::Release);
        Ok(())
    }

    fn unmap_hw_pages(&mut self, domain_id: u32, iova: u64, len: usize) {
        let Some(hw) = &self.hw else {
            return;
        };
        let Some(root_phys) = find_domain_root(&hw.roots, domain_id) else {
            return;
        };
        let hhdm = hw.hhdm_offset;
        let pages = len / PAGE_SIZE_4K;
        let shifts = [39u32, 30, 21, 12];
        for p in 0..pages {
            let page_iova = iova + (p * PAGE_SIZE_4K) as u64;
            let mut table_phys = root_phys;
            let mut found = true;
            for (lvl_idx, &shift) in shifts.iter().enumerate() {
                let idx = ((page_iova >> shift) & 0x1FF) as usize;
                let entry_ptr = (hhdm + table_phys + (idx * 8) as u64) as *mut u64;
                if lvl_idx == 3 {
                    unsafe { core::ptr::write_volatile(entry_ptr, 0) };
                } else {
                    let cur = unsafe { core::ptr::read_volatile(entry_ptr) };
                    if (cur & AMD_PTE_PR) == 0 {
                        found = false;
                        break;
                    }
                    table_phys = cur & AMD_PTE_ADDR_MASK;
                }
            }
            let _ = found;
        }
        fence(Ordering::Release);
    }

    fn push_cmd(&mut self, entry: AmdCmdEntry) {
        let idx = self.cmd_tail % CMD_RING_LEN;
        self.cmd_ring[idx] = entry;
        self.cmd_tail = self.cmd_tail.wrapping_add(1);

        if let Some(hw) = &mut self.hw {
            let hw_idx = hw.hw_cmd_tail % HW_CMD_RING_ENTRIES;
            let dst =
                (hw.hhdm_offset + hw.cmd_buf_phys + (hw_idx * 16) as u64) as *mut AmdCmdEntry;
            unsafe { core::ptr::write_volatile(dst, entry) };
            hw.hw_cmd_tail = hw.hw_cmd_tail.wrapping_add(1);
            let tail_byte_off = ((hw.hw_cmd_tail % HW_CMD_RING_ENTRIES) * 16) as u64;
            fence(Ordering::Release);
            if let Some(mmio) = self.mmio {
                mmio.write64_lo_hi(AMD_MMIO_CMD_TAIL, tail_byte_off);
                // Poll CMD_HEAD for hardware command completion (bounded spin)
                let mut spins = 0u32;
                while (mmio.read64_lo_hi(AMD_MMIO_CMD_HEAD) & 0x0FF0) != tail_byte_off
                    && spins < 10_000
                {
                    core::hint::spin_loop();
                    spins += 1;
                }
            }
        } else {
            fence(Ordering::Release);
            if let Some(mmio) = self.mmio {
                let tail_byte_off = ((self.cmd_tail % CMD_RING_LEN) * 16) as u64;
                mmio.write64_lo_hi(AMD_MMIO_CMD_TAIL, tail_byte_off);
            }
        }
    }
}

impl Iommu for AmdViIommu {
    fn map_dma(
        &mut self,
        domain_id: u32,
        iova: u64,
        pa: PhysAddr,
        len: usize,
        writable: bool,
    ) -> Result<(), HalError> {
        let pte = encode_amd_pte(pa, writable);
        self.table
            .insert(domain_id, iova, pa, len, writable, pte, PAGE_MASK_4K)?;
        if let Err(e) = self.map_hw_pages(domain_id, iova, pa, len, writable) {
            let _ = self.table.remove(domain_id, iova, len, PAGE_MASK_4K);
            return Err(e);
        }
        Ok(())
    }

    fn unmap_dma(&mut self, domain_id: u32, iova: u64, len: usize) -> Result<(), HalError> {
        self.table.remove(domain_id, iova, len, PAGE_MASK_4K)?;
        self.unmap_hw_pages(domain_id, iova, len);
        self.push_cmd(AmdCmdEntry::invalidate_iommu_pages(
            domain_id as u16,
            iova,
            len > PAGE_SIZE_4K,
        ));
        self.push_cmd(AmdCmdEntry::completion_wait(0, 0));
        Ok(())
    }

    fn flush_iotlb(&mut self, domain_id: u32) {
        self.push_cmd(AmdCmdEntry::invalidate_iommu_pages(
            domain_id as u16,
            0,
            true,
        ));
        self.push_cmd(AmdCmdEntry::completion_wait(0, 0));
        self.flush_count = self.flush_count.wrapping_add(1);
    }
}
