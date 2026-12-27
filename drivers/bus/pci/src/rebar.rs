use crate::{EcamSpace, PciBdf};
use kernel_hal::{FrameAllocator, HalError, PageFlags, PageSize, PageTable, PhysAddr, VirtAddr};

/// PCIe Extended Capability ID for Resizable BAR (ReBAR).
pub const PCIE_EXT_CAP_REBAR: u16 = 0x0015;

#[derive(Debug, Clone, Copy)]
pub struct RebarEntry {
    pub cap_offset: u16,
    pub bar_index: u8,
    /// Bitmask of supported sizes (bit `k` => `1 MiB << k`, covering 1 MiB .. 512 GiB).
    pub supported_sizes_mask: u32,
    pub current_size_bytes: u64,
    pub max_size_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct SparseBarSlot {
    pub bdf: PciBdf,
    pub bar_index: u8,
    /// Naturally aligned 64-bit bus base sized to `reserved_max_bytes` so in-place BAR growth
    /// never requires bridge teardown or sibling relocation.
    pub bus_base: u64,
    pub active_bytes: u64,
    pub reserved_max_bytes: u64,
}

/// Sparse 64-bit PCIe BAR / ReBAR aperture allocator.
///
/// Unlike Linux's densely packed bridge allocator, every ReBAR-capable device receives a naturally
/// aligned 64-bit slot sized to its maximum supported ReBAR capacity (or 2x growth headroom) in
/// high 64-bit address space, allowing runtime BAR resizing strictly in-place without touching any
/// upstream switch or sibling client.
pub struct SparseRebarAllocator {
    next_bus_addr: u64,
    limit_bus_addr: u64,
    slots: [Option<SparseBarSlot>; 32],
    count: usize,
}

impl SparseRebarAllocator {
    /// Starts high-64-bit sparse allocations at 256 GiB (`0x40_0000_0000`) up to 16 TiB.
    pub const fn new(base_bus_addr: u64, limit_bus_addr: u64) -> Self {
        Self {
            next_bus_addr: base_bus_addr,
            limit_bus_addr,
            slots: [None; 32],
            count: 0,
        }
    }

    pub fn reserve_sparse_slot(
        &mut self,
        bdf: PciBdf,
        bar_index: u8,
        active_bytes: u64,
        max_rebar_bytes: u64,
    ) -> Result<SparseBarSlot, HalError> {
        if self.count >= self.slots.len() {
            return Err(HalError::Exhausted);
        }
        let reserve = max_rebar_bytes.max(active_bytes).next_power_of_two().max(0x10_0000);
        let aligned = (self.next_bus_addr + reserve - 1) & !(reserve - 1);
        let end = aligned.checked_add(reserve).ok_or(HalError::OutOfMemory)?;
        if end > self.limit_bus_addr {
            return Err(HalError::OutOfMemory);
        }
        self.next_bus_addr = end;
        let slot = SparseBarSlot {
            bdf,
            bar_index,
            bus_base: aligned,
            active_bytes,
            reserved_max_bytes: reserve,
        };
        self.slots[self.count] = Some(slot);
        self.count += 1;
        Ok(slot)
    }

    /// Grows or shrinks a PCIe Resizable BAR strictly in-place within its pre-reserved sparse
    /// aperture. Only pauses MEM decode on this single device; never resets switches or siblings.
    pub fn resize_bar_in_place(
        &mut self,
        ecam: &EcamSpace,
        bdf: PciBdf,
        entry: &mut RebarEntry,
        new_size_bytes: u64,
    ) -> Result<u64, HalError> {
        if !new_size_bytes.is_power_of_two() || new_size_bytes < (1 << 20) {
            return Err(HalError::InvalidAlignment);
        }
        let size_exp = new_size_bytes.trailing_zeros() - 20; // 0 => 1 MiB
        if size_exp >= 32 || (entry.supported_sizes_mask & (1u32 << size_exp)) == 0 {
            return Err(HalError::Unsupported);
        }

        // Verify reserved sparse aperture covers the target size without touching siblings
        let slot = self
            .slots
            .iter_mut()
            .flatten()
            .find(|s| s.bdf == bdf && s.bar_index == entry.bar_index)
            .ok_or(HalError::NotMapped)?;
        if new_size_bytes > slot.reserved_max_bytes {
            return Err(HalError::OutOfMemory);
        }

        // 1. Pause ONLY this device's Memory Space Enable (Command reg bit 1)
        let cmd = ecam.read16(bdf, 0x04);
        ecam.write16(bdf, 0x04, cmd & !(1 << 1));

        // 2. Write new BAR size code into ReBAR Control register (bits 13:8)
        let ctrl_off = entry.cap_offset + 8;
        let mut ctrl = ecam.read32(bdf, ctrl_off);
        ctrl = (ctrl & !(0x3F << 8)) | ((size_exp & 0x3F) << 8);
        ecam.write32(bdf, ctrl_off, ctrl);

        // 3. Re-program the device's 64-bit BAR to the pre-aligned sparse bus base
        let bar_off = 0x10 + (entry.bar_index as u16) * 4;
        ecam.write32(bdf, bar_off, (slot.bus_base as u32) | 0x0C);
        ecam.write32(bdf, bar_off + 4, (slot.bus_base >> 32) as u32);

        // 4. Re-enable Memory Space Enable on this single device
        ecam.write16(bdf, 0x04, cmd | (1 << 1));

        entry.current_size_bytes = new_size_bytes;
        slot.active_bytes = new_size_bytes;
        Ok(slot.bus_base)
    }

    pub fn reserved_count(&self) -> usize {
        self.count
    }
}

/// Default virtual MMIO window span (16 GiB) when no explicit upper bound is provided.
pub const DEFAULT_MMIO_WINDOW_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Virtual MMIO Bridge decoupling software & P2P consumers from hardware power-of-two BAR
/// alignment. Allows arbitrary page-granular mapping, unmapping, and dynamic aperture growth.
pub struct VirtualMmioBridge {
    base_virt: u64,
    next_virt: u64,
    limit_virt: u64,
    page_size: usize,
}

impl VirtualMmioBridge {
    pub const fn new(mmio_virt_base: u64, page_size: usize) -> Self {
        let limit_virt = match mmio_virt_base.checked_add(DEFAULT_MMIO_WINDOW_BYTES) {
            Some(end) => end,
            None => u64::MAX,
        };
        Self {
            base_virt: mmio_virt_base,
            next_virt: mmio_virt_base,
            limit_virt,
            page_size,
        }
    }

    pub const fn with_limit(mmio_virt_base: u64, limit_virt: u64, page_size: usize) -> Self {
        Self {
            base_virt: mmio_virt_base,
            next_virt: mmio_virt_base,
            limit_virt,
            page_size,
        }
    }

    pub const fn base_virt(&self) -> u64 {
        self.base_virt
    }

    pub const fn next_virt(&self) -> u64 {
        self.next_virt
    }

    pub const fn limit_virt(&self) -> u64 {
        self.limit_virt
    }

    /// Maps an arbitrary physical MMIO / BAR slice (no power-of-two requirement) into the kernel's
    /// virtual MMIO window and returns the virtual base address.
    pub fn map_aperture<PT: PageTable, FA: FrameAllocator>(
        &mut self,
        phys_base: u64,
        len_bytes: usize,
        write_combining: bool,
        pt: &mut PT,
        alloc: &mut FA,
    ) -> Result<VirtAddr, HalError> {
        if self.page_size == 0 || !self.page_size.is_power_of_two() || len_bytes == 0 {
            return Err(HalError::InvalidAlignment);
        }
        let ps = self.page_size as u64;
        let offset_in_page = phys_base & (ps - 1);
        let phys_aligned = phys_base & !(ps - 1);
        let total_span = (offset_in_page as usize)
            .checked_add(len_bytes)
            .ok_or(HalError::InvalidAlignment)?;
        let pages = total_span.div_ceil(self.page_size);
        let pages_plus_guard = pages.checked_add(1).ok_or(HalError::OutOfMemory)?;
        let va_span = (pages_plus_guard as u64)
            .checked_mul(ps)
            .ok_or(HalError::OutOfMemory)?;

        let virt_base = self.next_virt;
        let new_next = virt_base.checked_add(va_span).ok_or(HalError::OutOfMemory)?;
        if virt_base < self.base_virt || new_next > self.limit_virt {
            return Err(HalError::OutOfMemory);
        }

        let flags = if write_combining {
            PageFlags::KERNEL_WC
        } else {
            PageFlags::KERNEL_MMIO
        };

        for i in 0..pages {
            let off = (i as u64) * ps;
            let pa_page = phys_aligned.checked_add(off).ok_or(HalError::InvalidAlignment)?;
            if let Err(e) = pt.map(
                VirtAddr::new(virt_base + off),
                PhysAddr::new(pa_page),
                flags,
                PageSize::Base,
                alloc,
            ) {
                for j in 0..i {
                    let roff = (j as u64) * ps;
                    let _ = pt.unmap(VirtAddr::new(virt_base + roff));
                    PT::flush_page_local(VirtAddr::new(virt_base + roff));
                }
                return Err(e);
            }
        }
        // Leave 1 unmapped guard page between virtual MMIO apertures
        self.next_virt = new_next;
        Ok(VirtAddr::new(virt_base + offset_in_page))
    }

    /// Unmaps a previously mapped virtual MMIO aperture and flushes local TLB entries.
    pub fn unmap_aperture<PT: PageTable>(
        &mut self,
        virt_addr: VirtAddr,
        len_bytes: usize,
        pt: &mut PT,
    ) -> Result<(), HalError> {
        if self.page_size == 0 || !self.page_size.is_power_of_two() || len_bytes == 0 {
            return Err(HalError::InvalidAlignment);
        }
        let ps = self.page_size as u64;
        let va = virt_addr.as_u64();
        let offset_in_page = va & (ps - 1);
        let virt_aligned = va & !(ps - 1);
        let total_span = (offset_in_page as usize)
            .checked_add(len_bytes)
            .ok_or(HalError::InvalidAlignment)?;
        let pages = total_span.div_ceil(self.page_size);
        let mapped_bytes = (pages as u64)
            .checked_mul(ps)
            .ok_or(HalError::InvalidAlignment)?;
        let mapped_end = virt_aligned
            .checked_add(mapped_bytes)
            .ok_or(HalError::InvalidAlignment)?;

        if virt_aligned < self.base_virt || mapped_end > self.next_virt || mapped_end > self.limit_virt
        {
            return Err(HalError::NotMapped);
        }

        for i in 0..pages {
            let page_va = VirtAddr::new(virt_aligned + (i as u64) * ps);
            pt.unmap(page_va)?;
            PT::flush_page_local(page_va);
        }

        // Reclaim VA space immediately if unmapping the top-most aperture
        if mapped_end.checked_add(ps) == Some(self.next_virt) {
            self.next_virt = virt_aligned;
        }
        Ok(())
    }
}

/// Walks PCIe Extended Capabilities (`0x100..0xFFF`) to discover Resizable BAR (`0x0015`) entries.
pub fn probe_rebar_caps(ecam: &EcamSpace, bdf: PciBdf, out: &mut [Option<RebarEntry>; 6]) -> usize {
    let mut found = 0usize;
    let mut off: u16 = 0x100;
    let mut hops = 0usize;

    while off >= 0x100 && off < 0x1000 && hops < 64 {
        let hdr = ecam.read32(bdf, off);
        if hdr == 0 || hdr == 0xFFFF_FFFF {
            break;
        }
        let cap_id = (hdr & 0xFFFF) as u16;
        let next = ((hdr >> 20) & 0xFFC) as u16;

        if cap_id == PCIE_EXT_CAP_REBAR {
            let ctrl0 = ecam.read32(bdf, off + 8);
            let num_bars = (((ctrl0 >> 5) & 0x7) as usize).clamp(1, 6);
            for i in 0..num_bars {
                if found >= out.len() {
                    break;
                }
                let entry_off = off + (i as u16) * 8;
                let cap_reg = ecam.read32(bdf, entry_off + 4);
                let ctrl_reg = ecam.read32(bdf, entry_off + 8);
                let mask = cap_reg >> 4;
                let bar_index = (ctrl_reg & 0x7) as u8;
                let cur_exp = (ctrl_reg >> 8) & 0x3F;
                let current_size_bytes = 1u64.checked_shl(20 + cur_exp).unwrap_or(1 << 20);
                let max_exp = if mask != 0 { 31 - mask.leading_zeros() } else { cur_exp };
                let max_size_bytes = 1u64.checked_shl(20 + max_exp).unwrap_or(current_size_bytes);

                out[found] = Some(RebarEntry {
                    cap_offset: entry_off,
                    bar_index,
                    supported_sizes_mask: mask,
                    current_size_bytes,
                    max_size_bytes,
                });
                found += 1;
            }
        }

        if next == 0 || next == off {
            break;
        }
        off = next;
        hops += 1;
    }
    found
}
