use crate::ecam::{EcamSpace, PciBdf, PciDevice};
use crate::rebar::VirtualMmioBridge;
use core::sync::atomic::{Ordering, fence};
use kernel_hal::{FrameAllocator, HalError, MsiConfig, PageTable, VirtAddr};

pub const PCI_CAP_ID_MSI: u8 = 0x05;
pub const PCI_CAP_ID_MSIX: u8 = 0x11;

/// Mapped PCIe MSI-X Vector Table and Pending Bit Array (PBA).
#[derive(Debug, Clone, Copy)]
pub struct MsixTable {
    pub bdf: PciBdf,
    pub cap_offset: u16,
    pub table_size: u16,
    pub table_bir: u8,
    pub table_offset: u32,
    pub pba_bir: u8,
    pub pba_offset: u32,
    pub table_virt: VirtAddr,
    pub pba_virt: VirtAddr,
}

impl MsixTable {
    /// Programs MSI-X table entry `entry_idx` with `cfg` and unmasks the vector.
    pub fn program_vector(&self, entry_idx: u16, cfg: MsiConfig) -> Result<(), HalError> {
        if entry_idx >= self.table_size {
            return Err(HalError::Exhausted);
        }
        let base = self.table_virt.as_u64() + (entry_idx as u64) * 16;
        unsafe {
            // Mask vector while updating address/data
            core::ptr::write_volatile((base + 12) as *mut u32, 1);
            core::ptr::write_volatile(base as *mut u32, cfg.address as u32);
            core::ptr::write_volatile((base + 4) as *mut u32, (cfg.address >> 32) as u32);
            core::ptr::write_volatile((base + 8) as *mut u32, cfg.data);
            fence(Ordering::Release);
            // Unmask vector (Vector Control bit 0 = 0)
            core::ptr::write_volatile((base + 12) as *mut u32, 0);
        }
        Ok(())
    }

    /// Masks or unmasks a single MSI-X vector in the hardware table.
    pub fn mask_vector(&self, entry_idx: u16, masked: bool) -> Result<(), HalError> {
        if entry_idx >= self.table_size {
            return Err(HalError::Exhausted);
        }
        let ctrl_ptr = (self.table_virt.as_u64() + (entry_idx as u64) * 16 + 12) as *mut u32;
        unsafe { core::ptr::write_volatile(ctrl_ptr, u32::from(masked)) };
        Ok(())
    }

    /// Reads the MSI-X Pending Bit Array (PBA) bit for `entry_idx`.
    pub fn is_pending(&self, entry_idx: u16) -> Result<bool, HalError> {
        if entry_idx >= self.table_size {
            return Err(HalError::Exhausted);
        }
        let qword_idx = (entry_idx / 64) as u64;
        let bit = entry_idx % 64;
        let qword = unsafe {
            core::ptr::read_volatile((self.pba_virt.as_u64() + qword_idx * 8) as *const u64)
        };
        Ok(((qword >> bit) & 1) != 0)
    }
}

impl EcamSpace {
    /// Programs and enables standard PCIe MSI (32-bit or 64-bit) for `bdf`, disabling legacy INTx.
    pub fn enable_msi(&self, bdf: PciBdf, cfg: MsiConfig) -> Result<(), HalError> {
        let cap = self
            .find_capability(bdf, PCI_CAP_ID_MSI)
            .ok_or(HalError::Unsupported)?;
        let msg_ctrl = self.read16(bdf, cap + 0x02);
        let is_64bit = (msg_ctrl & (1 << 7)) != 0;
        let has_pvm = (msg_ctrl & (1 << 8)) != 0;

        if !is_64bit && (cfg.address >> 32) != 0 {
            return Err(HalError::InvalidAlignment);
        }

        // Disable legacy INTx (Command bit 10) and keep MSI disabled while programming
        let cmd = self.read16(bdf, 0x04);
        self.write16(bdf, 0x04, cmd | (1 << 10));
        self.write16(bdf, cap + 0x02, msg_ctrl & !1);

        self.write32(bdf, cap + 0x04, (cfg.address as u32) & !0x3);
        if is_64bit {
            self.write32(bdf, cap + 0x08, (cfg.address >> 32) as u32);
            self.write16(bdf, cap + 0x0C, (cfg.data & 0xFFFF) as u16);
            if has_pvm {
                self.write32(bdf, cap + 0x10, 0);
            }
        } else {
            self.write16(bdf, cap + 0x08, (cfg.data & 0xFFFF) as u16);
            if has_pvm {
                self.write32(bdf, cap + 0x0C, 0);
            }
        }

        // Select 1 allocated vector (Multiple Message Enable = 000b) and set MSI Enable (bit 0)
        let enabled_ctrl = (msg_ctrl & !(0x7 << 4)) | 1;
        fence(Ordering::Release);
        self.write16(bdf, cap + 0x02, enabled_ctrl);
        Ok(())
    }

    /// Maps the MSI-X Table and Pending Bit Array via `mmio_bridge`, programs the requested
    /// `(entry_idx, MsiConfig)` vectors, masks unused entries, and enables MSI-X.
    pub fn enable_msix<PT: PageTable, FA: FrameAllocator>(
        &self,
        dev: &PciDevice,
        mmio_bridge: &mut VirtualMmioBridge,
        pt: &mut PT,
        alloc: &mut FA,
        entries: &[(u16, MsiConfig)],
    ) -> Result<MsixTable, HalError> {
        let cap = self
            .find_capability(dev.bdf, PCI_CAP_ID_MSIX)
            .ok_or(HalError::Unsupported)?;
        let msg_ctrl = self.read16(dev.bdf, cap + 0x02);
        let table_size = (msg_ctrl & 0x07FF) + 1;

        let table_reg = self.read32(dev.bdf, cap + 0x04);
        let table_bir = (table_reg & 0x7) as u8;
        let table_offset = table_reg & !0x7;

        let pba_reg = self.read32(dev.bdf, cap + 0x08);
        let pba_bir = (pba_reg & 0x7) as u8;
        let pba_offset = pba_reg & !0x7;

        if table_bir >= 6 || pba_bir >= 6 {
            return Err(HalError::NotMapped);
        }
        let table_bar = dev.bars[table_bir as usize].ok_or(HalError::NotMapped)?;
        let pba_bar = dev.bars[pba_bir as usize].ok_or(HalError::NotMapped)?;
        if !table_bar.is_mmio || table_bar.base == 0 || !pba_bar.is_mmio || pba_bar.base == 0 {
            return Err(HalError::NotMapped);
        }

        let table_bytes = (table_size as usize) * 16;
        let pba_bytes = (table_size as usize).div_ceil(64) * 8;

        let table_virt = mmio_bridge.map_aperture(
            table_bar.base + (table_offset as u64),
            table_bytes,
            false,
            pt,
            alloc,
        )?;
        let pba_virt = match mmio_bridge.map_aperture(
            pba_bar.base + (pba_offset as u64),
            pba_bytes,
            false,
            pt,
            alloc,
        ) {
            Ok(v) => v,
            Err(e) => {
                let _ = mmio_bridge.unmap_aperture(table_virt, table_bytes, pt);
                return Err(e);
            }
        };

        let msix = MsixTable {
            bdf: dev.bdf,
            cap_offset: cap,
            table_size,
            table_bir,
            table_offset,
            pba_bir,
            pba_offset,
            table_virt,
            pba_virt,
        };

        // Disable legacy INTx and enable MSI-X with Function Mask set while programming vectors
        let cmd = self.read16(dev.bdf, 0x04);
        self.write16(dev.bdf, 0x04, cmd | (1 << 1) | (1 << 2) | (1 << 10));
        self.write16(dev.bdf, cap + 0x02, msg_ctrl | (1 << 15) | (1 << 14));

        // Mask all entries initially, then program requested vectors
        for idx in 0..table_size {
            msix.mask_vector(idx, true)?;
        }
        for &(idx, cfg) in entries {
            msix.program_vector(idx, cfg)?;
        }

        // Clear Function Mask (bit 14), keeping MSI-X Enable (bit 15) set
        fence(Ordering::Release);
        self.write16(dev.bdf, cap + 0x02, (msg_ctrl | (1 << 15)) & !(1 << 14));
        Ok(msix)
    }
}
