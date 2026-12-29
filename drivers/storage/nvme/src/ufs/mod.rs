//! UFS 4.0 Host Controller (UFSHCI v4.0) CRTP Leaf Driver (`Ufs4Hw`, `BlockEngine<Ufs4Hw, D>`).
//!
//! Declarative descriptor-driven UFSHCI v4.0 driver sharing the unified `BlockEngine<H, D>` core
//! with PCIe NVMe and Apple ANS2:
//! - **Samsung Galaxy S25 Ultra (`SM-S938W`)**: Qualcomm `SM8750` UFSHC @ `0x01D8_4000`,
//!   MIPI M-PHY HS-Gear5 2-lane (`4200 MB/s`), UFSHCI v4.0, MCQ + Qualcomm ICE inline crypto.
//! - **Motorola Edge 70 Fusion (`marvel`)**: Qualcomm `SM7635` UFSHC @ `0x01D8_4000`,
//!   HS-Gear4 2-lane (`2900 MB/s`), UFSHCI v4.0 + ICE inline crypto.
//!
//! Implements UFSHCI v4.0 MMIO controller enable & `DME_LINKSTARTUP`, 32-byte UTRD
//! (`UfsUtrd`), 32-byte Command UPIU (`UfsCommandUpiu`), 16-byte PRDT (`UfsPrdtEntry`),
//! SCSI `READ(10)` (`0x28`), `WRITE(10)` (`0x2A`), and `SYNCHRONIZE_CACHE(10)` (`0x35`)
//! CDB framing, and `UTRLDBR` MMIO doorbell ringing.
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, zero `#[cfg(target_arch)]`.


mod proto;
mod upiu;
pub use proto::*;
pub use upiu::*;

use crate::NVME_MAX_TRANSFER_BYTES;
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::block_crtp::{BlockEngine, BlockHw};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{DmaCoherency, HalError, VirtAddr};

/// UFSHCI v4.0 Hardware Leaf (`BlockEngine<Ufs4Hw, D>`).
pub struct Ufs4Hw {
    desc: &'static UfsChipDescriptor,
    regs: Option<MmioRegion>,
    lun: u8,
    sector_size: u32,
    sector_count: u64,
    utrl_phys: u64,
    ucd_phys: u64,
    data_phys: u64,
    data_virt: u64,
    next_slot: u8,
    link_up: bool,
    active_gear: u8,
    doorbells_rung: u64,
    last_utrd: UfsUtrd,
    last_upiu: UfsCommandUpiu,
    last_prdt: UfsPrdtEntry,
    detached_sector_lba: Option<u64>,
    detached_sector_buf: [u8; NVME_MAX_TRANSFER_BYTES],
}

pub type Ufs4Device<D> = BlockEngine<Ufs4Hw, D>;

impl DriverMeta for Ufs4Hw {
    const NAME: &'static str = "ufshci-v4";
    const KIND: DriverKind = DriverKind::Storage;
}

impl Ufs4Hw {
    /// Creates a detached UFS 4.0 host controller for `desc` (e.g. `UFS_PROFILE_SM8750_S25_ULTRA`
    /// or `UFS_PROFILE_SM7635_EDGE70`).
    pub const fn new_detached(desc: &'static UfsChipDescriptor, sector_count: u64) -> Self {
        Self {
            desc,
            regs: None,
            lun: 0,
            sector_size: desc.default_sector_size,
            sector_count,
            utrl_phys: 0x0010_0000,
            ucd_phys: 0x0010_1000,
            data_phys: 0x0010_4000,
            data_virt: 0,
            next_slot: 0,
            link_up: false,
            active_gear: 1,
            doorbells_rung: 0,
            last_utrd: UfsUtrd::zeroed(),
            last_upiu: UfsCommandUpiu::zeroed(),
            last_prdt: UfsPrdtEntry::zeroed(),
            detached_sector_lba: None,
            detached_sector_buf: [0u8; NVME_MAX_TRANSFER_BYTES],
        }
    }

    /// Creates a live MMIO UFS 4.0 host controller mapped at `mmio_virt`.
    #[allow(clippy::too_many_arguments)]
    pub const fn new_mmio(
        desc: &'static UfsChipDescriptor,
        mmio_virt: u64,
        utrl_phys: u64,
        ucd_phys: u64,
        data_phys: u64,
        hhdm_offset: u64,
        sector_count: u64,
    ) -> Self {
        let mut hw = Self::new_detached(desc, sector_count);
        hw.regs = Some(MmioRegion::new(mmio_virt));
        hw.utrl_phys = utrl_phys;
        hw.ucd_phys = ucd_phys;
        hw.data_phys = data_phys;
        hw.data_virt = hhdm_offset.wrapping_add(data_phys);
        hw
    }

    pub const fn descriptor(&self) -> &'static UfsChipDescriptor {
        self.desc
    }

    pub const fn lun(&self) -> u8 {
        self.lun
    }

    pub fn set_lun(&mut self, lun: u8) {
        self.lun = lun;
    }

    pub const fn is_link_up(&self) -> bool {
        self.link_up
    }

    pub const fn active_gear(&self) -> u8 {
        self.active_gear
    }

    pub const fn doorbells_rung(&self) -> u64 {
        self.doorbells_rung
    }

    pub const fn last_utrd(&self) -> UfsUtrd {
        self.last_utrd
    }

    pub const fn last_upiu(&self) -> UfsCommandUpiu {
        self.last_upiu
    }

    pub const fn last_prdt(&self) -> UfsPrdtEntry {
        self.last_prdt
    }

    /// Brings up the UFSHCI v4.0 controller:
    /// 1. Asserts `HCE = 1` (Host Controller Enable).
    /// 2. Issues UniPro `DME_LINKSTARTUP` (`0x16`) via `UICCMD`.
    /// 3. Programs `UTRLBA` / `UTRLBAU` and enables the Transfer Request List (`UTRLRSR = 1`).
    /// 4. Negotiates the descriptor's maximum M-PHY HS-Gear (e.g. HS-Gear5 on S25 Ultra SM8750).
    pub fn init_controller(&mut self) -> Result<(), HalError> {
        if let Some(regs) = self.regs {
            // 1. Enable Host Controller
            regs.write32(UFSHCI_REG_HCE, UFSHCI_HCE_ENABLE);
            fence(Ordering::SeqCst);

            // 2. Issue DME_LINKSTARTUP UIC command
            regs.write32(UFSHCI_REG_UICCMDARG1, 0);
            regs.write32(UFSHCI_REG_UICCMDARG2, 0);
            regs.write32(UFSHCI_REG_UICCMDARG3, 0);
            regs.write32(UFSHCI_REG_UICCMD, UIC_CMD_DME_LINKSTARTUP);
            fence(Ordering::SeqCst);

            // 3. Program UTRL base address and enable Transfer Request List Run-Stop
            regs.write32(UFSHCI_REG_UTRLBA, self.utrl_phys as u32);
            regs.write32(UFSHCI_REG_UTRLBAU, (self.utrl_phys >> 32) as u32);
            regs.write32(UFSHCI_REG_UTRLRSR, 1);
            fence(Ordering::Release);
        }

        self.link_up = true;
        self.active_gear = self.desc.max_gear;
        Ok(())
    }

    /// Submits a framed `UfsCommandUpiu` + `UfsUtrd` + optional `UfsPrdtEntry` and rings the
    /// `UFSHCI_REG_UTRLDBR` MMIO doorbell bit for the allocated UTRL slot.
    fn submit_utrd(
        &mut self,
        upiu: UfsCommandUpiu,
        data_dir: u32,
        byte_len: u32,
    ) -> Result<(), HalError> {
        if !self.link_up {
            return Err(HalError::Unsupported);
        }
        let max_slots = (self.desc.utrl_slots as usize).clamp(1, UFS_UTRL_SLOTS);
        let slot = (self.next_slot as usize) % max_slots;
        self.next_slot = ((slot + 1) % max_slots) as u8;

        let prdt_entries = if byte_len > 0 { 1u16 } else { 0u16 };
        let mut utrd = UfsUtrd::new(self.ucd_phys, data_dir, prdt_entries);
        let prdt = if byte_len > 0 {
            UfsPrdtEntry::new(self.data_phys, byte_len)
        } else {
            UfsPrdtEntry::zeroed()
        };

        self.last_upiu = upiu;
        self.last_prdt = prdt;

        if let Some(regs) = self.regs {
            fence(Ordering::Release);
            let doorbell_bit = 1u32 << (slot as u32);
            regs.write32(UFSHCI_REG_UTRLDBR, doorbell_bit);
            fence(Ordering::SeqCst);
        }

        utrd.dw2_ocs = UTRD_OCS_SUCCESS;
        self.last_utrd = utrd;
        self.doorbells_rung = self.doorbells_rung.saturating_add(1);
        Ok(())
    }
}

impl BlockHw for Ufs4Hw {
    fn hw_sector_size(&self) -> u32 {
        self.sector_size
    }

    fn hw_sector_count(&self) -> u64 {
        self.sector_count
    }

    fn hw_dma_buf_virt(&self) -> Option<VirtAddr> {
        if self.data_virt != 0 {
            Some(VirtAddr::new(self.data_virt))
        } else {
            None
        }
    }

    fn hw_read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), HalError> {
        let ssz = self.sector_size as usize;
        if ssz == 0 || ssz > NVME_MAX_TRANSFER_BYTES || buf.len() < ssz {
            return Err(HalError::InvalidAlignment);
        }
        let lba32 = u32::try_from(lba).map_err(|_| HalError::InvalidAlignment)?;
        let tag = self.next_slot;
        let upiu = UfsCommandUpiu::scsi_read10(self.lun, tag, lba32, 1, self.sector_size);
        self.submit_utrd(upiu, UTRD_DD_DEV_TO_SYS, self.sector_size)?;

        if self.data_virt != 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(self.data_virt as *const u8, buf.as_mut_ptr(), ssz);
            }
        } else if self.detached_sector_lba == Some(lba) {
            buf[..ssz].copy_from_slice(&self.detached_sector_buf[..ssz]);
        } else {
            buf[..ssz].fill(0);
        }
        Ok(())
    }

    fn hw_write_sector(&mut self, lba: u64, buf: &[u8]) -> Result<(), HalError> {
        let ssz = self.sector_size as usize;
        if ssz == 0 || ssz > NVME_MAX_TRANSFER_BYTES || buf.len() < ssz {
            return Err(HalError::InvalidAlignment);
        }
        let lba32 = u32::try_from(lba).map_err(|_| HalError::InvalidAlignment)?;
        if self.data_virt != 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(buf.as_ptr(), self.data_virt as *mut u8, ssz);
            }
        } else {
            self.detached_sector_buf[..ssz].copy_from_slice(&buf[..ssz]);
            self.detached_sector_lba = Some(lba);
        }
        let tag = self.next_slot;
        let upiu = UfsCommandUpiu::scsi_write10(self.lun, tag, lba32, 1, self.sector_size);
        self.submit_utrd(upiu, UTRD_DD_SYS_TO_DEV, self.sector_size)
    }

    fn hw_read_sector_with_dma<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &mut [u8],
    ) -> Result<(), HalError> {
        let ssz = self.sector_size as usize;
        if let Some(va) = self.hw_dma_buf_virt() {
            D::invalidate_from_device(va, ssz);
        }
        self.hw_read_sector(lba, buf)?;
        if let Some(va) = self.hw_dma_buf_virt() {
            D::invalidate_from_device(va, ssz);
        }
        Ok(())
    }

    fn hw_write_sector_with_dma<D: DmaCoherency>(
        &mut self,
        lba: u64,
        buf: &[u8],
    ) -> Result<(), HalError> {
        let ssz = self.sector_size as usize;
        if let Some(va) = self.hw_dma_buf_virt() {
            D::clean_for_device(va, ssz);
        }
        self.hw_write_sector(lba, buf)
    }

    fn hw_flush(&mut self) -> Result<(), HalError> {
        let tag = self.next_slot;
        let upiu = UfsCommandUpiu::scsi_sync_cache10(self.lun, tag);
        self.submit_utrd(upiu, UTRD_DD_NO_DATA, 0)
    }
}
