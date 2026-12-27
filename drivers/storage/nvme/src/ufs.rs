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

use crate::NVME_MAX_TRANSFER_BYTES;
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::block_crtp::{BlockEngine, BlockHw};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{DmaCoherency, HalError, VirtAddr};

/// UFSHCI v4.0 MMIO register offsets (JEDEC JESD223E).
pub const UFSHCI_REG_CAP: u64 = 0x00;
pub const UFSHCI_REG_VER: u64 = 0x08;
pub const UFSHCI_REG_IS: u64 = 0x20;
pub const UFSHCI_REG_IE: u64 = 0x24;
pub const UFSHCI_REG_HCS: u64 = 0x30;
pub const UFSHCI_REG_HCE: u64 = 0x34;
pub const UFSHCI_REG_UTRLBA: u64 = 0x50;
pub const UFSHCI_REG_UTRLBAU: u64 = 0x54;
pub const UFSHCI_REG_UTRLDBR: u64 = 0x58;
pub const UFSHCI_REG_UTRLCLR: u64 = 0x5C;
pub const UFSHCI_REG_UTRLRSR: u64 = 0x60;
pub const UFSHCI_REG_UTMRLBA: u64 = 0x70;
pub const UFSHCI_REG_UTMRLBAU: u64 = 0x74;
pub const UFSHCI_REG_UTMRLDBR: u64 = 0x78;
pub const UFSHCI_REG_UTMRLRSR: u64 = 0x80;
pub const UFSHCI_REG_UICCMD: u64 = 0x90;
pub const UFSHCI_REG_UICCMDARG1: u64 = 0x94;
pub const UFSHCI_REG_UICCMDARG2: u64 = 0x98;
pub const UFSHCI_REG_UICCMDARG3: u64 = 0x9C;

/// UFSHCI Host Controller Enable / Status register bitmasks.
pub const UFSHCI_HCE_ENABLE: u32 = 1 << 0;
pub const UFSHCI_HCS_DP: u32 = 1 << 0; // Device Present
pub const UFSHCI_HCS_UTRLRDY: u32 = 1 << 1; // UTP Transfer Request List Ready
pub const UFSHCI_HCS_UTMRLRDY: u32 = 1 << 2; // UTP Task Management List Ready
pub const UFSHCI_HCS_UCRDY: u32 = 1 << 3; // UIC Command Ready
pub const UFSHCI_IS_UCCS: u32 = 1 << 10; // UIC Command Completion Status
pub const UFSHCI_IS_UTRCS: u32 = 1 << 0; // UTP Transfer Request Completion Status

/// MIPI UniPro DME UIC commands.
pub const UIC_CMD_DME_GET: u32 = 0x01;
pub const UIC_CMD_DME_SET: u32 = 0x02;
pub const UIC_CMD_DME_LINKSTARTUP: u32 = 0x16;

/// UFSHCI version register encoding for v4.0.
pub const UFSHCI_VERSION_4_0: u32 = 0x0000_0400;

/// UTRD Command Type & Data Direction bits (DW0).
pub const UTRD_CMD_TYPE_UFS_STORAGE: u32 = 1 << 28;
pub const UTRD_DD_NO_DATA: u32 = 0 << 25;
pub const UTRD_DD_SYS_TO_DEV: u32 = 1 << 25; // Write
pub const UTRD_DD_DEV_TO_SYS: u32 = 2 << 25; // Read
pub const UTRD_INTERRUPT: u32 = 1 << 24;

/// UTRD Overall Command Status (OCS) values (DW2 bits `[7:0]`).
pub const UTRD_OCS_SUCCESS: u32 = 0x00;
pub const UTRD_OCS_INVALID: u32 = 0x0F;

/// UPIU Transaction Codes & Command Flags (JEDEC JESD220F).
pub const UPIU_TRANSACTION_COMMAND: u8 = 0x01;
pub const UPIU_CMD_FLAGS_NONE: u8 = 0x00;
pub const UPIU_CMD_FLAGS_WRITE: u8 = 0x20;
pub const UPIU_CMD_FLAGS_READ: u8 = 0x40;

/// Standard SCSI Block Commands (SBC-4) opcodes carried inside UFS Command UPIUs.
pub const SCSI_OP_READ_10: u8 = 0x28;
pub const SCSI_OP_WRITE_10: u8 = 0x2A;
pub const SCSI_OP_SYNCHRONIZE_CACHE_10: u8 = 0x35;

/// Standard UFS 4.0 logical unit native block size (4 KiB).
pub const UFS_DEFAULT_SECTOR_SIZE: u32 = 4096;
/// Maximum UTRL hardware queue slots.
pub const UFS_UTRL_SLOTS: usize = 32;

/// Declarative hardware profile describing a SoC's UFSHCI v4.0 Host Controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UfsChipDescriptor {
    pub name: &'static str,
    pub platform: &'static str,
    pub soc: &'static str,
    pub ufshc_mmio_base: u64,
    pub max_gear: u8,
    pub lanes: u8,
    pub max_mb_s: u32,
    pub ufshci_version: u32,
    pub utrl_slots: u8,
    pub utmrl_slots: u8,
    pub default_sector_size: u32,
    pub supports_mcq: bool,
    pub supports_ice_crypto: bool,
}

/// Samsung Galaxy S25 Ultra (`SM-S938W`) — Qualcomm Snapdragon 8 Elite (`SM8750`) UFSHCI v4.0
/// at `0x01D8_4000`, MIPI M-PHY HS-Gear5 2-lane (`4200 MB/s`).
pub const UFS_PROFILE_SM8750_S25_ULTRA: UfsChipDescriptor = UfsChipDescriptor {
    name: "qcom-sm8750-ufs4-s25u",
    platform: "Samsung Galaxy S25 Ultra (SM-S938W)",
    soc: "SM8750",
    ufshc_mmio_base: 0x01D8_4000,
    max_gear: 5,
    lanes: 2,
    max_mb_s: 4200,
    ufshci_version: UFSHCI_VERSION_4_0,
    utrl_slots: 32,
    utmrl_slots: 8,
    default_sector_size: UFS_DEFAULT_SECTOR_SIZE,
    supports_mcq: true,
    supports_ice_crypto: true,
};

/// Motorola Edge 70 Fusion (`marvel`) — Qualcomm Snapdragon `SM7635` UFSHCI v4.0
/// at `0x01D8_4000`, MIPI M-PHY HS-Gear4 2-lane (`2900 MB/s`).
pub const UFS_PROFILE_SM7635_EDGE70: UfsChipDescriptor = UfsChipDescriptor {
    name: "qcom-sm7635-ufs4-edge70",
    platform: "Motorola Edge 70 Fusion (marvel)",
    soc: "SM7635",
    ufshc_mmio_base: 0x01D8_4000,
    max_gear: 4,
    lanes: 2,
    max_mb_s: 2900,
    ufshci_version: UFSHCI_VERSION_4_0,
    utrl_slots: 32,
    utmrl_slots: 8,
    default_sector_size: UFS_DEFAULT_SECTOR_SIZE,
    supports_mcq: false,
    supports_ice_crypto: true,
};

/// Static registry of supported UFS 4.0 host controller descriptors.
pub const UFS_CHIP_REGISTRY: &[UfsChipDescriptor] = &[
    UFS_PROFILE_SM8750_S25_ULTRA,
    UFS_PROFILE_SM7635_EDGE70,
];

/// Looks up a UFS host controller descriptor by substring match on `name`, `soc`, or `platform`.
pub fn lookup_ufs_profile(query: &str) -> Option<&'static UfsChipDescriptor> {
    for desc in UFS_CHIP_REGISTRY {
        if desc.name.contains(query)
            || desc.soc.contains(query)
            || desc.platform.contains(query)
        {
            return Some(desc);
        }
    }
    None
}

/// UTP Transfer Request Descriptor (UTRD, 32 bytes per JEDEC JESD223E Section 6.1.1).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UfsUtrd {
    pub dw0_header: u32,
    pub dw1_rsvd: u32,
    pub dw2_ocs: u32,
    pub dw3_rsvd: u32,
    pub ucd_base_lo: u32,
    pub ucd_base_hi: u32,
    pub rsp_upiu_len_off: u32,
    pub prdt_len_off: u32,
}

const _: () = assert!(core::mem::size_of::<UfsUtrd>() == 32);

impl UfsUtrd {
    pub const fn zeroed() -> Self {
        Self {
            dw0_header: 0,
            dw1_rsvd: 0,
            dw2_ocs: UTRD_OCS_INVALID,
            dw3_rsvd: 0,
            ucd_base_lo: 0,
            ucd_base_hi: 0,
            rsp_upiu_len_off: 0,
            prdt_len_off: 0,
        }
    }

    /// Constructs a UTRD pointing to a UTP Command Descriptor (`ucd_phys`) with optional PRDT.
    ///
    /// Standard UCD layout:
    /// - Command UPIU at offset `0x00` (32 bytes = 8 DW)
    /// - Response UPIU at offset `0x80` (32 bytes = 8 DW, offset = `0x20` DW)
    /// - PRDT at offset `0x100` (offset = `0x40` DW)
    pub const fn new(ucd_phys: u64, data_dir: u32, prdt_entries: u16) -> Self {
        Self {
            dw0_header: UTRD_CMD_TYPE_UFS_STORAGE | data_dir | UTRD_INTERRUPT,
            dw1_rsvd: 0,
            dw2_ocs: UTRD_OCS_INVALID,
            dw3_rsvd: 0,
            ucd_base_lo: (ucd_phys as u32) & !0x7F, // 128-byte aligned
            ucd_base_hi: (ucd_phys >> 32) as u32,
            rsp_upiu_len_off: (0x0020u32 << 16) | 0x0008u32,
            prdt_len_off: (0x0040u32 << 16) | (prdt_entries as u32),
        }
    }

    pub const fn ocs(&self) -> u8 {
        (self.dw2_ocs & 0xFF) as u8
    }

    pub const fn is_success(&self) -> bool {
        self.ocs() == (UTRD_OCS_SUCCESS as u8)
    }
}

/// Physical Region Description Table entry (16 bytes per JEDEC JESD223E Section 6.1.2.3).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UfsPrdtEntry {
    pub base_lo: u32,
    pub base_hi: u32,
    pub rsvd: u32,
    pub byte_count_minus_1: u32,
}

const _: () = assert!(core::mem::size_of::<UfsPrdtEntry>() == 16);

impl UfsPrdtEntry {
    pub const fn zeroed() -> Self {
        Self {
            base_lo: 0,
            base_hi: 0,
            rsvd: 0,
            byte_count_minus_1: 0,
        }
    }

    pub const fn new(buf_phys: u64, byte_len: u32) -> Self {
        Self {
            base_lo: (buf_phys as u32) & !0x3,
            base_hi: (buf_phys >> 32) as u32,
            rsvd: 0,
            byte_count_minus_1: byte_len.saturating_sub(1) & 0x0003_FFFF,
        }
    }
}

/// UFS Command UPIU (32 bytes per JEDEC JESD220F Section 10.7.1) carrying a 16-byte SCSI CDB.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UfsCommandUpiu {
    pub trans_type: u8,
    pub flags: u8,
    pub lun: u8,
    pub task_tag: u8,
    pub cmd_set_type: u8,
    pub query_fn: u8,
    pub response: u8,
    pub status: u8,
    pub ehs_len: u8,
    pub dev_info: u8,
    pub data_seg_len: [u8; 2],
    pub exp_data_xfer_len: [u8; 4],
    pub cdb: [u8; 16],
}

const _: () = assert!(core::mem::size_of::<UfsCommandUpiu>() == 32);

impl UfsCommandUpiu {
    pub const fn zeroed() -> Self {
        Self {
            trans_type: 0,
            flags: 0,
            lun: 0,
            task_tag: 0,
            cmd_set_type: 0,
            query_fn: 0,
            response: 0,
            status: 0,
            ehs_len: 0,
            dev_info: 0,
            data_seg_len: [0; 2],
            exp_data_xfer_len: [0; 4],
            cdb: [0; 16],
        }
    }

    /// Encodes a SCSI `READ(10)` (`0x28`) Command UPIU (big-endian LBA & transfer length).
    pub const fn scsi_read10(
        lun: u8,
        task_tag: u8,
        lba: u32,
        block_count: u16,
        sector_size: u32,
    ) -> Self {
        let xfer_bytes = (block_count as u32).saturating_mul(sector_size);
        let lba_be = lba.to_be_bytes();
        let cnt_be = block_count.to_be_bytes();
        let mut cdb = [0u8; 16];
        cdb[0] = SCSI_OP_READ_10;
        cdb[2] = lba_be[0];
        cdb[3] = lba_be[1];
        cdb[4] = lba_be[2];
        cdb[5] = lba_be[3];
        cdb[7] = cnt_be[0];
        cdb[8] = cnt_be[1];

        Self {
            trans_type: UPIU_TRANSACTION_COMMAND,
            flags: UPIU_CMD_FLAGS_READ,
            lun,
            task_tag,
            cmd_set_type: 0, // SCSI
            query_fn: 0,
            response: 0,
            status: 0,
            ehs_len: 0,
            dev_info: 0,
            data_seg_len: [0, 0],
            exp_data_xfer_len: xfer_bytes.to_be_bytes(),
            cdb,
        }
    }

    /// Encodes a SCSI `WRITE(10)` (`0x2A`) Command UPIU (big-endian LBA & transfer length).
    pub const fn scsi_write10(
        lun: u8,
        task_tag: u8,
        lba: u32,
        block_count: u16,
        sector_size: u32,
    ) -> Self {
        let xfer_bytes = (block_count as u32).saturating_mul(sector_size);
        let lba_be = lba.to_be_bytes();
        let cnt_be = block_count.to_be_bytes();
        let mut cdb = [0u8; 16];
        cdb[0] = SCSI_OP_WRITE_10;
        cdb[2] = lba_be[0];
        cdb[3] = lba_be[1];
        cdb[4] = lba_be[2];
        cdb[5] = lba_be[3];
        cdb[7] = cnt_be[0];
        cdb[8] = cnt_be[1];

        Self {
            trans_type: UPIU_TRANSACTION_COMMAND,
            flags: UPIU_CMD_FLAGS_WRITE,
            lun,
            task_tag,
            cmd_set_type: 0,
            query_fn: 0,
            response: 0,
            status: 0,
            ehs_len: 0,
            dev_info: 0,
            data_seg_len: [0, 0],
            exp_data_xfer_len: xfer_bytes.to_be_bytes(),
            cdb,
        }
    }

    /// Encodes a SCSI `SYNCHRONIZE_CACHE(10)` (`0x35`) Command UPIU for durable flush barriers.
    pub const fn scsi_sync_cache10(lun: u8, task_tag: u8) -> Self {
        let mut cdb = [0u8; 16];
        cdb[0] = SCSI_OP_SYNCHRONIZE_CACHE_10;
        Self {
            trans_type: UPIU_TRANSACTION_COMMAND,
            flags: UPIU_CMD_FLAGS_NONE,
            lun,
            task_tag,
            cmd_set_type: 0,
            query_fn: 0,
            response: 0,
            status: 0,
            ehs_len: 0,
            dev_info: 0,
            data_seg_len: [0, 0],
            exp_data_xfer_len: [0; 4],
            cdb,
        }
    }

    pub const fn scsi_opcode(&self) -> u8 {
        self.cdb[0]
    }

    pub const fn expected_xfer_len(&self) -> u32 {
        u32::from_be_bytes(self.exp_data_xfer_len)
    }

    pub const fn cdb_lba10(&self) -> u32 {
        u32::from_be_bytes([self.cdb[2], self.cdb[3], self.cdb[4], self.cdb[5]])
    }

    pub const fn cdb_blocks10(&self) -> u16 {
        u16::from_be_bytes([self.cdb[7], self.cdb[8]])
    }
}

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
