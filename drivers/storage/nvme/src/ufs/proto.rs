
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

