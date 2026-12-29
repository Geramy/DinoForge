use kernel_hal::{PhysAddr};

/// Physical MMIO base of `kgsl-smmu` on Qualcomm SM7635 (`volcano`) / Adreno 810.
pub const KGSL_SMMU_PHYS_BASE: u64 = 0x03DA_0000;
/// 4 KiB SMMU granule size.
pub const SMMU_PAGE_SIZE: usize = 4096;
/// Number of 64-bit descriptors per 4 KiB page table (512 entries).
pub const SMMU_ENTRIES_PER_TABLE: usize = 512;

/// Context-bank 0 MMIO base offset within `kgsl-smmu` (QSMMU-500 / ARM SMMUv2/v3 CB0).
pub const SMMU_CB0_OFFSET: u64 = 0x8000;
/// Context-bank stride in bytes (4 KiB per context bank).
pub const SMMU_CB_STRIDE: u64 = 0x1000;

/// Context-bank register offsets relative to `SMMU_CB0_OFFSET + cb_index * SMMU_CB_STRIDE`.
pub const SMMU_CB_SCTLR: u64 = 0x0000;
pub const SMMU_CB_TTBR0_LO: u64 = 0x0020;
pub const SMMU_CB_TTBR0_HI: u64 = 0x0024;
pub const SMMU_CB_TTBR1_LO: u64 = 0x0028;
pub const SMMU_CB_TTBR1_HI: u64 = 0x002C;
pub const SMMU_CB_TTBCR: u64 = 0x0030;
pub const SMMU_CB_MAIR0: u64 = 0x0038;
pub const SMMU_CB_MAIR1: u64 = 0x003C;
pub const SMMU_CB_FSR: u64 = 0x0058;
pub const SMMU_CB_TLBIVA: u64 = 0x0600;
pub const SMMU_CB_TLBIALL: u64 = 0x0618;
pub const SMMU_CB_TLBSYNC: u64 = 0x07F0;
pub const SMMU_CB_TLBSTATUS: u64 = 0x07F4;

/// `CB_SCTLR` bits: Stage-1 MMU enable + CFCFG + CFIE + HUPCF.
pub const SMMU_CB_SCTLR_M: u32 = 1 << 0;
pub const SMMU_CB_SCTLR_TRE: u32 = 1 << 1;
pub const SMMU_CB_SCTLR_AFE: u32 = 1 << 2;
pub const SMMU_CB_SCTLR_CFIE: u32 = 1 << 6;
pub const SMMU_CB_SCTLR_HUPCF: u32 = 1 << 8;
pub const SMMU_CB_SCTLR_ENABLE: u32 =
    SMMU_CB_SCTLR_M | SMMU_CB_SCTLR_AFE | SMMU_CB_SCTLR_CFIE | SMMU_CB_SCTLR_HUPCF;

/// `CB_TLBSTATUS` bit 0: `SACTIVE` (1 while TLB sync is still in progress).
pub const SMMU_CB_TLBSTATUS_SACTIVE: u32 = 1 << 0;

/// `CB_TTBCR` for 48-bit 4-level 4 KiB granule (`T0SZ = 16`, `TG0 = 0b00`, `SH0 = 0b11`, `ORGN0/IRGN0 = WBWA`).
pub const SMMU_CB_TTBCR_48BIT_4K: u32 = 16 | (1 << 8) | (1 << 10) | (0b11 << 12) | (0b00 << 14);

/// `CB_MAIR0`: Attr0 = Normal Inner/Outer WBWA (`0xFF`), Attr1 = Device-nGnRnE (`0x00`), Attr2 = Non-Cacheable (`0x44`).
pub const SMMU_CB_MAIR0_DEFAULT: u32 = 0x0044_00FF;

/// ARMv8 LPAE 4 KiB page-table descriptor bits.
pub const PTE_VALID: u64 = 1 << 0;
pub const PTE_TABLE_OR_PAGE: u64 = 1 << 1;
pub const PTE_ATTR_NORMAL_WB: u64 = 0 << 2; // MAIR index 0
pub const PTE_ATTR_NON_CACHEABLE: u64 = 2 << 2; // MAIR index 2
pub const PTE_AP_RW: u64 = 0b01 << 6;
pub const PTE_AP_RO: u64 = 0b11 << 6;
pub const PTE_SH_INNER: u64 = 0b11 << 8;
pub const PTE_AF: u64 = 1 << 10;
pub const PTE_PXN: u64 = 1 << 53;
pub const PTE_UXN: u64 = 1 << 54;
pub const PTE_ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmmuMappingRecord {
    pub gpuva: u64,
    pub phys: PhysAddr,
    pub len_bytes: usize,
    pub writable: bool,
    pub executable: bool,
}

