//! Universal `#![no_std]` Bootloader -> OS DRAM OPP & Training Table Handoff (`DFEMC001`).
//!
//! Populated by the bootloader on every platform:
//! - Bare-metal SoCs (Nintendo Switch 1 `T210`/`T210B01`): Stage-1 runs live `~133 MHz`-step
//!   LPDDR4/4X training (`204..=1600 MHz`), verifies each OPP with a memory canary, and writes
//!   the CRC32-sealed table at [`SWITCH1_DRAM_OPP_PHYS_BASE`].
//! - UEFI laptops/desktops (AMD Strix Halo, Intel, generic UEFI): UEFI bootloader maps firmware
//!   SMBIOS/SMU/ACPI memory P-states into the exact same table (`DRAM_OPP_FLAG_FIRMWARE_OWNED`).
//! - Apple Silicon & Qualcomm: Bootloader maps ADT/DTB memory OPPs into the exact same table.
//!
//! Mapped `R--` NX for the kernel at [`DRAM_OPP_HANDOFF_VADDR`]. Zero `alloc`, zero `dyn`.

use core::ptr::{read_volatile, write_volatile};

/// Magic identifying an initialized DinoForgeOS DRAM OPP handoff table.
pub const DRAM_OPP_MAGIC: [u8; 8] = *b"DFEMC001";

/// Current `DramOppTable` ABI version.
pub const DRAM_OPP_VERSION: u32 = 1;

/// Fixed higher-half virtual address where the DRAM OPP table is mapped `R--` NX for the kernel.
pub const DRAM_OPP_HANDOFF_VADDR: u64 = 0xFFFF_D000_0003_0000;

/// Number of 4 KiB pages reserved for the DRAM OPP handoff region (`64 KiB`).
pub const DRAM_OPP_HANDOFF_PAGES: usize = 16;

/// Total byte size of the DRAM OPP handoff region (`64 KiB`).
pub const DRAM_OPP_HANDOFF_BYTES: usize = DRAM_OPP_HANDOFF_PAGES * 4096;

/// Flag stored in `BootInfo::_pad3` indicating `DRAM_OPP_HANDOFF_VADDR` is mapped and valid.
pub const BOOT_INFO_FLAG_DRAM_OPP: u32 = 1 << 1;

/// Switch 1 (`T210` / `T210B01`) physical address for the Stage-1 DRAM OPP handoff table
/// (`0x8006_0000..0x8007_0000`, inside the reserved `0x8000_0000..0x8008_0000` low-DRAM region,
/// immediately below `SWITCH1_BOOT_LOG_PHYS_BASE = 0x8007_0000`).
pub const SWITCH1_DRAM_OPP_PHYS_BASE: u64 = 0x8006_0000;

/// Maximum discrete DRAM frequency steps carried in one `DramOppTable`.
pub const MAX_DRAM_OPPS: usize = 16;

/// Nominal frequency step size for Tegra210 `~133 MHz` EMC ladder (`133.12 MHz`).
pub const DRAM_STEP_KHZ_133MHZ: u32 = 133_120;

/// OPP entry bitflags.
pub const DRAM_OPP_FLAG_TRAINED: u32 = 1 << 0;
pub const DRAM_OPP_FLAG_VERIFIED_CANARY: u32 = 1 << 1;
pub const DRAM_OPP_FLAG_NEEDS_PERIODIC_COMP: u32 = 1 << 2;
pub const DRAM_OPP_FLAG_DOCKED_ONLY: u32 = 1 << 3;
pub const DRAM_OPP_FLAG_BOOT_ACTIVE: u32 = 1 << 4;
pub const DRAM_OPP_FLAG_FIRMWARE_OWNED: u32 = 1 << 5;

/// Platform memory controller / training backend identifier.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DramPlatformKind {
    Unknown = 0,
    Tegra210Erista = 1,
    Tegra210B01Mariko = 2,
    AmdSmuUefi = 3,
    ApplePmgrAdt = 4,
    QcomRpmhBcm = 5,
    GenericUefi = 6,
}

impl DramPlatformKind {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Tegra210Erista,
            2 => Self::Tegra210B01Mariko,
            3 => Self::AmdSmuUefi,
            4 => Self::ApplePmgrAdt,
            5 => Self::QcomRpmhBcm,
            6 => Self::GenericUefi,
            _ => Self::Unknown,
        }
    }
}

/// One discrete DRAM Operating Performance Point (OPP) trained or discovered by the bootloader.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DramOppEntry {
    pub freq_khz: u32,
    pub vdd_core_mv: u16,
    pub fsp_op: u8,
    pub _pad0: u8,
    pub flags: u32,
    pub transition_us: u32,

    // Clock-tree parameters (Tegra PLL_M/PLL_MB + CLK_SOURCE_EMC, or SMU/PMGR P-state IDs)
    pub pll_divm: u32,
    pub pll_divn: u32,
    pub pll_divp: u32,
    pub clk_src_emc: u32,
    pub clk_src_emc_dll: u32,
    pub _pad1: u32,

    // JEDEC / EMC burst timing parameters scaled for `freq_khz`
    pub emc_rc: u32,
    pub emc_rfc: u32,
    pub emc_ras: u32,
    pub emc_rp: u32,
    pub emc_r2w: u32,
    pub emc_w2r: u32,
    pub emc_r2p: u32,
    pub emc_w2p: u32,
    pub emc_rd_rcd: u32,
    pub emc_wr_rcd: u32,
    pub emc_rrd: u32,
    pub emc_rext: u32,
    pub emc_wdv: u32,
    pub emc_quse: u32,
    pub emc_burst_refresh_num: u32,
    pub emc_refresh: u32,

    // Trained PHY / eye-centering calibration + MC arbitration snapshot
    pub ca_delay: u16,
    pub wl_delay: u16,
    pub rd_dqs_center: u16,
    pub wr_dq_center: u16,
    pub vref_ca: u16,
    pub vref_dq: u16,
    pub mc_emem_arb_cfg: u32,
    pub mc_emem_arb_outstanding_req: u32,
    pub emc_mrs_wait_cnt: u32,
}

impl DramOppEntry {
    pub const fn zeroed() -> Self {
        Self {
            freq_khz: 0,
            vdd_core_mv: 0,
            fsp_op: 0,
            _pad0: 0,
            flags: 0,
            transition_us: 0,
            pll_divm: 0,
            pll_divn: 0,
            pll_divp: 0,
            clk_src_emc: 0,
            clk_src_emc_dll: 0,
            _pad1: 0,
            emc_rc: 0,
            emc_rfc: 0,
            emc_ras: 0,
            emc_rp: 0,
            emc_r2w: 0,
            emc_w2r: 0,
            emc_r2p: 0,
            emc_w2p: 0,
            emc_rd_rcd: 0,
            emc_wr_rcd: 0,
            emc_rrd: 0,
            emc_rext: 0,
            emc_wdv: 0,
            emc_quse: 0,
            emc_burst_refresh_num: 0,
            emc_refresh: 0,
            ca_delay: 0,
            wl_delay: 0,
            rd_dqs_center: 0,
            wr_dq_center: 0,
            vref_ca: 0,
            vref_dq: 0,
            mc_emem_arb_cfg: 0,
            mc_emem_arb_outstanding_req: 0,
            emc_mrs_wait_cnt: 0,
        }
    }

    #[inline]
    pub const fn is_usable(&self) -> bool {
        self.freq_khz > 0
            && (self.flags & (DRAM_OPP_FLAG_TRAINED | DRAM_OPP_FLAG_FIRMWARE_OWNED)) != 0
    }

    #[inline]
    pub const fn is_docked_only(&self) -> bool {
        (self.flags & DRAM_OPP_FLAG_DOCKED_ONLY) != 0
    }
}

/// Complete CRC32-sealed Bootloader -> OS DRAM OPP & Training Table (`DFEMC001`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DramOppTable {
    pub magic: [u8; 8],
    pub version: u32,
    pub struct_size: u32,
    pub platform: u8,
    pub dram_id: u8,
    pub opp_count: u8,
    pub active_opp_idx: u8,
    pub ram_size_mb: u32,
    pub step_khz_nominal: u32,
    pub crc32: u32,
    pub entries: [DramOppEntry; MAX_DRAM_OPPS],
}

impl DramOppTable {
    pub const fn new(
        platform: DramPlatformKind,
        dram_id: u8,
        ram_size_mb: u32,
        step_khz_nominal: u32,
    ) -> Self {
        Self {
            magic: DRAM_OPP_MAGIC,
            version: DRAM_OPP_VERSION,
            struct_size: core::mem::size_of::<Self>() as u32,
            platform: platform as u8,
            dram_id,
            opp_count: 0,
            active_opp_idx: 0,
            ram_size_mb,
            step_khz_nominal,
            crc32: 0,
            entries: [DramOppEntry::zeroed(); MAX_DRAM_OPPS],
        }
    }

    pub fn push_opp(&mut self, entry: DramOppEntry) -> bool {
        let idx = self.opp_count as usize;
        if idx >= MAX_DRAM_OPPS {
            return false;
        }
        self.entries[idx] = entry;
        self.opp_count += 1;
        true
    }

    pub fn compute_crc32(&self) -> u32 {
        let mut copy = *self;
        copy.crc32 = 0;
        let bytes = unsafe {
            core::slice::from_raw_parts(
                (&copy as *const Self) as *const u8,
                core::mem::size_of::<Self>(),
            )
        };
        dram_opp_crc32(bytes)
    }

    pub fn seal(&mut self) {
        self.magic = DRAM_OPP_MAGIC;
        self.version = DRAM_OPP_VERSION;
        self.struct_size = core::mem::size_of::<Self>() as u32;
        self.crc32 = self.compute_crc32();
    }

    pub fn is_valid(&self) -> bool {
        if self.magic != DRAM_OPP_MAGIC
            || self.version != DRAM_OPP_VERSION
            || self.struct_size as usize != core::mem::size_of::<Self>()
            || (self.opp_count as usize) > MAX_DRAM_OPPS
        {
            return false;
        }
        if self.opp_count > 0 && self.active_opp_idx >= self.opp_count {
            return false;
        }
        self.crc32 == self.compute_crc32()
    }

    pub fn usable_count(&self) -> usize {
        let n = (self.opp_count as usize).min(MAX_DRAM_OPPS);
        let mut count = 0;
        let mut i = 0;
        while i < n {
            if self.entries[i].is_usable() {
                count += 1;
            }
            i += 1;
        }
        count
    }

    pub fn active_entry(&self) -> Option<&DramOppEntry> {
        let n = (self.opp_count as usize).min(MAX_DRAM_OPPS);
        let idx = self.active_opp_idx as usize;
        if idx < n {
            Some(&self.entries[idx])
        } else {
            None
        }
    }

    /// Selects the lowest usable OPP whose frequency is `>= target_khz` (or the highest usable OPP
    /// if `target_khz` exceeds all trained entries), honoring `allow_docked`.
    pub fn select_for_target(&self, target_khz: u32, allow_docked: bool) -> Option<(usize, DramOppEntry)> {
        let n = (self.opp_count as usize).min(MAX_DRAM_OPPS);
        let mut best_ge: Option<(usize, DramOppEntry)> = None;
        let mut highest: Option<(usize, DramOppEntry)> = None;
        let mut i = 0;
        while i < n {
            let e = self.entries[i];
            if e.is_usable() && (allow_docked || !e.is_docked_only()) {
                if highest.is_none_or(|(_, h)| e.freq_khz > h.freq_khz) {
                    highest = Some((i, e));
                }
                if e.freq_khz >= target_khz
                    && best_ge.is_none_or(|(_, b)| e.freq_khz < b.freq_khz)
                {
                    best_ge = Some((i, e));
                }
            }
            i += 1;
        }
        best_ge.or(highest)
    }

    pub fn lowest_usable(&self) -> Option<(usize, DramOppEntry)> {
        let n = (self.opp_count as usize).min(MAX_DRAM_OPPS);
        let mut lowest: Option<(usize, DramOppEntry)> = None;
        let mut i = 0;
        while i < n {
            let e = self.entries[i];
            if e.is_usable() && lowest.is_none_or(|(_, l)| e.freq_khz < l.freq_khz) {
                lowest = Some((i, e));
            }
            i += 1;
        }
        lowest
    }
}

/// IEEE 802.3 CRC-32 checksum used to seal [`DramOppTable`].
pub const fn dram_opp_crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    let mut i = 0;
    while i < bytes.len() {
        crc ^= bytes[i] as u32;
        let mut b = 0;
        while b < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            b += 1;
        }
        i += 1;
    }
    !crc
}

/// Writes a CRC32-sealed `DramOppTable` into a mapped handoff buffer.
///
/// # Safety
/// `dst` must be aligned to `align_of::<DramOppTable>()` and writable for at least
/// `size_of::<DramOppTable>()` bytes.
pub unsafe fn write_raw_dram_opp_table(dst: *mut u8, table: &DramOppTable) {
    if dst.is_null() {
        return;
    }
    let mut sealed = *table;
    sealed.seal();
    unsafe {
        write_volatile(dst as *mut DramOppTable, sealed);
    }
}

/// Reads and CRC32-validates a `DramOppTable` from a mapped handoff address.
///
/// # Safety
/// `src` must be aligned to `align_of::<DramOppTable>()` and readable for at least
/// `size_of::<DramOppTable>()` bytes.
pub unsafe fn read_raw_dram_opp_table(src: *const u8) -> Option<DramOppTable> {
    if src.is_null() {
        return None;
    }
    let table = unsafe { read_volatile(src as *const DramOppTable) };
    if table.is_valid() { Some(table) } else { None }
}
