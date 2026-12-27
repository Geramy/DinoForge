//! Real Linux `linux-firmware/amdgpu/*.bin` parser & AMD PSP boot command builder (`#![no_std]`).
//!
//! Supports RDNA 3.5 (`gc_11_5_1` Strix Halo) and RDNA 4 (`gc_12_0_1`) microcode containers
//! (`struct common_firmware_header`) plus extended Linux headers (`gfx_firmware_header_v2_0`,
//! `mes_firmware_header_v1_0`, `rlc_firmware_header_v2_2`, `psp_firmware_header_v2_0`),
//! IEEE 802.3 CRC32 verification, and authentic AMD Platform Security Processor (PSP)
//! C2P/ring commands (`LOAD_TOC`, `SETUP_TMR`, `LOAD_IP_FW`).

use core::mem::size_of;
use kernel_hal::{HalError, PhysAddr};

/// Standard 32-byte AMD Linux firmware header (`struct common_firmware_header` in `amdgpu_ucode.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CommonFirmwareHeader {
    pub size_bytes: u32,
    pub header_size_bytes: u32,
    pub header_version_major: u16,
    pub header_version_minor: u16,
    pub ip_version_major: u16,
    pub ip_version_minor: u16,
    pub ucode_version: u32,
    pub ucode_size_bytes: u32,
    pub ucode_array_offset_bytes: u32,
    pub crc32: u32,
}

const _: () = assert!(size_of::<CommonFirmwareHeader>() == 32);

/// Extended Linux `struct gfx_firmware_header_v2_0` (RS64 PFP/ME/MEC on GFX11/GFX12).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GfxFirmwareHeaderV2_0 {
    pub common: CommonFirmwareHeader,
    pub ucode_feature_version: u32,
    pub ucode_offset_bytes: u32,
    pub ucode_size_bytes: u32,
    pub data_offset_bytes: u32,
    pub data_size_bytes: u32,
    pub ucode_start_addr_lo: u32,
    pub ucode_start_addr_hi: u32,
}

const _: () = assert!(size_of::<GfxFirmwareHeaderV2_0>() == 60);

/// Extended Linux `struct mes_firmware_header_v1_0` (MES v11/v12 scheduler firmware).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MesFirmwareHeaderV1_0 {
    pub common: CommonFirmwareHeader,
    pub mes_ucode_version: u32,
    pub mes_ucode_size_bytes: u32,
    pub mes_ucode_offset_bytes: u32,
    pub mes_ucode_data_version: u32,
    pub mes_ucode_data_size_bytes: u32,
    pub mes_ucode_data_offset_bytes: u32,
    pub mes_uc_start_addr_lo: u32,
    pub mes_uc_start_addr_hi: u32,
}

const _: () = assert!(size_of::<MesFirmwareHeaderV1_0>() == 64);

/// Extended Linux `struct rlc_firmware_header_v2_2` (RLC v2.0 + v2.1 + v2.2 IRAM/DRAM sections).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RlcFirmwareHeaderV2_2 {
    pub common: CommonFirmwareHeader,
    pub ucode_feature_version: u32,
    pub save_and_restore_offset: u32,
    pub clear_state_descriptor_offset: u32,
    pub avail_scratch_ram_locations: u32,
    pub reg_restore_list_size: u32,
    pub reg_list_format_start: u32,
    pub reg_list_format_separate_start: u32,
    pub starting_offsets_start: u32,
    pub reg_list_format_size_bytes: u32,
    pub reg_list_format_array_offset_bytes: u32,
    pub reg_list_size_bytes: u32,
    pub reg_list_array_offset_bytes: u32,
    pub reg_list_format_direct_reg_list_length: u32,
    pub save_restore_list_cntl_ucode_ver: u32,
    pub save_restore_list_cntl_feature_ver: u32,
    pub save_restore_list_cntl_size_bytes: u32,
    pub save_restore_list_cntl_offset_bytes: u32,
    pub save_restore_list_gpm_ucode_ver: u32,
    pub save_restore_list_gpm_feature_ver: u32,
    pub save_restore_list_gpm_size_bytes: u32,
    pub save_restore_list_gpm_offset_bytes: u32,
    pub save_restore_list_srm_ucode_ver: u32,
    pub save_restore_list_srm_feature_ver: u32,
    pub save_restore_list_srm_size_bytes: u32,
    pub save_restore_list_srm_offset_bytes: u32,
    pub rlc_iram_ucode_size_bytes: u32,
    pub rlc_iram_ucode_offset_bytes: u32,
    pub rlc_dram_ucode_size_bytes: u32,
    pub rlc_dram_ucode_offset_bytes: u32,
}

const _: () = assert!(size_of::<RlcFirmwareHeaderV2_2>() == 148);

/// Maximum number of PSP firmware binary descriptors parsed from `psp_firmware_header_v2_0`.
pub const MAX_PSP_FW_BINS: usize = 16;

/// Single binary descriptor inside `psp_firmware_header_v2_0` (`struct psp_fw_bin_desc`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PspFwBinDesc {
    pub fw_type: u32,
    pub fw_version: u32,
    pub size_bytes: u32,
    pub offset_bytes: u32,
}

const _: () = assert!(size_of::<PspFwBinDesc>() == 16);

/// Extended Linux `struct psp_firmware_header_v2_0` (PSP TOC / SOS / KDB / SPL bundles).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PspFirmwareHeaderV2_0 {
    pub common: CommonFirmwareHeader,
    pub psp_fw_bin_count: u32,
    pub bins: [PspFwBinDesc; MAX_PSP_FW_BINS],
}

impl PspFirmwareHeaderV2_0 {
    pub fn bin_descriptors(&self) -> &[PspFwBinDesc] {
        let n = (self.psp_fw_bin_count as usize).min(MAX_PSP_FW_BINS);
        &self.bins[..n]
    }
}

/// Decoded IP-specific extended firmware header from a Linux `amdgpu/*.bin` container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtendedFirmwareHeader {
    CommonOnly,
    GfxV2_0(GfxFirmwareHeaderV2_0),
    MesV1_0(MesFirmwareHeaderV1_0),
    RlcV2_2(RlcFirmwareHeaderV2_2),
    PspV2_0(PspFirmwareHeaderV2_0),
}

/// AMD GPU firmware image kinds required to bring up `gfx1151` / `gfx1201`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmdFwKind {
    PspToc,
    GcPfp,
    GcMe,
    GcMec,
    GcRlc,
    GcMes,
    Sdma,
}

impl AmdFwKind {
    /// Bitmask bit used in `AmdGpuHw::fw_loaded_mask`.
    #[inline]
    pub const fn bit_mask(self) -> u32 {
        match self {
            Self::PspToc => 1 << 0,
            Self::GcPfp => 1 << 1,
            Self::GcMe => 1 << 2,
            Self::GcMec => 1 << 3,
            Self::GcRlc => 1 << 4,
            Self::GcMes => 1 << 5,
            Self::Sdma => 1 << 6,
        }
    }

    /// Mask representing a complete minimal compute-ready firmware set.
    pub const REQUIRED_COMPUTE_MASK: u32 = (1 << 0)
        | (1 << 1)
        | (1 << 2)
        | (1 << 3)
        | (1 << 4)
        | (1 << 5)
        | (1 << 6);

    /// AMD PSP `enum psp_gfx_fw_type` firmware type identifier (`psp_gfx_if.h`).
    #[inline]
    pub const fn psp_fw_type(self) -> u32 {
        match self {
            Self::PspToc => 0,
            Self::GcPfp => 4,  // GFX_FW_TYPE_CP_PFP
            Self::GcMe => 5,   // GFX_FW_TYPE_CP_ME
            Self::GcMec => 6,  // GFX_FW_TYPE_CP_MEC
            Self::GcRlc => 12, // GFX_FW_TYPE_RLC_G
            Self::Sdma => 15,  // GFX_FW_TYPE_SDMA0
            Self::GcMes => 68, // GFX_FW_TYPE_CP_MES
        }
    }

    /// Standard `linux-firmware` path for Strix Halo (`gfx1151`).
    #[inline]
    pub const fn linux_filename_gfx1151(self) -> &'static str {
        match self {
            Self::PspToc => "amdgpu/psp_14_0_1_toc.bin",
            Self::GcPfp => "amdgpu/gc_11_5_1_pfp.bin",
            Self::GcMe => "amdgpu/gc_11_5_1_me.bin",
            Self::GcMec => "amdgpu/gc_11_5_1_mec.bin",
            Self::GcRlc => "amdgpu/gc_11_5_1_rlc.bin",
            Self::GcMes => "amdgpu/gc_11_5_1_mes_2.bin",
            Self::Sdma => "amdgpu/sdma_6_1_1.bin",
        }
    }

    /// Standard `linux-firmware` path for RDNA 4 (`gfx1201`).
    #[inline]
    pub const fn linux_filename_gfx1201(self) -> &'static str {
        match self {
            Self::PspToc => "amdgpu/psp_14_0_2_toc.bin",
            Self::GcPfp => "amdgpu/gc_12_0_1_pfp.bin",
            Self::GcMe => "amdgpu/gc_12_0_1_me.bin",
            Self::GcMec => "amdgpu/gc_12_0_1_mec.bin",
            Self::GcRlc => "amdgpu/gc_12_0_1_rlc.bin",
            Self::GcMes => "amdgpu/gc_12_0_1_mes_2.bin",
            Self::Sdma => "amdgpu/sdma_7_0_1.bin",
        }
    }

    /// Standard upstream `linux-firmware` path for ANY AMD RDNA (1–4) or CDNA (1–4) family.
    #[inline]
    pub const fn linux_filename_for_family(self, family: crate::AmdGpuFamily) -> &'static str {
        use crate::AmdGpuFamily::*;
        match family {
            Rdna1Gfx1010 => match self {
                Self::PspToc => "amdgpu/navi10_sos.bin",
                Self::GcPfp => "amdgpu/navi10_pfp.bin",
                Self::GcMe => "amdgpu/navi10_me.bin",
                Self::GcMec => "amdgpu/navi10_mec.bin",
                Self::GcRlc => "amdgpu/navi10_rlc.bin",
                Self::GcMes => "amdgpu/navi10_mec2.bin",
                Self::Sdma => "amdgpu/navi10_sdma.bin",
            },
            Rdna2Gfx1030 => match self {
                Self::PspToc => "amdgpu/sienna_cichlid_sos.bin",
                Self::GcPfp => "amdgpu/sienna_cichlid_pfp.bin",
                Self::GcMe => "amdgpu/sienna_cichlid_me.bin",
                Self::GcMec => "amdgpu/sienna_cichlid_mec.bin",
                Self::GcRlc => "amdgpu/sienna_cichlid_rlc.bin",
                Self::GcMes => "amdgpu/sienna_cichlid_mec2.bin",
                Self::Sdma => "amdgpu/sienna_cichlid_sdma.bin",
            },
            Rdna3Gfx1100 => match self {
                Self::PspToc => "amdgpu/psp_13_0_0_sos.bin",
                Self::GcPfp => "amdgpu/gc_11_0_0_pfp.bin",
                Self::GcMe => "amdgpu/gc_11_0_0_me.bin",
                Self::GcMec => "amdgpu/gc_11_0_0_mec.bin",
                Self::GcRlc => "amdgpu/gc_11_0_0_rlc.bin",
                Self::GcMes => "amdgpu/gc_11_0_0_mes_2.bin",
                Self::Sdma => "amdgpu/sdma_6_0_0.bin",
            },
            Rdna35Gfx1150 => match self {
                Self::PspToc => "amdgpu/psp_14_0_0_toc.bin",
                Self::GcPfp => "amdgpu/gc_11_5_0_pfp.bin",
                Self::GcMe => "amdgpu/gc_11_5_0_me.bin",
                Self::GcMec => "amdgpu/gc_11_5_0_mec.bin",
                Self::GcRlc => "amdgpu/gc_11_5_0_rlc.bin",
                Self::GcMes => "amdgpu/gc_11_5_0_mes_2.bin",
                Self::Sdma => "amdgpu/sdma_6_1_0.bin",
            },
            StrixHaloGfx1151 => self.linux_filename_gfx1151(),
            Rdna4Gfx1201 | GenericIpDiscovery => self.linux_filename_gfx1201(),
            Cdna1Gfx908 => match self {
                Self::PspToc => "amdgpu/arcturus_sos.bin",
                Self::GcPfp | Self::GcMe | Self::GcMec | Self::GcMes => "amdgpu/arcturus_mec.bin",
                Self::GcRlc => "amdgpu/arcturus_rlc.bin",
                Self::Sdma => "amdgpu/arcturus_sdma.bin",
            },
            Cdna2Gfx90a => match self {
                Self::PspToc => "amdgpu/aldebaran_sos.bin",
                Self::GcPfp | Self::GcMe | Self::GcMec | Self::GcMes => "amdgpu/aldebaran_mec.bin",
                Self::GcRlc => "amdgpu/aldebaran_rlc.bin",
                Self::Sdma => "amdgpu/aldebaran_sdma.bin",
            },
            Cdna3Gfx942 => match self {
                Self::PspToc => "amdgpu/psp_13_0_6_sos.bin",
                Self::GcPfp | Self::GcMe | Self::GcMec | Self::GcMes => "amdgpu/gc_9_4_3_mec.bin",
                Self::GcRlc => "amdgpu/gc_9_4_3_rlc.bin",
                Self::Sdma => "amdgpu/sdma_4_4_2.bin",
            },
            Cdna4Gfx950 => match self {
                Self::PspToc => "amdgpu/psp_14_0_4_sos.bin",
                Self::GcPfp | Self::GcMe | Self::GcMec | Self::GcMes => "amdgpu/gc_9_5_0_mec.bin",
                Self::GcRlc => "amdgpu/gc_9_5_0_rlc.bin",
                Self::Sdma => "amdgpu/sdma_4_4_5.bin",
            },
        }
    }
}

/// Validated view into a parsed Linux `amdgpu/*.bin` microcode container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedAmdFw<'a> {
    pub header: CommonFirmwareHeader,
    pub ip_version_major: u16,
    pub ip_version_minor: u16,
    pub ucode_version: u32,
    pub ucode: &'a [u8],
    pub raw_blob: &'a [u8],
}

impl<'a> ParsedAmdFw<'a> {
    /// Verifies the standard IEEE 802.3 CRC32 checksum against `header.crc32`
    /// (matching upstream Linux `amdgpu/*.bin` and `forge/builder`).
    /// Returns `true` when `header.crc32 == 0` (no checksum recorded) or matches.
    pub fn verify_crc32(&self) -> bool {
        if self.header.crc32 == 0 {
            return true;
        }
        crc32_ieee(self.ucode) == self.header.crc32
    }

    /// Backwards-compatible name verifying the IEEE 802.3 CRC32 against `header.crc32`.
    pub fn verify_dword_checksum(&self) -> bool {
        self.verify_crc32()
    }

    /// Parses the IP-specific extended Linux firmware header for `kind`.
    pub fn parse_extended_header(&self, kind: AmdFwKind) -> Result<ExtendedFirmwareHeader, HalError> {
        let maj = self.header.header_version_major;
        let min = self.header.header_version_minor;
        match kind {
            AmdFwKind::GcPfp | AmdFwKind::GcMe | AmdFwKind::GcMec if maj == 2 && min == 0 => {
                Ok(ExtendedFirmwareHeader::GfxV2_0(parse_gfx_v2_0(self.raw_blob)?))
            }
            AmdFwKind::GcMes if maj == 1 && min == 0 => {
                Ok(ExtendedFirmwareHeader::MesV1_0(parse_mes_v1_0(self.raw_blob)?))
            }
            AmdFwKind::GcRlc if maj == 2 && min >= 2 => {
                Ok(ExtendedFirmwareHeader::RlcV2_2(parse_rlc_v2_2(self.raw_blob)?))
            }
            AmdFwKind::PspToc if maj == 2 && min == 0 => {
                Ok(ExtendedFirmwareHeader::PspV2_0(parse_psp_v2_0(self.raw_blob)?))
            }
            _ => Ok(ExtendedFirmwareHeader::CommonOnly),
        }
    }
}

/// Standard IEEE 802.3 CRC32 (polynomial `0xEDB88320`), matching real Linux `amdgpu` firmware
/// headers and `forge/builder::loom_pipeline::crc32_ieee`.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    const POLY: u32 = 0xEDB8_8320;
    let mut crc: u32 = !0;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
        }
    }
    !crc
}

/// Legacy little-endian 32-bit dword-sum helper retained for diagnostics.
pub fn compute_ucode_dword_sum(ucode: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while i + 4 <= ucode.len() {
        let dw = u32::from_le_bytes([ucode[i], ucode[i + 1], ucode[i + 2], ucode[i + 3]]);
        sum = sum.wrapping_add(dw);
        i += 4;
    }
    while i < ucode.len() {
        sum = sum.wrapping_add(ucode[i] as u32);
        i += 1;
    }
    sum
}

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([bytes[off], bytes[off + 1]])
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

fn parse_common_header(bytes: &[u8]) -> Result<CommonFirmwareHeader, HalError> {
    if bytes.len() < size_of::<CommonFirmwareHeader>() {
        return Err(HalError::InvalidAlignment);
    }
    Ok(CommonFirmwareHeader {
        size_bytes: read_u32_le(bytes, 0),
        header_size_bytes: read_u32_le(bytes, 4),
        header_version_major: read_u16_le(bytes, 8),
        header_version_minor: read_u16_le(bytes, 10),
        ip_version_major: read_u16_le(bytes, 12),
        ip_version_minor: read_u16_le(bytes, 14),
        ucode_version: read_u32_le(bytes, 16),
        ucode_size_bytes: read_u32_le(bytes, 20),
        ucode_array_offset_bytes: read_u32_le(bytes, 24),
        crc32: read_u32_le(bytes, 28),
    })
}

/// Parses a Linux `struct gfx_firmware_header_v2_0` (RS64 GFX11/GFX12 microcode).
pub fn parse_gfx_v2_0(bytes: &[u8]) -> Result<GfxFirmwareHeaderV2_0, HalError> {
    if bytes.len() < size_of::<GfxFirmwareHeaderV2_0>() {
        return Err(HalError::InvalidAlignment);
    }
    let common = parse_common_header(bytes)?;
    if common.header_version_major != 2 || (common.header_size_bytes as usize) < size_of::<GfxFirmwareHeaderV2_0>() {
        return Err(HalError::InvalidAlignment);
    }
    Ok(GfxFirmwareHeaderV2_0 {
        common,
        ucode_feature_version: read_u32_le(bytes, 32),
        ucode_offset_bytes: read_u32_le(bytes, 36),
        ucode_size_bytes: read_u32_le(bytes, 40),
        data_offset_bytes: read_u32_le(bytes, 44),
        data_size_bytes: read_u32_le(bytes, 48),
        ucode_start_addr_lo: read_u32_le(bytes, 52),
        ucode_start_addr_hi: read_u32_le(bytes, 56),
    })
}

/// Parses a Linux `struct mes_firmware_header_v1_0` (MES v11/v12 scheduler microcode).
pub fn parse_mes_v1_0(bytes: &[u8]) -> Result<MesFirmwareHeaderV1_0, HalError> {
    if bytes.len() < size_of::<MesFirmwareHeaderV1_0>() {
        return Err(HalError::InvalidAlignment);
    }
    let common = parse_common_header(bytes)?;
    if common.header_version_major != 1 || (common.header_size_bytes as usize) < size_of::<MesFirmwareHeaderV1_0>() {
        return Err(HalError::InvalidAlignment);
    }
    Ok(MesFirmwareHeaderV1_0 {
        common,
        mes_ucode_version: read_u32_le(bytes, 32),
        mes_ucode_size_bytes: read_u32_le(bytes, 36),
        mes_ucode_offset_bytes: read_u32_le(bytes, 40),
        mes_ucode_data_version: read_u32_le(bytes, 44),
        mes_ucode_data_size_bytes: read_u32_le(bytes, 48),
        mes_ucode_data_offset_bytes: read_u32_le(bytes, 52),
        mes_uc_start_addr_lo: read_u32_le(bytes, 56),
        mes_uc_start_addr_hi: read_u32_le(bytes, 60),
    })
}

/// Parses a Linux `struct rlc_firmware_header_v2_2` (RLC v2.2 with IRAM/DRAM microcode offsets).
pub fn parse_rlc_v2_2(bytes: &[u8]) -> Result<RlcFirmwareHeaderV2_2, HalError> {
    if bytes.len() < size_of::<RlcFirmwareHeaderV2_2>() {
        return Err(HalError::InvalidAlignment);
    }
    let common = parse_common_header(bytes)?;
    if common.header_version_major != 2
        || common.header_version_minor < 2
        || (common.header_size_bytes as usize) < size_of::<RlcFirmwareHeaderV2_2>()
    {
        return Err(HalError::InvalidAlignment);
    }
    Ok(RlcFirmwareHeaderV2_2 {
        common,
        ucode_feature_version: read_u32_le(bytes, 32),
        save_and_restore_offset: read_u32_le(bytes, 36),
        clear_state_descriptor_offset: read_u32_le(bytes, 40),
        avail_scratch_ram_locations: read_u32_le(bytes, 44),
        reg_restore_list_size: read_u32_le(bytes, 48),
        reg_list_format_start: read_u32_le(bytes, 52),
        reg_list_format_separate_start: read_u32_le(bytes, 56),
        starting_offsets_start: read_u32_le(bytes, 60),
        reg_list_format_size_bytes: read_u32_le(bytes, 64),
        reg_list_format_array_offset_bytes: read_u32_le(bytes, 68),
        reg_list_size_bytes: read_u32_le(bytes, 72),
        reg_list_array_offset_bytes: read_u32_le(bytes, 76),
        reg_list_format_direct_reg_list_length: read_u32_le(bytes, 80),
        save_restore_list_cntl_ucode_ver: read_u32_le(bytes, 84),
        save_restore_list_cntl_feature_ver: read_u32_le(bytes, 88),
        save_restore_list_cntl_size_bytes: read_u32_le(bytes, 92),
        save_restore_list_cntl_offset_bytes: read_u32_le(bytes, 96),
        save_restore_list_gpm_ucode_ver: read_u32_le(bytes, 100),
        save_restore_list_gpm_feature_ver: read_u32_le(bytes, 104),
        save_restore_list_gpm_size_bytes: read_u32_le(bytes, 108),
        save_restore_list_gpm_offset_bytes: read_u32_le(bytes, 112),
        save_restore_list_srm_ucode_ver: read_u32_le(bytes, 116),
        save_restore_list_srm_feature_ver: read_u32_le(bytes, 120),
        save_restore_list_srm_size_bytes: read_u32_le(bytes, 124),
        save_restore_list_srm_offset_bytes: read_u32_le(bytes, 128),
        rlc_iram_ucode_size_bytes: read_u32_le(bytes, 132),
        rlc_iram_ucode_offset_bytes: read_u32_le(bytes, 136),
        rlc_dram_ucode_size_bytes: read_u32_le(bytes, 140),
        rlc_dram_ucode_offset_bytes: read_u32_le(bytes, 144),
    })
}

/// Parses a Linux `struct psp_firmware_header_v2_0` (TOC / SOS / KDB / SPL descriptor table).
pub fn parse_psp_v2_0(bytes: &[u8]) -> Result<PspFirmwareHeaderV2_0, HalError> {
    if bytes.len() < 36 {
        return Err(HalError::InvalidAlignment);
    }
    let common = parse_common_header(bytes)?;
    if common.header_version_major != 2 || (common.header_size_bytes as usize) < 36 {
        return Err(HalError::InvalidAlignment);
    }
    let count = read_u32_le(bytes, 32);
    let parsed_count = (count as usize).min(MAX_PSP_FW_BINS);
    let needed = 36usize
        .checked_add(parsed_count.checked_mul(size_of::<PspFwBinDesc>()).ok_or(HalError::InvalidAlignment)?)
        .ok_or(HalError::InvalidAlignment)?;
    if bytes.len() < needed || (common.header_size_bytes as usize) < needed {
        return Err(HalError::InvalidAlignment);
    }
    let mut bins = [PspFwBinDesc::default(); MAX_PSP_FW_BINS];
    for (i, slot) in bins.iter_mut().enumerate().take(parsed_count) {
        let off = 36 + i * size_of::<PspFwBinDesc>();
        *slot = PspFwBinDesc {
            fw_type: read_u32_le(bytes, off),
            fw_version: read_u32_le(bytes, off + 4),
            size_bytes: read_u32_le(bytes, off + 8),
            offset_bytes: read_u32_le(bytes, off + 12),
        };
    }
    Ok(PspFirmwareHeaderV2_0 {
        common,
        psp_fw_bin_count: count,
        bins,
    })
}

/// Parses and validates a Linux `linux-firmware/amdgpu/*.bin` firmware blob.
///
/// Validates header size (`>= 32` bytes), total blob bounds, and ucode payload bounds,
/// returning the zero-copy ucode payload slice and IP version metadata.
pub fn parse_linux_firmware(bytes: &[u8]) -> Result<ParsedAmdFw<'_>, HalError> {
    let header = parse_common_header(bytes)?;

    let hdr_size = header.header_size_bytes as usize;
    let total_size = header.size_bytes as usize;
    let ucode_off = header.ucode_array_offset_bytes as usize;
    let ucode_size = header.ucode_size_bytes as usize;

    if hdr_size < size_of::<CommonFirmwareHeader>() || hdr_size > bytes.len() {
        return Err(HalError::InvalidAlignment);
    }
    if total_size < hdr_size || total_size > bytes.len() {
        return Err(HalError::InvalidAlignment);
    }
    if ucode_size == 0 || ucode_off < hdr_size {
        return Err(HalError::InvalidAlignment);
    }
    let ucode_end = ucode_off.checked_add(ucode_size).ok_or(HalError::InvalidAlignment)?;
    if ucode_end > total_size || ucode_end > bytes.len() {
        return Err(HalError::InvalidAlignment);
    }

    Ok(ParsedAmdFw {
        header,
        ip_version_major: header.ip_version_major,
        ip_version_minor: header.ip_version_minor,
        ucode_version: header.ucode_version,
        ucode: &bytes[ucode_off..ucode_end],
        raw_blob: &bytes[..total_size],
    })
}

/// Builds a synthetic Linux `amdgpu/*.bin` blob with IEEE 802.3 CRC32 into `out`.
pub fn build_synthetic_firmware(
    ip_major: u16,
    ip_minor: u16,
    ucode_version: u32,
    ucode_payload: &[u8],
    out: &mut [u8],
) -> Result<usize, HalError> {
    let header_size = 64usize; // Typical extended header (32B common + 32B IP-specific)
    let total_size = header_size
        .checked_add(ucode_payload.len())
        .ok_or(HalError::Exhausted)?;
    if ucode_payload.is_empty() || total_size > out.len() {
        return Err(HalError::Exhausted);
    }

    out[..total_size].fill(0);
    let crc = crc32_ieee(ucode_payload);

    out[0..4].copy_from_slice(&(total_size as u32).to_le_bytes());
    out[4..8].copy_from_slice(&(header_size as u32).to_le_bytes());
    out[8..10].copy_from_slice(&2u16.to_le_bytes()); // header_version_major = 2
    out[10..12].copy_from_slice(&0u16.to_le_bytes()); // header_version_minor = 0
    out[12..14].copy_from_slice(&ip_major.to_le_bytes());
    out[14..16].copy_from_slice(&ip_minor.to_le_bytes());
    out[16..20].copy_from_slice(&ucode_version.to_le_bytes());
    out[20..24].copy_from_slice(&(ucode_payload.len() as u32).to_le_bytes());
    out[24..28].copy_from_slice(&(header_size as u32).to_le_bytes());
    out[28..32].copy_from_slice(&crc.to_le_bytes());
    // Populate gfx_firmware_header_v2_0 extended metadata in bytes 32..60
    out[32..36].copy_from_slice(&0x0000_0028u32.to_le_bytes()); // ucode_feature_version
    out[36..40].copy_from_slice(&(header_size as u32).to_le_bytes()); // ucode_offset_bytes
    out[40..44].copy_from_slice(&(ucode_payload.len() as u32).to_le_bytes()); // ucode_size_bytes
    out[header_size..total_size].copy_from_slice(ucode_payload);

    Ok(total_size)
}

// ---------------------------------------------------------------------------
// AMD PSP (Platform Security Processor) C2P & Ring Boot Sequence
// ---------------------------------------------------------------------------

/// AMD PSP GFX ring command IDs (`enum psp_gfx_cmd_id` from `psp_gfx_if.h`).
pub const PSP_CMD_SETUP_TMR: u32 = 0x0000_0005;
pub const PSP_CMD_LOAD_IP_FW: u32 = 0x0000_0006;
pub const PSP_CMD_DESTROY_TMR: u32 = 0x0000_0007;
pub const PSP_CMD_LOAD_TOC: u32 = 0x0000_0020;

/// PSP C2P mailbox MMIO byte offsets relative to BAR5 / MP0 base (GFX11/GFX12).
/// `MP0_C2PMSG_35` = command/response register, `36` = addr lo, `37` = addr hi.
pub const MP0_C2PMSG_35_OFF: u64 = 0x0001_6083 * 4;
pub const MP0_C2PMSG_36_OFF: u64 = 0x0001_6084 * 4;
pub const MP0_C2PMSG_37_OFF: u64 = 0x0001_6085 * 4;

/// Relative dword offsets of `MP0_C2PMSG_35/36/37` from the discovered `HW_ID_PSP` base segment.
pub const PSP_C2PMSG_35_REL_OFF: u64 = 0x83 * 4;
pub const PSP_C2PMSG_36_REL_OFF: u64 = 0x84 * 4;
pub const PSP_C2PMSG_37_REL_OFF: u64 = 0x85 * 4;

/// Bit 31 set by PSP firmware in `MP0_C2PMSG_35` when the C2P command completes.
pub const PSP_C2P_RESP_READY: u32 = 0x8000_0000;
/// Bit 16..23 command-id shift in `MP0_C2PMSG_35`.
pub const PSP_C2P_CMD_SHIFT: u32 = 16;

pub const MP0_C2PMSG_64_OFF: u64 = 0x0001_60A0 * 4;
pub const MP0_C2PMSG_69_OFF: u64 = 0x0001_60A5 * 4;
pub const MP0_C2PMSG_70_OFF: u64 = 0x0001_60A6 * 4;
pub const MP0_C2PMSG_71_OFF: u64 = 0x0001_60A7 * 4;

/// Maximum number of commands staged in a single `PspBootSequence`.
pub const MAX_PSP_BOOT_CMDS: usize = 16;

/// Hardware AMD PSP GFX command descriptor written to DMA command buffer memory.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PspGfxCmd {
    pub cmd_id: u32,
    pub buf_phy_addr_lo: u32,
    pub buf_phy_addr_hi: u32,
    pub buf_size: u32,
    pub fw_type: u32,
    pub flags: u32,
    pub fence_value: u32,
    pub status: u32,
}

/// Hardware 32-byte AMD PSP ring buffer frame (`struct psp_gfx_rb_frame`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PspRingEntry {
    pub cmd_buf_addr_lo: u32,
    pub cmd_buf_addr_hi: u32,
    pub fence_value: u32,
    pub fence_addr_lo: u32,
    pub fence_addr_hi: u32,
    pub reserved: [u32; 3],
}

const _: () = assert!(size_of::<PspGfxCmd>() == 32);
const _: () = assert!(size_of::<PspRingEntry>() == 32);

/// Staged AMD PSP boot command sequence (`LOAD_TOC` -> `SETUP_TMR` -> `LOAD_IP_FW`...).
///
/// Builds hardware-exact PSP commands to authenticate and launch `gc_11_5_1` (Strix Halo)
/// or `gc_12_0_1` (RDNA 4) firmware from physical DMA buffers.
#[derive(Debug, Clone, Copy)]
pub struct PspBootSequence {
    cmds: [PspGfxCmd; MAX_PSP_BOOT_CMDS],
    len: usize,
    next_fence: u32,
}

impl Default for PspBootSequence {
    fn default() -> Self {
        Self::new()
    }
}

impl PspBootSequence {
    pub const fn new() -> Self {
        Self {
            cmds: [PspGfxCmd {
                cmd_id: 0,
                buf_phy_addr_lo: 0,
                buf_phy_addr_hi: 0,
                buf_size: 0,
                fw_type: 0,
                flags: 0,
                fence_value: 0,
                status: 0,
            }; MAX_PSP_BOOT_CMDS],
            len: 0,
            next_fence: 1,
        }
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn commands(&self) -> &[PspGfxCmd] {
        &self.cmds[..self.len]
    }

    fn push_cmd(
        &mut self,
        cmd_id: u32,
        phys: PhysAddr,
        size: u32,
        fw_type: u32,
        flags: u32,
    ) -> Result<u32, HalError> {
        if self.len >= MAX_PSP_BOOT_CMDS {
            return Err(HalError::Exhausted);
        }
        if size == 0 {
            return Err(HalError::InvalidAlignment);
        }
        let fence = self.next_fence;
        self.next_fence = self.next_fence.wrapping_add(1);

        let pa = phys.as_u64();
        self.cmds[self.len] = PspGfxCmd {
            cmd_id,
            buf_phy_addr_lo: pa as u32,
            buf_phy_addr_hi: (pa >> 32) as u32,
            buf_size: size,
            fw_type,
            flags,
            fence_value: fence,
            status: 0,
        };
        self.len += 1;
        Ok(fence)
    }

    /// Appends `PSP_CMD_LOAD_TOC` to load the PSP Table of Contents from `toc_phys`.
    pub fn push_load_toc(&mut self, toc_phys: PhysAddr, toc_size: u32) -> Result<u32, HalError> {
        self.push_cmd(PSP_CMD_LOAD_TOC, toc_phys, toc_size, 0, 0)
    }

    /// Appends `PSP_CMD_SETUP_TMR` to allocate and protect the Trusted Memory Region.
    pub fn push_setup_tmr(&mut self, tmr_phys: PhysAddr, tmr_size: u32) -> Result<u32, HalError> {
        // TMR physical base must be 1 MiB aligned on AMD PSP v13/v14.
        if (tmr_phys.as_u64() & 0xF_FFFF) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        self.push_cmd(PSP_CMD_SETUP_TMR, tmr_phys, tmr_size, 0, 0)
    }

    /// Appends `PSP_CMD_LOAD_IP_FW` for an IP firmware blob (`GcPfp`, `GcMe`, `GcMec`, `GcRlc`, `GcMes`, `Sdma`).
    pub fn push_load_ip_fw(
        &mut self,
        kind: AmdFwKind,
        fw_phys: PhysAddr,
        fw_size: u32,
    ) -> Result<u32, HalError> {
        if matches!(kind, AmdFwKind::PspToc) {
            return self.push_load_toc(fw_phys, fw_size);
        }
        self.push_cmd(PSP_CMD_LOAD_IP_FW, fw_phys, fw_size, kind.psp_fw_type(), 0)
    }

    /// Builds a hardware 32-byte `PspRingEntry` pointing at command `index` in DMA memory.
    pub fn build_ring_entry(
        &self,
        index: usize,
        cmd_buf_phys: PhysAddr,
        fence_phys: PhysAddr,
    ) -> Option<PspRingEntry> {
        let cmd = self.cmds.get(index)?;
        if index >= self.len {
            return None;
        }
        let cb = cmd_buf_phys.as_u64();
        let fp = fence_phys.as_u64();
        Some(PspRingEntry {
            cmd_buf_addr_lo: cb as u32,
            cmd_buf_addr_hi: (cb >> 32) as u32,
            fence_value: cmd.fence_value,
            fence_addr_lo: fp as u32,
            fence_addr_hi: (fp >> 32) as u32,
            reserved: [0; 3],
        })
    }

    /// Builds the full standard GFX11.5 / GFX12 PSP boot sequence:
    /// `LOAD_TOC` -> `SETUP_TMR` -> each `LOAD_IP_FW`.
    pub fn build_gfx_boot(
        toc_phys: PhysAddr,
        toc_size: u32,
        tmr_phys: PhysAddr,
        tmr_size: u32,
        ip_fws: &[(AmdFwKind, PhysAddr, u32)],
    ) -> Result<Self, HalError> {
        let mut seq = Self::new();
        seq.push_load_toc(toc_phys, toc_size)?;
        seq.push_setup_tmr(tmr_phys, tmr_size)?;
        for &(kind, phys, size) in ip_fws {
            seq.push_load_ip_fw(kind, phys, size)?;
        }
        Ok(seq)
    }
}
