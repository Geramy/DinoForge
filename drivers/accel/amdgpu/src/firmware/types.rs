use super::parsers::{crc32_ieee, parse_gfx_v2_0, parse_mes_v1_0, parse_psp_v2_0, parse_rlc_v2_2};
use core::mem::size_of;
use kernel_hal::{HalError};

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

