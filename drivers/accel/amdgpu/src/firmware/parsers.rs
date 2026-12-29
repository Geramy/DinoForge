use super::types::*;
use core::mem::size_of;
use kernel_hal::{HalError};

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

