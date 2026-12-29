use crate::profiles::{NpuChipDescriptor, NpuFirmwareFormat};
use kernel_hal::{HalError, PhysAddr};

/// Minimum valid NPU firmware header size in bytes.
pub const NPU_FW_MIN_HEADER_BYTES: usize = 32;
/// Maximum tracked VMO -> IOVA mappings inside `UniversalNpuHw`.
pub const NPU_MAX_IOVA_MAPPINGS: usize = 32;
/// Maximum command packets recorded in the submission shadow ring.
pub const NPU_CMD_RING_DEPTH: usize = 32;

/// Recognized 4-byte firmware header magics.
pub const MAGIC_AMD_XDNA: [u8; 4] = *b"XDNA";
pub const MAGIC_AMD_XCLBIN: [u8; 4] = *b"xclb";
pub const MAGIC_ELF: [u8; 4] = *b"\x7FELF";
pub const MAGIC_APPLE_ANE5: [u8; 4] = *b"ANE5";
pub const MAGIC_APPLE_IM4P: [u8; 4] = *b"IM4P";
pub const MAGIC_MACHO_64_LE: [u8; 4] = [0xCF, 0xFA, 0xED, 0xFE];
pub const MAGIC_QCOM_MBN0: [u8; 4] = *b"MBN0";

/// RTKit ANE command opcode encoded in bits `[59:52]` of `msg0`.
pub const ANE_RTKIT_OP_SUBMIT: u8 = 0x10;
pub const ANE_RTKIT_OP_COMPLETE: u8 = 0x11;
pub const ANE_RTKIT_OP_FW_BOOT: u8 = 0x12;

/// Validated metadata extracted from an NPU firmware header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NpuFirmwareInfo {
    pub format: NpuFirmwareFormat,
    pub magic: [u8; 4],
    pub version_major: u16,
    pub version_minor: u16,
    pub image_size_bytes: u32,
    pub entry_offset: u32,
}

/// Active VMO -> device IOVA mapping entry tracked by `UniversalNpuHw`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NpuIovaMapping {
    pub dev_iova: u64,
    pub phys_base: PhysAddr,
    pub len_bytes: usize,
    pub writable: bool,
}

/// Recorded NPU command packet submission entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NpuSubmittedPacket {
    pub queue_id: u16,
    pub cmd_iova: u64,
    pub cmd_len: u32,
    pub signal_fence: u64,
}

impl NpuSubmittedPacket {
    pub const EMPTY: Self = Self {
        queue_id: 0,
        cmd_iova: 0,
        cmd_len: 0,
        signal_fence: 0,
    };
}

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([bytes[off], bytes[off + 1]])
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

/// Validates an NPU firmware image header against the target chip's `NpuFirmwareFormat`.
///
/// Header layout (32 bytes minimum, little-endian):
/// - `0x00..0x04`: format magic (`XDNA`/`xclb`/`\x7FELF`, `ANE5`/`IM4P`/`\xCF\xFA\xED\xFE`, or `\x7FELF`/`MBN0`)
/// - `0x04..0x06`: `version_major`
/// - `0x06..0x08`: `version_minor`
/// - `0x08..0x0C`: `image_size_bytes` (must be `>= 32` and `<= bytes.len()`; `0` defaults to `bytes.len()`)
/// - `0x0C..0x10`: `entry_offset` (must be `< image_size_bytes`)
pub fn validate_firmware_header(
    desc: &NpuChipDescriptor,
    bytes: &[u8],
) -> Result<NpuFirmwareInfo, HalError> {
    if bytes.len() < NPU_FW_MIN_HEADER_BYTES {
        return Err(HalError::InvalidAlignment);
    }
    let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
    let magic_ok = match desc.fw_format {
        NpuFirmwareFormat::AmdXdnaSbin => {
            magic == MAGIC_AMD_XDNA || magic == MAGIC_AMD_XCLBIN || magic == MAGIC_ELF
        }
        NpuFirmwareFormat::AppleAneMachO => {
            magic == MAGIC_APPLE_ANE5 || magic == MAGIC_APPLE_IM4P || magic == MAGIC_MACHO_64_LE
        }
        NpuFirmwareFormat::QualcommCdspMbn => magic == MAGIC_ELF || magic == MAGIC_QCOM_MBN0,
    };
    if !magic_ok {
        return Err(HalError::Unsupported);
    }

    let version_major = read_u16_le(bytes, 0x04);
    let version_minor = read_u16_le(bytes, 0x06);
    let raw_size = read_u32_le(bytes, 0x08);
    let image_size_bytes = if raw_size == 0 {
        bytes.len() as u32
    } else {
        raw_size
    };
    let entry_offset = read_u32_le(bytes, 0x0C);

    if (image_size_bytes as usize) < NPU_FW_MIN_HEADER_BYTES
        || (image_size_bytes as usize) > bytes.len()
        || entry_offset >= image_size_bytes
    {
        return Err(HalError::InvalidAlignment);
    }

    Ok(NpuFirmwareInfo {
        format: desc.fw_format,
        magic,
        version_major,
        version_minor,
        image_size_bytes,
        entry_offset,
    })
}

