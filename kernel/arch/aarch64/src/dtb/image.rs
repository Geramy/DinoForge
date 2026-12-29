//! ARM64 Linux `Image` (`ARMd`) 64-byte boot handoff header parser/serializer.

use kernel_hal::HalError;

/// ARM64 Linux `Image` header magic (`"ARM\x64"` / `"ARMd"` in little-endian).
pub const ARM64_IMAGE_MAGIC: u32 = 0x644D_5241;
/// Size of the standard ARM64 Linux `Image` boot header in bytes.
pub const ARM64_IMAGE_HEADER_SIZE: usize = 64;
/// Standard AArch64 `b #0x40` instruction skipping the 64-byte header into `_start`.
pub const ARM64_BRANCH_OVER_HEADER: u32 = 0x1400_0010;
/// Default ARM64 kernel load offset from 2 MiB-aligned RAM base (512 KiB).
pub const ARM64_DEFAULT_TEXT_OFFSET: u64 = 0x0008_0000;
/// ARM64 `flags` bit 0 = 0 (little-endian kernel).
pub const ARM64_FLAG_LITTLE_ENDIAN: u64 = 0;
/// ARM64 `flags` bits 2..1 = 0b01 (4 KiB base pages).
pub const ARM64_FLAG_PAGE_SIZE_4K: u64 = 1 << 1;
/// ARM64 `flags` bit 3 = 1 (kernel may be placed anywhere in physical RAM).
pub const ARM64_FLAG_PHYS_PLACEMENT_ANY: u64 = 1 << 3;
/// Standard Qualcomm/Android ABL flags (`0x0A`: little-endian, 4 KiB pages, flexible placement).
pub const ARM64_DEFAULT_FLAGS: u64 =
    ARM64_FLAG_LITTLE_ENDIAN | ARM64_FLAG_PAGE_SIZE_4K | ARM64_FLAG_PHYS_PLACEMENT_ANY;

/// Standard 64-byte ARM64 Linux `Image` header required by Qualcomm ABL (`fastboot boot`),
/// U-Boot `booti`, and Linux-protocol ARM64 bootloaders.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arm64LinuxImageHeader {
    /// Executable branch instruction (`b #0x40` -> jumps past this 64-byte header).
    pub code0: u32,
    /// Secondary instruction word (typically `0` or `nop`).
    pub code1: u32,
    /// Kernel load offset from RAM base (little-endian).
    pub text_offset: u64,
    /// Effective size of kernel image in memory (little-endian).
    pub image_size: u64,
    /// Kernel flags: bit 0 endianness (0=LE), bits 2..1 page size (1=4K), bit 3 placement (1=any).
    pub flags: u64,
    pub res2: u64,
    pub res3: u64,
    pub res4: u64,
    /// Magic number `0x644D5241` (`"ARMd"`).
    pub magic: u32,
    /// Reserved (or PE/COFF offset when booting as EFI stub).
    pub res5: u32,
}

const _: () = assert!(core::mem::size_of::<Arm64LinuxImageHeader>() == ARM64_IMAGE_HEADER_SIZE);

impl Arm64LinuxImageHeader {
    /// Constructs a standard 4 KiB-page, little-endian ARM64 `Image` header (`flags = 0x0A`).
    pub const fn new(text_offset: u64, image_size: u64) -> Self {
        Self::with_flags(text_offset, image_size, ARM64_DEFAULT_FLAGS)
    }

    /// Constructs an ARM64 `Image` header with explicit `flags`.
    pub const fn with_flags(text_offset: u64, image_size: u64, flags: u64) -> Self {
        Self {
            code0: ARM64_BRANCH_OVER_HEADER,
            code1: 0,
            text_offset,
            image_size,
            flags,
            res2: 0,
            res3: 0,
            res4: 0,
            magic: ARM64_IMAGE_MAGIC,
            res5: 0,
        }
    }

    /// Constructs an ARM64 `Image` header branching to an arbitrary 4-byte-aligned entry offset.
    pub const fn with_branch_offset(
        entry_offset_bytes: u32,
        text_offset: u64,
        image_size: u64,
    ) -> Self {
        let imm26 = (entry_offset_bytes >> 2) & 0x03FF_FFFF;
        let code0 = 0x1400_0000 | imm26;
        Self {
            code0,
            code1: 0,
            text_offset,
            image_size,
            flags: ARM64_DEFAULT_FLAGS,
            res2: 0,
            res3: 0,
            res4: 0,
            magic: ARM64_IMAGE_MAGIC,
            res5: 0,
        }
    }

    /// Serializes this header into its exact 64-byte little-endian binary wire format.
    pub fn to_bytes(&self) -> [u8; ARM64_IMAGE_HEADER_SIZE] {
        let mut out = [0u8; ARM64_IMAGE_HEADER_SIZE];
        out[0..4].copy_from_slice(&self.code0.to_le_bytes());
        out[4..8].copy_from_slice(&self.code1.to_le_bytes());
        out[8..16].copy_from_slice(&self.text_offset.to_le_bytes());
        out[16..24].copy_from_slice(&self.image_size.to_le_bytes());
        out[24..32].copy_from_slice(&self.flags.to_le_bytes());
        out[32..40].copy_from_slice(&self.res2.to_le_bytes());
        out[40..48].copy_from_slice(&self.res3.to_le_bytes());
        out[48..56].copy_from_slice(&self.res4.to_le_bytes());
        out[56..60].copy_from_slice(&self.magic.to_le_bytes());
        out[60..64].copy_from_slice(&self.res5.to_le_bytes());
        out
    }

    /// Parses and validates a 64-byte ARM64 Linux `Image` header from `bytes`.
    pub fn parse(bytes: &[u8]) -> Result<Self, HalError> {
        if bytes.len() < ARM64_IMAGE_HEADER_SIZE {
            return Err(HalError::InvalidAlignment);
        }
        let hdr = Self {
            code0: read_le_u32(bytes, 0),
            code1: read_le_u32(bytes, 4),
            text_offset: read_le_u64(bytes, 8),
            image_size: read_le_u64(bytes, 16),
            flags: read_le_u64(bytes, 24),
            res2: read_le_u64(bytes, 32),
            res3: read_le_u64(bytes, 40),
            res4: read_le_u64(bytes, 48),
            magic: read_le_u32(bytes, 56),
            res5: read_le_u32(bytes, 60),
        };
        hdr.validate()?;
        Ok(hdr)
    }

    /// Validates the ARM64 magic (`"ARMd"`) and endianness/page flags.
    pub fn validate(&self) -> Result<(), HalError> {
        if self.magic != ARM64_IMAGE_MAGIC {
            return Err(HalError::Unsupported);
        }
        if !self.is_little_endian() {
            return Err(HalError::Unsupported);
        }
        Ok(())
    }

    /// Returns `true` when bit 0 of `flags` indicates little-endian execution.
    pub const fn is_little_endian(&self) -> bool {
        (self.flags & 0x1) == 0
    }

    /// Returns `true` when bits 2..1 of `flags` specify 4 KiB base pages (`0b01`).
    pub const fn is_4k_pages(&self) -> bool {
        ((self.flags >> 1) & 0x3) == 1
    }

    /// Returns `true` when bit 3 of `flags` allows physical placement anywhere in RAM.
    pub const fn allows_any_ram_placement(&self) -> bool {
        (self.flags & ARM64_FLAG_PHYS_PLACEMENT_ANY) != 0
    }
}

#[inline]
fn read_le_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_le_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}
