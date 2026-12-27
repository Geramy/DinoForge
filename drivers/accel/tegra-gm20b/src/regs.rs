//! NVIDIA Maxwell **GM20B** (`T210` / `T210B01`) Register Map, GPFIFO Entry, Clock Profiles,
//! and Loom `GM20` Code-Object Header Validator.
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, zero `#[cfg(target_arch)]`.

use kernel_hal::HalError;

/// Default Tegra X1 physical MMIO base address for the GM20B GPU (`0x5700_0000`).
pub const TEGRA_GM20B_PHYS_BASE: u64 = 0x5700_0000;
/// Full GM20B BAR0 MMIO aperture size (16 MiB).
pub const TEGRA_GM20B_MMIO_SIZE: usize = 0x0100_0000;

/// Tegra X1 GM20B SM count (2 Maxwell SMs = 256 CUDA cores).
pub const TEGRA_GM20B_SM_COUNT: u32 = 2;
/// Tegra X1 GM20B CUDA core count (2 SMs × 128 CUDA cores/SM).
pub const TEGRA_GM20B_CUDA_CORES: u32 = 256;

// --- Real NVIDIA Maxwell GM20B MMIO Register Offsets ---

/// PMC boot identification register (architecture `0x120` = Maxwell, impl `0xB` = GM20B).
pub const NV_PMC_BOOT_0: u64 = 0x0000_0000;
/// Usermode doorbell register (channel/GPFIFO kick).
pub const NV_USERMODE_DOORBELL: u64 = 0x0000_0090;
/// PMC engine enable bitmask (`PFIFO | PGRAPH | CE`).
pub const NV_PMC_ENABLE: u64 = 0x0000_0200;

/// PFIFO runlist physical base address (`addr >> 12`).
pub const NV_PFIFO_RUNLIST_BASE: u64 = 0x0000_2270;
/// PFIFO runlist submit / length / target engine register.
pub const NV_PFIFO_RUNLIST: u64 = 0x0000_2274;
/// PFIFO engine busy / fault status register.
pub const NV_PFIFO_ENGINE_STATUS: u64 = 0x0000_2640;

/// GMMU instance block bind register (`addr >> 12` | target | valid).
pub const NV_GMMU_INST_BLOCK: u64 = 0x0010_0CB8;
/// PGRAPH graphics/compute engine status register (`0` = idle).
pub const NV_PGRAPH_STATUS: u64 = 0x0040_0700;

// --- NV_PMC_BOOT_0 / NV_PMC_ENABLE Bitfields ---

/// Maxwell architecture ID (`0x120` in bits `[28:20]` masked to `[28:24]`).
pub const NV_PMC_BOOT_0_ARCH_MAXWELL: u32 = 0x120;
/// Default Tegra X1 GM20B `NV_PMC_BOOT_0` value (arch `0x120`, impl `0xB`, rev `A1`).
pub const NV_PMC_BOOT_0_GM20B_DEFAULT: u32 = 0x12B0_00A1;

/// `NV_PMC_ENABLE` Copy Engine (CE) enable bit.
pub const NV_PMC_ENABLE_CE: u32 = 1 << 6;
/// `NV_PMC_ENABLE` PFIFO host command processor enable bit.
pub const NV_PMC_ENABLE_PFIFO: u32 = 1 << 8;
/// `NV_PMC_ENABLE` PGRAPH 3D/Compute engine enable bit.
pub const NV_PMC_ENABLE_PGRAPH: u32 = 1 << 12;
/// Combined `PFIFO | PGRAPH | CE` enable mask for GM20B bringup.
pub const NV_PMC_ENABLE_ALL: u32 = NV_PMC_ENABLE_PFIFO | NV_PMC_ENABLE_PGRAPH | NV_PMC_ENABLE_CE;

/// `NV_GMMU_INST_BLOCK` valid + sysmem coherent target flags.
pub const NV_GMMU_INST_BLOCK_TARGET_SYS_COH: u32 = 2 << 28;
pub const NV_GMMU_INST_BLOCK_VALID: u32 = 1 << 31;

/// `NV_PFIFO_RUNLIST` engine target (GR = 0) and submit trigger bit.
pub const NV_PFIFO_RUNLIST_SUBMIT: u32 = 1 << 20;

/// Extracts the Maxwell architecture family field (`0x120` for GM20B) from `NV_PMC_BOOT_0`.
#[inline]
pub const fn nv_pmc_boot0_arch(boot0: u32) -> u32 {
    (boot0 >> 20) & 0x1F0
}

/// Returns `true` if `NV_PMC_BOOT_0` reports NVIDIA Maxwell (`0x120`) architecture.
#[inline]
pub const fn is_maxwell_gm20b(boot0: u32) -> bool {
    nv_pmc_boot0_arch(boot0) == NV_PMC_BOOT_0_ARCH_MAXWELL
}

// --- Real 8-byte NVIDIA Maxwell GPFIFO Entry ---

/// Real 8-byte NVIDIA Maxwell GPFIFO (`NV906F_GP_ENTRY`) push-buffer descriptor.
///
/// Layout:
/// - `lo`: `gpu_va[31:2]` in bits `[31:2]` (4-byte aligned GPU virtual address)
/// - `hi`: `gpu_va[39:32]` in bits `[7:0]`, `length_dwords` (21-bit) in bits `[30:10]`,
///   and `sync_wait` barrier bit in bit `31`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GpFifoEntry {
    pub lo: u32,
    pub hi: u32,
}

const _: () = assert!(core::mem::size_of::<GpFifoEntry>() == 8);

impl GpFifoEntry {
    /// Encodes a Maxwell 8-byte GPFIFO entry targeting `gpu_va` for `length_dwords` 32-bit words.
    #[inline]
    pub const fn new(gpu_va: u64, length_dwords: u32, sync_wait: bool) -> Self {
        let lo = (gpu_va as u32) & 0xFFFF_FFFC;
        let va_hi = ((gpu_va >> 32) & 0xFF) as u32;
        let len_field = (length_dwords & 0x001F_FFFF) << 10;
        let sync_bit = if sync_wait { 1u32 << 31 } else { 0 };
        Self {
            lo,
            hi: va_hi | len_field | sync_bit,
        }
    }

    /// Decodes the 40-bit 4-byte-aligned GPU virtual address from this GPFIFO entry.
    #[inline]
    pub const fn gpu_va(&self) -> u64 {
        ((self.hi & 0xFF) as u64) << 32 | ((self.lo & 0xFFFF_FFFC) as u64)
    }

    /// Decodes the push-buffer payload length in 32-bit dwords.
    #[inline]
    pub const fn length_dwords(&self) -> u32 {
        (self.hi >> 10) & 0x001F_FFFF
    }

    /// Returns `true` if the `SYNC_WAIT` bit (bit 31) is asserted.
    #[inline]
    pub const fn sync_wait(&self) -> bool {
        (self.hi & (1u32 << 31)) != 0
    }
}

// --- Tegra X1 / Mariko Switch 1 GPU DVFS Clock Profiles ---

/// Nintendo Switch 1 (`HAC-001` T210 & Mariko `T210B01`) GM20B GPU clock/voltage profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gm20bClockProfile {
    /// 307.2 MHz — standard handheld battery-saving mode (`T210` / `T210B01`).
    Handheld307Mhz,
    /// 460.8 MHz — handheld performance / boost mode (`T210` / `T210B01`).
    Handheld460Mhz,
    /// 768.0 MHz — standard docked TV mode (`1080p` via SOR HDMI).
    Docked768Mhz,
    /// 921.6 MHz — docked high-clock / Mariko `T210B01` peak profile.
    Docked921Mhz,
}

impl Gm20bClockProfile {
    /// Returns the nominal GPU core frequency in MHz.
    #[inline]
    pub const fn freq_mhz(self) -> u32 {
        match self {
            Self::Handheld307Mhz => 307,
            Self::Handheld460Mhz => 460,
            Self::Docked768Mhz => 768,
            Self::Docked921Mhz => 921,
        }
    }

    /// Returns the exact Tegra X1 GPCPLL GPU core frequency in kHz.
    #[inline]
    pub const fn freq_khz(self) -> u32 {
        match self {
            Self::Handheld307Mhz => 307_200,
            Self::Handheld460Mhz => 460_800,
            Self::Docked768Mhz => 768_000,
            Self::Docked921Mhz => 921_600,
        }
    }

    /// Returns the nominal VDD_GPU operating voltage in millivolts.
    #[inline]
    pub const fn voltage_mv(self) -> u16 {
        match self {
            Self::Handheld307Mhz => 830,
            Self::Handheld460Mhz => 880,
            Self::Docked768Mhz => 1010,
            Self::Docked921Mhz => 1090,
        }
    }

    /// Returns `true` if this profile targets docked Switch 1 operation.
    #[inline]
    pub const fn is_docked(self) -> bool {
        matches!(self, Self::Docked768Mhz | Self::Docked921Mhz)
    }
}

// --- Loom `GM20` Compute/Graphics Code-Object Header Validation ---

/// Magic bytes for Loom-compiled NVIDIA Maxwell GM20B (`sm_53`) shader code objects.
pub const GM20_MAGIC: [u8; 4] = *b"GM20";
/// Architectural ID stored in `GM20` headers (`0x0120` = Maxwell GM20B).
pub const GM20_ARCH_ID: u32 = 0x0120;
/// Fixed header size in bytes for a `GM20` Loom code object.
pub const GM20_HEADER_SIZE: usize = 32;
/// Maximum registers per thread on Maxwell `sm_53`.
pub const GM20_MAX_REGS_PER_THREAD: u16 = 255;
/// Maximum shared memory per thread block (CTA) on Maxwell GM20B (48 KiB).
pub const GM20_MAX_SHARED_MEM_BYTES: u32 = 49_152;
/// Maxwell SASS warp width (32 lanes).
pub const GM20_WARP_SIZE: u16 = 32;
/// Maxwell SASS instruction alignment (8-byte instructions).
pub const GM20_INST_ALIGN: u32 = 8;

/// Parsed 32-byte Loom `GM20` shader code-object header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gm20CodeObjectHeader {
    pub magic: [u8; 4],
    pub version_major: u16,
    pub version_minor: u16,
    pub arch_id: u32,
    pub code_offset: u32,
    pub code_size: u32,
    pub reg_count: u16,
    pub warp_size: u16,
    pub shared_mem_bytes: u32,
    pub flags: u32,
}

impl Gm20CodeObjectHeader {
    /// Serializes this `GM20` header into its canonical 32-byte little-endian wire encoding.
    pub const fn encode(&self) -> [u8; GM20_HEADER_SIZE] {
        let vmaj = self.version_major.to_le_bytes();
        let vmin = self.version_minor.to_le_bytes();
        let arch = self.arch_id.to_le_bytes();
        let coff = self.code_offset.to_le_bytes();
        let csz = self.code_size.to_le_bytes();
        let regs = self.reg_count.to_le_bytes();
        let warp = self.warp_size.to_le_bytes();
        let smem = self.shared_mem_bytes.to_le_bytes();
        let flgs = self.flags.to_le_bytes();
        [
            self.magic[0],
            self.magic[1],
            self.magic[2],
            self.magic[3],
            vmaj[0],
            vmaj[1],
            vmin[0],
            vmin[1],
            arch[0],
            arch[1],
            arch[2],
            arch[3],
            coff[0],
            coff[1],
            coff[2],
            coff[3],
            csz[0],
            csz[1],
            csz[2],
            csz[3],
            regs[0],
            regs[1],
            warp[0],
            warp[1],
            smem[0],
            smem[1],
            smem[2],
            smem[3],
            flgs[0],
            flgs[1],
            flgs[2],
            flgs[3],
        ]
    }
}

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([bytes[off], bytes[off + 1]])
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

/// Parses and validates a Loom-emitted `GM20` code-object header and payload bounds.
pub fn validate_gm20_code_object(bytes: &[u8]) -> Result<Gm20CodeObjectHeader, HalError> {
    if bytes.len() < GM20_HEADER_SIZE {
        return Err(HalError::InvalidAlignment);
    }
    if bytes[0..4] != GM20_MAGIC {
        return Err(HalError::Unsupported);
    }
    let hdr = Gm20CodeObjectHeader {
        magic: [bytes[0], bytes[1], bytes[2], bytes[3]],
        version_major: read_u16_le(bytes, 0x04),
        version_minor: read_u16_le(bytes, 0x06),
        arch_id: read_u32_le(bytes, 0x08),
        code_offset: read_u32_le(bytes, 0x0C),
        code_size: read_u32_le(bytes, 0x10),
        reg_count: read_u16_le(bytes, 0x14),
        warp_size: read_u16_le(bytes, 0x16),
        shared_mem_bytes: read_u32_le(bytes, 0x18),
        flags: read_u32_le(bytes, 0x1C),
    };

    if hdr.arch_id != GM20_ARCH_ID
        || hdr.code_offset < GM20_HEADER_SIZE as u32
        || hdr.code_size == 0
        || (hdr.code_offset & (GM20_INST_ALIGN - 1)) != 0
        || (hdr.code_size & (GM20_INST_ALIGN - 1)) != 0
        || hdr.reg_count == 0
        || hdr.reg_count > GM20_MAX_REGS_PER_THREAD
        || hdr.warp_size != GM20_WARP_SIZE
        || hdr.shared_mem_bytes > GM20_MAX_SHARED_MEM_BYTES
    {
        return Err(HalError::InvalidAlignment);
    }

    let code_end = (hdr.code_offset as usize)
        .checked_add(hdr.code_size as usize)
        .ok_or(HalError::InvalidAlignment)?;
    if code_end > bytes.len() {
        return Err(HalError::InvalidAlignment);
    }

    Ok(hdr)
}
