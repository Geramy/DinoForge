//! Adreno 810 (`A810`) compute shader code-object binary parser and IEEE 802.3 CRC32 validator.

use kernel_hal::HalError;

/// Adreno 810/830 architectural constants matching the Loom `adreno_810` / `adreno_830` backends.
pub const A810_MAGIC: [u8; 4] = *b"A810";
pub const A810_ARCH_ID: u32 = 0x0810;
pub const A830_MAGIC: [u8; 4] = *b"A830";
pub const A830_ARCH_ID: u32 = 0x0830;
pub const A810_HEADER_SIZE: usize = 64;
pub const A810_KERNEL_DESC_SIZE: usize = 64;
pub const A810_SECTION_ALIGN: usize = 64;
pub const A810_INST_BYTES: usize = 8;
pub const A810_ALU_COUNT: u32 = 256;
pub const A830_ALU_COUNT: u32 = 1536;
pub const A810_MAX_FULL_REGS: u16 = 48;
pub const A810_SLM_CAPACITY_BYTES: u32 = 32768;

/// Parsed 64-byte `A810` compute shader code-object header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct A810CodeObjectHeader {
    pub magic: [u8; 4],
    pub version_major: u16,
    pub version_minor: u16,
    pub arch_id: u32,
    pub flags: u32,
    pub kernel_desc_offset: u32,
    pub kernel_desc_count: u32,
    pub text_offset: u32,
    pub text_size: u32,
    pub total_size: u32,
    pub checksum_crc32: u32,
    pub alu_count: u16,
    pub max_full_regs: u16,
    pub slm_capacity_bytes: u32,
}

/// Parsed 64-byte `A810` compute kernel descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct A810KernelDescriptor {
    pub name: [u8; 24],
    pub entry_offset: u32,
    pub code_size: u32,
    pub workgroup_size: [u16; 3],
    pub wave_size: u16,
    pub full_reg_count: u8,
    pub half_reg_count: u8,
    pub const_reg_count: u16,
    pub local_mem_bytes: u32,
    pub branch_stack: u16,
    pub kernarg_count: u16,
    pub sp_cs_ctrl_reg0: u32,
    pub sp_cs_instrlen: u32,
    pub flags: u32,
}

impl A810KernelDescriptor {
    /// Returns the kernel entry name as a UTF-8 slice (up to first NUL byte).
    pub fn name_str(&self) -> &str {
        let len = self
            .name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.name.len());
        core::str::from_utf8(&self.name[..len]).unwrap_or("")
    }
}

/// Validated zero-copy view of a Loom-emitted Adreno 810 (`A810`) shader code object.
#[derive(Debug, Clone, Copy)]
pub struct ParsedA810CodeObject<'a> {
    pub header: A810CodeObjectHeader,
    pub primary_kernel: A810KernelDescriptor,
    pub text: &'a [u8],
}

#[inline]
fn read_u16_le(bytes: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([bytes[off], bytes[off + 1]])
}

#[inline]
fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
}

/// Computes IEEE 802.3 CRC32 (matching `loom_adreno_a810_crc32`), optionally zeroing
/// the header checksum field (`0x24..0x28`).
pub fn a810_crc32(bytes: &[u8], zero_checksum_field: bool) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = if zero_checksum_field && (0x24..0x28).contains(&i) {
            0u8
        } else {
            bytes[i]
        };
        crc ^= b as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
            bit += 1;
        }
        i += 1;
    }
    !crc
}

/// Parses and validates an Adreno 810 (`A810`) compute shader code object (magic,
/// bounds, alignment, hardware limits, and IEEE 802.3 CRC32).
pub fn parse_a810_code_object(bytes: &[u8]) -> Result<ParsedA810CodeObject<'_>, HalError> {
    parse_code_object_for_arch(bytes, A810_MAGIC, A810_ARCH_ID)
}

/// Parses and validates an Adreno 8xx (`A810` or `A830`) compute shader code object.
pub fn parse_adreno8xx_code_object(bytes: &[u8]) -> Result<ParsedA810CodeObject<'_>, HalError> {
    if bytes.len() < A810_HEADER_SIZE {
        return Err(HalError::InvalidAlignment);
    }
    if bytes[0..4] == A810_MAGIC {
        parse_code_object_for_arch(bytes, A810_MAGIC, A810_ARCH_ID)
    } else if bytes[0..4] == A830_MAGIC {
        parse_code_object_for_arch(bytes, A830_MAGIC, A830_ARCH_ID)
    } else {
        Err(HalError::Unsupported)
    }
}

fn parse_code_object_for_arch(
    bytes: &[u8],
    expected_magic: [u8; 4],
    expected_arch_id: u32,
) -> Result<ParsedA810CodeObject<'_>, HalError> {
    if bytes.len() < A810_HEADER_SIZE {
        return Err(HalError::InvalidAlignment);
    }
    if bytes[0..4] != expected_magic {
        return Err(HalError::Unsupported);
    }

    let header = A810CodeObjectHeader {
        magic: [bytes[0], bytes[1], bytes[2], bytes[3]],
        version_major: read_u16_le(bytes, 0x04),
        version_minor: read_u16_le(bytes, 0x06),
        arch_id: read_u32_le(bytes, 0x08),
        flags: read_u32_le(bytes, 0x0C),
        kernel_desc_offset: read_u32_le(bytes, 0x10),
        kernel_desc_count: read_u32_le(bytes, 0x14),
        text_offset: read_u32_le(bytes, 0x18),
        text_size: read_u32_le(bytes, 0x1C),
        total_size: read_u32_le(bytes, 0x20),
        checksum_crc32: read_u32_le(bytes, 0x24),
        alu_count: read_u16_le(bytes, 0x28),
        max_full_regs: read_u16_le(bytes, 0x2A),
        slm_capacity_bytes: read_u32_le(bytes, 0x2C),
    };

    if header.arch_id != expected_arch_id
        || header.total_size as usize != bytes.len()
        || header.kernel_desc_count == 0
    {
        return Err(HalError::InvalidAlignment);
    }

    let desc_off = header.kernel_desc_offset as usize;
    let desc_end = desc_off
        .checked_add((header.kernel_desc_count as usize).saturating_mul(A810_KERNEL_DESC_SIZE))
        .ok_or(HalError::InvalidAlignment)?;
    let text_off = header.text_offset as usize;
    let text_sz = header.text_size as usize;
    let text_end = text_off
        .checked_add(text_sz)
        .ok_or(HalError::InvalidAlignment)?;

    if desc_end > text_off
        || text_end > bytes.len()
        || (text_off & (A810_SECTION_ALIGN - 1)) != 0
        || (text_sz & (A810_INST_BYTES - 1)) != 0
    {
        return Err(HalError::InvalidAlignment);
    }

    let computed_crc = a810_crc32(bytes, true);
    if computed_crc != header.checksum_crc32 {
        return Err(HalError::InvalidAlignment);
    }

    let d = &bytes[desc_off..desc_off + A810_KERNEL_DESC_SIZE];
    let mut name = [0u8; 24];
    name.copy_from_slice(&d[0..24]);
    let primary_kernel = A810KernelDescriptor {
        name,
        entry_offset: read_u32_le(d, 0x18),
        code_size: read_u32_le(d, 0x1C),
        workgroup_size: [
            read_u16_le(d, 0x20),
            read_u16_le(d, 0x22),
            read_u16_le(d, 0x24),
        ],
        wave_size: read_u16_le(d, 0x26),
        full_reg_count: d[0x28],
        half_reg_count: d[0x29],
        const_reg_count: read_u16_le(d, 0x2A),
        local_mem_bytes: read_u32_le(d, 0x2C),
        branch_stack: read_u16_le(d, 0x30),
        kernarg_count: read_u16_le(d, 0x32),
        sp_cs_ctrl_reg0: read_u32_le(d, 0x34),
        sp_cs_instrlen: read_u32_le(d, 0x38),
        flags: read_u32_le(d, 0x3C),
    };

    if primary_kernel.full_reg_count == 0
        || (primary_kernel.full_reg_count as u16) > A810_MAX_FULL_REGS
        || primary_kernel.local_mem_bytes > A810_SLM_CAPACITY_BYTES
        || (primary_kernel.wave_size != 64 && primary_kernel.wave_size != 128)
    {
        return Err(HalError::InvalidAlignment);
    }

    Ok(ParsedA810CodeObject {
        header,
        primary_kernel,
        text: &bytes[text_off..text_end],
    })
}
