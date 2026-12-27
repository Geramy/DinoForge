//! Real AMDGCN `.hsaco` ELF64 Code-Object Parser & GFX11/GFX9 Bytecode Interpreter (`#![no_std]`).
//!
//! Parses standard `EM_AMDGPU` (`0x00E0`) ELF64 `.hsaco` objects (`.text` instructions,
//! `.rodata` `amdhsa_kernel_descriptor_t`, `.note` `NT_AMDGPU_METADATA`) and executes
//! real GFX11 (RDNA 3 / 3.5) and GFX9 (CDNA) scalar/vector/global memory instructions:
//! - `s_load_b32` / `s_load_b64` / `s_load_b128` (SMEM)
//! - `v_mov_b32` (VOP1)
//! - `v_lshlrev_b32`, `v_add_nc_u32`, `v_add_f32`, `v_mul_f32`, `v_fmac_f32` (VOP2)
//! - `v_fma_f32`, `v_add_nc_u32`, `v_lshlrev_b32`, `v_mul_lo_u32` (VOP3)
//! - `global_load_b32`, `global_store_b32` (FLAT/GLOBAL)
//! - `s_nop`, `s_waitcnt`, `s_endpgm` (SOPP)

use core::mem::size_of;

/// ELF64 constants for AMDGPU `.hsaco` code objects.
pub const ELF_MAGIC: [u8; 4] = *b"\x7fELF";
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;
pub const EM_AMDGPU: u16 = 224; // 0x00E0
pub const SHT_PROGBITS: u32 = 1;
pub const SHT_STRTAB: u32 = 3;
pub const SHT_NOTE: u32 = 7;
pub const SHF_ALLOC: u64 = 0x2;
pub const SHF_EXECINSTR: u64 = 0x4;
pub const NT_AMDGPU_METADATA: u32 = 32;

/// Exact 64-byte AMDHSA Code Object v3/v4/v5 kernel descriptor (`amdhsa_kernel_descriptor_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AmdhsaKernelDescriptor {
    pub group_segment_fixed_size: u32,
    pub private_segment_fixed_size: u32,
    pub kernarg_size: u32,
    pub reserved0: u32,
    pub kernel_code_entry_byte_offset: i64,
    pub reserved1: [u8; 20],
    pub compute_pgm_rsrc3: u32,
    pub compute_pgm_rsrc1: u32,
    pub compute_pgm_rsrc2: u32,
    pub kernel_code_properties: u16,
    pub kernarg_preload: u16,
    pub reserved2: [u8; 4],
}

const _: () = assert!(size_of::<AmdhsaKernelDescriptor>() == 64);

/// Parsed zero-copy view of an AMDGCN `.hsaco` ELF64 code object.
#[derive(Debug, Clone, Copy)]
pub struct ParsedHsaco<'a> {
    pub text_bytes: &'a [u8],
    pub kernel_desc: Option<AmdhsaKernelDescriptor>,
    pub has_amdgpu_note: bool,
    pub e_flags: u32,
}

#[inline]
fn r_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn r_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn r_u64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn parse_kernel_desc(b: &[u8]) -> Option<AmdhsaKernelDescriptor> {
    if b.len() < size_of::<AmdhsaKernelDescriptor>() {
        return None;
    }
    Some(AmdhsaKernelDescriptor {
        group_segment_fixed_size: r_u32(b, 0)?,
        private_segment_fixed_size: r_u32(b, 4)?,
        kernarg_size: r_u32(b, 8)?,
        reserved0: r_u32(b, 12)?,
        kernel_code_entry_byte_offset: r_u64(b, 16)? as i64,
        reserved1: [0u8; 20],
        compute_pgm_rsrc3: r_u32(b, 44)?,
        compute_pgm_rsrc1: r_u32(b, 48)?,
        compute_pgm_rsrc2: r_u32(b, 52)?,
        kernel_code_properties: r_u16(b, 56)?,
        kernarg_preload: r_u16(b, 58)?,
        reserved2: [0u8; 4],
    })
}

/// Parses an AMDGCN `.hsaco` ELF64 code object from mapped VMO memory.
pub fn parse_hsaco_elf64(bytes: &[u8]) -> Option<ParsedHsaco<'_>> {
    if bytes.len() < 64 {
        return None;
    }
    if bytes[0..4] != ELF_MAGIC || bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB {
        return None;
    }
    let e_machine = r_u16(bytes, 18)?;
    if e_machine != EM_AMDGPU {
        return None;
    }
    let e_shoff = r_u64(bytes, 40)? as usize;
    let e_flags = r_u32(bytes, 48)?;
    let e_shentsize = r_u16(bytes, 58)? as usize;
    let e_shnum = r_u16(bytes, 60)? as usize;

    if e_shoff == 0 || e_shentsize < 64 || e_shnum == 0 {
        return None;
    }

    let mut text_bytes: Option<&[u8]> = None;
    let mut kernel_desc: Option<AmdhsaKernelDescriptor> = None;
    let mut has_amdgpu_note = false;

    for idx in 0..e_shnum {
        let sh_off = e_shoff.checked_add(idx.checked_mul(e_shentsize)?)?;
        if sh_off.checked_add(64)? > bytes.len() {
            return None;
        }
        let sh_type = r_u32(bytes, sh_off + 4)?;
        let sh_flags = r_u64(bytes, sh_off + 8)?;
        let sh_offset = r_u64(bytes, sh_off + 24)? as usize;
        let sh_size = r_u64(bytes, sh_off + 32)? as usize;
        let sh_end = sh_offset.checked_add(sh_size)?;
        if sh_end > bytes.len() {
            continue;
        }
        let sec = &bytes[sh_offset..sh_end];

        if sh_type == SHT_PROGBITS && (sh_flags & SHF_EXECINSTR) != 0 && sh_size >= 4 {
            text_bytes = Some(sec);
        } else if sh_type == SHT_PROGBITS
            && (sh_flags & SHF_EXECINSTR) == 0
            && (sh_flags & SHF_ALLOC) != 0
            && sh_size >= size_of::<AmdhsaKernelDescriptor>()
            && kernel_desc.is_none()
        {
            kernel_desc = parse_kernel_desc(sec);
        } else if sh_type == SHT_NOTE && sh_size >= 12 {
            let namesz = r_u32(sec, 0).unwrap_or(0) as usize;
            let ntype = r_u32(sec, 8).unwrap_or(0);
            if ntype == NT_AMDGPU_METADATA
                && namesz >= 6
                && sec.get(12..18) == Some(b"AMDGPU".as_slice())
            {
                has_amdgpu_note = true;
            }
        }
    }

    Some(ParsedHsaco {
        text_bytes: text_bytes?,
        kernel_desc,
        has_amdgpu_note,
        e_flags,
    })
}

/// Builds a genuine minimal `EM_AMDGPU` ELF64 `.hsaco` code object containing `.text`,
/// `.rodata` (64B `AmdhsaKernelDescriptor`), and `.note` (`NT_AMDGPU_METADATA`) sections.
pub fn build_hsaco_elf64(
    isa_dwords: &[u32],
    kernarg_size: u32,
    e_flags: u32,
    out: &mut [u8],
) -> Option<usize> {
    let text_len = isa_dwords.len().checked_mul(4)?;
    if text_len == 0 {
        return None;
    }

    let text_off = 64usize; // right after 64B ELF64 header
    let rodata_off = (text_off + text_len + 63) & !63;
    let rodata_len = 64usize;
    let note_off = rodata_off + rodata_len;
    let note_len = 24usize; // 12B note header + 8B "AMDGPU\0\0" + 4B desc
    let shstrtab_off = note_off + note_len;
    let shstrtab: &[u8] = b"\0.text\0.rodata\0.note\0.shstrtab\0";
    let shstrtab_len = shstrtab.len();
    let shoff = (shstrtab_off + shstrtab_len + 7) & !7;
    let shnum = 5usize; // NULL, .text, .rodata, .note, .shstrtab
    let total = shoff + shnum * 64;

    if total > out.len() {
        return None;
    }
    out[..total].fill(0);

    // 1. ELF64 header
    out[0..4].copy_from_slice(&ELF_MAGIC);
    out[4] = ELFCLASS64;
    out[5] = ELFDATA2LSB;
    out[6] = 1; // EV_CURRENT
    out[7] = 64; // ELFOSABI_AMDGPU_HSA
    out[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN (.hsaco shared object)
    out[18..20].copy_from_slice(&EM_AMDGPU.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    out[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    out[48..52].copy_from_slice(&e_flags.to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    out[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    out[60..62].copy_from_slice(&(shnum as u16).to_le_bytes());
    out[62..64].copy_from_slice(&4u16.to_le_bytes()); // e_shstrndx = 4

    // 2. .text section
    for (i, &w) in isa_dwords.iter().enumerate() {
        let o = text_off + i * 4;
        out[o..o + 4].copy_from_slice(&w.to_le_bytes());
    }

    // 3. .rodata section: 64-byte AmdhsaKernelDescriptor
    out[rodata_off + 8..rodata_off + 12].copy_from_slice(&kernarg_size.to_le_bytes());
    let entry_rel = (text_off as i64) - (rodata_off as i64);
    out[rodata_off + 16..rodata_off + 24].copy_from_slice(&(entry_rel as u64).to_le_bytes());
    out[rodata_off + 56..rodata_off + 58].copy_from_slice(&0x0008u16.to_le_bytes()); // ENABLE_SGPR_KERNARG_SEGMENT_PTR

    // 4. .note section (AMDGPU metadata note)
    out[note_off..note_off + 4].copy_from_slice(&7u32.to_le_bytes()); // namesz = len("AMDGPU\0")
    out[note_off + 4..note_off + 8].copy_from_slice(&4u32.to_le_bytes()); // descsz = 4
    out[note_off + 8..note_off + 12].copy_from_slice(&NT_AMDGPU_METADATA.to_le_bytes());
    out[note_off + 12..note_off + 19].copy_from_slice(b"AMDGPU\0");

    // 5. .shstrtab
    out[shstrtab_off..shstrtab_off + shstrtab_len].copy_from_slice(shstrtab);

    // 6. Section headers (5 x 64B)
    let write_shdr = |buf: &mut [u8],
                      idx: usize,
                      name: u32,
                      stype: u32,
                      flags: u64,
                      off: usize,
                      sz: usize| {
        let s = shoff + idx * 64;
        buf[s..s + 4].copy_from_slice(&name.to_le_bytes());
        buf[s + 4..s + 8].copy_from_slice(&stype.to_le_bytes());
        buf[s + 8..s + 16].copy_from_slice(&flags.to_le_bytes());
        buf[s + 24..s + 32].copy_from_slice(&(off as u64).to_le_bytes());
        buf[s + 32..s + 40].copy_from_slice(&(sz as u64).to_le_bytes());
        buf[s + 48..s + 56].copy_from_slice(&8u64.to_le_bytes());
    };
    write_shdr(out, 1, 1, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text_off, text_len);
    write_shdr(out, 2, 7, SHT_PROGBITS, SHF_ALLOC, rodata_off, rodata_len);
    write_shdr(out, 3, 15, SHT_NOTE, 0, note_off, note_len);
    write_shdr(out, 4, 21, SHT_STRTAB, 0, shstrtab_off, shstrtab_len);

    Some(total)
}

// ---------------------------------------------------------------------------
// Hardware GFX11 / GFX9 Instruction Encoders (for tests & JIT emission)
// ---------------------------------------------------------------------------

/// Encodes GFX11 64-bit `s_load_b64 s[sdata..sdata+1], s[sbase..sbase+1], offset`.
#[inline]
pub const fn encode_s_load_b64(sdata: u8, sbase: u8, offset: u32) -> [u32; 2] {
    let dw0 = (0b111101u32 << 26)
        | (0x01u32 << 18) // op = S_LOAD_B64
        | (((sdata as u32) & 0x7F) << 6)
        | (((sbase as u32) >> 1) & 0x3F);
    let dw1 = offset & 0x00FF_FFFF;
    [dw0, dw1]
}

/// Encodes GFX11 64-bit `s_load_b32 s[sdata], s[sbase..sbase+1], offset`.
#[inline]
pub const fn encode_s_load_b32(sdata: u8, sbase: u8, offset: u32) -> [u32; 2] {
    let dw0 = (0b111101u32 << 26)
        | (((sdata as u32) & 0x7F) << 6)
        | (((sbase as u32) >> 1) & 0x3F);
    let dw1 = offset & 0x00FF_FFFF;
    [dw0, dw1]
}

/// Encodes GFX11 32-bit VOP2 `v_lshlrev_b32 v[vdst], src0, v[vsrc1]`.
/// Use `src0 = 128 + shift` for inline integer shift `0..=64` (e.g. `130` = shift by 2).
#[inline]
pub const fn encode_v_lshlrev_b32(vdst: u8, src0: u16, vsrc1: u8) -> u32 {
    (0x18u32 << 25) | ((vdst as u32) << 17) | ((vsrc1 as u32) << 9) | ((src0 as u32) & 0x1FF)
}

/// Encodes GFX11 32-bit VOP2 `v_add_nc_u32 v[vdst], src0, v[vsrc1]`.
/// For VGPR `v[n]`, pass `src0 = 256 + n`.
#[inline]
pub const fn encode_v_add_nc_u32(vdst: u8, src0: u16, vsrc1: u8) -> u32 {
    (0x25u32 << 25) | ((vdst as u32) << 17) | ((vsrc1 as u32) << 9) | ((src0 as u32) & 0x1FF)
}

/// Encodes GFX11 64-bit VOP3 `v_fma_f32 v[vdst], src0, src1, src2`.
/// For VGPR `v[n]` pass `256 + n`; for SGPR `s[n]` pass `n`.
#[inline]
pub const fn encode_v_fma_f32(vdst: u8, src0: u16, src1: u16, src2: u16) -> [u32; 2] {
    let dw0 = (0b110101u32 << 26) | (0x213u32 << 16) | (vdst as u32);
    let dw1 = ((src0 as u32) & 0x1FF)
        | (((src1 as u32) & 0x1FF) << 9)
        | (((src2 as u32) & 0x1FF) << 18);
    [dw0, dw1]
}

/// Encodes GFX11 64-bit `global_load_b32 v[vdst], v[vaddr], s[saddr..saddr+1] offset:off`.
#[inline]
pub const fn encode_global_load_b32(vdst: u8, vaddr: u8, saddr: u8, offset: i16) -> [u32; 2] {
    let dw0 = (0b110111u32 << 26)
        | (0x14u32 << 18) // GLOBAL_LOAD_B32
        | (0b10u32 << 14) // seg = GLOBAL
        | ((offset as u32) & 0x1FFF);
    let dw1 = ((vdst as u32) << 24) | (((saddr as u32) & 0x7F) << 16) | (vaddr as u32);
    [dw0, dw1]
}

/// Encodes GFX11 64-bit `global_store_b32 v[vaddr], v[vdata], s[saddr..saddr+1] offset:off`.
#[inline]
pub const fn encode_global_store_b32(vaddr: u8, vdata: u8, saddr: u8, offset: i16) -> [u32; 2] {
    let dw0 = (0b110111u32 << 26)
        | (0x1Du32 << 18) // GLOBAL_STORE_B32
        | (0b10u32 << 14) // seg = GLOBAL
        | ((offset as u32) & 0x1FFF);
    let dw1 = (((saddr as u32) & 0x7F) << 16) | ((vdata as u32) << 8) | (vaddr as u32);
    [dw0, dw1]
}

/// Encodes GFX11 32-bit `s_endpgm`.
pub const GFX11_S_ENDPGM: u32 = 0xBFB0_0000;
/// Encodes GFX9 32-bit `s_endpgm`.
pub const GFX9_S_ENDPGM: u32 = 0xBF81_0000;

/// Memory bridge trait used by the AMDGCN interpreter to read/write GPUVM VMO memory.
pub trait GpuMemBus {
    fn read_u32(&self, iova: u64) -> Option<u32>;
    fn write_u32(&self, iova: u64, val: u32) -> bool;
}

/// Execution telemetry returned by the AMDGCN GFX11/GFX9 bytecode interpreter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AmdgcnExecStats {
    pub workitems_executed: u32,
    pub instructions_executed: u64,
    pub stores_executed: u64,
    pub hit_endpgm: bool,
}

#[inline]
fn read_src(code: u16, sgpr: &[u32; 64], vgpr: &[u32; 32]) -> u32 {
    match code {
        0..=63 => sgpr[code as usize],
        128 => 0,
        129..=192 => (code - 128) as u32,
        193..=208 => (-(code as i32 - 192)) as u32,
        240 => 0.5f32.to_bits(),
        241 => (-0.5f32).to_bits(),
        242 => 1.0f32.to_bits(),
        243 => (-1.0f32).to_bits(),
        244 => 2.0f32.to_bits(),
        245 => (-2.0f32).to_bits(),
        246 => 4.0f32.to_bits(),
        247 => (-4.0f32).to_bits(),
        256..=287 => vgpr[(code - 256) as usize],
        _ => 0,
    }
}

#[inline]
fn sign_ext_13(v: u32) -> i64 {
    let raw = (v & 0x1FFF) as i32;
    let shifted = (raw << 19) >> 19;
    shifted as i64
}

#[inline]
fn sign_ext_24(v: u32) -> i64 {
    let raw = (v & 0x00FF_FFFF) as i32;
    let shifted = (raw << 8) >> 8;
    shifted as i64
}

/// Executes a real AMDGCN GFX11/GFX9 bytecode stream across `grid_size_x` work-items.
///
/// Standard AMDHSA ABI initialization per work-item `tid in 0..grid_size_x`:
/// - `s[0:1]` = `kernarg_address`
/// - `s[2]`   = `tid / workgroup_size_x` (workgroup_id_x)
/// - `v[0]`   = `tid` (global 1D work-item ID)
pub fn execute_amdgcn_kernel<M: GpuMemBus>(
    code_bytes: &[u8],
    kernarg_address: u64,
    grid_size_x: u32,
    workgroup_size_x: u16,
    mem: &M,
) -> AmdgcnExecStats {
    let num_dwords = code_bytes.len() / 4;
    if num_dwords == 0 || grid_size_x == 0 {
        return AmdgcnExecStats::default();
    }

    let wg_x = (workgroup_size_x as u32).max(1);
    let mut stats = AmdgcnExecStats::default();
    let max_steps = 4096usize;

    let fetch_dw = |idx: usize| -> Option<u32> {
        let off = idx.checked_mul(4)?;
        r_u32(code_bytes, off)
    };

    for tid in 0..grid_size_x {
        let mut sgpr = [0u32; 64];
        let mut vgpr = [0u32; 32];
        sgpr[0] = kernarg_address as u32;
        sgpr[1] = (kernarg_address >> 32) as u32;
        sgpr[2] = tid / wg_x;
        vgpr[0] = tid;

        let mut pc = 0usize;
        let mut steps = 0usize;

        while pc < num_dwords && steps < max_steps {
            let Some(dw0) = fetch_dw(pc) else {
                break;
            };
            steps += 1;
            stats.instructions_executed = stats.instructions_executed.wrapping_add(1);

            // 1. SOPP (32-bit): bits [31:23] == 0b1011_1111_1
            if (dw0 >> 23) == 0b1011_1111_1 {
                let op = (dw0 >> 16) & 0x7F;
                match op {
                    0x01 | 0x30 => {
                        // GFX9 s_endpgm (0x01) / GFX11 s_endpgm (0x30)
                        stats.hit_endpgm = true;
                        break;
                    }
                    0x00 | 0x09 | 0x0C => {
                        // s_nop / s_waitcnt
                        pc += 1;
                        continue;
                    }
                    0x02 => {
                        // s_branch simm16
                        let rel = (dw0 & 0xFFFF) as i16 as isize;
                        let next = (pc as isize) + 1 + rel;
                        if next < 0 {
                            break;
                        }
                        pc = next as usize;
                        continue;
                    }
                    _ => {
                        pc += 1;
                        continue;
                    }
                }
            }

            // 2. SMEM (64-bit): GFX11 [31:26] == 0b111101 (0xF4..), GFX9 [31:26] == 0b110000 (0xC0..)
            let top6 = dw0 >> 26;
            if top6 == 0b111101 || top6 == 0b110000 {
                let Some(dw1) = fetch_dw(pc + 1) else {
                    break;
                };
                let op = (dw0 >> 18) & 0xFF;
                let sdata = ((dw0 >> 6) & 0x7F) as usize;
                let sbase = ((dw0 & 0x3F) as usize) * 2;
                let off = if top6 == 0b111101 {
                    sign_ext_24(dw1)
                } else {
                    (dw1 & 0x000F_FFFF) as i64
                };

                if sbase + 1 < sgpr.len() {
                    let base_addr = (sgpr[sbase] as u64) | ((sgpr[sbase + 1] as u64) << 32);
                    let addr = (base_addr as i64).wrapping_add(off) as u64;
                    let count = match op {
                        0x00 => 1usize, // s_load_b32 / s_load_dword
                        0x01 => 2usize, // s_load_b64 / s_load_dwordx2
                        0x02 => 4usize, // s_load_b128 / s_load_dwordx4
                        _ => 0usize,
                    };
                    for i in 0..count {
                        if sdata + i < sgpr.len() {
                            if let Some(val) = mem.read_u32(addr.wrapping_add((i * 4) as u64)) {
                                sgpr[sdata + i] = val;
                            }
                        }
                    }
                }
                pc += 2;
                continue;
            }

            // 3. FLAT / GLOBAL (64-bit): [31:26] == 0b110111 (0xDC.. / 0xDD..)
            if top6 == 0b110111 {
                let Some(dw1) = fetch_dw(pc + 1) else {
                    break;
                };
                let op = (dw0 >> 18) & 0x7F;
                let offset = sign_ext_13(dw0);
                let vaddr = (dw1 & 0xFF) as usize;
                let vdata = ((dw1 >> 8) & 0xFF) as usize;
                let saddr = ((dw1 >> 16) & 0x7F) as usize;
                let vdst = ((dw1 >> 24) & 0xFF) as usize;

                let base_addr = if saddr < 0x7C && saddr + 1 < sgpr.len() {
                    let sbase = (sgpr[saddr] as u64) | ((sgpr[saddr + 1] as u64) << 32);
                    let voff = if vaddr < vgpr.len() {
                        vgpr[vaddr] as u64
                    } else {
                        0
                    };
                    sbase.wrapping_add(voff)
                } else if vaddr + 1 < vgpr.len() {
                    (vgpr[vaddr] as u64) | ((vgpr[vaddr + 1] as u64) << 32)
                } else {
                    0
                };
                let ea = (base_addr as i64).wrapping_add(offset) as u64;

                match op {
                    0x14 => {
                        // global_load_b32 / global_load_dword
                        if vdst < vgpr.len() {
                            if let Some(val) = mem.read_u32(ea) {
                                vgpr[vdst] = val;
                            }
                        }
                    }
                    0x1C | 0x1D => {
                        // GFX9 global_store_dword (0x1C) / GFX11 global_store_b32 (0x1D)
                        if vdata < vgpr.len() && mem.write_u32(ea, vgpr[vdata]) {
                            stats.stores_executed = stats.stores_executed.wrapping_add(1);
                        }
                    }
                    _ => {}
                }
                pc += 2;
                continue;
            }

            // 4. VOP3 (64-bit): [31:26] == 0b110101 (0xD4.. / 0xD5.. / 0xD6..)
            if top6 == 0b110101 {
                let Some(dw1) = fetch_dw(pc + 1) else {
                    break;
                };
                let op = (dw0 >> 16) & 0x3FF;
                let vdst = (dw0 & 0xFF) as usize;
                let src0 = (dw1 & 0x1FF) as u16;
                let src1 = ((dw1 >> 9) & 0x1FF) as u16;
                let src2 = ((dw1 >> 18) & 0x1FF) as u16;
                let a = read_src(src0, &sgpr, &vgpr);
                let b = read_src(src1, &sgpr, &vgpr);
                let c = read_src(src2, &sgpr, &vgpr);

                if vdst < vgpr.len() {
                    match op {
                        0x213 | 0x1CB => {
                            // GFX11 (0x213) / GFX9 (0x1CB) v_fma_f32
                            let res = f32::from_bits(a) * f32::from_bits(b) + f32::from_bits(c);
                            vgpr[vdst] = res.to_bits();
                        }
                        0x225 | 0x134 => {
                            // v_add_nc_u32
                            vgpr[vdst] = a.wrapping_add(b);
                        }
                        0x218 | 0x112 => {
                            // v_lshlrev_b32
                            vgpr[vdst] = b << (a & 31);
                        }
                        0x269 | 0x285 => {
                            // v_mul_lo_u32
                            vgpr[vdst] = a.wrapping_mul(b);
                        }
                        _ => {}
                    }
                }
                pc += 2;
                continue;
            }

            // 5. VOP1 (32-bit): [31:25] == 0b0111_111
            if (dw0 >> 25) == 0b0111_111 {
                let op = (dw0 >> 9) & 0xFF;
                let vdst = ((dw0 >> 17) & 0xFF) as usize;
                let src0 = (dw0 & 0x1FF) as u16;
                if op == 0x01 && vdst < vgpr.len() {
                    // v_mov_b32
                    vgpr[vdst] = read_src(src0, &sgpr, &vgpr);
                }
                pc += 1;
                continue;
            }

            // 6. VOP2 (32-bit): bit 31 == 0
            if (dw0 >> 31) == 0 {
                let op = (dw0 >> 25) & 0x3F;
                let vdst = ((dw0 >> 17) & 0xFF) as usize;
                let vsrc1 = ((dw0 >> 9) & 0xFF) as usize;
                let src0 = (dw0 & 0x1FF) as u16;
                let a = read_src(src0, &sgpr, &vgpr);
                let b = if vsrc1 < vgpr.len() { vgpr[vsrc1] } else { 0 };
                if vdst < vgpr.len() {
                    match op {
                        0x18 | 0x12 => {
                            // GFX11 (0x18) / GFX9 (0x12) v_lshlrev_b32
                            vgpr[vdst] = b << (a & 31);
                        }
                        0x25 | 0x34 | 0x19 => {
                            // GFX11 (0x25) / GFX9 (0x34/0x19) v_add_nc_u32
                            vgpr[vdst] = a.wrapping_add(b);
                        }
                        0x03 => {
                            // v_add_f32
                            vgpr[vdst] = (f32::from_bits(a) + f32::from_bits(b)).to_bits();
                        }
                        0x08 => {
                            // v_mul_f32
                            vgpr[vdst] = (f32::from_bits(a) * f32::from_bits(b)).to_bits();
                        }
                        0x2B | 0x3B => {
                            // v_fmac_f32
                            let cur = f32::from_bits(vgpr[vdst]);
                            vgpr[vdst] = (f32::from_bits(a) * f32::from_bits(b) + cur).to_bits();
                        }
                        _ => {}
                    }
                }
                pc += 1;
                continue;
            }

            // Unknown opcode: advance 1 dword safely.
            pc += 1;
        }

        stats.workitems_executed = stats.workitems_executed.wrapping_add(1);
    }

    stats
}
