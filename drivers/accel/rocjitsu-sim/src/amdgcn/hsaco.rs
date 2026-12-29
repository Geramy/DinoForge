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
pub(super) fn r_u32(b: &[u8], off: usize) -> Option<u32> {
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

