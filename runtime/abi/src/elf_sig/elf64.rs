use super::envelope::{parse_envelope, read_u16_le, read_u32_le, read_u64_le, split_attached_trailer};
use super::types::{
    DINO_ELF_PT_LOAD_COVERAGE_DOMAIN, DINO_SIG_FLAG_ELF_PT_LOAD_COVERAGE,
    DINOFORGE_SIG_SECTION_NAME, DinoSigParseError, ElfSigLocation, ParsedDinoSig,
};

/// Locates and parses an ELF64 `.dinoforge.sig` section (`sh_name == ".dinoforge.sig"`) if present.
pub fn find_elf64_dinoforge_sig_section<'a>(
    elf: &'a [u8],
) -> Result<Option<(usize, usize, ParsedDinoSig<'a>)>, DinoSigParseError> {
    const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
    const ELFCLASS64: u8 = 2;
    const SHT_NOBITS: u32 = 8;
    const MAX_SHDRS: usize = 512;

    if elf.len() < 64 || elf[0..4] != ELF_MAGIC || elf[4] != ELFCLASS64 {
        return Err(DinoSigParseError::InvalidElf);
    }
    let e_shoff = read_u64_le(elf, 40).ok_or(DinoSigParseError::InvalidElf)? as usize;
    let e_shentsize = read_u16_le(elf, 58).ok_or(DinoSigParseError::InvalidElf)? as usize;
    let e_shnum = read_u16_le(elf, 60).ok_or(DinoSigParseError::InvalidElf)? as usize;
    let e_shstrndx = read_u16_le(elf, 62).ok_or(DinoSigParseError::InvalidElf)? as usize;

    if e_shoff == 0 || e_shentsize < 64 || e_shnum == 0 || e_shstrndx >= e_shnum {
        return Ok(None);
    }
    let shnum = e_shnum.min(MAX_SHDRS);
    if e_shstrndx >= shnum {
        return Ok(None);
    }
    let shstr_hdr_off = e_shoff
        .checked_add(e_shstrndx.checked_mul(e_shentsize).ok_or(DinoSigParseError::LengthOverflow)?)
        .ok_or(DinoSigParseError::LengthOverflow)?;
    if shstr_hdr_off.checked_add(64).ok_or(DinoSigParseError::LengthOverflow)? > elf.len() {
        return Err(DinoSigParseError::InvalidElf);
    }
    let shstr_type = read_u32_le(elf, shstr_hdr_off + 4).unwrap_or(0);
    if shstr_type == SHT_NOBITS {
        return Ok(None);
    }
    let shstr_off = read_u64_le(elf, shstr_hdr_off + 24).unwrap_or(0) as usize;
    let shstr_size = read_u64_le(elf, shstr_hdr_off + 32).unwrap_or(0) as usize;
    let shstr_end = shstr_off
        .checked_add(shstr_size)
        .ok_or(DinoSigParseError::LengthOverflow)?;
    let shstrtab = elf.get(shstr_off..shstr_end).ok_or(DinoSigParseError::InvalidElf)?;

    let target = DINOFORGE_SIG_SECTION_NAME.as_bytes();
    for idx in 0..shnum {
        let sh = e_shoff
            .checked_add(idx.checked_mul(e_shentsize).ok_or(DinoSigParseError::LengthOverflow)?)
            .ok_or(DinoSigParseError::LengthOverflow)?;
        if sh.checked_add(64).ok_or(DinoSigParseError::LengthOverflow)? > elf.len() {
            return Err(DinoSigParseError::InvalidElf);
        }
        let sh_name = read_u32_le(elf, sh).unwrap_or(u32::MAX) as usize;
        let Some(name_tail) = shstrtab.get(sh_name..) else {
            continue;
        };
        if name_tail.len() <= target.len()
            || name_tail[..target.len()] != *target
            || name_tail[target.len()] != 0
        {
            continue;
        }
        let sh_type = read_u32_le(elf, sh + 4).unwrap_or(0);
        if sh_type == SHT_NOBITS {
            return Err(DinoSigParseError::TooShort);
        }
        let sec_off = read_u64_le(elf, sh + 24).unwrap_or(0) as usize;
        let sec_size = read_u64_le(elf, sh + 32).unwrap_or(0) as usize;
        let sec_end = sec_off
            .checked_add(sec_size)
            .ok_or(DinoSigParseError::LengthOverflow)?;
        let sec_bytes = elf.get(sec_off..sec_end).ok_or(DinoSigParseError::InvalidElf)?;
        let parsed = parse_envelope(sec_bytes)?;
        return Ok(Some((sec_off, sec_size, parsed)));
    }
    Ok(None)
}

/// Locates `.dinoforge.sig` inside an ELF64 image by inspecting section `.dinoforge.sig` first
/// and otherwise falling back to an attached `DFSIG01`..`DFSIGEND` EOF trailer.
pub fn find_elf64_signature<'a>(
    elf: &'a [u8],
) -> Result<Option<(ElfSigLocation, ParsedDinoSig<'a>)>, DinoSigParseError> {
    if let Some((offset, size, parsed)) = find_elf64_dinoforge_sig_section(elf)? {
        return Ok(Some((ElfSigLocation::Section { offset, size }, parsed)));
    }
    if let Some((payload, parsed)) = split_attached_trailer(elf)? {
        let offset = payload.len();
        let size = elf.len() - offset;
        return Ok(Some((
            ElfSigLocation::AttachedTrailer { offset, size },
            parsed,
        )));
    }
    Ok(None)
}

/// Streams the canonical covered byte slices of an ELF64 image into `feed`.
pub fn visit_elf64_covered_payload<F>(
    elf: &[u8],
    sig_loc: ElfSigLocation,
    flags: u32,
    mut feed: F,
) -> Result<u64, DinoSigParseError>
where
    F: FnMut(&[u8]),
{
    let (sig_off, sig_size) = match sig_loc {
        ElfSigLocation::Section { offset, size }
        | ElfSigLocation::AttachedTrailer { offset, size } => (offset, size),
    };
    let sig_end = sig_off
        .checked_add(sig_size)
        .ok_or(DinoSigParseError::LengthOverflow)?;
    if sig_end > elf.len() {
        return Err(DinoSigParseError::InvalidElf);
    }

    if (flags & DINO_SIG_FLAG_ELF_PT_LOAD_COVERAGE) == 0 {
        let pre = &elf[..sig_off];
        let post = &elf[sig_end..];
        if !pre.is_empty() {
            feed(pre);
        }
        if !post.is_empty() {
            feed(post);
        }
        return Ok((pre.len() + post.len()) as u64);
    }

    const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
    const ELFCLASS64: u8 = 2;
    const PT_LOAD: u32 = 1;

    if elf.len() < 64 || elf[0..4] != ELF_MAGIC || elf[4] != ELFCLASS64 {
        return Err(DinoSigParseError::InvalidElf);
    }
    let e_phoff = read_u64_le(elf, 32).ok_or(DinoSigParseError::InvalidElf)? as usize;
    let e_phentsize = read_u16_le(elf, 54).ok_or(DinoSigParseError::InvalidElf)? as usize;
    let e_phnum = read_u16_le(elf, 56).ok_or(DinoSigParseError::InvalidElf)? as usize;
    if e_phentsize < 56 {
        return Err(DinoSigParseError::InvalidElf);
    }
    let ph_table_bytes = e_phnum
        .checked_mul(e_phentsize)
        .ok_or(DinoSigParseError::LengthOverflow)?;
    let ph_end = e_phoff
        .checked_add(ph_table_bytes)
        .ok_or(DinoSigParseError::LengthOverflow)?;
    let ph_table = elf.get(e_phoff..ph_end).ok_or(DinoSigParseError::InvalidElf)?;

    let mut total = 0u64;
    feed(&DINO_ELF_PT_LOAD_COVERAGE_DOMAIN);
    total += DINO_ELF_PT_LOAD_COVERAGE_DOMAIN.len() as u64;
    feed(&elf[0..40]);
    total += 40;
    feed(&elf[48..58]);
    total += 10;
    if !ph_table.is_empty() {
        feed(ph_table);
        total += ph_table.len() as u64;
    }

    for idx in 0..e_phnum.min(64) {
        let ph = idx * e_phentsize;
        let p_type = read_u32_le(ph_table, ph).unwrap_or(0);
        if p_type != PT_LOAD {
            continue;
        }
        let p_offset = read_u64_le(ph_table, ph + 8).unwrap_or(0) as usize;
        let p_filesz = read_u64_le(ph_table, ph + 32).unwrap_or(0) as usize;
        if p_filesz == 0 {
            continue;
        }
        let seg_end = p_offset
            .checked_add(p_filesz)
            .ok_or(DinoSigParseError::LengthOverflow)?;
        if seg_end > elf.len() {
            return Err(DinoSigParseError::InvalidElf);
        }
        if seg_end <= sig_off || p_offset >= sig_end {
            let chunk = &elf[p_offset..seg_end];
            feed(chunk);
            total += chunk.len() as u64;
        } else {
            if p_offset < sig_off {
                let left = &elf[p_offset..sig_off];
                feed(left);
                total += left.len() as u64;
            }
            if seg_end > sig_end {
                let right = &elf[sig_end..seg_end];
                feed(right);
                total += right.len() as u64;
            }
        }
    }

    Ok(total)
}
