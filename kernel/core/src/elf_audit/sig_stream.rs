use alloc::vec;
use kernel_crypto_pki::{ArtifactClass, PkiVerifier, ValidityClock};
use runtime_abi::elf_sig::{
    DINO_ELF_PT_LOAD_COVERAGE_DOMAIN, DINO_SIG_END_MAGIC, DINO_SIG_FLAG_DIGEST_SHA384,
    DINO_SIG_FLAG_ELF_PT_LOAD_COVERAGE, DINO_SIG_FOOTER_LEN, DINO_SIG_HEADER_LEN,
    DINO_SIG_MAX_ENVELOPE_BYTES, DINOFORGE_SIG_SECTION_NAME, ElfVerifyPolicy, TrustTier,
    parse_envelope,
};
use runtime_abi::syscall::Errno;

use super::sha384::{
    ElfTrustVerdict, MAX_EAGER_SIG_VERIFY_BYTES, Sha384Hasher, compute_publisher_spki_sha256,
};
use super::sig_verify::{validate_parsed_sig_envelope, verify_elf64_signature_bytes};
use super::{
    ELF_MAGIC, ELFCLASS64, MAX_ELF64_SHDRS, PT_LOAD, SHT_NOBITS, read_u16_le, read_u32_le,
    read_u64_le,
};

fn find_sig_section_range_streaming<R>(
    elf_size: u64,
    hdr_prefix: &[u8],
    read_range: &mut R,
) -> Result<Option<(u64, u64)>, Errno>
where
    R: FnMut(u64, &mut [u8]) -> Result<usize, Errno>,
{
    if hdr_prefix.len() < 64 || hdr_prefix[0..4] != ELF_MAGIC || hdr_prefix[4] != ELFCLASS64 {
        return Err(Errno::Inval);
    }
    let e_shoff = read_u64_le(hdr_prefix, 40).ok_or(Errno::Inval)?;
    let e_shentsize = read_u16_le(hdr_prefix, 58).ok_or(Errno::Inval)? as usize;
    let e_shnum = read_u16_le(hdr_prefix, 60).ok_or(Errno::Inval)? as usize;
    let e_shstrndx = read_u16_le(hdr_prefix, 62).ok_or(Errno::Inval)? as usize;
    if e_shoff == 0 || e_shentsize < 64 || e_shnum == 0 || e_shstrndx >= e_shnum {
        return Ok(None);
    }
    let shnum = e_shnum.min(MAX_ELF64_SHDRS);
    if e_shstrndx >= shnum {
        return Ok(None);
    }
    let sh_table_len = shnum.checked_mul(e_shentsize).ok_or(Errno::Inval)?;
    if e_shoff.saturating_add(sh_table_len as u64) > elf_size || sh_table_len > 128 * 1024 {
        return Err(Errno::Inval);
    }

    let mut sh_buf = vec![0u8; sh_table_len];
    let got_sh = read_range(e_shoff, &mut sh_buf)?;
    if got_sh < sh_table_len {
        return Err(Errno::Inval);
    }

    let shstr_hdr_off = e_shstrndx * e_shentsize;
    let shstr_type = read_u32_le(&sh_buf, shstr_hdr_off + 4).ok_or(Errno::Inval)?;
    if shstr_type == SHT_NOBITS {
        return Ok(None);
    }
    let shstr_off = read_u64_le(&sh_buf, shstr_hdr_off + 24).ok_or(Errno::Inval)?;
    let shstr_size = read_u64_le(&sh_buf, shstr_hdr_off + 32).ok_or(Errno::Inval)?;
    if shstr_size == 0 || shstr_size > 256 * 1024 || shstr_off.saturating_add(shstr_size) > elf_size
    {
        return Err(Errno::Inval);
    }
    let mut shstrtab = vec![0u8; shstr_size as usize];
    if read_range(shstr_off, &mut shstrtab)? < shstr_size as usize {
        return Err(Errno::Inval);
    }

    let target = DINOFORGE_SIG_SECTION_NAME.as_bytes();
    for idx in 0..shnum {
        let sh = idx * e_shentsize;
        let sh_name = read_u32_le(&sh_buf, sh).unwrap_or(u32::MAX) as usize;
        let Some(name_tail) = shstrtab.get(sh_name..) else {
            continue;
        };
        if name_tail.len() <= target.len()
            || name_tail[..target.len()] != *target
            || name_tail[target.len()] != 0
        {
            continue;
        }
        let sh_type = read_u32_le(&sh_buf, sh + 4).unwrap_or(0);
        if sh_type == SHT_NOBITS {
            return Err(Errno::Perm);
        }
        let sec_off = read_u64_le(&sh_buf, sh + 24).ok_or(Errno::Perm)?;
        let sec_size = read_u64_le(&sh_buf, sh + 32).ok_or(Errno::Perm)?;
        if sec_size < (DINO_SIG_HEADER_LEN + DINO_SIG_FOOTER_LEN) as u64
            || sec_size > DINO_SIG_MAX_ENVELOPE_BYTES as u64
            || sec_off.saturating_add(sec_size) > elf_size
        {
            return Err(Errno::Perm);
        }
        return Ok(Some((sec_off, sec_size)));
    }
    Ok(None)
}

fn stream_range_into_sha384<R>(
    mut offset: u64,
    mut len: u64,
    read_range: &mut R,
    hasher: &mut Sha384Hasher,
    scratch: &mut [u8],
) -> Result<u64, Errno>
where
    R: FnMut(u64, &mut [u8]) -> Result<usize, Errno>,
{
    let mut fed = 0u64;
    while len > 0 {
        let want = (len as usize).min(scratch.len());
        let got = read_range(offset, &mut scratch[..want])?;
        if got == 0 {
            return Err(Errno::Inval);
        }
        hasher.update(&scratch[..got]);
        offset = offset.saturating_add(got as u64);
        len = len.saturating_sub(got as u64);
        fed = fed.saturating_add(got as u64);
    }
    Ok(fed)
}

/// Bounded-memory `.dinoforge.sig` verifier for both small ELFs and huge 10–200 MiB demand-paged ELFs.
pub fn verify_elf64_signature_streaming<R>(
    verifier: &PkiVerifier,
    elf_size: u64,
    hdr_prefix: &[u8],
    mut read_range: R,
    required_class: Option<ArtifactClass>,
    clock: ValidityClock,
    policy: ElfVerifyPolicy,
) -> Result<ElfTrustVerdict, Errno>
where
    R: FnMut(u64, &mut [u8]) -> Result<usize, Errno>,
{
    if elf_size <= MAX_EAGER_SIG_VERIFY_BYTES {
        if hdr_prefix.len() == elf_size as usize {
            return verify_elf64_signature_bytes(
                verifier,
                hdr_prefix,
                required_class,
                clock,
                policy,
            );
        }
        let mut full = vec![0u8; elf_size as usize];
        let got = read_range(0, &mut full)?;
        if got != elf_size as usize {
            return Err(Errno::Inval);
        }
        return verify_elf64_signature_bytes(verifier, &full, required_class, clock, policy);
    }

    let sig_span = if let Some(sec) =
        find_sig_section_range_streaming(elf_size, hdr_prefix, &mut read_range)?
    {
        Some(sec)
    } else if elf_size >= (DINO_SIG_HEADER_LEN + DINO_SIG_FOOTER_LEN) as u64 {
        let mut footer = [0u8; DINO_SIG_FOOTER_LEN];
        let got_f = read_range(elf_size - DINO_SIG_FOOTER_LEN as u64, &mut footer)?;
        if got_f == DINO_SIG_FOOTER_LEN && footer[8..16] == DINO_SIG_END_MAGIC {
            let total = u64::from_le_bytes(footer[0..8].try_into().unwrap());
            if total < (DINO_SIG_HEADER_LEN + DINO_SIG_FOOTER_LEN) as u64
                || total > elf_size
                || total > DINO_SIG_MAX_ENVELOPE_BYTES as u64
            {
                return Err(Errno::Perm);
            }
            Some((elf_size - total, total))
        } else {
            None
        }
    } else {
        None
    };

    let Some((sig_off, sig_size)) = sig_span else {
        return match policy {
            ElfVerifyPolicy::Enforcing => Err(Errno::Perm),
            ElfVerifyPolicy::UnlockedDev => Ok(ElfTrustVerdict::unlocked_dev_sandbox()),
        };
    };

    let mut env_buf = vec![0u8; sig_size as usize];
    if read_range(sig_off, &mut env_buf)? != sig_size as usize {
        return Err(Errno::Perm);
    }
    let parsed = parse_envelope(&env_buf).map_err(|_| Errno::Perm)?;
    if (parsed.header.flags & DINO_SIG_FLAG_DIGEST_SHA384) == 0 {
        return Err(Errno::Inval);
    }

    let (signer_cert, intermediates, artifact_class, declared_trust) =
        validate_parsed_sig_envelope(verifier, &parsed, required_class)?;

    let mut hasher = Sha384Hasher::new();
    let mut scratch = vec![0u8; 64 * 1024];
    let mut covered_len = 0u64;
    let sig_end = sig_off.saturating_add(sig_size);

    if (parsed.header.flags & DINO_SIG_FLAG_ELF_PT_LOAD_COVERAGE) == 0 {
        covered_len +=
            stream_range_into_sha384(0, sig_off, &mut read_range, &mut hasher, &mut scratch)?;
        if sig_end < elf_size {
            covered_len += stream_range_into_sha384(
                sig_end,
                elf_size - sig_end,
                &mut read_range,
                &mut hasher,
                &mut scratch,
            )?;
        }
    } else {
        let e_phoff = read_u64_le(hdr_prefix, 32).ok_or(Errno::Inval)?;
        let e_phentsize = read_u16_le(hdr_prefix, 54).ok_or(Errno::Inval)? as usize;
        let e_phnum = read_u16_le(hdr_prefix, 56).ok_or(Errno::Inval)? as usize;
        if e_phentsize < 56 {
            return Err(Errno::Inval);
        }
        let ph_table_len = e_phnum.checked_mul(e_phentsize).ok_or(Errno::Inval)?;
        if e_phoff.saturating_add(ph_table_len as u64) > elf_size || ph_table_len > 64 * 1024 {
            return Err(Errno::Inval);
        }
        let mut ph_buf = vec![0u8; ph_table_len];
        if read_range(e_phoff, &mut ph_buf)? != ph_table_len {
            return Err(Errno::Inval);
        }

        hasher.update(&DINO_ELF_PT_LOAD_COVERAGE_DOMAIN);
        covered_len += DINO_ELF_PT_LOAD_COVERAGE_DOMAIN.len() as u64;
        hasher.update(&hdr_prefix[0..40]);
        covered_len += 40;
        hasher.update(&hdr_prefix[48..58]);
        covered_len += 10;
        hasher.update(&ph_buf);
        covered_len += ph_table_len as u64;

        for idx in 0..e_phnum.min(64) {
            let ph = idx * e_phentsize;
            let p_type = read_u32_le(&ph_buf, ph).unwrap_or(0);
            if p_type != PT_LOAD {
                continue;
            }
            let p_offset = read_u64_le(&ph_buf, ph + 8).unwrap_or(0);
            let p_filesz = read_u64_le(&ph_buf, ph + 32).unwrap_or(0);
            if p_filesz == 0 {
                continue;
            }
            let seg_end = p_offset.checked_add(p_filesz).ok_or(Errno::Perm)?;
            if seg_end > elf_size {
                return Err(Errno::Perm);
            }
            if seg_end <= sig_off || p_offset >= sig_end {
                covered_len += stream_range_into_sha384(
                    p_offset,
                    p_filesz,
                    &mut read_range,
                    &mut hasher,
                    &mut scratch,
                )?;
            } else {
                if p_offset < sig_off {
                    covered_len += stream_range_into_sha384(
                        p_offset,
                        sig_off - p_offset,
                        &mut read_range,
                        &mut hasher,
                        &mut scratch,
                    )?;
                }
                if seg_end > sig_end {
                    covered_len += stream_range_into_sha384(
                        sig_end,
                        seg_end - sig_end,
                        &mut read_range,
                        &mut hasher,
                        &mut scratch,
                    )?;
                }
            }
        }
    }

    if covered_len != parsed.header.payload_len {
        return Err(Errno::Perm);
    }
    let digest = hasher.finalize();
    let verified = verifier
        .verify_artifact_signature(
            &signer_cert,
            &intermediates,
            artifact_class,
            &digest,
            parsed.sig_der,
            clock,
        )
        .map_err(|_| Errno::Perm)?;
    let verified_trust =
        TrustTier::from_pki_tier_raw(verified.tier as u32).ok_or(Errno::Perm)?;
    if verified_trust != declared_trust {
        return Err(Errno::Perm);
    }

    let spki_sha256 = compute_publisher_spki_sha256(&verified.leaf);
    let serial_hex = verified.leaf.serial_hex();
    Ok(ElfTrustVerdict {
        trust_tier: verified_trust,
        signature_present: true,
        publisher_spki_sha256: spki_sha256,
        has_publisher_identity: true,
        publisher_cn: verified.leaf.subject_cn,
        leaf_serial_hex: Some(serial_hex),
    })
}
