//! ABI layout & `.dinoforge.sig` / `BootVerifyHandoff` / `TrustTier` tests for `runtime-abi`.

use runtime_abi::elf_sig::{
    AT_DINO_BOOT_CAP, AT_DINO_BOOT_STATUS, AT_DINO_TRUST_TIER, AT_DINO_VERIFY_POLICY,
    BOOT_VERIFY_HANDOFF_MAGIC, BOOT_VERIFY_HANDOFF_VADDR, BootVerifyHandoff, BootVerifyStatus,
    DINO_ELF_PT_LOAD_COVERAGE_DOMAIN, DINO_SIG_END_MAGIC, DINO_SIG_FLAG_DIGEST_SHA384,
    DINO_SIG_FLAG_ELF_PT_LOAD_COVERAGE, DINO_SIG_FLAG_TIER0_CA_SIGNER, DINO_SIG_HEADER_LEN,
    DINO_SIG_HEADER_MAGIC, DINO_SIG_VERSION, DINOFORGE_SIG_SECTION_NAME, DinoSigParseError,
    ElfSigLocation, ElfVerifyPolicy, TrustTier, encode_envelope_into,
    find_elf64_dinoforge_sig_section, find_elf64_signature, parse_envelope,
    required_envelope_len, split_attached_trailer, visit_elf64_covered_payload,
};
use runtime_abi::syscall::{
    SEC_ATTEST_FLAG_BOOT_ENFORCING, SEC_ATTEST_FLAG_BOOT_SIG_PRESENT,
    SEC_ATTEST_FLAG_DEV_MODE_ACTIVE, SEC_ATTEST_FLAG_MEASURED_BOOT, SEC_ATTEST_FLAG_SEV_SNP,
    SEC_ATTEST_FLAG_VERIFIED_BOOT, SEC_STATUS_FLAG_BOOT_ENFORCING,
    SEC_STATUS_FLAG_DEV_MODE_ACTIVE, SEC_STATUS_FLAG_VERIFIED_BOOT,
};

fn build_elf64_with_sig_section(code: &[u8], sig_section: Option<&[u8]>) -> Vec<u8> {
    let phoff = 64usize;
    let phnum = 1u16;
    let code_off = 256usize;
    let shstrtab: &[u8] = if sig_section.is_some() {
        b"\0.text\0.shstrtab\0.dinoforge.sig\0"
    } else {
        b"\0.text\0.shstrtab\0"
    };

    let mut cur = code_off + code.len().max(16);
    let sig_off = cur;
    if let Some(sig) = sig_section {
        cur += sig.len();
    }
    let shstr_off = cur;
    cur += shstrtab.len();
    let shoff = (cur + 7) & !7;
    let shnum = if sig_section.is_some() { 4u16 } else { 3u16 };
    let total_len = shoff + (shnum as usize) * 64;

    let mut elf = vec![0u8; total_len];
    // Ehdr
    elf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1;
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    elf[24..32].copy_from_slice(&0x401000u64.to_le_bytes());
    elf[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
    elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&phnum.to_le_bytes());
    elf[58..60].copy_from_slice(&64u16.to_le_bytes());
    elf[60..62].copy_from_slice(&shnum.to_le_bytes());
    elf[62..64].copy_from_slice(&2u16.to_le_bytes()); // .shstrtab index = 2

    // PT_LOAD
    elf[phoff..phoff + 4].copy_from_slice(&1u32.to_le_bytes());
    elf[phoff + 4..phoff + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    elf[phoff + 8..phoff + 16].copy_from_slice(&(code_off as u64).to_le_bytes());
    elf[phoff + 16..phoff + 24].copy_from_slice(&0x401000u64.to_le_bytes());
    elf[phoff + 24..phoff + 32].copy_from_slice(&0x401000u64.to_le_bytes());
    elf[phoff + 32..phoff + 40].copy_from_slice(&(code.len() as u64).to_le_bytes());
    elf[phoff + 40..phoff + 48].copy_from_slice(&(code.len() as u64).to_le_bytes());
    elf[phoff + 48..phoff + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    elf[code_off..code_off + code.len()].copy_from_slice(code);
    if let Some(sig) = sig_section {
        elf[sig_off..sig_off + sig.len()].copy_from_slice(sig);
    }
    elf[shstr_off..shstr_off + shstrtab.len()].copy_from_slice(shstrtab);

    let write_shdr = |buf: &mut [u8], idx: usize, name: u32, ty: u32, off: usize, sz: usize| {
        let base = shoff + idx * 64;
        buf[base..base + 4].copy_from_slice(&name.to_le_bytes());
        buf[base + 4..base + 8].copy_from_slice(&ty.to_le_bytes());
        buf[base + 24..base + 32].copy_from_slice(&(off as u64).to_le_bytes());
        buf[base + 32..base + 40].copy_from_slice(&(sz as u64).to_le_bytes());
    };
    write_shdr(&mut elf, 1, 1, 1, code_off, code.len());
    write_shdr(&mut elf, 2, 7, 3, shstr_off, shstrtab.len());
    if let Some(sig) = sig_section {
        write_shdr(&mut elf, 3, 17, 1, sig_off, sig.len());
    }
    elf
}

#[test]
fn trust_tier_and_boot_handoff_abi_layouts_are_exact() {
    assert_eq!(DINOFORGE_SIG_SECTION_NAME, ".dinoforge.sig");
    assert_eq!(DINO_SIG_HEADER_MAGIC, *b"DFSIG01\0");
    assert_eq!(DINO_SIG_END_MAGIC, *b"DFSIGEND");
    assert_eq!(DINO_SIG_VERSION, 1);
    assert_eq!(DINO_SIG_HEADER_LEN, 40);
    assert_eq!(BOOT_VERIFY_HANDOFF_MAGIC, u64::from_le_bytes(*b"DFVBOOT1"));
    assert_eq!(BOOT_VERIFY_HANDOFF_VADDR, 0xFFFF_D000_0000_1000);
    assert_eq!(core::mem::size_of::<BootVerifyHandoff>(), 64);
    assert_eq!(core::mem::align_of::<BootVerifyHandoff>(), 8);

    assert_eq!(TrustTier::from_pki_tier_raw(0), Some(TrustTier::Tier0Kernel));
    assert_eq!(TrustTier::from_pki_tier_raw(1), Some(TrustTier::Tier1Driver));
    assert_eq!(TrustTier::from_pki_tier_raw(2), Some(TrustTier::Tier2System));
    assert_eq!(
        TrustTier::from_pki_tier_raw(3),
        Some(TrustTier::Tier3VerifiedApp)
    );
    // Tier-4 TLS MUST NEVER map to a valid code TrustTier!
    assert_eq!(TrustTier::from_pki_tier_raw(4), None);

    assert!(TrustTier::Tier0Kernel.may_call_os_broker());
    assert!(TrustTier::Tier1Driver.may_call_os_broker());
    assert!(TrustTier::Tier2System.may_call_os_broker());
    assert!(!TrustTier::Tier3VerifiedApp.may_call_os_broker());
    assert!(!TrustTier::UnlockedDevSandbox.may_call_os_broker());

    assert!(TrustTier::Tier3VerifiedApp.is_cryptographically_verified());
    assert!(!TrustTier::UnlockedDevSandbox.is_cryptographically_verified());

    let dev = BootVerifyHandoff::empty_dev();
    assert!(dev.validate());
    assert!(!dev.is_verified_boot());
    assert_eq!(BootVerifyStatus::from_u8(dev.status), Some(BootVerifyStatus::UnlockedDev));
    assert_eq!(ElfVerifyPolicy::from_u8(dev.policy), Some(ElfVerifyPolicy::UnlockedDev));

    // Verify no overlapping auxv/flag bits
    assert_ne!(AT_DINO_BOOT_CAP, AT_DINO_TRUST_TIER);
    assert_ne!(AT_DINO_TRUST_TIER, AT_DINO_VERIFY_POLICY);
    assert_ne!(AT_DINO_VERIFY_POLICY, AT_DINO_BOOT_STATUS);
    assert_eq!(SEC_ATTEST_FLAG_MEASURED_BOOT, 1 << 0);
    assert_eq!(SEC_ATTEST_FLAG_SEV_SNP, 1 << 2);
    assert_eq!(SEC_ATTEST_FLAG_VERIFIED_BOOT, 1 << 3);
    assert_eq!(SEC_ATTEST_FLAG_BOOT_SIG_PRESENT, 1 << 4);
    assert_eq!(SEC_ATTEST_FLAG_BOOT_ENFORCING, 1 << 5);
    assert_eq!(SEC_ATTEST_FLAG_DEV_MODE_ACTIVE, 1 << 6);
    assert_eq!(SEC_STATUS_FLAG_VERIFIED_BOOT, 1 << 4);
    assert_eq!(SEC_STATUS_FLAG_DEV_MODE_ACTIVE, 1 << 5);
    assert_eq!(SEC_STATUS_FLAG_BOOT_ENFORCING, 1 << 6);
}

#[test]
fn dinoforge_sig_encode_parse_section_and_pt_load_coverage_roundtrip() {
    let cert = b"MOCK_CERT_DER";
    let chain = b"MOCK_CHAIN";
    let sig = b"MOCK_SIG_DER";
    let code = b"\x90\x90\xC3\x0F\x05\x00\x00\x00";

    let total = required_envelope_len(cert.len(), chain.len(), sig.len()).unwrap();
    let mut env = vec![0u8; total];
    let n = encode_envelope_into(
        TrustTier::Tier2System as u32,
        1234,
        cert,
        chain,
        sig,
        DINO_SIG_FLAG_ELF_PT_LOAD_COVERAGE | DINO_SIG_FLAG_DIGEST_SHA384,
        &mut env,
    )
    .unwrap();
    assert_eq!(n, total);

    let parsed = parse_envelope(&env).unwrap();
    assert_eq!(parsed.header.tier, TrustTier::Tier2System as u32);
    assert_eq!(parsed.header.payload_len, 1234);
    assert_eq!(parsed.signer_cert_bytes, cert);
    assert_eq!(parsed.chain_bytes, chain);
    assert_eq!(parsed.sig_der, sig);
    assert_eq!(
        parsed.header.flags,
        DINO_SIG_FLAG_ELF_PT_LOAD_COVERAGE | DINO_SIG_FLAG_DIGEST_SHA384
    );

    // Tamper footer -> rejected
    let mut bad = env.clone();
    bad[total - 1] ^= 1;
    assert_eq!(parse_envelope(&bad), Err(DinoSigParseError::BadFooter));

    // Embedded `.dinoforge.sig` ELF64 section extraction
    let elf_with_sec = build_elf64_with_sig_section(code, Some(&env));
    let (sec_off, sec_sz, sec_parsed) = find_elf64_dinoforge_sig_section(&elf_with_sec)
        .unwrap()
        .expect("section found");
    assert_eq!(sec_sz, env.len());
    assert_eq!(sec_parsed.signer_cert_bytes, cert);

    let (loc, found_parsed) = find_elf64_signature(&elf_with_sec).unwrap().unwrap();
    assert_eq!(
        loc,
        ElfSigLocation::Section {
            offset: sec_off,
            size: sec_sz
        }
    );
    assert_eq!(found_parsed.header.tier, TrustTier::Tier2System as u32);

    // Compare canonical PT_LOAD covered stream between unsigned ELF and `.dinoforge.sig`-embedded ELF:
    // adding `.dinoforge.sig` section + shifting section headers MUST preserve exact PT_LOAD coverage!
    let unsigned_elf = build_elf64_with_sig_section(code, None);
    assert!(find_elf64_signature(&unsigned_elf).unwrap().is_none());

    let mut unsigned_cov = Vec::new();
    let ulen = visit_elf64_covered_payload(
        &unsigned_elf,
        ElfSigLocation::AttachedTrailer {
            offset: unsigned_elf.len(),
            size: 0,
        },
        DINO_SIG_FLAG_ELF_PT_LOAD_COVERAGE,
        |chunk| unsigned_cov.extend_from_slice(chunk),
    )
    .unwrap();

    let mut signed_cov = Vec::new();
    let slen = visit_elf64_covered_payload(
        &elf_with_sec,
        loc,
        DINO_SIG_FLAG_ELF_PT_LOAD_COVERAGE,
        |chunk| signed_cov.extend_from_slice(chunk),
    )
    .unwrap();

    assert_eq!(ulen, slen);
    assert_eq!(unsigned_cov, signed_cov);
    assert!(signed_cov.starts_with(&DINO_ELF_PT_LOAD_COVERAGE_DOMAIN));

    // Attached trailer fallback
    let mut trailer_elf = unsigned_elf.clone();
    let mut tr_env = vec![0u8; total];
    let tr_len = encode_envelope_into(
        TrustTier::Tier3VerifiedApp as u32,
        unsigned_elf.len() as u64,
        cert,
        &[],
        sig,
        DINO_SIG_FLAG_TIER0_CA_SIGNER,
        &mut tr_env,
    )
    .unwrap();
    trailer_elf.extend_from_slice(&tr_env[..tr_len]);
    let (pl, tr_parsed) = split_attached_trailer(&trailer_elf).unwrap().unwrap();
    assert_eq!(pl, unsigned_elf.as_slice());
    assert_eq!(tr_parsed.header.tier, TrustTier::Tier3VerifiedApp as u32);
}
