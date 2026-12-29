//! Tests for `.dinoforge.sched` parsing and multi-arch static ELF64 scheduling profiling.

use kernel_core::elf_audit::{
    EM_AARCH64, EM_X86_64, StaticWorkloadProfile, WorkingSetTier, analyze_elf64,
    audit_and_profile_elf64, profile_elf64, profile_elf64_with_budget,
};
use runtime_abi::sched::{
    DINOFORGE_SCHED_SECTION_NAME, SCHED_CRIT_SPINLOCK, SCHED_FLAG_COOP_YIELD,
    SCHED_FLAG_CRITICAL_SECTIONS, SCHED_FLAG_HAS_SAFE_POINTS, SCHED_HINT_SPIN_WAIT,
    SCHED_SP_CALL_RETURN, SchedCriticalRange, SchedParseError, SchedSafePoint, SchedWorkloadClass,
    encode_sched_section_into,
};
use runtime_abi::syscall::SyscallNr;

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
const SHT_PROGBITS: u32 = 1;
const SHT_STRTAB: u32 = 3;
const SHF_ALLOC: u64 = 2;

struct ElfBuilderOptions<'a> {
    machine: u16,
    code: &'a [u8],
    code_vaddr: u64,
    rodata: &'a [u8],
    extra_memsz: u64,
    sched_section: Option<&'a [u8]>,
}

fn build_elf64(opts: ElfBuilderOptions<'_>) -> Vec<u8> {
    let has_sched = opts.sched_section.is_some();
    let phoff = 64usize;
    let phnum = 2usize;
    let code_off = 256usize;
    let data_off = (code_off + opts.code.len().max(16) + 15) & !15;
    let sched_off = (data_off + opts.rodata.len().max(16) + 15) & !15;
    let sched_len = opts.sched_section.map_or(0, |s| s.len());

    // Build .shstrtab: "\0.shstrtab\0.dinoforge.sched\0"
    let mut shstrtab = Vec::new();
    shstrtab.push(0);
    let shstr_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");
    let sched_name_off = shstrtab.len() as u32;
    shstrtab.extend_from_slice(DINOFORGE_SCHED_SECTION_NAME.as_bytes());
    shstrtab.push(0);

    let shstrtab_off = (sched_off + sched_len + 15) & !15;
    let shoff = (shstrtab_off + shstrtab.len() + 15) & !15;
    let shnum: u16 = if has_sched { 3 } else { 2 };
    let total_len = shoff + (shnum as usize) * 64;

    let mut buf = vec![0u8; total_len];

    // ELF64 Header
    buf[0..4].copy_from_slice(&ELF_MAGIC);
    buf[4] = ELFCLASS64;
    buf[5] = 1; // LE
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&opts.machine.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
    buf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    buf[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&shnum.to_le_bytes());
    buf[62..64].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx = 1

    // PHDR 0: RX code
    let p0 = phoff;
    buf[p0..p0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    buf[p0 + 4..p0 + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
    buf[p0 + 8..p0 + 16].copy_from_slice(&(code_off as u64).to_le_bytes());
    buf[p0 + 16..p0 + 24].copy_from_slice(&opts.code_vaddr.to_le_bytes());
    buf[p0 + 32..p0 + 40].copy_from_slice(&(opts.code.len() as u64).to_le_bytes());
    buf[p0 + 40..p0 + 48].copy_from_slice(&(opts.code.len() as u64).to_le_bytes());

    // PHDR 1: RW data/bss
    let p1 = phoff + 56;
    let data_memsz = (opts.rodata.len() as u64).saturating_add(opts.extra_memsz);
    buf[p1..p1 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    buf[p1 + 4..p1 + 8].copy_from_slice(&(PF_R | PF_W).to_le_bytes());
    buf[p1 + 8..p1 + 16].copy_from_slice(&(data_off as u64).to_le_bytes());
    buf[p1 + 16..p1 + 24].copy_from_slice(&(opts.code_vaddr + 0x10_0000).to_le_bytes());
    buf[p1 + 32..p1 + 40].copy_from_slice(&(opts.rodata.len() as u64).to_le_bytes());
    buf[p1 + 40..p1 + 48].copy_from_slice(&data_memsz.to_le_bytes());

    buf[code_off..code_off + opts.code.len()].copy_from_slice(opts.code);
    buf[data_off..data_off + opts.rodata.len()].copy_from_slice(opts.rodata);
    if let Some(sec) = opts.sched_section {
        buf[sched_off..sched_off + sec.len()].copy_from_slice(sec);
    }
    buf[shstrtab_off..shstrtab_off + shstrtab.len()].copy_from_slice(&shstrtab);

    // SHDR 1: .shstrtab
    let s1 = shoff + 64;
    buf[s1..s1 + 4].copy_from_slice(&shstr_name_off.to_le_bytes());
    buf[s1 + 4..s1 + 8].copy_from_slice(&SHT_STRTAB.to_le_bytes());
    buf[s1 + 24..s1 + 32].copy_from_slice(&(shstrtab_off as u64).to_le_bytes());
    buf[s1 + 32..s1 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());

    // SHDR 2: .dinoforge.sched
    if has_sched {
        let s2 = shoff + 128;
        buf[s2..s2 + 4].copy_from_slice(&sched_name_off.to_le_bytes());
        buf[s2 + 4..s2 + 8].copy_from_slice(&SHT_PROGBITS.to_le_bytes());
        buf[s2 + 8..s2 + 16].copy_from_slice(&SHF_ALLOC.to_le_bytes());
        buf[s2 + 24..s2 + 32].copy_from_slice(&(sched_off as u64).to_le_bytes());
        buf[s2 + 32..s2 + 40].copy_from_slice(&(sched_len as u64).to_le_bytes());
    }

    buf
}

#[test]
fn parses_valid_and_rejects_malformed_dinoforge_sched_section() {
    let crits = [
        SchedCriticalRange::new(0x40_1000, 0x40_1080, SCHED_CRIT_SPINLOCK, 250),
        SchedCriticalRange::new(0x40_2000, 0x40_2040, SCHED_CRIT_SPINLOCK, 100),
    ];
    let sps = [
        SchedSafePoint::new(0x40_1080, 0, SCHED_SP_CALL_RETURN),
        SchedSafePoint::new(0x40_2040, 1, SCHED_SP_CALL_RETURN),
    ];
    let mut sched_buf = [0u8; 256];
    let n = encode_sched_section_into(
        &mut sched_buf,
        SCHED_FLAG_COOP_YIELD | SCHED_FLAG_CRITICAL_SECTIONS | SCHED_FLAG_HAS_SAFE_POINTS,
        SchedWorkloadClass::LatencyCritical,
        0x40_0000,
        30_000,
        &crits,
        &sps,
    )
    .expect("encode sched section");

    // Scalar code alone looks like BackgroundStream, but valid `.dinoforge.sched` declares LatencyCritical -> LatencyUi.
    let scalar_aarch64: Vec<u8> = [0x9100_0400u32; 16] // ADD X0, X0, #1
        .into_iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();

    let elf = build_elf64(ElfBuilderOptions {
        machine: EM_AARCH64,
        code: &scalar_aarch64,
        code_vaddr: 0x40_0000,
        rodata: b"audio_dsp\0",
        extra_memsz: 0,
        sched_section: Some(&sched_buf[..n]),
    });

    let prof = profile_elf64(&elf).expect("profile with valid .dinoforge.sched");
    assert!(prof.has_sched_section);
    assert!(prof.sched_section_valid);
    assert_eq!(prof.sched_parse_error, None);
    assert_eq!(
        prof.declared_workload_class,
        Some(SchedWorkloadClass::LatencyCritical)
    );
    assert_eq!(prof.profile, StaticWorkloadProfile::LatencyUi);
    assert_eq!(prof.grace_hint_ns, 30_000);
    assert_eq!(prof.sched_base_vaddr, 0x40_0000);
    assert_eq!(prof.declared_crit_count, 2);
    assert_eq!(prof.declared_safe_point_count, 2);
    assert_eq!(prof.critical_ranges().len(), 2);
    assert_eq!(prof.critical_ranges()[0].start_pc, 0x40_1000);
    assert_eq!(prof.critical_ranges()[1].end_pc, 0x40_2040);

    // Corrupt `.dinoforge.sched` checksum -> falls back safely to static heuristic profiling.
    let mut corrupt = sched_buf[..n].to_vec();
    corrupt[n - 1] ^= 0xAA;
    let bad_elf = build_elf64(ElfBuilderOptions {
        machine: EM_AARCH64,
        code: &scalar_aarch64,
        code_vaddr: 0x40_0000,
        rodata: b"audio_dsp\0",
        extra_memsz: 0,
        sched_section: Some(&corrupt),
    });
    let bad_prof = profile_elf64(&bad_elf).expect("fallback profile on bad sched section");
    assert!(bad_prof.has_sched_section);
    assert!(!bad_prof.sched_section_valid);
    assert_eq!(bad_prof.sched_parse_error, Some(SchedParseError::ChecksumMismatch));
    assert_eq!(bad_prof.profile, StaticWorkloadProfile::BackgroundStream);
}

#[test]
fn aarch64_classifies_simd_mutex_ui_io_and_background_profiles() {
    // 1. SIMD-dense NEON + SVE binary
    let mut simd_code = Vec::new();
    for _ in 0..12 {
        simd_code.extend_from_slice(&0x4C40_7000u32.to_le_bytes()); // LD1 {V0.4S}, [X0]
        simd_code.extend_from_slice(&0x4E22_D420u32.to_le_bytes()); // FADD V0.4S, V1.4S, V2.4S
        simd_code.extend_from_slice(&0x4E22_CC20u32.to_le_bytes()); // FMLA V0.4S, V1.4S, V2.4S
        simd_code.extend_from_slice(&0x0480_0000u32.to_le_bytes()); // SVE ADD Z0.S, P0/M, Z0.S, Z1.S
    }
    simd_code.extend_from_slice(&0xD65F_03C0u32.to_le_bytes()); // RET
    let simd_elf = build_elf64(ElfBuilderOptions {
        machine: EM_AARCH64,
        code: &simd_code,
        code_vaddr: 0x10_0000,
        rodata: b"simd_kernel\0",
        extra_memsz: 0,
        sched_section: None,
    });
    let simd_prof = profile_elf64(&simd_elf).unwrap();
    assert!(!simd_prof.has_sched_section);
    assert_eq!(simd_prof.profile, StaticWorkloadProfile::SimdDense);
    assert!(simd_prof.simd_insns >= 48);
    assert!(simd_prof.simd_density_per_mille >= 900);
    assert_eq!(simd_prof.insns_per_kib, 256);

    // 2. Mutex-heavy binary (`LDAXR` -> `ADD` -> `STLXR` -> `CBNZ` loop + `CASAL`)
    let mut mutex_code = Vec::new();
    // offset 0x00: prologue
    mutex_code.extend_from_slice(&0x9100_0400u32.to_le_bytes()); // ADD X0, X0, #1
    // offset 0x04: CAS loop [0x20_0004, 0x20_0014)
    mutex_code.extend_from_slice(&0x885F_FC01u32.to_le_bytes()); // LDAXR W1, [X0]
    mutex_code.extend_from_slice(&0x1100_0421u32.to_le_bytes()); // ADD W1, W1, #1
    mutex_code.extend_from_slice(&0x8802_FC01u32.to_le_bytes()); // STLXR W2, W1, [X0]
    mutex_code.extend_from_slice(&0x35FF_FFA2u32.to_le_bytes()); // CBNZ W2, -12
    // offset 0x14..0x28: spacer scalar ops
    for _ in 0..5 {
        mutex_code.extend_from_slice(&0x9100_0400u32.to_le_bytes());
    }
    // offset 0x28: LSE CASAL W1, W2, [X0]
    mutex_code.extend_from_slice(&0x88E1_FC02u32.to_le_bytes());
    mutex_code.extend_from_slice(&0xD65F_03C0u32.to_le_bytes()); // RET
    let mutex_elf = build_elf64(ElfBuilderOptions {
        machine: EM_AARCH64,
        code: &mutex_code,
        code_vaddr: 0x20_0000,
        rodata: b"mutex_bench\0",
        extra_memsz: 0,
        sched_section: None,
    });
    let mutex_prof = profile_elf64(&mutex_elf).unwrap();
    assert!(mutex_prof.atomic_insns >= 3);
    assert!(mutex_prof.atomic_density_per_mille >= 200);
    assert_eq!(mutex_prof.critical_ranges().len(), 2);
    assert_eq!(mutex_prof.critical_ranges()[0].start_pc, 0x20_0004);
    assert_eq!(mutex_prof.critical_ranges()[0].end_pc, 0x20_0014);
    assert_eq!(mutex_prof.critical_ranges()[1].start_pc, 0x20_0028);
    assert_eq!(mutex_prof.critical_ranges()[1].end_pc, 0x20_002C);

    // 3. UI / compositor binary (`GfxSubmit` + `InputPoll`)
    let mut ui_code = Vec::new();
    ui_code.extend_from_slice(
        &(0x5280_0008u32 | ((SyscallNr::GfxSubmit as u32) << 5)).to_le_bytes(),
    );
    ui_code.extend_from_slice(&0xD400_0001u32.to_le_bytes());
    ui_code.extend_from_slice(
        &(0x5280_0008u32 | ((SyscallNr::InputPoll as u32) << 5)).to_le_bytes(),
    );
    ui_code.extend_from_slice(&0xD400_0001u32.to_le_bytes());
    for _ in 0..8 {
        ui_code.extend_from_slice(&0x9100_0400u32.to_le_bytes());
    }
    let ui_elf = build_elf64(ElfBuilderOptions {
        machine: EM_AARCH64,
        code: &ui_code,
        code_vaddr: 0x30_0000,
        rodata: b"loom-ui\0",
        extra_memsz: 0,
        sched_section: None,
    });
    let ui_prof = profile_elf64(&ui_elf).unwrap();
    assert_eq!(ui_prof.profile, StaticWorkloadProfile::LatencyUi);
    assert_eq!(ui_prof.ui_syscall_sites, 2);

    // 4. I/O / epoll server (`EpollWait` + `NetSend` + `NetRecv`)
    let mut io_code = Vec::new();
    for nr in [SyscallNr::EpollWait, SyscallNr::NetSend, SyscallNr::NetRecv] {
        io_code.extend_from_slice(&(0x5280_0008u32 | ((nr as u32) << 5)).to_le_bytes());
        io_code.extend_from_slice(&0xD400_0001u32.to_le_bytes());
    }
    for _ in 0..10 {
        io_code.extend_from_slice(&0x9100_0400u32.to_le_bytes());
    }
    let io_elf = build_elf64(ElfBuilderOptions {
        machine: EM_AARCH64,
        code: &io_code,
        code_vaddr: 0x40_0000,
        rodata: b"node-http\0",
        extra_memsz: 2 * 1024 * 1024,
        sched_section: None,
    });
    let io_prof = profile_elf64(&io_elf).unwrap();
    assert_eq!(io_prof.profile, StaticWorkloadProfile::IoBound);
    assert_eq!(io_prof.io_syscall_sites, 3);
    assert_eq!(io_prof.working_set_tier, WorkingSetTier::Medium);

    // 5. Background streaming binary with > 16 MiB working set
    let bg_code: Vec<u8> = [0x9100_0400u32; 32]
        .into_iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    let bg_elf = build_elf64(ElfBuilderOptions {
        machine: EM_AARCH64,
        code: &bg_code,
        code_vaddr: 0x50_0000,
        rodata: b"stream\0",
        extra_memsz: 32 * 1024 * 1024,
        sched_section: None,
    });
    let bg_prof = profile_elf64(&bg_elf).unwrap();
    assert_eq!(bg_prof.profile, StaticWorkloadProfile::BackgroundStream);
    assert_eq!(bg_prof.working_set_tier, WorkingSetTier::Large);
}

#[test]
fn x86_64_classifies_avx_lock_cmpxchg_io_ui_and_budget_bounds() {
    // 1. AVX2 + AVX-512 + SSE2 SIMD-dense compute
    let mut simd_code = Vec::new();
    for _ in 0..10 {
        // VADDPS ymm0, ymm0, ymm1 (C5 FC 58 C1)
        simd_code.extend_from_slice(&[0xC5, 0xFC, 0x58, 0xC1]);
        // EVEX AVX-512 VADDPS zmm0, zmm0, zmm1 (62 F1 7C 48 58 C1)
        simd_code.extend_from_slice(&[0x62, 0xF1, 0x7C, 0x48, 0x58, 0xC1]);
        // SSE2 ADDPD xmm0, xmm1 (66 0F 58 C1)
        simd_code.extend_from_slice(&[0x66, 0x0F, 0x58, 0xC1]);
    }
    simd_code.push(0xC3); // RET
    let simd_elf = build_elf64(ElfBuilderOptions {
        machine: EM_X86_64,
        code: &simd_code,
        code_vaddr: 0x40_0000,
        rodata: b"avx_kernel\0",
        extra_memsz: 0,
        sched_section: None,
    });
    let simd_prof = profile_elf64(&simd_elf).unwrap();
    assert_eq!(simd_prof.profile, StaticWorkloadProfile::SimdDense);
    assert!(simd_prof.simd_insns >= 30);
    assert!(simd_prof.simd_density_per_mille >= 900);

    // 2. Mutex-heavy CAS retry loop (`LOCK CMPXCHG [rdi], esi` + backward `JNE -6` + `PAUSE`)
    let mutex_code: &[u8] = &[
        0x55, // push rbp
        0xF0, 0x0F, 0xB1, 0x37, // lock cmpxchg [rdi], esi (off 1..5)
        0x75, 0xFA, // jne -6 (off 5..7) -> critical range [0x50_0001, 0x50_0007)
        0xF3, 0x90, // pause (off 7..9)
        0x5D, // pop rbp
        0xC3, // ret
    ];
    let mutex_elf = build_elf64(ElfBuilderOptions {
        machine: EM_X86_64,
        code: mutex_code,
        code_vaddr: 0x50_0000,
        rodata: b"lock_loop\0",
        extra_memsz: 0,
        sched_section: None,
    });
    let mutex_prof = profile_elf64(&mutex_elf).unwrap();
    assert!(mutex_prof.atomic_insns >= 2);
    assert!(mutex_prof.critical_ranges().len() >= 1);
    assert_eq!(mutex_prof.critical_ranges()[0].start_pc, 0x50_0001);
    // Coalesces `lock cmpxchg [rdi], esi` + `jne -6` + adjacent `pause` (`0xF3 0x90`).
    assert_eq!(mutex_prof.critical_ranges()[0].end_pc, 0x50_0009);

    // 3. I/O-bound epoll + socket service
    let io_code: &[u8] = &[
        0xB8, SyscallNr::EpollWait as u8, 0, 0, 0, 0x0F, 0x05, // mov eax, 112; syscall
        0xB8, SyscallNr::FsRead as u8, 0, 0, 0, 0x0F, 0x05,    // mov eax, 49; syscall
        0xB8, SyscallNr::NetRecv as u8, 0, 0, 0, 0x0F, 0x05,   // mov eax, 89; syscall
        0xC3,
    ];
    let io_elf = build_elf64(ElfBuilderOptions {
        machine: EM_X86_64,
        code: io_code,
        code_vaddr: 0x60_0000,
        rodata: b"net0\0",
        extra_memsz: 0,
        sched_section: None,
    });
    let (audit, io_prof) = audit_and_profile_elf64(&io_elf).unwrap();
    assert_eq!(io_prof.profile, StaticWorkloadProfile::IoBound);
    assert_eq!(io_prof.io_syscall_sites, 3);
    assert!(audit.needs_net && audit.needs_fs);
    assert_eq!(analyze_elf64(&io_elf).unwrap(), audit);

    // 4. UI-bound client
    let ui_code: &[u8] = &[
        0xB8, SyscallNr::InputPoll as u8, 0, 0, 0, 0x0F, 0x05,
        0xB8, SyscallNr::GfxSubmit as u8, 0, 0, 0, 0x0F, 0x05,
        0xC3,
    ];
    let ui_elf = build_elf64(ElfBuilderOptions {
        machine: EM_X86_64,
        code: ui_code,
        code_vaddr: 0x70_0000,
        rodata: b"ui\0",
        extra_memsz: 0,
        sched_section: None,
    });
    let ui_prof = profile_elf64(&ui_elf).unwrap();
    assert_eq!(ui_prof.profile, StaticWorkloadProfile::LatencyUi);
    assert_eq!(ui_prof.ui_syscall_sites, 2);

    // 5. Bounded exec scan budget check: 8 KiB executable code scanned with 512B budget.
    let big_code = vec![0x90u8; 8192];
    let big_elf = build_elf64(ElfBuilderOptions {
        machine: EM_X86_64,
        code: &big_code,
        code_vaddr: 0x80_0000,
        rodata: b"big\0",
        extra_memsz: 1024 * 1024,
        sched_section: None,
    });
    let bounded = profile_elf64_with_budget(&big_elf, 512).unwrap();
    assert_eq!(bounded.scanned_code_bytes, 512);
    assert_eq!(bounded.total_code_bytes, 8192);
    assert_eq!(bounded.total_insns, 512);
    assert_eq!(bounded.profile, StaticWorkloadProfile::BackgroundStream);
    assert_eq!(bounded.working_set_tier, WorkingSetTier::Medium);
    assert!(!bounded.has_spin_wait_loops);
    assert_eq!(bounded.sched_flags & SCHED_HINT_SPIN_WAIT, 0);
}

#[test]
fn aarch64_detects_yield_wfe_and_nop_spin_wait_loops_without_false_positives() {
    // 1. `YIELD` + backward `B.NE -4`
    let yield_code: Vec<u8> = [0xD503_203Fu32, 0x54FF_FFE1u32, 0xD65F_03C0u32]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    let yield_prof = profile_elf64(&build_elf64(ElfBuilderOptions {
        machine: EM_AARCH64,
        code: &yield_code,
        code_vaddr: 0x10_0000,
        rodata: b"yield_spin\0",
        extra_memsz: 0,
        sched_section: None,
    }))
    .unwrap();
    assert!(yield_prof.has_spin_wait_loops);
    assert_eq!(yield_prof.spin_wait_loops, 1);
    assert_ne!(yield_prof.sched_flags & SCHED_HINT_SPIN_WAIT, 0);
    assert!(yield_prof.critical_ranges().is_empty());

    // 2. `WFE` + unconditional backward `B -4`
    let wfe_code: Vec<u8> = [0xD503_205Fu32, 0x17FF_FFFFu32]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    let wfe_prof = profile_elf64(&build_elf64(ElfBuilderOptions {
        machine: EM_AARCH64,
        code: &wfe_code,
        code_vaddr: 0x11_0000,
        rodata: b"wfe_spin\0",
        extra_memsz: 0,
        sched_section: None,
    }))
    .unwrap();
    assert!(wfe_prof.has_spin_wait_loops);
    assert_eq!(wfe_prof.spin_wait_loops, 1);
    assert_ne!(wfe_prof.sched_flags & SCHED_HINT_SPIN_WAIT, 0);

    // 3. `NOP` + tight backward `CBZ W1, -4`
    let nop_code: Vec<u8> = [0xD503_201Fu32, 0x34FF_FFE1u32, 0xD65F_03C0u32]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    let nop_prof = profile_elf64(&build_elf64(ElfBuilderOptions {
        machine: EM_AARCH64,
        code: &nop_code,
        code_vaddr: 0x12_0000,
        rodata: b"nop_spin\0",
        extra_memsz: 0,
        sched_section: None,
    }))
    .unwrap();
    assert!(nop_prof.has_spin_wait_loops);
    assert_eq!(nop_prof.spin_wait_loops, 1);

    // 4. Negative: forward-only `YIELD`/`WFE`/`NOP` + `B.NE +8` AND `NOP`+`BL`+`B.NE -8`.
    let forward_and_call_code: Vec<u8> = [
        0xD503_203Fu32, // yield
        0xD503_205Fu32, // wfe
        0x5400_0041u32, // b.ne +8 (forward)
        0xD503_201Fu32, // nop
        0x9400_0010u32, // bl +64 (clears last_nop_off)
        0x54FF_FFC1u32, // b.ne -8
        0xD65F_03C0u32, // ret
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    let fwd_prof = profile_elf64(&build_elf64(ElfBuilderOptions {
        machine: EM_AARCH64,
        code: &forward_and_call_code,
        code_vaddr: 0x13_0000,
        rodata: b"normal\0",
        extra_memsz: 0,
        sched_section: None,
    }))
    .unwrap();
    assert!(!fwd_prof.has_spin_wait_loops);
    assert_eq!(fwd_prof.spin_wait_loops, 0);
    assert_eq!(fwd_prof.sched_flags & SCHED_HINT_SPIN_WAIT, 0);
}

#[test]
fn x86_64_detects_pause_and_nop_spin_wait_loops_and_sched_section_hint() {
    // 1. `PAUSE` (`F3 90`) + `DEC EAX` (`FF C8`) + `JNE -6` (`75 FA`)
    let pause_code: &[u8] = &[0xF3, 0x90, 0xFF, 0xC8, 0x75, 0xFA, 0xC3];
    let pause_prof = profile_elf64(&build_elf64(ElfBuilderOptions {
        machine: EM_X86_64,
        code: pause_code,
        code_vaddr: 0x20_0000,
        rodata: b"pause_spin\0",
        extra_memsz: 0,
        sched_section: None,
    }))
    .unwrap();
    assert!(pause_prof.has_spin_wait_loops);
    assert_eq!(pause_prof.spin_wait_loops, 1);
    assert_ne!(pause_prof.sched_flags & SCHED_HINT_SPIN_WAIT, 0);
    assert!(pause_prof.critical_ranges().is_empty());

    // 2. Multi-byte `NOP` (`0F 1F 00`) + `JMP rel8 -5` (`EB FB`)
    let mb_nop_code: &[u8] = &[0x0F, 0x1F, 0x00, 0xEB, 0xFB, 0xC3];
    let mb_nop_prof = profile_elf64(&build_elf64(ElfBuilderOptions {
        machine: EM_X86_64,
        code: mb_nop_code,
        code_vaddr: 0x21_0000,
        rodata: b"mb_nop\0",
        extra_memsz: 0,
        sched_section: None,
    }))
    .unwrap();
    assert!(mb_nop_prof.has_spin_wait_loops);
    assert_eq!(mb_nop_prof.spin_wait_loops, 1);

    // 3. Single-byte `NOP` (`90`) + `JMP rel32 -6` (`E9 FA FF FF FF`)
    let nop_jmp32: &[u8] = &[0x90, 0xE9, 0xFA, 0xFF, 0xFF, 0xFF, 0xC3];
    let nop_prof = profile_elf64(&build_elf64(ElfBuilderOptions {
        machine: EM_X86_64,
        code: nop_jmp32,
        code_vaddr: 0x22_0000,
        rodata: b"nop32\0",
        extra_memsz: 0,
        sched_section: None,
    }))
    .unwrap();
    assert!(nop_prof.has_spin_wait_loops);
    assert_eq!(nop_prof.spin_wait_loops, 1);

    // 4. Negative: forward `PAUSE`/`NOP` + `CALL` inside `NOP` loop must NOT trigger.
    let fwd_code: &[u8] = &[
        0xF3, 0x90, // pause
        0xEB, 0x02, // jmp +2 (forward)
        0x90, 0x90, // nops
        0x90, // nop
        0xE8, 0x10, 0x00, 0x00, 0x00, // call +16 (clears last_nop_off)
        0x75, 0xF8, // jne -8
        0xC3,
    ];
    let fwd_prof = profile_elf64(&build_elf64(ElfBuilderOptions {
        machine: EM_X86_64,
        code: fwd_code,
        code_vaddr: 0x23_0000,
        rodata: b"fwd\0",
        extra_memsz: 0,
        sched_section: None,
    }))
    .unwrap();
    assert!(!fwd_prof.has_spin_wait_loops);
    assert_eq!(fwd_prof.spin_wait_loops, 0);
    assert_eq!(fwd_prof.sched_flags & SCHED_HINT_SPIN_WAIT, 0);

    // 5. `.dinoforge.sched` declaring `SCHED_HINT_SPIN_WAIT` propagates cleanly.
    let mut sched_buf = [0u8; 64];
    let n = encode_sched_section_into(
        &mut sched_buf,
        SCHED_FLAG_COOP_YIELD | SCHED_HINT_SPIN_WAIT,
        SchedWorkloadClass::IdleBackground,
        0x24_0000,
        0,
        &[],
        &[],
    )
    .unwrap();
    let sec_prof = profile_elf64(&build_elf64(ElfBuilderOptions {
        machine: EM_X86_64,
        code: &[0xB8, 1, 0, 0, 0, 0xC3],
        code_vaddr: 0x24_0000,
        rodata: b"hint\0",
        extra_memsz: 0,
        sched_section: Some(&sched_buf[..n]),
    }))
    .unwrap();
    assert!(sec_prof.has_spin_wait_loops);
    assert_ne!(sec_prof.sched_flags & SCHED_HINT_SPIN_WAIT, 0);
}
