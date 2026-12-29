use kernel_core::elf_audit::{
    DEV_HINT_GPU0, DEV_HINT_NET0, DEV_HINT_TOUCH0, EM_AARCH64, EM_RISCV, EM_X86_64, analyze_elf64,
    audit_and_profile_elf64,
};
use runtime_abi::sched::SCHED_HINT_SPIN_WAIT;
use runtime_abi::syscall::SyscallNr;

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_R: u32 = 4;

fn build_synthetic_elf(machine: u16, code: &[u8], rodata: &[u8]) -> Vec<u8> {
    let phoff = 64usize;
    let code_off = 256usize;
    let data_off = code_off + code.len().max(16);
    let mut buf = vec![0u8; data_off + rodata.len().max(16)];

    buf[0..4].copy_from_slice(&ELF_MAGIC);
    buf[4] = ELFCLASS64;
    buf[5] = 1;
    buf[6] = 1;
    buf[18..20].copy_from_slice(&machine.to_le_bytes());
    buf[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    buf[56..58].copy_from_slice(&2u16.to_le_bytes());

    let p0 = phoff;
    buf[p0..p0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    buf[p0 + 4..p0 + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
    buf[p0 + 8..p0 + 16].copy_from_slice(&(code_off as u64).to_le_bytes());
    buf[p0 + 32..p0 + 40].copy_from_slice(&(code.len() as u64).to_le_bytes());

    let p1 = phoff + 56;
    buf[p1..p1 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    buf[p1 + 4..p1 + 8].copy_from_slice(&PF_R.to_le_bytes());
    buf[p1 + 8..p1 + 16].copy_from_slice(&(data_off as u64).to_le_bytes());
    buf[p1 + 32..p1 + 40].copy_from_slice(&(rodata.len() as u64).to_le_bytes());

    buf[code_off..code_off + code.len()].copy_from_slice(code);
    buf[data_off..data_off + rodata.len()].copy_from_slice(rodata);
    buf
}

#[test]
fn analyzes_x86_64_syscalls_and_rodata() {
    let code: &[u8] = &[
        0x6A, 20, 0x58, 0x45, 0x31, 0xC0, 0x0F, 0x05, 0xB8, 86, 0, 0, 0, 0x0F, 0x05, 0x31, 0xC0,
        0x0F, 0x05,
    ];
    let rodata = b"hello\0gpu0\0users/geramy/doc.txt\0";
    let elf = build_synthetic_elf(EM_X86_64, code, rodata);
    let rep = analyze_elf64(&elf).expect("valid x86_64 ELF");
    assert_eq!(rep.arch_name(), "x86_64");
    assert_eq!(rep.syscall_sites, 3);
    assert_eq!(rep.unresolved_sites, 0);
    assert!(rep.has_syscall(SyscallNr::DmaMap));
    assert!(rep.has_syscall(SyscallNr::NetSocket));
    assert!(rep.has_syscall(SyscallNr::DebugWrite));
    assert!(rep.needs_gpu_dma);
    assert!(rep.needs_net);
    assert!(!rep.needs_security);
    assert_eq!(rep.dev_hints_mask & DEV_HINT_GPU0, DEV_HINT_GPU0);
    assert!(rep.touches_user_files);
    assert!(!rep.touches_system_config);
}

#[test]
fn analyzes_aarch64_syscalls_including_outlined_bl() {
    let mut code = Vec::new();
    code.extend_from_slice(&(0x5280_0008u32 | (20 << 5)).to_le_bytes());
    code.extend_from_slice(&0x9400_0040u32.to_le_bytes());
    code.extend_from_slice(&0xD400_0001u32.to_le_bytes());
    code.extend_from_slice(&(0x5280_0008u32 | (48 << 5)).to_le_bytes());
    code.extend_from_slice(&0xD400_0001u32.to_le_bytes());
    code.extend_from_slice(&0xAA1F_03E8u32.to_le_bytes());
    code.extend_from_slice(&0xD400_0001u32.to_le_bytes());

    let elf = build_synthetic_elf(EM_AARCH64, &code, b"touch0\0config/security.toml\0");
    let rep = analyze_elf64(&elf).expect("valid aarch64 ELF");
    assert_eq!(rep.arch_name(), "aarch64");
    assert_eq!(rep.syscall_sites, 3);
    assert!(rep.needs_gpu_dma);
    assert!(rep.needs_fs);
    assert!(rep.has_syscall(SyscallNr::DebugWrite));
    assert_eq!(rep.dev_hints_mask & DEV_HINT_TOUCH0, DEV_HINT_TOUCH0);
    assert!(rep.touches_system_config);
}

#[test]
fn analyzes_riscv64_compressed_and_32bit_syscalls() {
    let mut code = Vec::new();
    code.extend_from_slice(&((82u32 << 20) | 0x0000_0893).to_le_bytes());
    code.extend_from_slice(&0x0000_0073u32.to_le_bytes());
    let cli_a7_20: u16 = 0x4881 | (20u16 << 2);
    code.extend_from_slice(&cli_a7_20.to_le_bytes());
    code.extend_from_slice(&0x0000_0073u32.to_le_bytes());

    let elf = build_synthetic_elf(EM_RISCV, &code, b"net0\0");
    let rep = analyze_elf64(&elf).expect("valid riscv64 ELF");
    assert_eq!(rep.arch_name(), "riscv64");
    assert_eq!(rep.syscall_sites, 2);
    assert!(rep.has_syscall(SyscallNr::NetPing));
    assert!(rep.has_syscall(SyscallNr::DmaMap));
    assert!(rep.needs_net && rep.needs_gpu_dma);
    assert_eq!(rep.dev_hints_mask & DEV_HINT_NET0, DEV_HINT_NET0);
}

#[test]
fn audit_and_profile_flags_spin_wait_loops_across_architectures() {
    let x86_spin = &[0xF3, 0x90, 0x75, 0xFC, 0xC3];
    let (_, x86_prof) = audit_and_profile_elf64(&build_synthetic_elf(EM_X86_64, x86_spin, b"spin\0")).unwrap();
    assert!(x86_prof.has_spin_wait_loops);
    assert_ne!(x86_prof.sched_flags & SCHED_HINT_SPIN_WAIT, 0);

    let arm_spin: Vec<u8> = [0xD503_205Fu32, 0x54FF_FFE1u32, 0xD65F_03C0u32]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    let (_, arm_prof) = audit_and_profile_elf64(&build_synthetic_elf(EM_AARCH64, &arm_spin, b"spin\0")).unwrap();
    assert!(arm_prof.has_spin_wait_loops);
    assert_ne!(arm_prof.sched_flags & SCHED_HINT_SPIN_WAIT, 0);

    let x86_fwd = &[0x90, 0x90, 0xC3];
    let (_, fwd_prof) = audit_and_profile_elf64(&build_synthetic_elf(EM_X86_64, x86_fwd, b"fwd\0")).unwrap();
    assert!(!fwd_prof.has_spin_wait_loops);
    assert_eq!(fwd_prof.sched_flags & SCHED_HINT_SPIN_WAIT, 0);
}
