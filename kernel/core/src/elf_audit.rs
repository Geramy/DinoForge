//! Multi-Arch (`x86_64` / `aarch64` / `riscv64`) Zero-Alloc ELF64 Static Analyzer.
//!
//! Automatically infers required OS permissions and hardware capabilities directly from
//! compiled ELF64 machine code and `.rodata` segments—eliminating the need for a hand-written
//! `manifest.toml` while also auditing declared manifests against actual binary behavior.
//!
//! Works uniformly on ANY host/target architecture by dispatching on ELF64 `e_machine`
//! (`EM_X86_64=62`, `EM_AARCH64=183`, `EM_RISCV=243`) with zero `#[cfg(target_arch)]`.

use runtime_abi::syscall::SyscallNr;

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_R: u32 = 4;

pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;
pub const EM_RISCV: u16 = 243;

/// Bitmask indices for well-known 1:1 hardware device literals discovered in `.rodata`.
pub const DEV_HINT_GPU0: u32 = 1 << 0;
pub const DEV_HINT_NET0: u32 = 1 << 1;
pub const DEV_HINT_NVME0: u32 = 1 << 2;
pub const DEV_HINT_BLK0: u32 = 1 << 3;
pub const DEV_HINT_NPU0: u32 = 1 << 4;
pub const DEV_HINT_TOUCH0: u32 = 1 << 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticAuditReport {
    pub elf_machine: u16,
    /// Bit `n` is set if syscall `n` (`0..128`) was statically resolved at a syscall site.
    pub syscall_bitmap: u128,
    pub syscall_sites: u16,
    pub unresolved_sites: u16,
    pub needs_fs: bool,
    pub needs_net: bool,
    pub needs_gpu_dma: bool,
    pub needs_display_input: bool,
    pub needs_core_pin: bool,
    pub needs_exec: bool,
    pub needs_security: bool,
    pub needs_perm_api: bool,
    pub dev_hints_mask: u32,
    pub touches_user_files: bool,
    pub touches_system_config: bool,
    pub touches_service_data: bool,
    pub touches_volumes: bool,
    /// Heuristic 0..=100 risk score (useful for user consent prompts & future AI App Forge).
    pub risk_score: u8,
}

impl StaticAuditReport {
    pub const fn empty(elf_machine: u16) -> Self {
        Self {
            elf_machine,
            syscall_bitmap: 0,
            syscall_sites: 0,
            unresolved_sites: 0,
            needs_fs: false,
            needs_net: false,
            needs_gpu_dma: false,
            needs_display_input: false,
            needs_core_pin: false,
            needs_exec: false,
            needs_security: false,
            needs_perm_api: false,
            dev_hints_mask: 0,
            touches_user_files: false,
            touches_system_config: false,
            touches_service_data: false,
            touches_volumes: false,
            risk_score: 0,
        }
    }

    pub const fn arch_name(&self) -> &'static str {
        match self.elf_machine {
            EM_X86_64 => "x86_64",
            EM_AARCH64 => "aarch64",
            EM_RISCV => "riscv64",
            _ => "unknown",
        }
    }

    #[inline]
    pub const fn has_syscall(&self, nr: SyscallNr) -> bool {
        let bit = nr as u32;
        bit < 128 && ((self.syscall_bitmap & (1u128 << bit)) != 0)
    }

    #[inline]
    fn record_syscall(&mut self, nr: u64) {
        if nr < 128 {
            self.syscall_bitmap |= 1u128 << nr;
        }
    }

    fn finalize(&mut self) {
        let bits = self.syscall_bitmap;
        let has = |nr: SyscallNr| {
            let bit = nr as u32;
            bit < 128 && ((bits & (1u128 << bit)) != 0)
        };
        self.needs_fs = has(SyscallNr::FsOpen)
            || has(SyscallNr::FsRead)
            || has(SyscallNr::FsWrite)
            || has(SyscallNr::FsMkdir)
            || has(SyscallNr::FsUnlink)
            || has(SyscallNr::FsRename)
            || has(SyscallNr::FsClone)
            || has(SyscallNr::FsSnapshot)
            || has(SyscallNr::FsSeek)
            || has(SyscallNr::FsTruncate)
            || has(SyscallNr::FsGetCwd)
            || has(SyscallNr::FsChdir);
        self.needs_net = has(SyscallNr::NetDhcp)
            || has(SyscallNr::NetPing)
            || has(SyscallNr::NetTcpExchange)
            || has(SyscallNr::NetSocket)
            || has(SyscallNr::NetConnect)
            || has(SyscallNr::NetSend)
            || has(SyscallNr::NetRecv)
            || has(SyscallNr::NetDnsLookup);
        self.needs_gpu_dma = has(SyscallNr::DmaMap)
            || has(SyscallNr::DmaRemap)
            || has(SyscallNr::DmaFileToGpu)
            || has(SyscallNr::AccelQuery)
            || has(SyscallNr::AccelMapVmo)
            || has(SyscallNr::AccelSubmit);
        self.needs_display_input = has(SyscallNr::GfxInfo)
            || has(SyscallNr::GfxSubmit)
            || has(SyscallNr::GfxDrawText)
            || has(SyscallNr::InputPoll);
        self.needs_core_pin = has(SyscallNr::CoreLeaseAcquire);
        self.needs_exec = has(SyscallNr::TaskSpawn) || has(SyscallNr::TaskSpawnEx);
        self.needs_security = has(SyscallNr::SecUnlockUser)
            || has(SyscallNr::SecLockVault)
            || has(SyscallNr::SecAttest);
        self.needs_perm_api = has(SyscallNr::PermRequest)
            || has(SyscallNr::PermCheck)
            || has(SyscallNr::PermRevokeApp);

        let mut score = 0u16;
        if self.needs_fs { score += 10; }
        if self.needs_net { score += 20; }
        if self.needs_gpu_dma { score += 15; }
        if self.needs_core_pin { score += 10; }
        if self.needs_exec { score += 25; }
        if self.needs_security { score += 30; }
        if self.touches_system_config { score += 15; }
        if self.touches_service_data { score += 25; }
        if self.unresolved_sites > 0 { score += 15; }
        self.risk_score = score.min(100) as u8;
    }
}

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let b = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let b = buf.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

/// Statically analyzes a compiled ELF64 binary across `x86_64`, `aarch64`, and `riscv64`.
///
/// Inspects every `PT_LOAD` executable segment for syscall sites and backwards-slices
/// the syscall number register (`rax`/`eax`, `x8`/`w8`, or `a7`), then scans non-executable
/// readable `PT_LOAD` segments (`.rodata`/`.data`) for hardware device and path references.
pub fn analyze_elf64(elf: &[u8]) -> Option<StaticAuditReport> {
    if elf.len() < 64 || elf[0..4] != ELF_MAGIC || elf[4] != ELFCLASS64 {
        return None;
    }
    let e_machine = read_u16_le(elf, 18)?;
    let e_phoff = read_u64_le(elf, 32)? as usize;
    let e_phentsize = read_u16_le(elf, 54)? as usize;
    let e_phnum = read_u16_le(elf, 56)? as usize;
    if e_phentsize < 56 {
        return None;
    }

    let mut report = StaticAuditReport::empty(e_machine);

    for i in 0..e_phnum.min(32) {
        let ph = e_phoff.checked_add(i.checked_mul(e_phentsize)?)?;
        if ph + 56 > elf.len() {
            break;
        }
        let p_type = read_u32_le(elf, ph)?;
        if p_type != PT_LOAD {
            continue;
        }
        let p_flags = read_u32_le(elf, ph + 4)?;
        let p_offset = read_u64_le(elf, ph + 8)? as usize;
        let p_filesz = read_u64_le(elf, ph + 32)? as usize;
        let Some(end) = p_offset.checked_add(p_filesz) else {
            continue;
        };
        let Some(seg) = elf.get(p_offset..end.min(elf.len())) else {
            continue;
        };

        if (p_flags & PF_X) != 0 {
            match e_machine {
                EM_X86_64 => scan_x86_64_code(seg, &mut report),
                EM_AARCH64 => scan_aarch64_code(seg, &mut report),
                EM_RISCV => scan_riscv64_code(seg, &mut report),
                _ => {}
            }
        }
        if (p_flags & PF_R) != 0 && (p_flags & PF_X) == 0 {
            scan_rodata_literals(seg, &mut report);
        }
    }

    report.finalize();
    Some(report)
}

/// Scans `x86_64` machine code for `0F 05` (`syscall`) and backwards-slices `rax`/`eax`.
///
/// Recognizes LLVM `-Oz` (`6A <imm8> 58` = `push imm8; pop rax`, `31 C0` / `33 C0` = `xor eax, eax`
/// without REX.B/REX.R prefix) and `-O2`/`-O3` (`B8 <imm32>`, `48 C7 C0 <imm32>`).
pub fn scan_x86_64_code(code: &[u8], report: &mut StaticAuditReport) {
    if code.len() < 2 {
        return;
    }
    let mut i = 0usize;
    while i + 1 < code.len() {
        if code[i] == 0x0F && code[i + 1] == 0x05 {
            report.syscall_sites = report.syscall_sites.saturating_add(1);
            if let Some(nr) = resolve_x86_64_rax_before(code, i) {
                report.record_syscall(nr);
            } else {
                report.unresolved_sites = report.unresolved_sites.saturating_add(1);
            }
            i += 2;
        } else {
            i += 1;
        }
    }
}

fn is_rex_changing_eax(b: u8) -> bool {
    (b & 0xF0) == 0x40 && (b & 0x05) != 0 // REX.R or REX.B turns eax into r8d
}

fn resolve_x86_64_rax_before(code: &[u8], syscall_pos: usize) -> Option<u64> {
    let min_start = syscall_pos.saturating_sub(40);
    let mut best_pos = 0usize;
    let mut best_val: Option<u64> = None;

    // Limit scan back to after any previous `syscall` (`0F 05`)
    let mut start = min_start;
    if syscall_pos >= 2 {
        for j in (min_start..syscall_pos.saturating_sub(1)).rev() {
            if code[j] == 0x0F && code[j + 1] == 0x05 {
                start = j + 2;
                break;
            }
        }
    }

    for pos in start..syscall_pos {
        // `6A <imm8> 58`: push imm8; pop rax (LLVM opt-level="z" favorite)
        if pos + 3 <= syscall_pos && code[pos] == 0x6A && code[pos + 2] == 0x58 {
            let imm = code[pos + 1] as i8 as i64;
            if (0..128).contains(&imm) && pos >= best_pos {
                best_pos = pos;
                best_val = Some(imm as u64);
            }
        }
        // `31 C0` or `33 C0`: xor eax, eax (only if NOT preceded by REX.R/REX.B like `45 31 C0`)
        if pos + 2 <= syscall_pos && (code[pos] == 0x31 || code[pos] == 0x33) && code[pos + 1] == 0xC0 {
            let has_rex_r8 = pos > 0 && is_rex_changing_eax(code[pos - 1]);
            if !has_rex_r8 && pos >= best_pos {
                best_pos = pos;
                best_val = Some(0);
            }
        }
        // `48 C7 C0 <imm32>`: mov rax, imm32
        if pos + 7 <= syscall_pos && code[pos] == 0x48 && code[pos + 1] == 0xC7 && code[pos + 2] == 0xC0 {
            let imm = u32::from_le_bytes([code[pos + 3], code[pos + 4], code[pos + 5], code[pos + 6]]);
            if imm < 128 && pos >= best_pos {
                best_pos = pos;
                best_val = Some(imm as u64);
            }
        }
        // `B8 <imm32>`: mov eax, imm32 (skip if immediately preceded by REX.B turning it into mov r8d)
        if pos + 5 <= syscall_pos && code[pos] == 0xB8 {
            let has_rex_b = pos > 0 && (code[pos - 1] & 0xF1) == 0x41;
            if !has_rex_b {
                let imm = u32::from_le_bytes([code[pos + 1], code[pos + 2], code[pos + 3], code[pos + 4]]);
                if imm < 128 && pos >= best_pos {
                    best_pos = pos;
                    best_val = Some(imm as u64);
                }
            }
        }
    }
    best_val
}

/// Scans `aarch64` 32-bit instructions for `svc #0` (`0xD400_0001`) and backwards-slices `x8`/`w8`.
pub fn scan_aarch64_code(code: &[u8], report: &mut StaticAuditReport) {
    let mut off = 0usize;
    while off + 4 <= code.len() {
        let insn = u32::from_le_bytes([code[off], code[off + 1], code[off + 2], code[off + 3]]);
        if insn == 0xD400_0001 {
            report.syscall_sites = report.syscall_sites.saturating_add(1);
            if let Some(nr) = resolve_aarch64_x8_before(code, off) {
                report.record_syscall(nr);
            } else {
                report.unresolved_sites = report.unresolved_sites.saturating_add(1);
            }
        }
        off += 4;
    }
}

fn resolve_aarch64_x8_before(code: &[u8], svc_off: usize) -> Option<u64> {
    // Scan up to 10 instructions (40 bytes) before `svc #0`
    let mut back = 1usize;
    while back <= 10 && svc_off >= back * 4 {
        let p = svc_off - back * 4;
        let insn = u32::from_le_bytes([code[p], code[p + 1], code[p + 2], code[p + 3]]);
        // Stop at previous `svc #0` or `ret` (`0xD65F_03C0`)
        if insn == 0xD400_0001 || insn == 0xD65F_03C0 {
            break;
        }
        // `mov w8, #imm16` (`0x5280_0008 | (imm16 << 5)`) or `mov x8, #imm16` (`0xD280_0008 | (imm16 << 5)`)
        if (insn & 0x7FE0_001F) == 0x5280_0008 {
            let imm16 = (insn >> 5) & 0xFFFF;
            if imm16 < 128 {
                return Some(imm16 as u64);
            }
        }
        // `mov x8, xzr` (`0xAA1F_03E8`) or `mov w8, wzr` (`0x2A1F_03E8`)
        if insn == 0xAA1F_03E8 || insn == 0x2A1F_03E8 {
            return Some(0);
        }
        back += 1;
    }
    None
}

/// Scans `riscv64` instruction stream (supporting mixed 16-bit RV64C + 32-bit instructions)
/// for `ecall` (`0x0000_0073`) and backwards-slices `a7` (`x17`).
pub fn scan_riscv64_code(code: &[u8], report: &mut StaticAuditReport) {
    let mut off = 0usize;
    while off + 2 <= code.len() {
        let half = u16::from_le_bytes([code[off], code[off + 1]]);
        if (half & 0x3) == 0x3 {
            // 32-bit instruction
            if off + 4 <= code.len() {
                let word = u32::from_le_bytes([code[off], code[off + 1], code[off + 2], code[off + 3]]);
                if word == 0x0000_0073 {
                    report.syscall_sites = report.syscall_sites.saturating_add(1);
                    if let Some(nr) = resolve_riscv64_a7_before(code, off) {
                        report.record_syscall(nr);
                    } else {
                        report.unresolved_sites = report.unresolved_sites.saturating_add(1);
                    }
                }
            }
            off += 4;
        } else {
            // 16-bit compressed RV64C instruction
            off += 2;
        }
    }
}

fn resolve_riscv64_a7_before(code: &[u8], ecall_off: usize) -> Option<u64> {
    let start = ecall_off.saturating_sub(36);
    let mut best_pos = 0usize;
    let mut best_val: Option<u64> = None;

    let mut pos = start;
    while pos + 2 <= ecall_off {
        // Check 32-bit `addi a7, x0, imm12`: bits [19:0] == 0x00893
        if pos + 4 <= ecall_off {
            let word = u32::from_le_bytes([code[pos], code[pos + 1], code[pos + 2], code[pos + 3]]);
            if (word & 0x000F_FFFF) == 0x0000_0893 {
                let imm = ((word as i32) >> 20) as i64;
                if (0..128).contains(&imm) && pos >= best_pos {
                    best_pos = pos;
                    best_val = Some(imm as u64);
                }
            }
        }
        // Check 16-bit `c.li a7, imm6`: op=01 (bits 1:0), funct3=010 (bits 15:13), rd=17 (bits 11:7)
        // Fixed bits: 010_0_10001_00000_01 = 0x4881, mask excluding imm bits (12 and 6:2) = 0xEF83
        let half = u16::from_le_bytes([code[pos], code[pos + 1]]);
        if (half & 0xEF83) == 0x4881 {
            let imm5 = (half >> 12) & 1;
            let imm4_0 = (half >> 2) & 0x1F;
            if imm5 == 0 {
                let imm = imm4_0 as u64;
                if pos >= best_pos {
                    best_pos = pos;
                    best_val = Some(imm);
                }
            }
        }
        pos += 2;
    }
    best_val
}

/// Scans non-executable `.rodata`/data bytes for well-known 1:1 hardware device literals
/// and DinoFS path prefixes.
pub fn scan_rodata_literals(data: &[u8], report: &mut StaticAuditReport) {
    if contains_subslice(data, b"gpu0") {
        report.dev_hints_mask |= DEV_HINT_GPU0;
    }
    if contains_subslice(data, b"net0") || contains_subslice(data, b"eth0") {
        report.dev_hints_mask |= DEV_HINT_NET0;
    }
    if contains_subslice(data, b"nvme0") {
        report.dev_hints_mask |= DEV_HINT_NVME0;
    }
    if contains_subslice(data, b"blk0") {
        report.dev_hints_mask |= DEV_HINT_BLK0;
    }
    if contains_subslice(data, b"npu0") {
        report.dev_hints_mask |= DEV_HINT_NPU0;
    }
    if contains_subslice(data, b"touch0") {
        report.dev_hints_mask |= DEV_HINT_TOUCH0;
    }

    if contains_subslice(data, b"users/") {
        report.touches_user_files = true;
    }
    if contains_subslice(data, b"config/") {
        report.touches_system_config = true;
    }
    if contains_subslice(data, b"data/services/") {
        report.touches_service_data = true;
    }
    if contains_subslice(data, b"volumes/") {
        report.touches_volumes = true;
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn build_synthetic_elf(machine: u16, code: &[u8], rodata: &[u8]) -> alloc::vec::Vec<u8> {
        let phoff = 64usize;
        let code_off = 256usize;
        let data_off = code_off + code.len().max(16);
        let mut buf = vec![0u8; data_off + rodata.len().max(16)];

        // ELF64 header
        buf[0..4].copy_from_slice(&ELF_MAGIC);
        buf[4] = ELFCLASS64;
        buf[5] = 1; // little endian
        buf[6] = 1;
        buf[18..20].copy_from_slice(&machine.to_le_bytes());
        buf[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        buf[56..58].copy_from_slice(&2u16.to_le_bytes());

        // PHDR 0: PT_LOAD RX (code)
        let p0 = phoff;
        buf[p0..p0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        buf[p0 + 4..p0 + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
        buf[p0 + 8..p0 + 16].copy_from_slice(&(code_off as u64).to_le_bytes());
        buf[p0 + 32..p0 + 40].copy_from_slice(&(code.len() as u64).to_le_bytes());

        // PHDR 1: PT_LOAD R (rodata)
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
        // Real LLVM -Oz sequences:
        // 1) push 20 (DmaMap); pop rax; xor r8d, r8d (45 31 c0); syscall
        // 2) mov eax, 86 (NetSocket); syscall
        // 3) xor eax, eax (DebugWrite); syscall
        let code: &[u8] = &[
            0x6A, 20, 0x58, 0x45, 0x31, 0xC0, 0x0F, 0x05,
            0xB8, 86, 0, 0, 0, 0x0F, 0x05,
            0x31, 0xC0, 0x0F, 0x05,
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
        let mut code = alloc::vec::Vec::new();
        // mov w8, #20 (DmaMap); bl +0x100; svc #0
        code.extend_from_slice(&(0x5280_0008u32 | (20 << 5)).to_le_bytes());
        code.extend_from_slice(&0x9400_0040u32.to_le_bytes());
        code.extend_from_slice(&0xD400_0001u32.to_le_bytes());
        // mov w8, #48 (FsOpen); svc #0
        code.extend_from_slice(&(0x5280_0008u32 | (48 << 5)).to_le_bytes());
        code.extend_from_slice(&0xD400_0001u32.to_le_bytes());
        // mov x8, xzr (DebugWrite=0); svc #0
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
        let mut code = alloc::vec::Vec::new();
        // 32-bit: addi a7, x0, 82 (NetPing); ecall
        code.extend_from_slice(&((82u32 << 20) | 0x0000_0893).to_le_bytes());
        code.extend_from_slice(&0x0000_0073u32.to_le_bytes());
        // 16-bit RV64C: c.li a7, 20 (DmaMap); ecall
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
}
