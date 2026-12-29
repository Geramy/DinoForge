use super::report::{StaticAuditReport, scan_rodata_literals};
use super::{
    ELF_MAGIC, ELFCLASS64, EM_AARCH64, EM_RISCV, EM_X86_64, PF_R, PF_X, PT_LOAD, read_u16_le,
    read_u32_le, read_u64_le,
};

/// Statically analyzes a compiled ELF64 binary across `x86_64`, `aarch64`, and `riscv64`.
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
    (b & 0xF0) == 0x40 && (b & 0x05) != 0
}

pub(super) fn resolve_x86_64_rax_before(code: &[u8], syscall_pos: usize) -> Option<u64> {
    let min_start = syscall_pos.saturating_sub(40);
    let mut best_pos = 0usize;
    let mut best_val: Option<u64> = None;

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
        if pos + 3 <= syscall_pos && code[pos] == 0x6A && code[pos + 2] == 0x58 {
            let imm = code[pos + 1] as i8 as i64;
            if (0..128).contains(&imm) && pos >= best_pos {
                best_pos = pos;
                best_val = Some(imm as u64);
            }
        }
        if pos + 2 <= syscall_pos && (code[pos] == 0x31 || code[pos] == 0x33) && code[pos + 1] == 0xC0
        {
            let has_rex_r8 = pos > 0 && is_rex_changing_eax(code[pos - 1]);
            if !has_rex_r8 && pos >= best_pos {
                best_pos = pos;
                best_val = Some(0);
            }
        }
        if pos + 7 <= syscall_pos
            && code[pos] == 0x48
            && code[pos + 1] == 0xC7
            && code[pos + 2] == 0xC0
        {
            let imm =
                u32::from_le_bytes([code[pos + 3], code[pos + 4], code[pos + 5], code[pos + 6]]);
            if imm < 128 && pos >= best_pos {
                best_pos = pos;
                best_val = Some(imm as u64);
            }
        }
        if pos + 5 <= syscall_pos && code[pos] == 0xB8 {
            let has_rex_b = pos > 0 && (code[pos - 1] & 0xF1) == 0x41;
            if !has_rex_b {
                let imm =
                    u32::from_le_bytes([code[pos + 1], code[pos + 2], code[pos + 3], code[pos + 4]]);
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

pub(super) fn resolve_aarch64_x8_before(code: &[u8], svc_off: usize) -> Option<u64> {
    let mut back = 1usize;
    while back <= 10 && svc_off >= back * 4 {
        let p = svc_off - back * 4;
        let insn = u32::from_le_bytes([code[p], code[p + 1], code[p + 2], code[p + 3]]);
        if insn == 0xD400_0001 || insn == 0xD65F_03C0 {
            break;
        }
        if (insn & 0x7FE0_001F) == 0x5280_0008 {
            let imm16 = (insn >> 5) & 0xFFFF;
            if imm16 < 128 {
                return Some(imm16 as u64);
            }
        }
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
            if off + 4 <= code.len() {
                let word =
                    u32::from_le_bytes([code[off], code[off + 1], code[off + 2], code[off + 3]]);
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
            off += 2;
        }
    }
}

pub(super) fn resolve_riscv64_a7_before(code: &[u8], ecall_off: usize) -> Option<u64> {
    let start = ecall_off.saturating_sub(36);
    let mut best_pos = 0usize;
    let mut best_val: Option<u64> = None;

    let mut pos = start;
    while pos + 2 <= ecall_off {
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
