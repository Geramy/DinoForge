use runtime_abi::sched::{
    DINOFORGE_SCHED_SECTION_NAME, SCHED_HINT_SPIN_WAIT, SchedCriticalRange, SchedParseError,
    SchedSectionView, SchedWorkloadClass,
};

use super::arch_profile::{profile_aarch64_code, profile_riscv64_code, profile_x86_64_code};
use super::report::StaticAuditReport;
use super::syscall_scan::analyze_elf64;
use super::{
    ELF_MAGIC, ELFCLASS64, EM_AARCH64, EM_RISCV, EM_X86_64, MAX_ELF64_PHDRS, MAX_ELF64_SHDRS,
    PF_X, PT_LOAD, SHT_NOBITS, read_u16_le, read_u32_le, read_u64_le,
};

/// Default bounded executable code scan budget during `exec` (`256 KiB`).
pub const DEFAULT_EXEC_SCAN_BUDGET_BYTES: usize = 256 * 1024;

/// Maximum critical-section intervals stored inline in [`StaticSchedProfile`].
pub const MAX_INFERRED_CRIT_RANGES: usize = 16;

/// Workload classification inferred from `.dinoforge.sched` or static ELF64 profiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaticWorkloadProfile {
    SimdDense,
    LatencyUi,
    IoBound,
    BackgroundStream,
}

/// Coarse working-set tier derived from loadable `PT_LOAD` `p_memsz` footprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkingSetTier {
    Compact,
    Medium,
    Large,
}

impl WorkingSetTier {
    #[inline]
    pub const fn from_bytes(bytes: u64) -> Self {
        if bytes <= 512 * 1024 {
            Self::Compact
        } else if bytes <= 16 * 1024 * 1024 {
            Self::Medium
        } else {
            Self::Large
        }
    }
}

/// Compact, `Copy`, zero-allocation static scheduling & workload profile suitable for
/// per-DSO / per-inode caching at `exec` time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticSchedProfile {
    pub elf_machine: u16,
    pub profile: StaticWorkloadProfile,
    pub has_sched_section: bool,
    pub sched_section_valid: bool,
    pub sched_parse_error: Option<SchedParseError>,
    pub declared_workload_class: Option<SchedWorkloadClass>,
    pub sched_flags: u32,
    pub grace_hint_ns: u32,
    pub sched_base_vaddr: u64,
    pub declared_crit_count: u32,
    pub declared_safe_point_count: u32,

    pub scanned_code_bytes: u32,
    pub total_code_bytes: u32,
    pub working_set_bytes: u64,
    pub total_insns: u32,
    pub simd_insns: u32,
    pub atomic_insns: u32,
    pub branch_insns: u32,
    pub syscall_sites: u16,
    pub io_syscall_sites: u16,
    pub ui_syscall_sites: u16,

    pub simd_density_per_mille: u16,
    pub atomic_density_per_mille: u16,
    pub io_density_per_mille: u16,
    pub insns_per_kib: u16,
    pub working_set_tier: WorkingSetTier,

    pub crit_range_count: u8,
    pub crit_ranges: [SchedCriticalRange; MAX_INFERRED_CRIT_RANGES],
    pub has_spin_wait_loops: bool,
    pub spin_wait_loops: u16,
}

impl StaticSchedProfile {
    pub const fn empty(elf_machine: u16) -> Self {
        Self {
            elf_machine,
            profile: StaticWorkloadProfile::BackgroundStream,
            has_sched_section: false,
            sched_section_valid: false,
            sched_parse_error: None,
            declared_workload_class: None,
            sched_flags: 0,
            grace_hint_ns: 0,
            sched_base_vaddr: 0,
            declared_crit_count: 0,
            declared_safe_point_count: 0,
            scanned_code_bytes: 0,
            total_code_bytes: 0,
            working_set_bytes: 0,
            total_insns: 0,
            simd_insns: 0,
            atomic_insns: 0,
            branch_insns: 0,
            syscall_sites: 0,
            io_syscall_sites: 0,
            ui_syscall_sites: 0,
            simd_density_per_mille: 0,
            atomic_density_per_mille: 0,
            io_density_per_mille: 0,
            insns_per_kib: 0,
            working_set_tier: WorkingSetTier::Compact,
            crit_range_count: 0,
            crit_ranges: [SchedCriticalRange::new(0, 0, 0, 0); MAX_INFERRED_CRIT_RANGES],
            has_spin_wait_loops: false,
            spin_wait_loops: 0,
        }
    }

    #[inline]
    pub fn critical_ranges(&self) -> &[SchedCriticalRange] {
        &self.crit_ranges[..self.crit_range_count as usize]
    }

    #[inline]
    pub(super) fn record_spin_wait_loop(&mut self) {
        self.spin_wait_loops = self.spin_wait_loops.saturating_add(1);
        self.has_spin_wait_loops = true;
    }

    pub(super) fn push_inferred_crit_range(&mut self, start_pc: u64, end_pc: u64, flags: u32) {
        if start_pc >= end_pc {
            return;
        }
        let count = self.crit_range_count as usize;
        for i in 0..count {
            let cur = &mut self.crit_ranges[i];
            if start_pc <= cur.end_pc && end_pc >= cur.start_pc {
                if start_pc < cur.start_pc {
                    cur.start_pc = start_pc;
                }
                if end_pc > cur.end_pc {
                    cur.end_pc = end_pc;
                }
                cur.flags |= flags;
                return;
            }
        }
        if count >= MAX_INFERRED_CRIT_RANGES {
            return;
        }
        let mut insert_idx = count;
        for i in 0..count {
            if start_pc < self.crit_ranges[i].start_pc {
                insert_idx = i;
                break;
            }
        }
        let mut j = count;
        while j > insert_idx {
            self.crit_ranges[j] = self.crit_ranges[j - 1];
            j -= 1;
        }
        self.crit_ranges[insert_idx] = SchedCriticalRange::new(start_pc, end_pc, flags, 0);
        self.crit_range_count = (count + 1) as u8;
    }

    fn finalize_classification(&mut self) {
        if self.total_insns > 0 {
            let tot = self.total_insns as u64;
            self.simd_density_per_mille =
                (((self.simd_insns as u64) * 1000) / tot).min(1000) as u16;
            self.atomic_density_per_mille =
                (((self.atomic_insns as u64) * 1000) / tot).min(1000) as u16;
            let io_weighted = (self.io_syscall_sites as u64) * 10 + (self.syscall_sites as u64) * 2;
            self.io_density_per_mille = ((io_weighted * 1000) / tot).min(1000) as u16;
        }
        if self.scanned_code_bytes > 0 {
            let ipk = ((self.total_insns as u64) * 1024) / (self.scanned_code_bytes as u64);
            self.insns_per_kib = ipk.min(u16::MAX as u64) as u16;
        }
        self.working_set_tier = WorkingSetTier::from_bytes(self.working_set_bytes);
        if self.spin_wait_loops > 0 {
            self.has_spin_wait_loops = true;
            self.sched_flags |= SCHED_HINT_SPIN_WAIT;
        }

        if self.sched_section_valid {
            if let Some(wc) = self.declared_workload_class {
                match wc {
                    SchedWorkloadClass::Interactive | SchedWorkloadClass::LatencyCritical => {
                        self.profile = StaticWorkloadProfile::LatencyUi;
                        return;
                    }
                    SchedWorkloadClass::IoBound => {
                        self.profile = StaticWorkloadProfile::IoBound;
                        return;
                    }
                    SchedWorkloadClass::IdleBackground => {
                        self.profile = StaticWorkloadProfile::BackgroundStream;
                        return;
                    }
                    SchedWorkloadClass::ThroughputCompute => {
                        self.profile = if self.simd_density_per_mille >= 100 {
                            StaticWorkloadProfile::SimdDense
                        } else {
                            StaticWorkloadProfile::BackgroundStream
                        };
                        return;
                    }
                    SchedWorkloadClass::Unspecified => {}
                }
            }
        }

        if self.simd_density_per_mille >= 150
            || (self.simd_insns >= 8 && self.simd_density_per_mille >= 100)
        {
            self.profile = StaticWorkloadProfile::SimdDense;
        } else if self.ui_syscall_sites > 0 {
            self.profile = StaticWorkloadProfile::LatencyUi;
        } else if self.io_syscall_sites >= 2
            || (self.io_syscall_sites >= 1 && self.io_density_per_mille >= 40)
            || self.io_density_per_mille >= 100
        {
            self.profile = StaticWorkloadProfile::IoBound;
        } else {
            self.profile = StaticWorkloadProfile::BackgroundStream;
        }
    }
}

/// Locates and validates `.dinoforge.sched` inside an ELF64 image if present.
pub fn find_and_parse_sched_section(
    elf: &[u8],
) -> Option<Result<SchedSectionView<'_>, SchedParseError>> {
    if elf.len() < 64 || elf[0..4] != ELF_MAGIC || elf[4] != ELFCLASS64 {
        return None;
    }
    let e_shoff = read_u64_le(elf, 40)? as usize;
    let e_shentsize = read_u16_le(elf, 58)? as usize;
    let e_shnum = read_u16_le(elf, 60)? as usize;
    let e_shstrndx = read_u16_le(elf, 62)? as usize;
    if e_shoff == 0 || e_shentsize < 64 || e_shnum == 0 || e_shstrndx >= e_shnum {
        return None;
    }
    let shnum = e_shnum.min(MAX_ELF64_SHDRS);
    if e_shstrndx >= shnum {
        return None;
    }
    let shstr_hdr_off = e_shoff.checked_add(e_shstrndx.checked_mul(e_shentsize)?)?;
    if shstr_hdr_off.checked_add(64)? > elf.len() {
        return None;
    }
    let shstr_type = read_u32_le(elf, shstr_hdr_off + 4)?;
    if shstr_type == SHT_NOBITS {
        return None;
    }
    let shstr_off = read_u64_le(elf, shstr_hdr_off + 24)? as usize;
    let shstr_size = read_u64_le(elf, shstr_hdr_off + 32)? as usize;
    let shstr_end = shstr_off.checked_add(shstr_size)?;
    let shstrtab = elf.get(shstr_off..shstr_end)?;

    let target = DINOFORGE_SCHED_SECTION_NAME.as_bytes();
    for idx in 0..shnum {
        let sh = e_shoff.checked_add(idx.checked_mul(e_shentsize)?)?;
        if sh.checked_add(64)? > elf.len() {
            break;
        }
        let sh_name = read_u32_le(elf, sh)? as usize;
        let Some(name_tail) = shstrtab.get(sh_name..) else {
            continue;
        };
        if name_tail.len() <= target.len()
            || name_tail[..target.len()] != *target
            || name_tail[target.len()] != 0
        {
            continue;
        }
        let sh_type = read_u32_le(elf, sh + 4)?;
        if sh_type == SHT_NOBITS {
            return Some(Err(SchedParseError::TooSmall));
        }
        let sec_off = read_u64_le(elf, sh + 24)? as usize;
        let sec_size = read_u64_le(elf, sh + 32)? as usize;
        let Some(sec_end) = sec_off.checked_add(sec_size) else {
            return Some(Err(SchedParseError::TableOutOfBounds));
        };
        let Some(sec_bytes) = elf.get(sec_off..sec_end) else {
            return Some(Err(SchedParseError::TableOutOfBounds));
        };
        return Some(SchedSectionView::parse(sec_bytes));
    }
    None
}

pub fn profile_elf64(elf: &[u8]) -> Option<StaticSchedProfile> {
    profile_elf64_with_budget(elf, DEFAULT_EXEC_SCAN_BUDGET_BYTES)
}

pub fn profile_elf64_with_budget(elf: &[u8], max_code_bytes: usize) -> Option<StaticSchedProfile> {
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

    let mut prof = StaticSchedProfile::empty(e_machine);

    if let Some(parsed) = find_and_parse_sched_section(elf) {
        prof.has_sched_section = true;
        match parsed {
            Ok(view) => {
                let hdr = view.header();
                prof.sched_section_valid = true;
                prof.declared_workload_class = Some(view.workload_class());
                prof.sched_flags = hdr.flags;
                if (hdr.flags & SCHED_HINT_SPIN_WAIT) != 0 {
                    prof.has_spin_wait_loops = true;
                }
                prof.grace_hint_ns = hdr.grace_hint_ns;
                prof.sched_base_vaddr = hdr.base_vaddr;
                prof.declared_crit_count = hdr.crit_range_count;
                prof.declared_safe_point_count = hdr.safe_point_count;
                for r in view.critical_ranges().take(MAX_INFERRED_CRIT_RANGES) {
                    prof.push_inferred_crit_range(r.start_pc, r.end_pc, r.flags);
                }
            }
            Err(err) => {
                prof.sched_section_valid = false;
                prof.sched_parse_error = Some(err);
            }
        }
    }

    let mut remaining_budget = max_code_bytes;
    for i in 0..e_phnum.min(MAX_ELF64_PHDRS) {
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
        let p_vaddr = read_u64_le(elf, ph + 16)?;
        let p_filesz = read_u64_le(elf, ph + 32)? as usize;
        let p_memsz = read_u64_le(elf, ph + 40)?;
        prof.working_set_bytes = prof.working_set_bytes.saturating_add(p_memsz);

        if (p_flags & PF_X) != 0 {
            prof.total_code_bytes = prof
                .total_code_bytes
                .saturating_add(p_filesz.min(u32::MAX as usize) as u32);
            if remaining_budget > 0
                && let Some(end) = p_offset.checked_add(p_filesz)
                && let Some(seg) = elf.get(p_offset..end.min(elf.len()))
            {
                let scan_len = seg.len().min(remaining_budget);
                let window = &seg[..scan_len];
                prof.scanned_code_bytes = prof
                    .scanned_code_bytes
                    .saturating_add(scan_len.min(u32::MAX as usize) as u32);
                remaining_budget -= scan_len;
                match e_machine {
                    EM_AARCH64 => profile_aarch64_code(window, p_vaddr, &mut prof),
                    EM_X86_64 => profile_x86_64_code(window, p_vaddr, &mut prof),
                    EM_RISCV => profile_riscv64_code(window, p_vaddr, &mut prof),
                    _ => {}
                }
            }
        }
    }

    prof.finalize_classification();
    Some(prof)
}

pub fn audit_and_profile_elf64(elf: &[u8]) -> Option<(StaticAuditReport, StaticSchedProfile)> {
    let audit = analyze_elf64(elf)?;
    let sched = profile_elf64(elf)?;
    Some((audit, sched))
}
