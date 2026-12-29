use runtime_abi::syscall::SyscallNr;

use super::sched_profile::StaticSchedProfile;
use super::syscall_scan::{
    resolve_aarch64_x8_before, resolve_riscv64_a7_before, resolve_x86_64_rax_before,
};
use super::x86_decode::decode_x86_64_insn;

pub(super) fn profile_aarch64_code(code: &[u8], base_vaddr: u64, prof: &mut StaticSchedProfile) {
    let record_crit = !prof.sched_section_valid;
    let mut active_ldxr_off: Option<usize> = None;
    let mut last_stxr_off: Option<usize> = None;
    let mut last_acquire_off: Option<usize> = None;
    let mut last_spin_hint_off: Option<usize> = None;
    let mut last_nop_off: Option<usize> = None;

    let mut off = 0usize;
    while off + 4 <= code.len() {
        let insn = u32::from_le_bytes([code[off], code[off + 1], code[off + 2], code[off + 3]]);
        prof.total_insns = prof.total_insns.saturating_add(1);

        if insn == 0xD503_203F || insn == 0xD503_205F {
            // AArch64 `YIELD` (`HINT #1`) / `WFE` (`HINT #2`).
            last_spin_hint_off = Some(off);
        } else if insn == 0xD503_201F {
            // AArch64 `NOP` (`HINT #0`).
            last_nop_off = Some(off);
        }

        if insn == 0xD400_0001 {
            prof.syscall_sites = prof.syscall_sites.saturating_add(1);
            last_nop_off = None;
            if let Some(nr) = resolve_aarch64_x8_before(code, off) {
                classify_resolved_syscall(nr, prof);
            }
        }
        let is_call = (insn & 0xFC00_0000) == 0x9400_0000 || (insn & 0xFFFF_FC1F) == 0xD63F_0000;
        if is_call {
            last_nop_off = None;
        }

        let is_neon_dp = (insn & 0x0E00_0000) == 0x0E00_0000;
        let is_neon_ls = (insn & 0x3E00_0000) == 0x0C00_0000;
        let is_sve = (insn & 0x1E00_0000) == 0x0400_0000;
        if is_neon_dp || is_neon_ls || is_sve {
            prof.simd_insns = prof.simd_insns.saturating_add(1);
        }

        let is_b_only = (insn & 0xFC00_0000) == 0x1400_0000;
        let is_uncond_b = (insn & 0x7C00_0000) == 0x1400_0000;
        let is_bcond = (insn & 0xFF00_0010) == 0x5400_0000;
        let is_cbz = (insn & 0x7E00_0000) == 0x3400_0000;
        let is_tbz = (insn & 0x7E00_0000) == 0x3600_0000;
        let is_reg_br = (insn & 0xFE1F_FC1F) == 0xD61F_0000 || (insn & 0xFFFF_FC1F) == 0xD65F_0000;
        if is_uncond_b || is_bcond || is_cbz || is_tbz || is_reg_br {
            prof.branch_insns = prof.branch_insns.saturating_add(1);
            let rel_bytes: Option<i32> = if is_b_only {
                let imm26 = (insn & 0x03FF_FFFF) as i32;
                Some(((imm26 << 6) >> 6).saturating_mul(4))
            } else if is_bcond || is_cbz {
                let imm19 = ((insn >> 5) & 0x7FFFF) as i32;
                Some(((imm19 << 13) >> 13).saturating_mul(4))
            } else if is_tbz {
                let imm14 = ((insn >> 5) & 0x3FFF) as i32;
                Some(((imm14 << 18) >> 18).saturating_mul(4))
            } else {
                None
            };
            let is_back = rel_bytes.is_some_and(|r| r < 0);
            if let Some(rel) = rel_bytes
                && rel < 0
                && let Some(target_off) = off.checked_sub((-rel) as usize)
            {
                let loop_bytes = (-rel) as usize;
                if let Some(hint_off) = last_spin_hint_off
                    && hint_off >= target_off
                    && hint_off < off
                    && loop_bytes <= 128
                {
                    prof.record_spin_wait_loop();
                    last_spin_hint_off = None;
                    last_nop_off = None;
                } else if let Some(nop_off) = last_nop_off
                    && nop_off >= target_off
                    && nop_off < off
                    && loop_bytes <= 32
                {
                    prof.record_spin_wait_loop();
                    last_nop_off = None;
                }
            }
            if is_back && record_crit
                && let (Some(ld_off), Some(st_off)) = (active_ldxr_off, last_stxr_off)
                && off > st_off
                && off.saturating_sub(ld_off) <= 96
            {
                prof.push_inferred_crit_range(
                    base_vaddr.saturating_add(ld_off as u64),
                    base_vaddr.saturating_add((off + 4) as u64),
                    runtime_abi::sched::SCHED_CRIT_ATOMIC_SEQ,
                );
                active_ldxr_off = None;
                last_stxr_off = None;
            }
        }

        let is_excl_group = (insn & 0x3F00_0000) == 0x0800_0000;
        let is_ldxr = is_excl_group && (insn & 0x00C0_0000) == 0x0040_0000;
        let is_stxr = is_excl_group && (insn & 0x00C0_0000) == 0x0000_0000;
        let is_ldar = is_excl_group && (insn & 0x00E0_FC00) == 0x00C0_FC00;
        let is_stlr = is_excl_group && (insn & 0x00E0_FC00) == 0x0080_FC00;
        let is_lse_cas = (insn & 0x3FA0_0000) == 0x08A0_0000;
        let is_lse_amo = (insn & 0x3B20_0C00) == 0x3820_0000;
        let is_barrier = (insn & 0xFFFF_F01F) == 0xD503_301F;
        if is_ldxr || is_stxr || is_ldar || is_stlr || is_lse_cas || is_lse_amo || is_barrier {
            prof.atomic_insns = prof.atomic_insns.saturating_add(1);
        }

        if record_crit {
            if is_ldxr {
                active_ldxr_off = Some(off);
                last_stxr_off = None;
            } else if is_stxr {
                if let Some(ld_off) = active_ldxr_off {
                    if off > ld_off && off - ld_off <= 64 {
                        last_stxr_off = Some(off);
                        prof.push_inferred_crit_range(
                            base_vaddr.saturating_add(ld_off as u64),
                            base_vaddr.saturating_add((off + 4) as u64),
                            runtime_abi::sched::SCHED_CRIT_ATOMIC_SEQ,
                        );
                    } else {
                        active_ldxr_off = None;
                    }
                }
            } else if is_ldar || is_lse_cas || is_lse_amo {
                if last_acquire_off.is_none() {
                    last_acquire_off = Some(off);
                }
                if is_lse_cas || is_lse_amo {
                    prof.push_inferred_crit_range(
                        base_vaddr.saturating_add(off as u64),
                        base_vaddr.saturating_add((off + 4) as u64),
                        runtime_abi::sched::SCHED_CRIT_SPINLOCK,
                    );
                }
            } else if is_stlr
                && let Some(acq) = last_acquire_off.take()
                && off > acq
                && off - acq <= 256
            {
                prof.push_inferred_crit_range(
                    base_vaddr.saturating_add(acq as u64),
                    base_vaddr.saturating_add((off + 4) as u64),
                    runtime_abi::sched::SCHED_CRIT_SPINLOCK,
                );
            }
        }

        off += 4;
    }
}

pub(super) fn profile_x86_64_code(code: &[u8], base_vaddr: u64, prof: &mut StaticSchedProfile) {
    let record_crit = !prof.sched_section_valid;
    let mut last_atomic_off: Option<usize> = None;
    let mut last_pause_off: Option<usize> = None;
    let mut last_nop_off: Option<usize> = None;
    let mut off = 0usize;

    while off < code.len() {
        let Some(info) = decode_x86_64_insn(code, off) else {
            break;
        };
        let step = info.len.max(1);
        prof.total_insns = prof.total_insns.saturating_add(1);

        if info.is_spin_hint {
            last_pause_off = Some(off);
        } else if info.is_nop {
            last_nop_off = Some(off);
        }
        if info.is_syscall {
            prof.syscall_sites = prof.syscall_sites.saturating_add(1);
            last_nop_off = None;
            if let Some(nr) = resolve_x86_64_rax_before(code, off + step - 2) {
                classify_resolved_syscall(nr, prof);
            }
        }
        if info.is_call {
            last_nop_off = None;
        }
        if info.is_simd {
            prof.simd_insns = prof.simd_insns.saturating_add(1);
        }
        if info.is_atomic {
            prof.atomic_insns = prof.atomic_insns.saturating_add(1);
            if record_crit {
                let cur_pc = base_vaddr.saturating_add(off as u64);
                let extends_prev_crit = !info.is_spin_hint
                    || prof
                        .critical_ranges()
                        .last()
                        .is_some_and(|r| r.end_pc == cur_pc);
                if extends_prev_crit {
                    if !info.is_spin_hint {
                        last_atomic_off = Some(off);
                    }
                    prof.push_inferred_crit_range(
                        cur_pc,
                        base_vaddr.saturating_add((off + step) as u64),
                        runtime_abi::sched::SCHED_CRIT_ATOMIC_SEQ,
                    );
                }
            }
        }
        if info.is_branch {
            prof.branch_insns = prof.branch_insns.saturating_add(1);
            if info.is_backward_branch {
                let target_isize = (off + step) as isize + info.branch_rel as isize;
                if target_isize >= 0 {
                    let target_off = target_isize as usize;
                    let loop_bytes = (off + step).saturating_sub(target_off);
                    if let Some(p_off) = last_pause_off
                        && p_off >= target_off
                        && p_off < off
                        && loop_bytes <= 128
                    {
                        prof.record_spin_wait_loop();
                        last_pause_off = None;
                        last_nop_off = None;
                    } else if let Some(n_off) = last_nop_off
                        && n_off >= target_off
                        && n_off < off
                        && loop_bytes <= 32
                    {
                        prof.record_spin_wait_loop();
                        last_nop_off = None;
                    }
                }
                if record_crit
                    && let Some(a_off) = last_atomic_off
                    && off > a_off
                    && off - a_off <= 48
                {
                    prof.push_inferred_crit_range(
                        base_vaddr.saturating_add(a_off as u64),
                        base_vaddr.saturating_add((off + step) as u64),
                        runtime_abi::sched::SCHED_CRIT_SPINLOCK,
                    );
                    last_atomic_off = None;
                }
            }
        }

        off += step;
    }
}

pub(super) fn profile_riscv64_code(code: &[u8], base_vaddr: u64, prof: &mut StaticSchedProfile) {
    let record_crit = !prof.sched_section_valid;
    let mut active_lr_off: Option<usize> = None;
    let mut off = 0usize;

    while off + 2 <= code.len() {
        let half = u16::from_le_bytes([code[off], code[off + 1]]);
        if (half & 0x3) == 0x3 {
            if off + 4 > code.len() {
                break;
            }
            let word = u32::from_le_bytes([code[off], code[off + 1], code[off + 2], code[off + 3]]);
            prof.total_insns = prof.total_insns.saturating_add(1);

            let opcode = word & 0x7F;
            let funct3 = (word >> 12) & 0x7;
            if word == 0x0000_0073 {
                prof.syscall_sites = prof.syscall_sites.saturating_add(1);
                if let Some(nr) = resolve_riscv64_a7_before(code, off) {
                    classify_resolved_syscall(nr, prof);
                }
            }
            let is_rvv = opcode == 0x57
                || ((opcode == 0x07 || opcode == 0x27) && matches!(funct3, 0 | 5 | 6 | 7));
            if is_rvv {
                prof.simd_insns = prof.simd_insns.saturating_add(1);
            }
            if opcode == 0x2F || opcode == 0x0F {
                prof.atomic_insns = prof.atomic_insns.saturating_add(1);
                if record_crit && opcode == 0x2F {
                    let funct5 = (word >> 27) & 0x1F;
                    if funct5 == 0b00010 {
                        active_lr_off = Some(off);
                    } else if funct5 == 0b00011 {
                        if let Some(lr_off) = active_lr_off
                            && off > lr_off
                            && off - lr_off <= 64
                        {
                            prof.push_inferred_crit_range(
                                base_vaddr.saturating_add(lr_off as u64),
                                base_vaddr.saturating_add((off + 4) as u64),
                                runtime_abi::sched::SCHED_CRIT_ATOMIC_SEQ,
                            );
                        }
                    } else {
                        prof.push_inferred_crit_range(
                            base_vaddr.saturating_add(off as u64),
                            base_vaddr.saturating_add((off + 4) as u64),
                            runtime_abi::sched::SCHED_CRIT_SPINLOCK,
                        );
                    }
                }
            }
            if opcode == 0x63 || opcode == 0x6F || opcode == 0x67 {
                prof.branch_insns = prof.branch_insns.saturating_add(1);
            }
            off += 4;
        } else {
            prof.total_insns = prof.total_insns.saturating_add(1);
            let q = half & 0x3;
            let funct3 = (half >> 13) & 0x7;
            if (q == 0b01 && matches!(funct3, 0b001 | 0b101 | 0b110 | 0b111))
                || (q == 0b10 && funct3 == 0b100 && (half & 0x1F) == 0)
            {
                prof.branch_insns = prof.branch_insns.saturating_add(1);
            }
            off += 2;
        }
    }
}

#[inline]
pub(super) fn classify_resolved_syscall(nr: u64, prof: &mut StaticSchedProfile) {
    let Some(sys) = SyscallNr::from_u64(nr) else {
        return;
    };
    match sys {
        SyscallNr::GfxInfo
        | SyscallNr::GfxSubmit
        | SyscallNr::GfxDrawText
        | SyscallNr::GfxCreateLayer
        | SyscallNr::GfxDestroyLayer
        | SyscallNr::GfxBlitLayer
        | SyscallNr::GfxSetLayerProps
        | SyscallNr::InputPoll => {
            prof.ui_syscall_sites = prof.ui_syscall_sites.saturating_add(1);
        }
        SyscallNr::EpollCreate
        | SyscallNr::EpollCtl
        | SyscallNr::EpollWait
        | SyscallNr::EventFd
        | SyscallNr::ChannelSend
        | SyscallNr::ChannelRecv
        | SyscallNr::SocketPair
        | SyscallNr::SocketSendMsg
        | SyscallNr::SocketRecvMsg
        | SyscallNr::SocketBind
        | SyscallNr::SocketListen
        | SyscallNr::SocketAccept
        | SyscallNr::FsOpen
        | SyscallNr::FsRead
        | SyscallNr::FsWrite
        | SyscallNr::FsSendFile
        | SyscallNr::FsStat
        | SyscallNr::NetSocket
        | SyscallNr::NetConnect
        | SyscallNr::NetSend
        | SyscallNr::NetRecv
        | SyscallNr::NetTcpExchange
        | SyscallNr::NetDnsLookup => {
            prof.io_syscall_sites = prof.io_syscall_sites.saturating_add(1);
        }
        _ => {}
    }
}
