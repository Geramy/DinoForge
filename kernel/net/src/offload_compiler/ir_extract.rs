//! Static symbolic Protocol Studio IR analyzer extracting L3/L4 packet match predicates.

use super::types::{ExtractedIrFilter, IptablesMatch, IrOffloadClass};
use crate::protocol_studio::{Block, Insn, Op, Outcome, Program, Term};

/// Symbolic value tracked per register during static Protocol Studio IR analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SymVal {
    Unknown,
    Const(u64),
    /// Loaded directly from Ethernet+IPv4+L4 frame byte offset `off` with size `sz` bytes.
    PacketField { off: u16, sz: u8, mask: u64 },
}

/// Statically analyzes a Protocol Studio `Program` to extract hardware-offloadable L3/L4
/// packet match predicates (IPv4 protocol, src/dst IP & CIDR masks, TCP/UDP src/dst ports)
/// and determine whether the program also inspects L7 payload bytes (offset >= 42).
pub fn extract_hw_prefix_from_ir(prog: &Program<'_>) -> ExtractedIrFilter {
    let mut sym = [SymVal::Unknown; 32];
    sym[0] = SymVal::Const(0);

    let mut matcher = IptablesMatch::any();
    let mut touches_l3_l4 = false;
    let mut touches_l7 = false;
    let mut inspected_loads = 0u16;

    for blk in prog.blocks {
        for insn in blk.insns {
            analyze_insn(
                insn,
                &mut sym,
                &mut matcher,
                &mut touches_l3_l4,
                &mut touches_l7,
                &mut inspected_loads,
            );
        }
    }

    let class = match (touches_l3_l4, touches_l7) {
        (true, false) => IrOffloadClass::FullHardwareL3L4,
        (true, true) => IrOffloadClass::HybridHwPreFilterSwL7,
        (false, _) => IrOffloadClass::SoftwareOnlyL7,
    };

    ExtractedIrFilter {
        class,
        matcher,
        touches_l7_payload: touches_l7,
        inspected_loads,
    }
}

fn analyze_insn(
    insn: &Insn,
    sym: &mut [SymVal; 32],
    matcher: &mut IptablesMatch,
    touches_l3_l4: &mut bool,
    touches_l7: &mut bool,
    inspected_loads: &mut u16,
) {
    let dst = (insn.dst as usize) & 31;
    let a = (insn.a as usize) & 31;
    let b = (insn.b as usize) & 31;

    match insn.op {
        Op::Const => {
            sym[dst] = SymVal::Const(insn.imm as u64);
        }
        Op::Mov => {
            sym[dst] = sym[a];
        }
        Op::Load => {
            *inspected_loads = inspected_loads.saturating_add(1);
            let base = match sym[a] {
                SymVal::Const(c) => c as i64,
                _ => {
                    *touches_l7 = true;
                    sym[dst] = SymVal::Unknown;
                    return;
                }
            };
            let off_signed = base.wrapping_add(insn.imm);
            if off_signed < 0 {
                *touches_l7 = true;
                sym[dst] = SymVal::Unknown;
                return;
            }
            let off = off_signed as u16;
            let sz = insn.size;
            if off >= 42 {
                *touches_l7 = true;
            } else if matches!((off, sz), (12, 2) | (23, 1) | (26, 4) | (30, 4) | (34, 2) | (36, 2)) {
                *touches_l3_l4 = true;
            } else if off < 14 {
                *touches_l7 = true;
            }
            let full_mask = if sz >= 8 {
                u64::MAX
            } else {
                (1u64 << ((sz as u32) * 8)) - 1
            };
            sym[dst] = SymVal::PacketField {
                off,
                sz,
                mask: full_mask,
            };
        }
        Op::And => match (sym[a], sym[b]) {
            (SymVal::PacketField { off, sz, mask }, SymVal::Const(c))
            | (SymVal::Const(c), SymVal::PacketField { off, sz, mask }) => {
                sym[dst] = SymVal::PacketField {
                    off,
                    sz,
                    mask: mask & c,
                };
            }
            _ => sym[dst] = SymVal::Unknown,
        },
        Op::Eq => {
            match (sym[a], sym[b]) {
                (SymVal::PacketField { off, sz, mask }, SymVal::Const(val))
                | (SymVal::Const(val), SymVal::PacketField { off, sz, mask }) => {
                    apply_field_eq(off, sz, mask, val, matcher, touches_l3_l4);
                }
                _ => {}
            }
            sym[dst] = SymVal::Unknown;
        }
        _ => {
            sym[dst] = SymVal::Unknown;
        }
    }
}

fn apply_field_eq(
    off: u16,
    sz: u8,
    mask: u64,
    val: u64,
    matcher: &mut IptablesMatch,
    touches_l3_l4: &mut bool,
) {
    match (off, sz) {
        (12, 2) if val == 0x0800 => {
            *touches_l3_l4 = true;
        }
        (23, 1) => {
            matcher.proto = val as u8;
            *touches_l3_l4 = true;
        }
        (26, 4) => {
            matcher.src_ip = (val as u32).to_be_bytes();
            matcher.src_prefix_len = (mask as u32).leading_ones() as u8;
            *touches_l3_l4 = true;
        }
        (30, 4) => {
            matcher.dst_ip = (val as u32).to_be_bytes();
            matcher.dst_prefix_len = (mask as u32).leading_ones() as u8;
            *touches_l3_l4 = true;
        }
        (34, 2) => {
            matcher.src_port = val as u16;
            *touches_l3_l4 = true;
        }
        (36, 2) => {
            matcher.dst_port = val as u16;
            *touches_l3_l4 = true;
        }
        _ => {}
    }
}

/// Built-in Protocol Studio L3/L4 wire-filter IR program:
/// Matches IPv4 (`ethertype == 0x0800`), UDP (`proto == 17`), `dst_ip in 10.20.30.0/24`,
/// `dst_port == 7777` -> 100% offloadable to NIC hardware TCAM/eSwitch!
pub fn sample_l3_l4_offload_program() -> Program<'static> {
    static INSNS: &[Insn] = &[
        Insn::load(1, 0, 12, 2, true, 1),
        Insn::const_u64(2, 0x0800),
        Insn::bin(Op::Eq, 3, 1, 2),
        Insn::load(4, 0, 23, 1, true, 1),
        Insn::const_u64(5, 17),
        Insn::bin(Op::Eq, 6, 4, 5),
        Insn::load(7, 0, 30, 4, true, 1),
        Insn::const_u64(8, 0xFFFF_FF00u32 as i64),
        Insn::bin(Op::And, 9, 7, 8),
        Insn::const_u64(10, 0x0A14_1E00u32 as i64),
        Insn::bin(Op::Eq, 11, 9, 10),
        Insn::load(12, 0, 36, 2, true, 1),
        Insn::const_u64(13, 7777),
        Insn::bin(Op::Eq, 14, 12, 13),
        Insn::bin(Op::And, 15, 3, 6),
        Insn::bin(Op::And, 15, 15, 11),
        Insn::bin(Op::And, 15, 15, 14),
    ];
    static BLOCKS: &[Block<'static>] = &[
        Block {
            insns: INSNS,
            term: Term::Exit(Outcome::Complete),
        },
        Block {
            insns: &[],
            term: Term::Exit(Outcome::Short),
        },
    ];
    Program {
        blocks: BLOCKS,
        condition_reg: 15,
        route_key_reg: 12,
        need_reg: 16,
    }
}

/// Built-in Hybrid Protocol Studio IR program:
/// Matches IPv4 TCP (`proto == 6`) `dst_port == 443` AND inspects L7 TLS record byte @ offset 42
/// -> NIC silicon hardware-filters TCP/443 and steers straight to pinned Protocol Studio queue!
pub fn sample_hybrid_l4_l7_program() -> Program<'static> {
    static INSNS: &[Insn] = &[
        Insn::load(1, 0, 12, 2, true, 1),
        Insn::const_u64(2, 0x0800),
        Insn::bin(Op::Eq, 3, 1, 2),
        Insn::load(4, 0, 23, 1, true, 1),
        Insn::const_u64(5, 6),
        Insn::bin(Op::Eq, 6, 4, 5),
        Insn::load(7, 0, 36, 2, true, 1),
        Insn::const_u64(8, 443),
        Insn::bin(Op::Eq, 9, 7, 8),
        Insn::load(10, 0, 42, 1, true, 1),
        Insn::const_u64(11, 0x16),
        Insn::bin(Op::Eq, 12, 10, 11),
        Insn::bin(Op::And, 13, 3, 6),
        Insn::bin(Op::And, 13, 13, 9),
        Insn::bin(Op::And, 13, 13, 12),
    ];
    static BLOCKS: &[Block<'static>] = &[
        Block {
            insns: INSNS,
            term: Term::Exit(Outcome::Complete),
        },
        Block {
            insns: &[],
            term: Term::Exit(Outcome::Short),
        },
    ];
    Program {
        blocks: BLOCKS,
        condition_reg: 13,
        route_key_reg: 7,
        need_reg: 14,
    }
}
