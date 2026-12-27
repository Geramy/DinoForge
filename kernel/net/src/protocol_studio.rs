//! Native `#![no_std]` Pure Rust Protocol Studio engine for DinoForgeOS.
//!
//! Direct architectural counterpart of `nextify-infra`'s `nx-lbd-pattern` (`bpf_ir.hpp`) compiled
//! straight into the VPP packet graph without eBPF verifier limits or `sk_buff` overhead.

pub const MAX_REGS: usize = 32;
pub const MAX_STEPS: u32 = 4096;

pub type Reg = u8;
pub type BlockId = u16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Const,
    Mov,
    Add,
    Sub,
    Mul,
    UDiv,
    UMod,
    And,
    Or,
    Xor,
    Shl,
    LShr,
    Eq,
    Ne,
    ULt,
    ULe,
    Load,       // dst = data[a + imm .. + size], endian=big, sign-extend if sign; short -> target
    DataLen,    // dst = message length
    SetDataLen, // clamp visible message length to reg[a]
    Budget,
}

#[derive(Debug, Clone, Copy)]
pub struct Insn {
    pub op: Op,
    pub dst: Reg,
    pub a: Reg,
    pub b: Reg,
    pub imm: i64,
    pub size: u8,
    pub big: bool,
    pub sign: bool,
    pub target: BlockId,
}

impl Insn {
    pub const fn const_u64(dst: Reg, imm: i64) -> Self {
        Self {
            op: Op::Const,
            dst,
            a: 0,
            b: 0,
            imm,
            size: 0,
            big: false,
            sign: false,
            target: 0,
        }
    }

    pub const fn load(dst: Reg, base_reg: Reg, offset: i64, size: u8, big: bool, short_target: BlockId) -> Self {
        Self {
            op: Op::Load,
            dst,
            a: base_reg,
            b: 0,
            imm: offset,
            size,
            big,
            sign: false,
            target: short_target,
        }
    }

    pub const fn bin(op: Op, dst: Reg, a: Reg, b: Reg) -> Self {
        Self {
            op,
            dst,
            a,
            b,
            imm: 0,
            size: 0,
            big: false,
            sign: false,
            target: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Term {
    Jmp(BlockId),
    Br { cond: Reg, t: BlockId, f: BlockId },
    Exit(Outcome),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Complete = 1,
    Short = 2,
    Error = 3,
}

pub struct Block<'a> {
    pub insns: &'a [Insn],
    pub term: Term,
}

pub struct Program<'a> {
    pub blocks: &'a [Block<'a>],
    pub condition_reg: Reg,
    pub route_key_reg: Reg,
    pub need_reg: Reg,
}

#[derive(Debug, Clone, Copy)]
pub struct EvalResult {
    pub outcome: Outcome,
    pub condition: bool,
    pub route_key: u64,
    pub need_bytes: u64,
    pub steps: u32,
}

/// Evaluates a compiled Protocol Studio IR program directly over wire payload bytes (zero alloc).
#[inline]
pub fn eval_program(prog: &Program<'_>, data: &[u8]) -> EvalResult {
    let mut regs = [0u64; MAX_REGS];
    let mut visible_len = data.len();
    let mut blk_id: BlockId = 0;
    let mut steps: u32 = 0;

    loop {
        if (blk_id as usize) >= prog.blocks.len() || steps >= MAX_STEPS {
            return EvalResult {
                outcome: Outcome::Error,
                condition: false,
                route_key: 0,
                need_bytes: 0,
                steps,
            };
        }
        let blk = &prog.blocks[blk_id as usize];
        let mut jumped_on_short = false;

        for insn in blk.insns {
            steps += 1;
            if steps > MAX_STEPS {
                return EvalResult {
                    outcome: Outcome::Error,
                    condition: false,
                    route_key: 0,
                    need_bytes: 0,
                    steps,
                };
            }
            let va = regs[insn.a as usize];
            let vb = regs[insn.b as usize];

            match insn.op {
                Op::Const => regs[insn.dst as usize] = insn.imm as u64,
                Op::Mov => regs[insn.dst as usize] = va,
                Op::Add => regs[insn.dst as usize] = va.wrapping_add(vb),
                Op::Sub => regs[insn.dst as usize] = va.wrapping_sub(vb),
                Op::Mul => regs[insn.dst as usize] = va.wrapping_mul(vb),
                Op::UDiv => regs[insn.dst as usize] = if vb != 0 { va / vb } else { 0 },
                Op::UMod => regs[insn.dst as usize] = if vb != 0 { va % vb } else { 0 },
                Op::And => regs[insn.dst as usize] = va & vb,
                Op::Or => regs[insn.dst as usize] = va | vb,
                Op::Xor => regs[insn.dst as usize] = va ^ vb,
                Op::Shl => regs[insn.dst as usize] = if vb < 64 { va << vb } else { 0 },
                Op::LShr => regs[insn.dst as usize] = if vb < 64 { va >> vb } else { 0 },
                Op::Eq => regs[insn.dst as usize] = (va == vb) as u64,
                Op::Ne => regs[insn.dst as usize] = (va != vb) as u64,
                Op::ULt => regs[insn.dst as usize] = (va < vb) as u64,
                Op::ULe => regs[insn.dst as usize] = (va <= vb) as u64,
                Op::DataLen => regs[insn.dst as usize] = visible_len as u64,
                Op::SetDataLen => visible_len = (va as usize).min(data.len()),
                Op::Budget => {}
                Op::Load => {
                    let off_signed = (va as i64).wrapping_add(insn.imm);
                    let sz = insn.size as usize;
                    if off_signed < 0 || sz == 0 || sz > 8 {
                        return EvalResult {
                            outcome: Outcome::Error,
                            condition: false,
                            route_key: 0,
                            need_bytes: 0,
                            steps,
                        };
                    }
                    let off = off_signed as usize;
                    let end = match off.checked_add(sz) {
                        Some(e) => e,
                        None => {
                            return EvalResult {
                                outcome: Outcome::Error,
                                condition: false,
                                route_key: 0,
                                need_bytes: 0,
                                steps,
                            };
                        }
                    };
                    if end > visible_len {
                        regs[prog.need_reg as usize] = (end - visible_len) as u64;
                        blk_id = insn.target;
                        jumped_on_short = true;
                        break;
                    }
                    let slice = &data[off..end];
                    let mut val = 0u64;
                    if insn.big {
                        for &byte in slice {
                            val = (val << 8) | (byte as u64);
                        }
                    } else {
                        for (i, &byte) in slice.iter().enumerate() {
                            val |= (byte as u64) << (i * 8);
                        }
                    }
                    if insn.sign && sz < 8 {
                        let shift = 64 - (sz * 8);
                        val = ((val as i64) << shift >> shift) as u64;
                    }
                    regs[insn.dst as usize] = val;
                }
            }
        }

        if jumped_on_short {
            continue;
        }

        match blk.term {
            Term::Jmp(next) => blk_id = next,
            Term::Br { cond, t, f } => {
                blk_id = if regs[cond as usize] != 0 { t } else { f };
            }
            Term::Exit(outcome) => {
                return EvalResult {
                    outcome,
                    condition: outcome == Outcome::Complete && regs[prog.condition_reg as usize] != 0,
                    route_key: regs[prog.route_key_reg as usize],
                    need_bytes: regs[prog.need_reg as usize],
                    steps,
                };
            }
        }
    }
}

/// GCRA (Generic Cell Rate Algorithm) bucket matching Protocol Studio's L7 `rate_limit` rule.
#[derive(Debug, Clone, Copy)]
pub struct GcraLimiter {
    pub emission_interval_ns: u64,
    pub burst_tolerance_ns: u64,
    pub tat_ns: u64,
}

impl GcraLimiter {
    pub const fn new(emission_interval_ns: u64, burst_packets: u64) -> Self {
        Self {
            emission_interval_ns,
            burst_tolerance_ns: emission_interval_ns.saturating_mul(burst_packets),
            tat_ns: 0,
        }
    }

    pub fn allow(&mut self, now_ns: u64) -> bool {
        let tat = self.tat_ns.max(now_ns);
        let allow_at = tat.saturating_sub(self.burst_tolerance_ns);
        if now_ns < allow_at {
            return false;
        }
        self.tat_ns = tat.saturating_add(self.emission_interval_ns);
        true
    }
}

/// L7 field rewrite + RFC 1624 incremental 16-bit one's-complement checksum adjustment.
pub fn rewrite_u16_with_csum(
    payload: &mut [u8],
    offset: usize,
    new_val: u16,
    big_endian: bool,
    l4_csum: &mut u16,
) -> bool {
    if offset + 2 > payload.len() {
        return false;
    }
    let old_word = u16::from_be_bytes([payload[offset], payload[offset + 1]]);
    let new_bytes = if big_endian {
        new_val.to_be_bytes()
    } else {
        new_val.to_le_bytes()
    };
    payload[offset] = new_bytes[0];
    payload[offset + 1] = new_bytes[1];
    let new_word = u16::from_be_bytes(new_bytes);

    if *l4_csum != 0 {
        // RFC 1624 incremental checksum update: ~C' = ~C + ~m + m'
        let mut sum = (!*l4_csum) as u32;
        sum += (!old_word) as u32;
        sum += new_word as u32;
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        let updated = !(sum as u16);
        *l4_csum = if updated == 0 { 0xFFFF } else { updated };
    }
    true
}

/// Built-in compiled Protocol Studio program for the `game-binary` template from `nextify-infra`:
///
/// ```text
/// struct GameStatus {
///     u8  magic;        // offset 0 (expected 0xFE)
///     u8  state;        // offset 1 (1 = Ready)
///     le u16 players;   // offset 2
///     le u16 max_players; // offset 4
///     le u32 match_id;  // offset 6
/// };
/// condition: msg.magic == 0xFE && msg.state == 1 && msg.players < msg.max_players
/// route_key: msg.match_id
/// ```
pub fn game_binary_program() -> Program<'static> {
    // Registers:
    // r0 = zero base
    // r1 = magic, r2 = state, r3 = players, r4 = max_players, r5 = match_id (route_key)
    // r6 = const 0xFE, r7 = const 1, r8 = cmp1, r9 = cmp2, r10 = cmp3, r11 = cond_out, r12 = need
    static ENTRY_INSNS: &[Insn] = &[
        Insn::load(1, 0, 0, 1, false, 1), // r1 = u8  magic @ 0
        Insn::load(2, 0, 1, 1, false, 1), // r2 = u8  state @ 1
        Insn::load(3, 0, 2, 2, false, 1), // r3 = u16 players @ 2 (LE)
        Insn::load(4, 0, 4, 2, false, 1), // r4 = u16 max_players @ 4 (LE)
        Insn::load(5, 0, 6, 4, false, 1), // r5 = u32 match_id @ 6 (LE)
        Insn::const_u64(6, 0xFE),
        Insn::const_u64(7, 1),
        Insn::bin(Op::Eq, 8, 1, 6),       // r8 = (magic == 0xFE)
        Insn::bin(Op::Eq, 9, 2, 7),       // r9 = (state == 1)
        Insn::bin(Op::ULt, 10, 3, 4),     // r10 = (players < max_players)
        Insn::bin(Op::And, 11, 8, 9),
        Insn::bin(Op::And, 11, 11, 10),   // r11 = r8 & r9 & r10
    ];

    static BLOCKS: &[Block<'static>] = &[
        Block {
            insns: ENTRY_INSNS,
            term: Term::Exit(Outcome::Complete),
        },
        Block {
            insns: &[],
            term: Term::Exit(Outcome::Short),
        },
    ];

    Program {
        blocks: BLOCKS,
        condition_reg: 11,
        route_key_reg: 5,
        need_reg: 12,
    }
}
