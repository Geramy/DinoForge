pub(super) struct X86InsnInfo {
    pub(super) len: usize,
    pub(super) is_simd: bool,
    pub(super) is_atomic: bool,
    pub(super) is_branch: bool,
    pub(super) is_backward_branch: bool,
    pub(super) branch_rel: i32,
    pub(super) is_syscall: bool,
    pub(super) is_spin_hint: bool,
    pub(super) is_nop: bool,
    pub(super) is_call: bool,
}

impl X86InsnInfo {
    #[inline]
    const fn plain(len: usize) -> Self {
        Self {
            len,
            is_simd: false,
            is_atomic: false,
            is_branch: false,
            is_backward_branch: false,
            branch_rel: 0,
            is_syscall: false,
            is_spin_hint: false,
            is_nop: false,
            is_call: false,
        }
    }

    #[inline]
    const fn simd(len: usize) -> Self {
        let mut s = Self::plain(len);
        s.is_simd = true;
        s
    }

    #[inline]
    const fn branch(len: usize, rel: i32, is_call: bool) -> Self {
        let mut s = Self::plain(len);
        s.is_branch = true;
        s.is_backward_branch = !is_call && rel < 0;
        s.branch_rel = rel;
        s.is_call = is_call;
        s
    }
}

fn modrm_extra_len(code: &[u8], modrm_idx: usize, addr_32bit: bool) -> Option<usize> {
    let modrm = *code.get(modrm_idx)?;
    let m = modrm >> 6;
    let rm = modrm & 7;
    if m == 3 {
        return Some(1);
    }
    let mut extra = 1usize;
    if !addr_32bit && rm == 4 {
        let sib = *code.get(modrm_idx + 1)?;
        extra += 1;
        if m == 0 && (sib & 7) == 5 {
            extra += 4;
        }
    } else if m == 0 && rm == 5 {
        extra += 4;
    }
    if m == 1 {
        extra += 1;
    } else if m == 2 {
        extra += 4;
    }
    if modrm_idx.checked_add(extra)? <= code.len() {
        Some(extra)
    } else {
        None
    }
}

pub(super) fn decode_x86_64_insn(code: &[u8], pos: usize) -> Option<X86InsnInfo> {
    if pos >= code.len() {
        return None;
    }
    let mut idx = pos;
    let mut has_lock = false;
    let mut has_f3 = false;
    let mut has_66 = false;
    let mut has_67 = false;

    for _ in 0..4 {
        let Some(&b) = code.get(idx) else {
            break;
        };
        match b {
            0xF0 => {
                has_lock = true;
                idx += 1;
            }
            0xF2 | 0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 => idx += 1,
            0xF3 => {
                has_f3 = true;
                idx += 1;
            }
            0x66 => {
                has_66 = true;
                idx += 1;
            }
            0x67 => {
                has_67 = true;
                idx += 1;
            }
            _ => break,
        }
    }

    let &first = code.get(idx)?;

    if first == 0xC5 && idx + 3 <= code.len() {
        if code[idx + 2] == 0x77 {
            return Some(X86InsnInfo::simd((idx + 3) - pos));
        }
        let modrm_extra = modrm_extra_len(code, idx + 3, has_67)?;
        return Some(X86InsnInfo::simd((idx + 3 + modrm_extra) - pos));
    }
    if first == 0xC4 && idx + 4 <= code.len() {
        let map = code[idx + 1] & 0x1F;
        let pp = code[idx + 2] & 0x03;
        let opcode = code[idx + 3];
        let is_simd = (map == 1 && opcode != 0x77) || (map == 2 && pp == 1) || map == 3;
        let modrm_extra = modrm_extra_len(code, idx + 4, has_67)?;
        let imm_extra = if map == 3 { 1 } else { 0 };
        let end = idx + 4 + modrm_extra + imm_extra;
        if end <= code.len() {
            let mut info = X86InsnInfo::plain(end - pos);
            info.is_simd = is_simd;
            return Some(info);
        }
    }
    if first == 0x62 && idx + 5 <= code.len() {
        let map = code[idx + 1] & 0x03;
        let modrm_extra = modrm_extra_len(code, idx + 5, has_67)?;
        let imm_extra = if map == 3 { 1 } else { 0 };
        let end = idx + 5 + modrm_extra + imm_extra;
        if end <= code.len() {
            return Some(X86InsnInfo::simd(end - pos));
        }
    }

    let mut has_rex_w = false;
    if (first & 0xF0) == 0x40 {
        has_rex_w = (first & 0x08) != 0;
        idx += 1;
    }

    let &op = code.get(idx)?;
    if op == 0x0F {
        let &op2 = code.get(idx + 1)?;
        if op2 == 0x05 {
            let mut info = X86InsnInfo::plain((idx + 2) - pos);
            info.is_syscall = true;
            return Some(info);
        }
        if op2 == 0x38 {
            let modrm_extra = modrm_extra_len(code, idx + 3, has_67)?;
            return Some(X86InsnInfo::simd((idx + 3 + modrm_extra) - pos));
        }
        if op2 == 0x3A {
            let modrm_extra = modrm_extra_len(code, idx + 3, has_67)?;
            let end = idx + 3 + modrm_extra + 1;
            if end <= code.len() {
                return Some(X86InsnInfo::simd(end - pos));
            }
        }
        if (0x80..=0x8F).contains(&op2) && idx + 6 <= code.len() {
            let rel = i32::from_le_bytes([
                code[idx + 2],
                code[idx + 3],
                code[idx + 4],
                code[idx + 5],
            ]);
            return Some(X86InsnInfo::branch((idx + 6) - pos, rel, false));
        }
        if op2 == 0x77 {
            return Some(X86InsnInfo::simd((idx + 2) - pos));
        }
        let is_simd2 = (0x10..=0x17).contains(&op2)
            || (0x28..=0x2F).contains(&op2)
            || (0x50..=0x76).contains(&op2)
            || (0x78..=0x7F).contains(&op2)
            || op2 == 0xC2
            || (0xC4..=0xC6).contains(&op2)
            || (0xD0..=0xFF).contains(&op2);
        let imm_extra =
            if (0x70..=0x73).contains(&op2) || op2 == 0xC2 || (0xC4..=0xC6).contains(&op2) {
                1usize
            } else {
                0usize
            };
        if let Some(modrm_extra) = modrm_extra_len(code, idx + 2, has_67) {
            let modrm = code[idx + 2];
            let fence = op2 == 0xAE && (modrm >> 6) == 3 && ((modrm >> 3) & 7) >= 5;
            let locked_rmw = has_lock
                && matches!(
                    op2,
                    0xB0 | 0xB1 | 0xC0 | 0xC1 | 0xC7 | 0xAB | 0xB3 | 0xBB
                );
            let end = idx + 2 + modrm_extra + imm_extra;
            if end <= code.len() {
                let mut info = X86InsnInfo::plain(end - pos);
                info.is_simd = is_simd2;
                info.is_atomic = fence || locked_rmw;
                info.is_nop = op2 == 0x1F;
                return Some(info);
            }
        }
        let mut info = X86InsnInfo::plain((idx + 2).min(code.len()) - pos);
        info.is_simd = is_simd2;
        info.is_atomic = has_lock;
        return Some(info);
    }

    match op {
        0x70..=0x7F | 0xE0..=0xE3 | 0xEB if idx + 2 <= code.len() => {
            let rel = code[idx + 1] as i8 as i32;
            Some(X86InsnInfo::branch((idx + 2) - pos, rel, false))
        }
        0xE8 if idx + 5 <= code.len() => Some(X86InsnInfo::branch((idx + 5) - pos, 0, true)),
        0xE9 if idx + 5 <= code.len() => {
            let rel = i32::from_le_bytes([
                code[idx + 1],
                code[idx + 2],
                code[idx + 3],
                code[idx + 4],
            ]);
            Some(X86InsnInfo::branch((idx + 5) - pos, rel, false))
        }
        0xC3 | 0xCB => Some(X86InsnInfo::branch((idx + 1) - pos, 0, false)),
        0xC2 | 0xCA if idx + 3 <= code.len() => Some(X86InsnInfo::branch((idx + 3) - pos, 0, false)),
        0x90 => {
            let mut info = X86InsnInfo::plain((idx + 1) - pos);
            info.is_atomic = has_f3;
            info.is_spin_hint = has_f3;
            info.is_nop = !has_f3;
            Some(info)
        }
        0x50..=0x5F | 0x91..=0x9F | 0xC9 => Some(X86InsnInfo::plain((idx + 1) - pos)),
        0x6A | 0xB0..=0xB7 | 0x04 | 0x0C | 0x14 | 0x1C | 0x24 | 0x2C | 0x34 | 0x3C | 0xA8
            if idx + 2 <= code.len() =>
        {
            Some(X86InsnInfo::plain((idx + 2) - pos))
        }
        0xB8..=0xBF => {
            let imm_sz = if has_rex_w { 8 } else if has_66 { 2 } else { 4 };
            Some(X86InsnInfo::plain((idx + 1 + imm_sz).min(code.len()) - pos))
        }
        0x68 | 0x05 | 0x0D | 0x15 | 0x1D | 0x25 | 0x2D | 0x35 | 0x3D | 0xA9 => {
            let imm_sz = if has_66 { 2 } else { 4 };
            Some(X86InsnInfo::plain((idx + 1 + imm_sz).min(code.len()) - pos))
        }
        0x00..=0x03
        | 0x08..=0x0B
        | 0x10..=0x13
        | 0x18..=0x1B
        | 0x20..=0x23
        | 0x28..=0x2B
        | 0x30..=0x33
        | 0x38..=0x3B
        | 0x63
        | 0x80..=0x8F
        | 0xC0..=0xC1
        | 0xC6..=0xC7
        | 0xD0..=0xD3
        | 0xF6..=0xF7
        | 0xFE..=0xFF => {
            let Some(modrm_extra) = modrm_extra_len(code, idx + 1, has_67) else {
                let mut info = X86InsnInfo::plain((idx + 1) - pos);
                info.is_atomic = has_lock;
                return Some(info);
            };
            let modrm = code[idx + 1];
            let m = modrm >> 6;
            let reg = (modrm >> 3) & 7;
            let imm_extra = match op {
                0x80 | 0x82 | 0x83 | 0xC0 | 0xC1 | 0xC6 => 1usize,
                0x81 | 0xC7 => if has_66 { 2 } else { 4 },
                0xF6 if reg <= 1 => 1,
                0xF7 if reg <= 1 => if has_66 { 2 } else { 4 },
                _ => 0,
            };
            let end = (idx + 1 + modrm_extra + imm_extra).min(code.len());
            let implicit_xchg_lock = (op == 0x86 || op == 0x87) && m != 3;
            let is_call = op == 0xFF && reg == 2;
            let indirect_br = op == 0xFF && (reg == 2 || reg == 4);
            let mut info = X86InsnInfo::plain(end - pos);
            info.is_atomic = has_lock || implicit_xchg_lock;
            info.is_branch = indirect_br;
            info.is_call = is_call;
            Some(info)
        }
        _ => {
            let mut info = X86InsnInfo::plain((idx + 1) - pos);
            info.is_atomic = has_lock;
            Some(info)
        }
    }
}
