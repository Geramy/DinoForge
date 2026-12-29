use super::sha512::sha512_three;

type Fe = [i64; 16];

const GF0: Fe = [0; 16];
const GF1: Fe = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const D_CONST: Fe = [
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070, 0xe898, 0x7779, 0x4079, 0x8cc7,
    0xfe73, 0x2b6f, 0x6cee, 0x5203,
];
const D2_CONST: Fe = [
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0, 0xd130, 0xeef3, 0x80f2, 0x198e,
    0xfce7, 0x56df, 0xd9dc, 0x2406,
];
const X_BASE: Fe = [
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c, 0xdc5c, 0xfdd6, 0xe231, 0xc0a4,
    0x53fe, 0xcd6e, 0x36d3, 0x2169,
];
const Y_BASE: Fe = [
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666,
];
const I_SQRT_M1: Fe = [
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43, 0xd7a7, 0x3dfb, 0x0099, 0x2b4d,
    0xdf0b, 0x4fc1, 0x2480, 0x2b83,
];

/// Curve25519 prime field order `p = 2^255 - 19` in little-endian bytes.
const P_LE: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

/// Ed25519 basepoint group order `L` in little-endian bytes.
const L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// Strictly verifies an RFC 8032 Ed25519 signature (`[u8; 64]`) over `msg` against `pk` (`[u8; 32]`).
/// Rejects non-canonical `y >= p`, non-canonical `S >= L`, invalid curve points, and small-order keys/`R`.
pub fn ed25519_verify_strict(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let mut s_le = [0u8; 32];
    s_le.copy_from_slice(&sig[32..64]);
    if !is_canonical_le(&s_le, &L_LE) {
        return false;
    }

    let mut a_pt = [GF0; 4];
    if !unpack_strict(&mut a_pt, pk) || is_small_order(&a_pt) {
        return false;
    }

    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[0..32]);
    let mut r_pt = [GF0; 4];
    if !unpack_strict(&mut r_pt, &r_bytes) || is_small_order(&r_pt) {
        return false;
    }

    let h = sha512_three(&sig[0..32], pk, msg);
    let k_le = mod_l(&h);

    let mut lhs = [GF0; 4];
    scalar_base(&mut lhs, &s_le);

    let mut ka = [GF0; 4];
    scalar_mult(&mut ka, &a_pt, &k_le);
    let mut rhs = r_pt;
    pt_add(&mut rhs, &ka);

    let mut lhs_packed = [0u8; 32];
    let mut rhs_packed = [0u8; 32];
    pack_point(&mut lhs_packed, &lhs);
    pack_point(&mut rhs_packed, &rhs);
    lhs_packed == rhs_packed
}

fn is_canonical_le(val: &[u8; 32], modulus: &[u8; 32]) -> bool {
    let mut i = 31;
    loop {
        if val[i] < modulus[i] {
            return true;
        }
        if val[i] > modulus[i] {
            return false;
        }
        if i == 0 {
            return false;
        }
        i -= 1;
    }
}

fn fe_add(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] + b[i];
    }
    o
}

fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = a[i] - b[i];
    }
    o
}

fn fe_carry(o: &mut Fe) {
    for i in 0..16 {
        o[i] += 1i64 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += (c - 1) * 38;
        }
        o[i] -= c << 16;
    }
}

fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    let mut t = [0i64; 31];
    for i in 0..16 {
        for j in 0..16 {
            t[i + j] += a[i] * b[j];
        }
    }
    for i in 0..15 {
        t[i] += 38 * t[i + 16];
    }
    let mut o = [0i64; 16];
    o.copy_from_slice(&t[..16]);
    fe_carry(&mut o);
    fe_carry(&mut o);
    o
}

fn fe_sq(a: &Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_cswap(p: &mut Fe, q: &mut Fe, b: i64) {
    let c = !(b - 1);
    for i in 0..16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

fn fe_pack(o: &mut [u8; 32], n: &Fe) {
    let mut t = *n;
    fe_carry(&mut t);
    fe_carry(&mut t);
    fe_carry(&mut t);
    let mut m = [0i64; 16];
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        fe_cswap(&mut t, &mut m, 1 - b);
    }
    for i in 0..16 {
        o[2 * i] = (t[i] & 0xff) as u8;
        o[2 * i + 1] = (t[i] >> 8) as u8;
    }
}

fn fe_unpack(n: &[u8; 32]) -> Fe {
    let mut o = [0i64; 16];
    for i in 0..16 {
        o[i] = (n[2 * i] as i64) + ((n[2 * i + 1] as i64) << 8);
    }
    o[15] &= 0x7fff;
    o
}

fn fe_inv(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=253).rev() {
        c = fe_sq(&c);
        if a != 2 && a != 4 {
            c = fe_mul(&c, i);
        }
    }
    c
}

fn fe_pow2523(i: &Fe) -> Fe {
    let mut c = *i;
    for a in (0..=250).rev() {
        c = fe_sq(&c);
        if a != 1 {
            c = fe_mul(&c, i);
        }
    }
    c
}

fn fe_neq(a: &Fe, b: &Fe) -> bool {
    let mut d = [0u8; 32];
    let mut e = [0u8; 32];
    fe_pack(&mut d, a);
    fe_pack(&mut e, b);
    d != e
}

fn fe_is_zero(a: &Fe) -> bool {
    let mut d = [0u8; 32];
    fe_pack(&mut d, a);
    d == [0u8; 32]
}

fn unpack_strict(r: &mut [Fe; 4], p: &[u8; 32]) -> bool {
    let mut y_le = *p;
    y_le[31] &= 0x7f;
    if !is_canonical_le(&y_le, &P_LE) {
        return false;
    }

    let y = fe_unpack(p);
    let y2 = fe_sq(&y);
    let num = fe_sub(&y2, &GF1);
    let den = fe_add(&fe_mul(&D_CONST, &y2), &GF1);

    let t = fe_mul(&fe_sq(&den), &den);
    let mut x = fe_mul(&num, &t);
    let t2 = fe_mul(&fe_sq(&den), &fe_sq(&den));
    let base = fe_mul(&x, &t2);
    x = fe_mul(&x, &fe_pow2523(&base));

    let check = fe_mul(&den, &fe_sq(&x));
    if fe_neq(&check, &num) {
        x = fe_mul(&x, &I_SQRT_M1);
        let check2 = fe_mul(&den, &fe_sq(&x));
        if fe_neq(&check2, &num) {
            return false;
        }
    }

    let mut x_bytes = [0u8; 32];
    fe_pack(&mut x_bytes, &x);
    let sign_bit = p[31] >> 7;
    if fe_is_zero(&x) && sign_bit == 1 {
        return false;
    }
    if (x_bytes[0] & 1) != sign_bit {
        x = fe_sub(&GF0, &x);
    }

    r[0] = x;
    r[1] = y;
    r[2] = GF1;
    r[3] = fe_mul(&r[0], &r[1]);
    true
}

fn pt_add(p: &mut [Fe; 4], q: &[Fe; 4]) {
    let a = fe_mul(&fe_sub(&p[1], &p[0]), &fe_sub(&q[1], &q[0]));
    let b = fe_mul(&fe_add(&p[1], &p[0]), &fe_add(&q[1], &q[0]));
    let c = fe_mul(&fe_mul(&p[3], &q[3]), &D2_CONST);
    let d = fe_mul(&fe_mul(&p[2], &q[2]), &[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let e = fe_sub(&b, &a);
    let f = fe_sub(&d, &c);
    let g = fe_add(&d, &c);
    let h = fe_add(&b, &a);

    p[0] = fe_mul(&e, &f);
    p[1] = fe_mul(&h, &g);
    p[2] = fe_mul(&g, &f);
    p[3] = fe_mul(&e, &h);
}

fn pt_cswap(p: &mut [Fe; 4], q: &mut [Fe; 4], b: i64) {
    for i in 0..4 {
        fe_cswap(&mut p[i], &mut q[i], b);
    }
}

fn scalar_mult(p: &mut [Fe; 4], q_in: &[Fe; 4], s: &[u8; 32]) {
    let mut q = *q_in;
    *p = [GF0, GF1, GF1, GF0];
    for i in (0..=255).rev() {
        let b = ((s[i / 8] >> (i & 7)) & 1) as i64;
        pt_cswap(p, &mut q, b);
        pt_add(&mut q, p);
        let p_copy = *p;
        pt_add(p, &p_copy);
        pt_cswap(p, &mut q, b);
    }
}

fn scalar_base(p: &mut [Fe; 4], s: &[u8; 32]) {
    let base = [X_BASE, Y_BASE, GF1, fe_mul(&X_BASE, &Y_BASE)];
    scalar_mult(p, &base, s);
}

fn pack_point(r: &mut [u8; 32], p: &[Fe; 4]) {
    let zi = fe_inv(&p[2]);
    let tx = fe_mul(&p[0], &zi);
    let ty = fe_mul(&p[1], &zi);
    fe_pack(r, &ty);
    let mut xb = [0u8; 32];
    fe_pack(&mut xb, &tx);
    r[31] ^= (xb[0] & 1) << 7;
}

fn is_small_order(p: &[Fe; 4]) -> bool {
    let mut t = *p;
    for _ in 0..3 {
        let c = t;
        pt_add(&mut t, &c);
    }
    fe_is_zero(&t[0]) && !fe_neq(&t[1], &t[2])
}

fn mod_l(x_in: &[u8; 64]) -> [u8; 32] {
    let mut x = [0i64; 64];
    for i in 0..64 {
        x[i] = x_in[i] as i64;
    }
    for i in (32..=63).rev() {
        let mut carry = 0i64;
        for j in (i - 32)..(i - 12) {
            x[j] += carry - 16 * x[i] * (L_LE[j - (i - 32)] as i64);
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }
    let mut carry = 0i64;
    for j in 0..32 {
        x[j] += carry - (x[31] >> 4) * (L_LE[j] as i64);
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for j in 0..32 {
        x[j] -= carry * (L_LE[j] as i64);
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        if i < 31 {
            x[i + 1] += x[i] >> 8;
        }
        out[i] = (x[i] & 255) as u8;
    }
    out
}
