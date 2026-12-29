//! WPA3-SAE Dragonfly Commit / Confirm state machine over `p = 2^255 - 19`.

use super::crypto::{hmac_sha256, hmac_sha256_chunks};
use kernel_hal::HalError;

/// 256-bit unsigned integer (4 x 64-bit little-endian limbs) for modular arithmetic.
#[derive(Clone, Copy, PartialEq, Eq)]
struct U256([u64; 4]);

const PRIME_P: U256 = U256([
    0xFFFF_FFFF_FFFF_FFED,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
]);

const ORDER_N: U256 = U256([
    0xFFFF_FFFF_FFFF_FFEC,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
]);

impl U256 {
    const ZERO: Self = Self([0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0]);

    fn from_be_bytes(b: &[u8; 32]) -> Self {
        Self([
            u64::from_be_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
            u64::from_be_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
            u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        ])
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.0[3].to_be_bytes());
        out[8..16].copy_from_slice(&self.0[2].to_be_bytes());
        out[16..24].copy_from_slice(&self.0[1].to_be_bytes());
        out[24..32].copy_from_slice(&self.0[0].to_be_bytes());
        out
    }

    fn ge(self, rhs: Self) -> bool {
        for i in (0..4).rev() {
            if self.0[i] != rhs.0[i] {
                return self.0[i] > rhs.0[i];
            }
        }
        true
    }

    fn add_carry(self, rhs: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut c = 0u128;
        for i in 0..4 {
            let s = (self.0[i] as u128) + (rhs.0[i] as u128) + c;
            out[i] = s as u64;
            c = s >> 64;
        }
        (Self(out), c != 0)
    }

    fn sub_borrow(self, rhs: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut b = 0i128;
        for i in 0..4 {
            let diff = (self.0[i] as i128) - (rhs.0[i] as i128) - b;
            if diff < 0 {
                out[i] = (diff + (1i128 << 64)) as u64;
                b = 1;
            } else {
                out[i] = diff as u64;
                b = 0;
            }
        }
        (Self(out), b != 0)
    }

    fn add_mod(self, rhs: Self, m: Self) -> Self {
        let (mut s, carry) = self.add_carry(rhs);
        if carry || s.ge(m) {
            s = s.sub_borrow(m).0;
        }
        s
    }

    fn sub_mod(self, rhs: Self, m: Self) -> Self {
        if self.ge(rhs) {
            self.sub_borrow(rhs).0
        } else {
            let (d, _) = rhs.sub_borrow(self);
            m.sub_borrow(d).0
        }
    }

    fn reduce_mod_p(mut self) -> Self {
        let top = self.0[3] >> 63;
        if top != 0 {
            self.0[3] &= 0x7FFF_FFFF_FFFF_FFFF;
            let (s, _) = self.add_carry(U256([top * 19, 0, 0, 0]));
            self = s;
        }
        while self.ge(PRIME_P) {
            self = self.sub_borrow(PRIME_P).0;
        }
        self
    }

    fn reduce_mod_n(mut self) -> Self {
        while self.ge(ORDER_N) {
            self = self.sub_borrow(ORDER_N).0;
        }
        self
    }

    fn mul_mod_p(self, rhs: Self) -> Self {
        let mut prod = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let sum = (prod[i + j] as u128)
                    + (self.0[i] as u128) * (rhs.0[j] as u128)
                    + carry;
                prod[i + j] = sum as u64;
                carry = sum >> 64;
            }
            prod[i + 4] = carry as u64;
        }
        let mut out = [0u64; 4];
        let mut c = 0u128;
        for i in 0..4 {
            let s = (prod[i] as u128) + (prod[i + 4] as u128) * 38u128 + c;
            out[i] = s as u64;
            c = s >> 64;
        }
        let bit255 = (out[3] >> 63) as u128;
        out[3] &= 0x7FFF_FFFF_FFFF_FFFF;
        let mut extra = c * 38u128 + bit255 * 19u128;
        for slot in &mut out {
            let s = (*slot as u128) + extra;
            *slot = s as u64;
            extra = s >> 64;
            if extra == 0 {
                break;
            }
        }
        Self(out).reduce_mod_p()
    }

    fn pow_mod_p(self, exp: Self) -> Self {
        let mut res = Self::ONE;
        let mut base = self.reduce_mod_p();
        for limb in exp.0 {
            for bit in 0..64 {
                if ((limb >> bit) & 1) != 0 {
                    res = res.mul_mod_p(base);
                }
                base = base.mul_mod_p(base);
            }
        }
        res
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaeState {
    Nothing,
    Committed,
    Confirmed,
    Accepted,
}

/// WPA3-SAE Dragonfly Commit/Confirm state machine (RFC 7664 / IEEE 802.11-2020 §12.4).
pub struct SaeHandshake {
    pub state: SaeState,
    pwe: U256,
    rand: U256,
    mask: U256,
    pub commit_scalar: [u8; 32],
    pub commit_element: [u8; 32],
    peer_scalar: [u8; 32],
    peer_element: [u8; 32],
    kck: [u8; 32],
    pub pmk: [u8; 32],
    send_confirm: u16,
}

impl SaeHandshake {
    /// Initializes a WPA3-SAE Dragonfly session from `(passphrase, mac_a, mac_b, seed)`.
    pub fn new(passphrase: &[u8], mac_a: [u8; 6], mac_b: [u8; 6], seed: [u8; 32]) -> Self {
        let (min_m, max_m) = if mac_a <= mac_b {
            (mac_a, mac_b)
        } else {
            (mac_b, mac_a)
        };
        let pwe_hash = hmac_sha256_chunks(passphrase, &[&min_m, &max_m, b"SAE-PWE"]);
        let mut pwe = U256::from_be_bytes(&pwe_hash).reduce_mod_p();
        if !pwe.ge(U256([2, 0, 0, 0])) {
            pwe = U256([2, 0, 0, 0]);
        }

        let r_bytes = hmac_sha256(&seed, b"SAE-RAND");
        let m_bytes = hmac_sha256(&seed, b"SAE-MASK");
        let mut rand = U256::from_be_bytes(&r_bytes).reduce_mod_n();
        let mut mask = U256::from_be_bytes(&m_bytes).reduce_mod_n();
        if rand == U256::ZERO {
            rand = U256::ONE;
        }
        if mask == U256::ZERO {
            mask = U256::ONE;
        }

        let scalar = rand.add_mod(mask, ORDER_N);
        let neg_mask = ORDER_N.sub_mod(mask, ORDER_N);
        let elem = pwe.pow_mod_p(neg_mask);

        Self {
            state: SaeState::Nothing,
            pwe,
            rand,
            mask,
            commit_scalar: scalar.to_be_bytes(),
            commit_element: elem.to_be_bytes(),
            peer_scalar: [0; 32],
            peer_element: [0; 32],
            kck: [0; 32],
            pmk: [0; 32],
            send_confirm: 0,
        }
    }

    /// Emits the 66-byte SAE Commit payload (`group_id(2) || scalar(32) || element(32)`).
    pub fn build_commit(&mut self, out: &mut [u8]) -> Option<usize> {
        if out.len() < 66 {
            return None;
        }
        out[0..2].copy_from_slice(&19u16.to_le_bytes());
        out[2..34].copy_from_slice(&self.commit_scalar);
        out[34..66].copy_from_slice(&self.commit_element);
        self.state = SaeState::Committed;
        Some(66)
    }

    /// Processes peer's 66-byte SAE Commit payload and derives `KCK` + `PMK`.
    pub fn process_peer_commit(&mut self, commit: &[u8]) -> Result<(), HalError> {
        if commit.len() < 66 {
            return Err(HalError::InvalidAlignment);
        }
        self.peer_scalar.copy_from_slice(&commit[2..34]);
        self.peer_element.copy_from_slice(&commit[34..66]);
        if self.peer_scalar == self.commit_scalar && self.peer_element == self.commit_element {
            return Err(HalError::InvalidAlignment);
        }

        let ps = U256::from_be_bytes(&self.peer_scalar).reduce_mod_n();
        let pe = U256::from_be_bytes(&self.peer_element).reduce_mod_p();
        let base = self.pwe.pow_mod_p(ps).mul_mod_p(pe);
        let shared_k = base.pow_mod_p(self.rand);

        let keyseed = hmac_sha256(&[0u8; 32], &shared_k.to_be_bytes());
        let s_sum = U256::from_be_bytes(&self.commit_scalar)
            .add_mod(ps, ORDER_N)
            .to_be_bytes();
        self.kck = hmac_sha256_chunks(&keyseed, &[&1u16.to_le_bytes(), b"SAE KCK and PMK", &s_sum]);
        self.pmk = hmac_sha256_chunks(&keyseed, &[&2u16.to_le_bytes(), b"SAE KCK and PMK", &s_sum]);
        let _ = self.mask;
        Ok(())
    }

    /// Emits the 34-byte SAE Confirm payload (`send_confirm(2) || confirm_hmac(32)`).
    pub fn build_confirm(&mut self, out: &mut [u8]) -> Option<usize> {
        if out.len() < 34 || self.state != SaeState::Committed {
            return None;
        }
        self.send_confirm = self.send_confirm.wrapping_add(1);
        let sc = self.send_confirm.to_le_bytes();
        let token = hmac_sha256_chunks(
            &self.kck,
            &[
                &sc,
                &self.commit_scalar,
                &self.commit_element,
                &self.peer_scalar,
                &self.peer_element,
            ],
        );
        out[0..2].copy_from_slice(&sc);
        out[2..34].copy_from_slice(&token);
        self.state = SaeState::Confirmed;
        Some(34)
    }

    /// Verifies the peer's 34-byte SAE Confirm payload and returns the agreed 32-byte `PMK`!
    pub fn verify_peer_confirm(&mut self, confirm: &[u8]) -> Result<[u8; 32], HalError> {
        if confirm.len() < 34 {
            return Err(HalError::InvalidAlignment);
        }
        let peer_sc = &confirm[0..2];
        let expected = hmac_sha256_chunks(
            &self.kck,
            &[
                peer_sc,
                &self.peer_scalar,
                &self.peer_element,
                &self.commit_scalar,
                &self.commit_element,
            ],
        );
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= confirm[2 + i] ^ expected[i];
        }
        if diff != 0 {
            return Err(HalError::InvalidAlignment);
        }
        self.state = SaeState::Accepted;
        Ok(self.pmk)
    }
}
