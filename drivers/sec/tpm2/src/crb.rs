//! TPM 2.0 CRB MMIO transport, SHA-256/ChaCha20 CSPRNG fallback, and `Tpm2Hw` CRTP leaf.

use crate::commands::{
    TPM_NV_HUK_INDEX, TPM_RC_INITIALIZE, TPM_RC_SUCCESS, Tpm2CmdHeader, build_create_primary_srk,
    build_flush_context, build_get_random, build_nv_read, build_pcr_extend, build_pcr_read,
    build_quote, build_self_test, build_startup_clear,
};
use core::sync::atomic::{AtomicUsize, Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::sec_crtp::{
    SecurityCapabilities, SecurityEngine, SecurityHw, chacha20_xor,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// Standard x86/ACPI TPM 2.0 CRB physical MMIO base address.
pub const TPM2_CRB_PHYS_BASE: u64 = 0xFED4_0000;

/// TCG PC Client Platform TPM Profile (PTP) CRB register offsets (Locality 0).
pub const CRB_LOC_STATE: u64 = 0x00;
pub const CRB_LOC_CTRL: u64 = 0x08;
pub const CRB_INTF_ID: u64 = 0x30;
pub const CRB_CTRL_REQ: u64 = 0x40;
pub const CRB_CTRL_STS: u64 = 0x44;
pub const CRB_CTRL_CANCEL: u64 = 0x48;
pub const CRB_CTRL_START: u64 = 0x4C;
pub const CRB_DATA_BUFFER: u64 = 0x80;
pub const CRB_DATA_BUFFER_LEN: usize = 0xF80;

/// CRB register bit masks.
pub const CRB_LOC_STATE_VALID: u32 = 1 << 7;
pub const CRB_LOC_STATE_ASSIGNED: u32 = 1 << 1;
pub const CRB_LOC_CTRL_REQUEST_ACCESS: u32 = 1 << 0;
pub const CRB_CTRL_REQ_CMD_READY: u32 = 1 << 0;
pub const CRB_CTRL_STS_ERROR: u32 = 1 << 0;
pub const CRB_CTRL_START_EXEC: u32 = 1 << 0;

/// Maximum CRB polling iterations before timing out with `HalError::Exhausted`.
const CRB_POLL_LIMIT: u32 = 10_000_000;

static CSPRNG_INSTANCE_SEQ: AtomicUsize = AtomicUsize::new(1);

/// FIPS 180-4 SHA-256 implementation (`no_std`, zero allocations).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha256_chunks(&[data])
}

/// Computes SHA-256 over a sequence of slices without allocating.
pub fn sha256_chunks(chunks: &[&[u8]]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let compress = |state: &mut [u32; 8], block: &[u8; 64]| {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(hh);
    };

    let mut buf = [0u8; 64];
    let mut buf_len = 0usize;
    let mut total_bits = 0u64;

    for chunk in chunks {
        total_bits = total_bits.wrapping_add((chunk.len() as u64) * 8);
        let mut off = 0usize;
        while off < chunk.len() {
            let take = (64 - buf_len).min(chunk.len() - off);
            buf[buf_len..buf_len + take].copy_from_slice(&chunk[off..off + take]);
            buf_len += take;
            off += take;
            if buf_len == 64 {
                compress(&mut h, &buf);
                buf_len = 0;
            }
        }
    }

    buf[buf_len] = 0x80;
    buf_len += 1;
    if buf_len > 56 {
        for b in &mut buf[buf_len..64] {
            *b = 0;
        }
        compress(&mut h, &buf);
        buf_len = 0;
    }
    for b in &mut buf[buf_len..56] {
        *b = 0;
    }
    buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
    compress(&mut h, &buf);

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

/// Reseedable ChaCha20/SHA-256 CSPRNG with fast-key-erasure backtracking resistance.
#[derive(Clone)]
pub struct ChaChaShaCsprng {
    key: [u8; 32],
    nonce_salt: [u8; 12],
    counter: u64,
    reseed_count: u64,
    seeded: bool,
}

impl ChaChaShaCsprng {
    /// Initializes a domain-separated CSPRNG instance (marked unseeded until `seed_entropy`).
    pub fn new(domain: &[u8]) -> Self {
        let seq = CSPRNG_INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed) as u64;
        let stack_addr = (&seq as *const u64 as usize) as u64;
        let key = sha256_chunks(&[
            b"dinoforge-chacha-sha256-init-v1",
            domain,
            &seq.to_le_bytes(),
            &stack_addr.to_le_bytes(),
        ]);
        let salt_digest = sha256_chunks(&[b"dinoforge-chacha-nonce-init-v1", &key]);
        let mut nonce_salt = [0u8; 12];
        nonce_salt.copy_from_slice(&salt_digest[..12]);
        Self {
            key,
            nonce_salt,
            counter: 0,
            reseed_count: 0,
            seeded: false,
        }
    }

    /// Mixes external boot/timer/CPU/hardware entropy into the CSPRNG state.
    pub fn seed_entropy(&mut self, seed: &[u8]) {
        self.reseed_count = self.reseed_count.wrapping_add(1);
        let new_key = sha256_chunks(&[
            b"dinoforge-chacha-sha256-reseed-v1",
            &self.key,
            &self.reseed_count.to_le_bytes(),
            &self.counter.to_le_bytes(),
            seed,
        ]);
        let salt_digest = sha256_chunks(&[
            b"dinoforge-chacha-nonce-reseed-v1",
            &new_key,
            &self.nonce_salt,
            seed,
        ]);
        self.key = new_key;
        self.nonce_salt.copy_from_slice(&salt_digest[..12]);
        self.seeded = true;
    }

    pub const fn is_seeded(&self) -> bool {
        self.seeded
    }

    /// Generates 32 cryptographically strong bytes and ratchets the key for forward secrecy.
    pub fn next_32(&mut self) -> [u8; 32] {
        self.counter = self.counter.wrapping_add(1);
        let ctr_bytes = self.counter.to_le_bytes();
        let mut nonce = self.nonce_salt;
        for i in 0..8 {
            nonce[4 + i] ^= ctr_bytes[i];
        }
        let mut block = [0u8; 64];
        chacha20_xor(&self.key, &nonce, 1, &mut block);
        let mut out = [0u8; 32];
        out.copy_from_slice(&block[..32]);
        self.key.copy_from_slice(&block[32..64]);
        for b in &mut block {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        out
    }
}

pub struct Tpm2Hw {
    crb: Option<MmioRegion>,
    hw_present: bool,
    startup_ok: bool,
    self_test_ok: bool,
    huk_hw_derived: bool,
    last_quote_hw: bool,
    csprng: ChaChaShaCsprng,
    sw_ak_key: [u8; 32],
}

pub type Tpm2Device = SecurityEngine<Tpm2Hw>;

impl Tpm2Hw {
    /// Probes the TPM 2.0 CRB MMIO interface at `crb_virt`.
    ///
    /// When a valid CRB interface responds, runs `TPM2_Startup(TPM_SU_CLEAR)` (tolerating
    /// `TPM_RC_INITIALIZE` if firmware already started the TPM) followed by
    /// `TPM2_SelfTest(full=1)` and seeds the internal CSPRNG from `TPM2_GetRandom(32)`.
    pub fn probe(crb_virt: Option<u64>) -> Self {
        let mut csprng = ChaChaShaCsprng::new(b"dinoforge-tpm2-csprng");
        let sw_ak_key = csprng.next_32();
        let (crb, intf_ok) = match crb_virt {
            Some(va) => {
                let r = MmioRegion::new(va);
                let id = r.read32(CRB_INTF_ID);
                let ok = id != 0 && id != 0xFFFF_FFFF && (id & 0xF) == 1;
                (Some(r), ok)
            }
            None => (None, false),
        };

        let mut hw = Self {
            crb,
            hw_present: intf_ok,
            startup_ok: false,
            self_test_ok: false,
            huk_hw_derived: false,
            last_quote_hw: false,
            csprng,
            sw_ak_key,
        };

        if intf_ok {
            if hw.startup().is_ok() && hw.self_test(true).is_ok() {
                hw.startup_ok = true;
                hw.self_test_ok = true;
                if let Ok(seed) = hw.get_random_hw() {
                    hw.csprng.seed_entropy(&seed);
                }
            } else {
                hw.hw_present = false;
            }
        }

        hw
    }

    pub const fn is_hw_present(&self) -> bool {
        self.hw_present
    }

    pub const fn is_startup_ok(&self) -> bool {
        self.startup_ok
    }

    pub const fn is_self_test_ok(&self) -> bool {
        self.self_test_ok
    }

    pub const fn is_rng_seeded(&self) -> bool {
        self.csprng.is_seeded()
    }

    pub const fn huk_was_hw_derived(&self) -> bool {
        self.huk_hw_derived
    }

    pub const fn last_quote_was_hw(&self) -> bool {
        self.last_quote_hw
    }

    /// Mixes external boot, timer, CPU, or hardware entropy into the CSPRNG fallback.
    pub fn seed_entropy(&mut self, seed: &[u8]) {
        self.csprng.seed_entropy(seed);
        self.sw_ak_key = sha256_chunks(&[b"vtpm2-sw-ak-rekey", &self.sw_ak_key, seed]);
    }

    /// Executes `TPM2_Startup(TPM_SU_CLEAR)`, tolerating `TPM_RC_INITIALIZE`.
    pub fn startup(&mut self) -> Result<u32, HalError> {
        let cmd = build_startup_clear();
        let mut resp = [0u8; 32];
        let n = self.submit_crb_command(&cmd, &mut resp)?;
        let hdr = Tpm2CmdHeader::from_be_bytes(&resp[..n]).ok_or(HalError::InvalidAlignment)?;
        if hdr.code == TPM_RC_SUCCESS || hdr.code == TPM_RC_INITIALIZE {
            Ok(hdr.code)
        } else {
            Err(HalError::Unsupported)
        }
    }

    /// Executes `TPM2_SelfTest(full_test)`.
    pub fn self_test(&mut self, full_test: bool) -> Result<(), HalError> {
        let cmd = build_self_test(full_test);
        let mut resp = [0u8; 32];
        let n = self.submit_crb_command(&cmd, &mut resp)?;
        let hdr = Tpm2CmdHeader::from_be_bytes(&resp[..n]).ok_or(HalError::InvalidAlignment)?;
        if hdr.is_success() {
            Ok(())
        } else {
            Err(HalError::Unsupported)
        }
    }

    /// Executes `TPM2_GetRandom(32)` over CRB hardware.
    pub fn get_random_hw(&mut self) -> Result<[u8; 32], HalError> {
        let cmd = build_get_random(32);
        let mut resp = [0u8; 64];
        let n = self.submit_crb_command(&cmd, &mut resp)?;
        let hdr = Tpm2CmdHeader::from_be_bytes(&resp[..n]).ok_or(HalError::InvalidAlignment)?;
        if !hdr.is_success() || n < 12 {
            return Err(HalError::Unsupported);
        }
        let rand_len = u16::from_be_bytes([resp[10], resp[11]]) as usize;
        if rand_len < 32 || n < 12 + 32 {
            return Err(HalError::InvalidAlignment);
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&resp[12..44]);
        Ok(out)
    }

    /// Executes `TPM2_PCR_Read` for SHA-256 PCR `pcr_idx` and parses the 32-byte digest.
    pub fn pcr_read(&mut self, pcr_idx: u8) -> Result<[u8; 32], HalError> {
        if pcr_idx >= 24 {
            return Err(HalError::InvalidAlignment);
        }
        let cmd = build_pcr_read(pcr_idx);
        let mut resp = [0u8; 128];
        let n = self.submit_crb_command(&cmd, &mut resp)?;
        let hdr = Tpm2CmdHeader::from_be_bytes(&resp[..n]).ok_or(HalError::InvalidAlignment)?;
        if !hdr.is_success() || n < 18 {
            return Err(HalError::Unsupported);
        }
        // 10..14: pcrUpdateCounter
        // 14..18: pcrSelectionOut.count
        let sel_count = u32::from_be_bytes([resp[14], resp[15], resp[16], resp[17]]) as usize;
        let mut off = 18usize;
        for _ in 0..sel_count {
            if off + 3 > n {
                return Err(HalError::InvalidAlignment);
            }
            let sizeof_select = resp[off + 2] as usize;
            off = off
                .checked_add(3 + sizeof_select)
                .ok_or(HalError::InvalidAlignment)?;
            if off > n {
                return Err(HalError::InvalidAlignment);
            }
        }
        // TPML_DIGEST: count (4B), then TPM2B_DIGEST { size (2B), buffer[size] }
        if off + 6 > n {
            return Err(HalError::InvalidAlignment);
        }
        let digest_count =
            u32::from_be_bytes([resp[off], resp[off + 1], resp[off + 2], resp[off + 3]]);
        off += 4;
        if digest_count < 1 {
            return Err(HalError::Unsupported);
        }
        let dlen = u16::from_be_bytes([resp[off], resp[off + 1]]) as usize;
        off += 2;
        if dlen != 32 || off + 32 > n {
            return Err(HalError::InvalidAlignment);
        }
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&resp[off..off + 32]);
        Ok(digest)
    }

    /// Executes `TPM2_NV_Read` from `nv_index` into `out`, returning bytes read.
    pub fn nv_read(&mut self, nv_index: u32, out: &mut [u8]) -> Result<usize, HalError> {
        if out.is_empty() || out.len() > 256 {
            return Err(HalError::InvalidAlignment);
        }
        let cmd = build_nv_read(nv_index, out.len() as u16, 0);
        let mut resp = [0u8; 320];
        let n = self.submit_crb_command(&cmd, &mut resp)?;
        let hdr = Tpm2CmdHeader::from_be_bytes(&resp[..n]).ok_or(HalError::InvalidAlignment)?;
        if !hdr.is_success() || n < 16 {
            return Err(HalError::Unsupported);
        }
        // TPM_ST_SESSIONS response: 10..14 parameterSize, 14..16 TPM2B_MAX_NV_BUFFER.size
        let param_size = u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]) as usize;
        if 14 + param_size > n || param_size < 2 {
            return Err(HalError::InvalidAlignment);
        }
        let data_len = u16::from_be_bytes([resp[14], resp[15]]) as usize;
        if data_len > out.len() || 16 + data_len > 14 + param_size {
            return Err(HalError::InvalidAlignment);
        }
        out[..data_len].copy_from_slice(&resp[16..16 + data_len]);
        Ok(data_len)
    }

    /// Executes `TPM2_CreatePrimary` under `TPM_RH_OWNER` to derive chip-bound SRK material,
    /// returning `(transient_handle, sha256(outPublic || creationParams))`.
    pub fn create_primary_srk(&mut self) -> Result<(u32, [u8; 32]), HalError> {
        let cmd = build_create_primary_srk();
        let mut resp = [0u8; 512];
        let n = self.submit_crb_command(&cmd, &mut resp)?;
        let hdr = Tpm2CmdHeader::from_be_bytes(&resp[..n]).ok_or(HalError::InvalidAlignment)?;
        if !hdr.is_success() || n < 20 {
            return Err(HalError::Unsupported);
        }
        // 10..14: objectHandle, 14..18: parameterSize, 18..: outPublic (TPM2B_PUBLIC) + ...
        let handle = u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]);
        let param_size = u32::from_be_bytes([resp[14], resp[15], resp[16], resp[17]]) as usize;
        if param_size < 4 || 18 + param_size > n {
            return Err(HalError::InvalidAlignment);
        }
        let out_pub_size = u16::from_be_bytes([resp[18], resp[19]]) as usize;
        if out_pub_size == 0 || 2 + out_pub_size > param_size {
            return Err(HalError::InvalidAlignment);
        }
        let srk_digest = sha256_chunks(&[
            b"tpm2-create-primary-srk-v1",
            &resp[18..18 + param_size],
        ]);
        // Release transient primary handle so TPM object slots are never leaked.
        let flush = build_flush_context(handle);
        let mut flush_resp = [0u8; 32];
        let _ = self.submit_crb_command(&flush, &mut flush_resp);
        Ok((handle, srk_digest))
    }

    /// Executes `TPM2_Quote` over `pcr_mask` and `nonce`, extracting `(quoted_len, sig_len)`.
    pub fn quote_hw(
        &mut self,
        pcr_mask: u32,
        nonce: &[u8; 16],
        out_quoted: &mut [u8],
        out_sig: &mut [u8],
    ) -> Result<(usize, usize), HalError> {
        let cmd = build_quote(pcr_mask, nonce);
        let mut resp = [0u8; 512];
        let n = self.submit_crb_command(&cmd, &mut resp)?;
        let hdr = Tpm2CmdHeader::from_be_bytes(&resp[..n]).ok_or(HalError::InvalidAlignment)?;
        if !hdr.is_success() || n < 16 {
            return Err(HalError::Unsupported);
        }
        // TPM_ST_SESSIONS response: 10..14 parameterSize, 14..16 quoted.size, then quoted, then TPMT_SIGNATURE
        let param_size = u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]) as usize;
        if param_size < 4 || 14 + param_size > n {
            return Err(HalError::InvalidAlignment);
        }
        let quoted_len = u16::from_be_bytes([resp[14], resp[15]]) as usize;
        let sig_off = 16 + quoted_len;
        let param_end = 14 + param_size;
        if sig_off > param_end {
            return Err(HalError::InvalidAlignment);
        }
        let sig_len = param_end - sig_off;
        if quoted_len > out_quoted.len() || sig_len > out_sig.len() || sig_len == 0 {
            return Err(HalError::InvalidAlignment);
        }
        out_quoted[..quoted_len].copy_from_slice(&resp[16..sig_off]);
        out_sig[..sig_len].copy_from_slice(&resp[sig_off..param_end]);
        Ok((quoted_len, sig_len))
    }

    /// Submits a raw TCG TPM 2.0 command over the CRB MMIO interface and reads the response.
    pub fn submit_crb_command(&mut self, cmd: &[u8], resp: &mut [u8]) -> Result<usize, HalError> {
        if !self.hw_present {
            return Err(HalError::Unsupported);
        }
        let crb = self.crb.ok_or(HalError::Unsupported)?;
        if cmd.len() < Tpm2CmdHeader::SIZE
            || cmd.len() > CRB_DATA_BUFFER_LEN
            || resp.len() < Tpm2CmdHeader::SIZE
        {
            return Err(HalError::InvalidAlignment);
        }

        // Ensure Locality 0 is assigned.
        let loc_state = crb.read32(CRB_LOC_STATE);
        if (loc_state & (CRB_LOC_STATE_VALID | CRB_LOC_STATE_ASSIGNED))
            != (CRB_LOC_STATE_VALID | CRB_LOC_STATE_ASSIGNED)
        {
            crb.write32(CRB_LOC_CTRL, CRB_LOC_CTRL_REQUEST_ACCESS);
            fence(Ordering::SeqCst);
            let mut ready = false;
            for _ in 0..CRB_POLL_LIMIT {
                let st = crb.read32(CRB_LOC_STATE);
                if (st & (CRB_LOC_STATE_VALID | CRB_LOC_STATE_ASSIGNED))
                    == (CRB_LOC_STATE_VALID | CRB_LOC_STATE_ASSIGNED)
                {
                    ready = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !ready {
                return Err(HalError::Exhausted);
            }
        }

        // Transition CRB to Command Ready state.
        crb.write32(CRB_CTRL_REQ, CRB_CTRL_REQ_CMD_READY);
        fence(Ordering::SeqCst);
        let mut cmd_ready = false;
        for _ in 0..CRB_POLL_LIMIT {
            if (crb.read32(CRB_CTRL_REQ) & CRB_CTRL_REQ_CMD_READY) == 0 {
                cmd_ready = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !cmd_ready {
            return Err(HalError::Exhausted);
        }

        if (crb.read32(CRB_CTRL_STS) & CRB_CTRL_STS_ERROR) != 0 {
            return Err(HalError::Unsupported);
        }

        // Copy command payload into CRB data buffer (32-bit words + tail bytes).
        let mut off = 0usize;
        while off + 4 <= cmd.len() {
            let word = u32::from_ne_bytes([cmd[off], cmd[off + 1], cmd[off + 2], cmd[off + 3]]);
            crb.write32(CRB_DATA_BUFFER + off as u64, word);
            off += 4;
        }
        while off < cmd.len() {
            crb.write8(CRB_DATA_BUFFER + off as u64, cmd[off]);
            off += 1;
        }

        // Trigger command execution and wait for Start bit to clear.
        fence(Ordering::SeqCst);
        crb.write32(CRB_CTRL_START, CRB_CTRL_START_EXEC);
        fence(Ordering::SeqCst);
        let mut done = false;
        for _ in 0..CRB_POLL_LIMIT {
            if (crb.read32(CRB_CTRL_START) & CRB_CTRL_START_EXEC) == 0 {
                done = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !done {
            return Err(HalError::Exhausted);
        }
        fence(Ordering::SeqCst);

        if (crb.read32(CRB_CTRL_STS) & CRB_CTRL_STS_ERROR) != 0 {
            return Err(HalError::Unsupported);
        }

        // Read 10-byte response header first to determine total response length.
        let mut hdr_bytes = [0u8; Tpm2CmdHeader::SIZE];
        for (i, b) in hdr_bytes.iter_mut().enumerate() {
            *b = crb.read8(CRB_DATA_BUFFER + i as u64);
        }
        let resp_hdr =
            Tpm2CmdHeader::from_be_bytes(&hdr_bytes).ok_or(HalError::InvalidAlignment)?;
        let resp_len = resp_hdr.size as usize;
        if resp_len < Tpm2CmdHeader::SIZE
            || resp_len > CRB_DATA_BUFFER_LEN
            || resp_len > resp.len()
        {
            return Err(HalError::InvalidAlignment);
        }

        resp[..Tpm2CmdHeader::SIZE].copy_from_slice(&hdr_bytes);
        let mut roff = Tpm2CmdHeader::SIZE;
        while roff < resp_len {
            resp[roff] = crb.read8(CRB_DATA_BUFFER + roff as u64);
            roff += 1;
        }

        Ok(resp_len)
    }
}

impl DriverMeta for Tpm2Hw {
    const NAME: &'static str = "tpm2-crb";
    const KIND: DriverKind = DriverKind::Security;
}

impl SecurityHw for Tpm2Hw {
    fn hw_capabilities(&self) -> SecurityCapabilities {
        SecurityCapabilities {
            vendor: "TCG",
            chip_name: if self.hw_present {
                "tpm2-crb-hw"
            } else {
                "vtpm2-sw-fallback"
            },
            hw_tpm2: self.hw_present,
            amd_sev_snp: false,
            apple_sep_pac: false,
            measured_boot: true,
            hw_rng: self.hw_present,
        }
    }

    fn hw_random_32(&mut self) -> [u8; 32] {
        if self.hw_present {
            if let Ok(hw_bytes) = self.get_random_hw() {
                self.csprng.seed_entropy(&hw_bytes);
                return hw_bytes;
            }
        }
        self.csprng.next_32()
    }

    fn hw_derive_huk(&mut self) -> [u8; 32] {
        if self.hw_present {
            // 1. Prefer a provisioned hardware-sealed NV HUK index if present and non-zero.
            let mut nv_secret = [0u8; 32];
            if let Ok(32) = self.nv_read(TPM_NV_HUK_INDEX, &mut nv_secret) {
                if nv_secret.iter().any(|&b| b != 0) {
                    self.huk_hw_derived = true;
                    return sha256_chunks(&[b"tpm2-nv-huk-v1", &nv_secret]);
                }
            }
            // 2. Otherwise derive from the TPM's internal Primary Seed via TPM2_CreatePrimary (SRK).
            if let Ok((_handle, srk_material)) = self.create_primary_srk() {
                self.huk_hw_derived = true;
                return sha256_chunks(&[b"tpm2-srk-huk-v1", &srk_material]);
            }
        }
        // Explicit software fallback: derive from CSPRNG state, NEVER from public CRB_INTF_ID.
        self.huk_hw_derived = false;
        let sw_seed = self.csprng.next_32();
        sha256_chunks(&[b"vtpm2-sw-huk-v1", &sw_seed])
    }

    fn hw_extend_pcr(&mut self, pcr_index: u8, digest: &[u8; 32]) -> Result<(), HalError> {
        if self.hw_present {
            let cmd = build_pcr_extend(pcr_index, digest);
            let mut resp = [0u8; 64];
            let n = self.submit_crb_command(&cmd, &mut resp)?;
            let hdr =
                Tpm2CmdHeader::from_be_bytes(&resp[..n]).ok_or(HalError::InvalidAlignment)?;
            if !hdr.is_success() {
                return Err(HalError::Unsupported);
            }
        }
        Ok(())
    }

    fn hw_sign_quote(&mut self, pcr_root: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
        if self.hw_present {
            let mut quoted = [0u8; 256];
            let mut sig = [0u8; 256];
            if let Ok((qlen, slen)) = self.quote_hw(0x00_00FF, nonce, &mut quoted, &mut sig) {
                self.last_quote_hw = true;
                return sha256_chunks(&[
                    b"tpm2-hw-quote-v1",
                    &quoted[..qlen],
                    &sig[..slen],
                ]);
            }
        }
        self.last_quote_hw = false;
        sha256_chunks(&[b"vtpm2-sw-quote-v1", &self.sw_ak_key, pcr_root, nonce])
    }
}

pub fn new_tpm2_engine(crb_virt: Option<u64>) -> Tpm2Device {
    SecurityEngine::new(Tpm2Hw::probe(crb_virt))
}
