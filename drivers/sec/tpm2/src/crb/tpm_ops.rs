//! TPM 2.0 command execution (`TPM2_*`) and `SecurityHw` trait implementation for `Tpm2Hw`.

use super::csprng::sha256_chunks;
use super::transport::Tpm2Hw;
use crate::commands::{
    TPM_NV_HUK_INDEX, TPM_RC_INITIALIZE, TPM_RC_SUCCESS, Tpm2CmdHeader, build_create_primary_srk,
    build_flush_context, build_get_random, build_nv_read, build_pcr_extend, build_pcr_read,
    build_quote, build_self_test, build_startup_clear,
};
use kernel_driver_kit::sec_crtp::{SecurityCapabilities, SecurityHw};
use kernel_hal::HalError;

impl Tpm2Hw {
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
