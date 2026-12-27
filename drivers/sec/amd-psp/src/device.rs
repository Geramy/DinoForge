//! AMD PSP & SEV-SNP hardware leaf (`AmdPspHw`, `AmdPspDevice`) implementing `SecurityHw`.

use crate::csprng::PspCsprng;
use crate::mailbox::{
    PSP_CMD_DERIVE_HUK, PSP_CMD_GET_RANDOM, PSP_CMD_PCR_EXTEND, PSP_CMD_SEV_SNP_REPORT,
    PSP_STATUS_SUCCESS, PspC2pCmd, PspDeriveHukPayload, PspGetRandomPayload, PspPcrExtendPayload,
    PspSnpReportPayload, read_ccp_trng_32_mmio, submit_c2p_cmd_buf_mmio, submit_c2p_cmd_mmio,
};
use crate::sev_snp::{SevSnpAttestationReport, SevSnpInfo, probe_cpuid_8000_001f};
use kernel_driver_kit::sec_crtp::{SecurityCapabilities, SecurityEngine, SecurityHw, hash_256};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

pub struct AmdPspHw {
    mmio_base: Option<u64>,
    sev_snp_cbit: u8,
    sev_snp_supported: bool,
    cpuid_info: SevSnpInfo,
    huk_hw_derived: bool,
    trng_clear_on_read: bool,
    csprng: PspCsprng,
    sw_quote_key: [u8; 32],
}

pub type AmdPspDevice = SecurityEngine<AmdPspHw>;

impl AmdPspHw {
    /// Probes CPUID `0x8000_001F` honestly and constructs `AmdPspHw`.
    pub fn new(psp_mmio_virt: Option<u64>, sev_snp_cbit: u8) -> Self {
        let cpuid = probe_cpuid_8000_001f();
        Self::new_with_cpuid(psp_mmio_virt, sev_snp_cbit, cpuid)
    }

    /// Constructs `AmdPspHw` with an explicitly supplied `SevSnpInfo` (from CPUID or test).
    pub fn new_with_cpuid(
        psp_mmio_virt: Option<u64>,
        sev_snp_cbit: u8,
        cpuid_info: SevSnpInfo,
    ) -> Self {
        let mut csprng = PspCsprng::new(b"dinoforge-amd-psp-csprng");
        let sw_quote_key = csprng.next_32();
        let effective_cbit = if sev_snp_cbit != 0 {
            sev_snp_cbit
        } else {
            cpuid_info.c_bit_pos
        };
        Self {
            mmio_base: psp_mmio_virt,
            sev_snp_cbit: effective_cbit,
            sev_snp_supported: cpuid_info.sev_snp,
            cpuid_info,
            huk_hw_derived: false,
            trng_clear_on_read: false,
            csprng,
            sw_quote_key,
        }
    }

    pub const fn sev_snp_pte_mask(&self) -> u64 {
        if self.sev_snp_cbit > 0 && self.sev_snp_cbit < 64 {
            1u64 << self.sev_snp_cbit
        } else {
            0
        }
    }

    pub const fn sev_snp_supported(&self) -> bool {
        self.sev_snp_supported
    }

    pub const fn cpuid_info(&self) -> SevSnpInfo {
        self.cpuid_info
    }

    pub const fn has_mmio(&self) -> bool {
        self.mmio_base.is_some()
    }

    pub const fn huk_was_hw_derived(&self) -> bool {
        self.huk_hw_derived
    }

    pub const fn is_rng_seeded(&self) -> bool {
        self.csprng.is_seeded()
    }

    /// Enables software FIFO-pop clearing on `CCP_TRNG_OUT_REG` for emulated MMIO test harnesses.
    pub fn set_trng_clear_on_read(&mut self, enable: bool) {
        self.trng_clear_on_read = enable;
    }

    /// Mixes external boot/timer/CPU entropy into the fallback CSPRNG.
    pub fn seed_entropy(&mut self, seed: &[u8]) {
        self.csprng.seed_entropy(seed);
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(&self.sw_quote_key);
        let sh = hash_256(seed, b"amd-psp-sw-quote-rekey");
        buf[32..64].copy_from_slice(&sh);
        self.sw_quote_key = hash_256(&buf, b"amd-psp-sw-quote-key");
    }

    /// Submits a `PspC2pCmd` over `C2PMSG_33`/`C2PMSG_32` when PSP MMIO is mapped.
    pub fn submit_c2p_cmd(&self, cmd: PspC2pCmd) -> Result<u16, HalError> {
        let base = self.mmio_base.ok_or(HalError::Unsupported)?;
        submit_c2p_cmd_mmio(base, cmd)
    }

    fn submit_c2p_cmd_buf(
        &self,
        cmd_id: u8,
        flags: u8,
        arg: u16,
        buf_addr: u64,
    ) -> Result<u16, HalError> {
        let base = self.mmio_base.ok_or(HalError::Unsupported)?;
        submit_c2p_cmd_buf_mmio(base, cmd_id, flags, arg, buf_addr)
    }

    fn read_ccp_trng_32(&self) -> Option<[u8; 32]> {
        let base = self.mmio_base?;
        read_ccp_trng_32_mmio(base, self.trng_clear_on_read)
    }

    /// Builds a `SevSnpAttestationReport` binding `(guest_svn, policy, pcr_root, report_data)`.
    pub fn build_attestation_report(
        &mut self,
        guest_svn: u32,
        policy: u64,
        pcr_root: &[u8; 32],
        report_data: &[u8; 64],
    ) -> SevSnpAttestationReport {
        let mut measurement = [0u8; 48];
        measurement[..32].copy_from_slice(pcr_root);
        let tail = hash_256(pcr_root, b"amd-sevsnp-sha384-ext");
        measurement[32..48].copy_from_slice(&tail[..16]);

        if self.mmio_base.is_some() && self.sev_snp_supported {
            let mut payload = PspSnpReportPayload {
                size: core::mem::size_of::<PspSnpReportPayload>() as u32,
                guest_svn,
                policy,
                measurement,
                report_data: *report_data,
                vcek_sig_out: [0u8; 64],
            };
            let addr = (&mut payload as *mut PspSnpReportPayload as usize) as u64;
            if let Ok(PSP_STATUS_SUCCESS) =
                self.submit_c2p_cmd_buf(PSP_CMD_SEV_SNP_REPORT, 0, guest_svn as u16, addr)
            {
                let mut sig = [0u8; 64];
                for (i, dst) in sig.iter_mut().enumerate() {
                    *dst = unsafe { core::ptr::read_volatile(&payload.vcek_sig_out[i]) };
                }
                if sig.iter().any(|&b| b != 0) {
                    return SevSnpAttestationReport {
                        version: SevSnpAttestationReport::VERSION_2,
                        guest_svn,
                        policy,
                        measurement,
                        report_data: *report_data,
                        vcek_sig: sig,
                        is_hardware_attested: true,
                    };
                }
            }
        }

        // Honest software fallback: NEVER forge a fake VCEK signature.
        SevSnpAttestationReport {
            version: SevSnpAttestationReport::VERSION_2,
            guest_svn,
            policy,
            measurement,
            report_data: *report_data,
            vcek_sig: [0u8; 64],
            is_hardware_attested: false,
        }
    }
}

impl DriverMeta for AmdPspHw {
    const NAME: &'static str = "amd-psp-sevsnp";
    const KIND: DriverKind = DriverKind::Security;
}

impl SecurityHw for AmdPspHw {
    fn hw_capabilities(&self) -> SecurityCapabilities {
        let has_mmio = self.mmio_base.is_some();
        SecurityCapabilities {
            vendor: "AMD",
            chip_name: if self.sev_snp_supported && has_mmio {
                "amd-psp-sev-snp-hw"
            } else if has_mmio {
                "amd-psp-mmio"
            } else {
                "amd-psp-sw-fallback"
            },
            hw_tpm2: has_mmio,
            amd_sev_snp: self.sev_snp_supported,
            apple_sep_pac: false,
            measured_boot: true,
            hw_rng: has_mmio,
        }
    }

    fn hw_random_32(&mut self) -> [u8; 32] {
        if self.mmio_base.is_some() {
            if let Some(hw_rng) = self.read_ccp_trng_32() {
                self.csprng.seed_entropy(&hw_rng);
                return hw_rng;
            }
            let mut payload = PspGetRandomPayload {
                size: core::mem::size_of::<PspGetRandomPayload>() as u32,
                requested_bytes: 32,
                random_out: [0u8; 32],
            };
            let addr = (&mut payload as *mut PspGetRandomPayload as usize) as u64;
            if let Ok(PSP_STATUS_SUCCESS) =
                self.submit_c2p_cmd_buf(PSP_CMD_GET_RANDOM, 0, 32, addr)
            {
                let mut out = [0u8; 32];
                for (i, dst) in out.iter_mut().enumerate() {
                    *dst = unsafe { core::ptr::read_volatile(&payload.random_out[i]) };
                }
                if out.iter().any(|&b| b != 0) {
                    self.csprng.seed_entropy(&out);
                    return out;
                }
            }
        }
        self.csprng.next_32()
    }

    fn hw_derive_huk(&mut self) -> [u8; 32] {
        if self.mmio_base.is_some() {
            let mut payload = PspDeriveHukPayload {
                size: core::mem::size_of::<PspDeriveHukPayload>() as u32,
                key_selector: 1,
                huk_out: [0u8; 32],
            };
            let addr = (&mut payload as *mut PspDeriveHukPayload as usize) as u64;
            if let Ok(PSP_STATUS_SUCCESS) =
                self.submit_c2p_cmd_buf(PSP_CMD_DERIVE_HUK, 0, 1, addr)
            {
                let mut huk = [0u8; 32];
                for (i, dst) in huk.iter_mut().enumerate() {
                    *dst = unsafe { core::ptr::read_volatile(&payload.huk_out[i]) };
                }
                if huk.iter().any(|&b| b != 0) {
                    self.huk_hw_derived = true;
                    return huk;
                }
            }
        }
        self.huk_hw_derived = false;
        let sw_seed = self.csprng.next_32();
        hash_256(&sw_seed, b"amd-psp-sw-huk-v1")
    }

    fn hw_extend_pcr(&mut self, pcr_index: u8, digest: &[u8; 32]) -> Result<(), HalError> {
        if self.mmio_base.is_some() {
            let payload = PspPcrExtendPayload {
                size: core::mem::size_of::<PspPcrExtendPayload>() as u32,
                pcr_index: pcr_index as u32,
                digest: *digest,
            };
            let addr = (&payload as *const PspPcrExtendPayload as usize) as u64;
            let status =
                self.submit_c2p_cmd_buf(PSP_CMD_PCR_EXTEND, 0, pcr_index as u16, addr)?;
            if status != PSP_STATUS_SUCCESS {
                return Err(HalError::Unsupported);
            }
        }
        Ok(())
    }

    fn hw_sign_quote(&mut self, pcr_root: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
        if self.mmio_base.is_some() && self.sev_snp_supported {
            let mut report_data = [0u8; 64];
            report_data[..16].copy_from_slice(nonce);
            report_data[16..48].copy_from_slice(pcr_root);
            let report = self.build_attestation_report(1, 0x0003_0000, pcr_root, &report_data);
            if report.is_hardware_attested {
                return hash_256(&report.vcek_sig, b"amd-sevsnp-hw-quote");
            }
        }
        let mut msg = [0u8; 80];
        msg[0..32].copy_from_slice(&self.sw_quote_key);
        msg[32..64].copy_from_slice(pcr_root);
        msg[64..80].copy_from_slice(nonce);
        hash_256(&msg, b"amd-psp-sw-quote")
    }
}

pub fn new_amd_psp_engine(psp_mmio_virt: Option<u64>, sev_snp_cbit: u8) -> AmdPspDevice {
    SecurityEngine::new(AmdPspHw::new(psp_mmio_virt, sev_snp_cbit))
}

pub fn new_amd_psp_engine_with_cpuid(
    psp_mmio_virt: Option<u64>,
    sev_snp_cbit: u8,
    cpuid_info: SevSnpInfo,
) -> AmdPspDevice {
    SecurityEngine::new(AmdPspHw::new_with_cpuid(
        psp_mmio_virt,
        sev_snp_cbit,
        cpuid_info,
    ))
}
