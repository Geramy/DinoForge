#![no_std]

//! AMD PSP (Platform Security Processor) & SEV-SNP CRTP leaf (`SecurityEngine<AmdPspHw>`).
//!
//! - **CSPRNG (`csprng`)**: Reseedable ChaCha20/domain-hash CSPRNG (`PspCsprng`)
//! - **Mailbox (`mailbox`)**: PSP C2P mailbox regs/opcodes/payloads & CCP v5 hardware TRNG
//! - **SEV-SNP (`sev_snp`)**: CPUID `0x8000_001F`, 16-byte `RmpEntry`, honest VCEK attestation
//! - **Device (`device`)**: `AmdPspHw`, `AmdPspDevice`, `SecurityHw` impl & factory helpers

pub mod csprng;
pub mod device;
pub mod mailbox;
pub mod sev_snp;

pub use csprng::PspCsprng;
pub use device::{AmdPspDevice, AmdPspHw, new_amd_psp_engine, new_amd_psp_engine_with_cpuid};
pub use mailbox::{
    CCP_TRNG_OUT_REG, PSP_C2P_READY_BIT, PSP_C2PMSG_32, PSP_C2PMSG_33, PSP_C2PMSG_34,
    PSP_CMD_DERIVE_HUK, PSP_CMD_DERIVE_KEY, PSP_CMD_GET_RANDOM, PSP_CMD_PCR_EXTEND,
    PSP_CMD_SEV_SNP_REPORT, PSP_STATUS_SUCCESS, PspC2pCmd, PspDeriveHukPayload,
    PspGetRandomPayload, PspPcrExtendPayload, PspSnpReportPayload,
};
pub use sev_snp::{
    RmpEntry, SevSnpAttestationReport, SevSnpCpuidProbe, SevSnpInfo, SnpAttestationReport,
    probe_cpuid_8000_001f, probe_cpuid_8000_001f_with, register_sev_snp_cpuid_provider,
};
