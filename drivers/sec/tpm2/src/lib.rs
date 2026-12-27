#![no_std]

//! TPM 2.0 / vTPM CRB MMIO CRTP leaf (`SecurityEngine<Tpm2Hw>`).
//!
//! Probes standard TCG TPM 2.0 Command Response Buffer (CRB) MMIO (`0xFED4_0000`) when mapped,
//! executes `TPM2_Startup(TPM_SU_CLEAR)` and `TPM2_SelfTest(full=1)` during initialization, and
//! dispatches real `TPM2_GetRandom`, `TPM2_PCR_Extend`, `TPM2_PCR_Read`, `TPM2_CreatePrimary`
//! (SRK under `TPM_RH_OWNER`) / `TPM2_NV_Read`, and `TPM2_Quote` commands over CRB.
//!
//! When no hardware TPM CRB is present, operates honestly as a software vTPM fallback reporting
//! `hw_tpm2: false` and `hw_rng: false`, backed by a reseedable ChaCha20/SHA-256 CSPRNG.

pub mod commands;
pub mod crb;

pub use commands::{
    TPM_AK_HANDLE, TPM_ALG_AES, TPM_ALG_CFB, TPM_ALG_ECC, TPM_ALG_NULL, TPM_ALG_SHA256,
    TPM_CC_CREATE_PRIMARY, TPM_CC_FLUSH_CONTEXT, TPM_CC_GET_RANDOM, TPM_CC_NV_READ,
    TPM_CC_PCR_EXTEND, TPM_CC_PCR_READ, TPM_CC_QUOTE, TPM_CC_SELF_TEST, TPM_CC_STARTUP,
    TPM_ECC_NIST_P256, TPM_NV_HUK_INDEX, TPM_RC_INITIALIZE, TPM_RC_SUCCESS, TPM_RH_OWNER,
    TPM_RS_PW, TPM_SRK_HANDLE, TPM_ST_NO_SESSIONS, TPM_ST_SESSIONS, TPM_SU_CLEAR,
    TPMA_OBJECT_SRK, Tpm2CmdHeader, build_create_primary_srk, build_flush_context,
    build_get_random, build_nv_read, build_pcr_extend, build_pcr_read, build_quote,
    build_self_test, build_startup_clear,
};
pub use crb::{
    CRB_CTRL_CANCEL, CRB_CTRL_REQ, CRB_CTRL_REQ_CMD_READY, CRB_CTRL_START, CRB_CTRL_START_EXEC,
    CRB_CTRL_STS, CRB_CTRL_STS_ERROR, CRB_DATA_BUFFER, CRB_DATA_BUFFER_LEN, CRB_INTF_ID,
    CRB_LOC_CTRL, CRB_LOC_CTRL_REQUEST_ACCESS, CRB_LOC_STATE, CRB_LOC_STATE_ASSIGNED,
    CRB_LOC_STATE_VALID, ChaChaShaCsprng, TPM2_CRB_PHYS_BASE, Tpm2Device, Tpm2Hw, new_tpm2_engine,
    sha256, sha256_chunks,
};
