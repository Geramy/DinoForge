//! TPM 2.0 CRB MMIO transport, SHA-256/ChaCha20 CSPRNG fallback, and `Tpm2Hw` CRTP leaf.

mod csprng;
mod tpm_ops;
mod transport;

pub use csprng::{ChaChaShaCsprng, sha256, sha256_chunks};
pub use transport::{
    CRB_CTRL_CANCEL, CRB_CTRL_REQ, CRB_CTRL_REQ_CMD_READY, CRB_CTRL_START, CRB_CTRL_START_EXEC,
    CRB_CTRL_STS, CRB_CTRL_STS_ERROR, CRB_DATA_BUFFER, CRB_DATA_BUFFER_LEN, CRB_INTF_ID,
    CRB_LOC_CTRL, CRB_LOC_CTRL_REQUEST_ACCESS, CRB_LOC_STATE, CRB_LOC_STATE_ASSIGNED,
    CRB_LOC_STATE_VALID, TPM2_CRB_PHYS_BASE, Tpm2Device, Tpm2Hw, new_tpm2_engine,
};
