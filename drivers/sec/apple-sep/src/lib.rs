#![no_std]

//! Apple Silicon Secure Enclave Processor (SEP) + ARMv8.3 PAC/BTI CRTP leaf
//! (`SecurityEngine<AppleSepHw>`).
//!
//! Implements:
//! - Bidirectional Apple Silicon AKF mailbox (`A2I`/`I2A` control + `SEND0/1` + `RECV0/1`)
//! - Full RTKit v12 boot & endpoint handshake:
//!   `HELLO` -> `HELLO_ACK` -> `EPMAP` discovery & ack -> `STARTEP` (management/syslog/SEP app
//!   endpoints) -> `BUFFER_REQUEST` response -> `IOP_PWR_STATE(ON)`
//! - Real `send_and_recv_rtkit()` for SEP TRNG (`SEP_OP_GET_RANDOM`), UID-keyed HUK derivation
//!   (`SEP_OP_DERIVE_HUK`), full 32-byte PCR extend (`SEP_OP_EXTEND_PCR`), and hardware quote
//!   (`SEP_OP_SIGN_QUOTE`)
//! - Honest capability reporting (`apple_sep_pac: self.hw_present`, `hw_rng: self.hw_present`)
//! - 5×128-bit ARMv8.3 PAC key derivation (`APIA`, `APIB`, `APDA`, `APDB`, `APGA`) + `SCTLR_EL1`
//!   bitmask with honest `hardware_programmed: false` until `kernel/arch/aarch64` programs EL1 regs

pub mod crypto;
pub mod rtkit;

pub use crypto::{
    PacBtiConfig, PacKey128, SCTLR_EL1_BT0, SCTLR_EL1_BT1, SCTLR_EL1_ENDA, SCTLR_EL1_ENDB,
    SCTLR_EL1_ENIA, SCTLR_EL1_ENIB, SepCsprng, configure_pac_keys,
};
pub use rtkit::{
    AKF_CTRL_EMPTY, AKF_CTRL_FULL, AppleSepDevice, AppleSepHw, EP_ATTEST, EP_DISCOVERY,
    EP_KEYSTORE, RTKIT_EP_CRASHLOG, RTKIT_EP_DEBUG, RTKIT_EP_IOREPORT, RTKIT_EP_MGMT,
    RTKIT_EP_SYSLOG, RTKIT_MGMT_EPMAP, RTKIT_MGMT_EPMAP_ACK, RTKIT_MGMT_HELLO,
    RTKIT_MGMT_HELLO_ACK, RTKIT_MGMT_IOP_PWR_STATE, RTKIT_MGMT_IOP_PWR_STATE_ACK,
    RTKIT_MGMT_STARTEP, RTKIT_OP_BUFFER_REQUEST, RTKIT_OP_BUFFER_RESPONSE, RTKIT_PWR_STATE_ON,
    RTKIT_PWR_STATE_SLEEP, RTKIT_VERSION_12, RtkitHandshakeState, SEP_AKF_A2I_CONTROL,
    SEP_AKF_A2I_SEND0, SEP_AKF_A2I_SEND1, SEP_AKF_I2A_CONTROL, SEP_AKF_I2A_RECV0,
    SEP_AKF_I2A_RECV1, SEP_OP_DERIVE_HUK, SEP_OP_DERIVE_KEY, SEP_OP_EXTEND_PCR, SEP_OP_GET_RANDOM,
    SEP_OP_PING, SEP_OP_SIGN_QUOTE, SEP_OP_ZEROIZE_CLASS_A, SEP_RTKIT_ENDPOINTS, SepBuf32,
    SepPcrExtendPayload, SepQuotePayload, SepRtkitMsg, new_apple_sep_engine,
};
