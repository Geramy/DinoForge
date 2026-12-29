//! Biometric ridge-block & minutiae template extraction, constant-time matcher,
//! 5-strike lockout enforcement, and `SecurityEngine` FBE Class-A vault unlock engine.

mod engine;
mod template;

pub use engine::GoodixFpEngine;
pub use template::{
    FP_BLOCK_COUNT, FP_GRID_DIM, FP_MAX_MINUTIAE, FingerprintTemplate, MAX_ENROLLED_FINGERS,
    MAX_FAILED_ATTEMPTS, MAX_TRACKED_USERS, MinutiaPoint, RidgeBlockDesc, VaultUnlockToken,
    ct_eq_bytes32, ct_template_similarity, extract_template,
};
