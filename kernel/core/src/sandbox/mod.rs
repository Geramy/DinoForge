//! Kernel-enforced per-process `SandboxContext` & explicit user-consent queue (`#![no_std]`).
//!
//! Enforces capability-like filesystem prefix isolation (including strict per-service
//! `data/services/<svc>/` ownership), 1:1 hardware `DeviceId` bitmask access control,
//! networking permission, VMO memory ceilings, privileged syscall guards (list, snapshot,
//! vault lock/unlock, grant revocation), and non-auto-approving consent prompts for
//! `/apps/*` and `/services/*`.

extern crate alloc;

mod consent;
mod context;
mod enforcement;

pub use consent::{
    ConsentDecision, ConsentPolicy, PendingConsentQueue, PendingConsentRequest,
    PendingConsentStatus,
};
pub use context::SandboxContext;

/// Maximum path length supported in sandbox prefixes and consent queue requests (`>= 256B`).
pub const MAX_SANDBOX_PATH_LEN: usize = 256;

/// Maximum path prefixes tracked per `SandboxContext`.
pub const MAX_SANDBOX_PATH_PREFIXES: usize = 8;

/// Default VMO allocation ceiling (512 MiB) for sandboxed manifests that omit `max_vmo_mib`.
pub const DEFAULT_SANDBOX_VMO_BYTES: u64 = 512 * 1024 * 1024;

/// Default VMO allocation ceiling (32 MiB) for isolated system services.
pub const DEFAULT_SERVICE_VMO_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum concurrent queued interactive consent requests awaiting desktop/shell approval.
pub const MAX_PENDING_CONSENTS: usize = 64;

/// Maximum pre-issued single-use user-approval tokens.
pub const MAX_APPROVAL_TOKENS: usize = 64;

