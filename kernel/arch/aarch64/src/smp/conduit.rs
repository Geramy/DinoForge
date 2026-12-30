//! PSCI conduit selected by the compiled machine profile.

use core::sync::atomic::{AtomicBool, Ordering};

/// `false` selects HVC for virtual firmware; `true` selects SMC for secure firmware.
static PSCI_USE_SMC: AtomicBool = AtomicBool::new(false);

/// Configures the PSCI conduit before secondary-core bring-up.
pub fn set_psci_use_smc(use_smc: bool) {
    PSCI_USE_SMC.store(use_smc, Ordering::Release);
}

/// Returns the configured PSCI conduit.
pub fn psci_uses_smc() -> bool {
    PSCI_USE_SMC.load(Ordering::Acquire)
}
