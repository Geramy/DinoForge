//! Qualcomm Multi-Domain DVFS (EPSS `Cpu`, RPMh BCM `DramEmc`, Adreno GMU `Gpu`).

use super::*;
use kernel_driver_kit::power_crtp::ClockDomain;
use kernel_hal::HalError;
use runtime_abi::DramOppTable;

impl QcomPmicVariant {
    #[inline]
    pub const fn cpu_khz_range(self) -> (u32, u32) {
        match self {
            Self::Sm8750S25Ultra => (614_400, 4_320_000),
            Self::Sm7635Edge70Fusion => (576_000, 2_500_000),
        }
    }

    #[inline]
    pub const fn dram_khz_range(self) -> (u32, u32) {
        match self {
            Self::Sm8750S25Ultra => (547_000, 4_800_000),
            Self::Sm7635Edge70Fusion => (547_000, 3_200_000),
        }
    }

    #[inline]
    pub const fn gpu_khz_range(self) -> (u32, u32) {
        match self {
            Self::Sm8750S25Ultra => (220_000, 1_100_000),
            Self::Sm7635Edge70Fusion => (220_000, 940_000),
        }
    }
}

impl QcomPmicPowerHw {
    pub(super) fn load_dram_opp_table_inner(&mut self, table: &DramOppTable) {
        if !table.is_valid() {
            return;
        }
        self.dram_opp_table = Some(*table);
        if let Some(active) = table.active_entry()
            && active.is_usable()
        {
            self.dram_freq_khz = active.freq_khz;
        }
    }

    pub(super) fn set_domain_freq_inner(
        &mut self,
        domain: ClockDomain,
        target_khz: u32,
    ) -> Result<u32, HalError> {
        match domain {
            ClockDomain::Cpu => {
                let (lo, hi) = self.variant.cpu_khz_range();
                let clamped = target_khz.clamp(lo, hi);
                self.send_glink(
                    PMIC_GLINK_OWNER_RPMH_DVFS,
                    PMIC_GLINK_MSG_TYPE_REQ_RESP,
                    QCOM_DVFS_OP_EPSS_CPU,
                    clamped,
                    0,
                );
                self.cpu_freq_khz = clamped;
                Ok(clamped)
            }
            ClockDomain::DramEmc => {
                let (applied, bcm_vote) = if let Some(table) = self.dram_opp_table {
                    let Some((_, entry)) = table.select_for_target(target_khz, true) else {
                        return Ok(self.dram_freq_khz);
                    };
                    if !entry.is_usable() {
                        return Ok(self.dram_freq_khz);
                    }
                    (entry.freq_khz, entry.pll_divn)
                } else {
                    let (lo, hi) = self.variant.dram_khz_range();
                    let clamped = target_khz.clamp(lo, hi);
                    (clamped, clamped / 1000)
                };
                self.send_glink(
                    PMIC_GLINK_OWNER_RPMH_DVFS,
                    PMIC_GLINK_MSG_TYPE_REQ_RESP,
                    QCOM_DVFS_OP_RPMH_BCM_DDR,
                    applied,
                    bcm_vote,
                );
                self.dram_freq_khz = applied;
                Ok(applied)
            }
            ClockDomain::Gpu => {
                let (lo, hi) = self.variant.gpu_khz_range();
                let clamped = target_khz.clamp(lo, hi);
                self.send_glink(
                    PMIC_GLINK_OWNER_RPMH_DVFS,
                    PMIC_GLINK_MSG_TYPE_REQ_RESP,
                    QCOM_DVFS_OP_ADRENO_GMU,
                    clamped,
                    0,
                );
                self.gpu_freq_khz = clamped;
                Ok(clamped)
            }
            _ => Ok(target_khz),
        }
    }
}
