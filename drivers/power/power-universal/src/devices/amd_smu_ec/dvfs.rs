//! AMD Strix Halo Multi-Domain DVFS (`Cpu` CPPC, `DramEmc` FCLK/MCLK P-state, `Gpu` RDNA GFXCLK).

use super::*;
use kernel_driver_kit::power_crtp::ClockDomain;
use kernel_hal::HalError;
use runtime_abi::DramOppTable;

impl AmdSmuEcHw {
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
                let clamped = target_khz.clamp(AMD_CPU_MIN_KHZ, AMD_CPU_MAX_KHZ);
                let des_perf = (((clamped as u64) * 255) / (AMD_CPU_MAX_KHZ as u64)).clamp(16, 255) as u8;
                let (min_p, max_p, _, epp) = decode_amd_cppc_req(self.last_cppc_req);
                let new_min = min_p.min(des_perf);
                let new_max = max_p.max(des_perf);
                self.last_cppc_req = encode_amd_cppc_req(new_min, new_max, des_perf, epp);
                self.send_smu_msg(SMU_MSG_SET_CPPC_PERF_TARGET, clamped / 1000);
                self.cpu_freq_khz = clamped;
                Ok(clamped)
            }
            ClockDomain::DramEmc => {
                let applied = if let Some(table) = self.dram_opp_table {
                    let Some((_, entry)) = table.select_for_target(target_khz, true) else {
                        return Ok(self.dram_freq_khz);
                    };
                    if !entry.is_usable() {
                        return Ok(self.dram_freq_khz);
                    }
                    entry.freq_khz
                } else {
                    target_khz.clamp(AMD_DRAM_MIN_KHZ, AMD_DRAM_MAX_KHZ)
                };
                self.send_smu_msg(SMU_MSG_SET_HARD_MIN_FCLK_BY_FREQ, applied / 1000);
                self.dram_freq_khz = applied;
                Ok(applied)
            }
            ClockDomain::Gpu => {
                let clamped = target_khz.clamp(AMD_GPU_MIN_KHZ, AMD_GPU_MAX_KHZ);
                self.send_smu_msg(SMU_MSG_SET_SOFT_MAX_GFXCLK, clamped / 1000);
                self.gpu_freq_khz = clamped;
                Ok(clamped)
            }
            _ => Ok(target_khz),
        }
    }
}
