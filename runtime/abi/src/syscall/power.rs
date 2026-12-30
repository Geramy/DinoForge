//! Userspace <-> Kernel Power Mode & Multi-Domain DVFS Syscall ABI structs.

/// Userspace-visible snapshot returned by `SyscallNr::PowerGetState`.
///
/// Domain array indices match `ClockDomain`:
/// `0 = Cpu`, `1 = DramEmc`, `2 = Gpu`, `3 = Storage`, `4 = Bus`, `5 = Display`, `6 = Npu`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PowerStateAbi {
    pub power_mode: u8,
    pub thermal_throttled: u8,
    pub storage_clock_gated: u8,
    pub dram_opp_count: u8,
    pub active_dram_opp_idx: u8,
    pub dram_platform: u8,
    pub dram_id: u8,
    pub sched_busy_pct: u8,
    pub thermal_cap_pct: u8,
    pub _pad0: [u8; 7],
    pub domain_freq_khz: [u32; 8],
    pub domain_target_khz: [u32; 8],
    pub transitions_total: u64,
}
