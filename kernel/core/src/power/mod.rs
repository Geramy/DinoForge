//! Kernel Live Multi-Domain DVFS Governor & Boot `DramOppTable` Loader.
//!
//! Owns the kernel-wide [`DvfsGovernor`] wired to [`DEFAULT_DVFS_BUS`], loads and CRC-verifies
//! bootloader-trained [`runtime_abi::DramOppTable`] (`DFEMC001`) handoffs, steps hardware domain
//! clocks + idle storage clock-gating on live timer ticks, and synchronizes `SystemPowerMode`
//! across platform PMIC/SMC/EC leaves and `mm::reclaim`.
//!
//! Strict `#![no_std]`, zero `dyn`, 100% ISA-agnostic.

use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};

use kernel_driver_kit::power_crtp::{
    ClockDomain, DEFAULT_DVFS_BUS, DvfsGovernor, DvfsTickDecision, MAX_DVFS_VOTE_SLOTS,
    SystemPowerMode,
};
use kernel_hal::{BlockDevice, HalError, PlatformConsole, PlatformDevices, PlatformInfo};
use runtime_abi::syscall::{Errno, PowerStateAbi};
use runtime_abi::{
    BootInfo, DRAM_OPP_HANDOFF_VADDR, DramPlatformKind, read_raw_dram_opp_table,
};

use crate::state::SYSCALL_STATE;
use crate::sync::SpinLock;

/// Default DVFS governor evaluation cadence (`10 ms`).
pub const DEFAULT_DVFS_EVAL_INTERVAL_NS: u64 = 10_000_000;

struct KernelPowerState {
    governor: DvfsGovernor,
    eval_interval_ns: u64,
    initialized: bool,
}

impl KernelPowerState {
    const fn new() -> Self {
        Self {
            governor: DvfsGovernor::new(),
            eval_interval_ns: DEFAULT_DVFS_EVAL_INTERVAL_NS,
            initialized: false,
        }
    }
}

static POWER_STATE: SpinLock<KernelPowerState> = SpinLock::new(KernelPowerState::new());
static DVFS_TICK_FN: AtomicU64 = AtomicU64::new(0);

fn register_and_seed(gov: &mut DvfsGovernor, domain: ClockDomain, opps: &[u32], init_khz: u32) {
    gov.register_domain_opps(domain, opps, init_khz);
    if let Some(&max_khz) = opps.iter().max() {
        DEFAULT_DVFS_BUS.record_domain_max_freq(domain, max_khz);
    }
    let actual = gov.current_freq_khz(domain);
    if actual > 0 {
        DEFAULT_DVFS_BUS.record_applied_freq(domain, actual, actual);
    }
}

fn register_platform_default_opps<P: PlatformDevices>(gov: &mut DvfsGovernor, devices: &mut P) {
    let blk_clk = devices
        .boot_block_mut()
        .map(|b| b.current_clock_khz())
        .filter(|&khz| khz > 0);
    let id = P::Info::MACHINE_ID;

    if id == "nintendo-switch-1" {
        register_and_seed(gov, ClockDomain::Cpu, &[306_000, 408_000, 612_000, 816_000, 1_020_000, 1_224_000, 1_581_000, 1_785_000], 1_020_000);
        register_and_seed(gov, ClockDomain::DramEmc, &[204_000, 408_000, 665_600, 800_000, 1_065_600, 1_331_200, 1_600_000], 800_000);
        register_and_seed(gov, ClockDomain::Gpu, &[76_800, 153_600, 307_200, 384_000, 460_800, 614_400, 768_000], 307_200);
        register_and_seed(gov, ClockDomain::Storage, &[25_000, 50_000, 102_000, 204_000], blk_clk.unwrap_or(50_000));
        register_and_seed(gov, ClockDomain::Bus, &[102_000, 204_000, 408_000], 204_000);
        register_and_seed(gov, ClockDomain::Display, &[60_000, 120_000], 60_000);
    } else if id.starts_with("amd-") {
        register_and_seed(gov, ClockDomain::Cpu, &[400_000, 1_200_000, 2_400_000, 3_600_000, 4_500_000, 5_100_000], 2_400_000);
        register_and_seed(gov, ClockDomain::DramEmc, &[800_000, 1_600_000, 3_200_000, 4_000_000], 3_200_000);
        register_and_seed(gov, ClockDomain::Gpu, &[400_000, 1_000_000, 1_800_000, 2_400_000, 2_900_000], 1_000_000);
        register_and_seed(gov, ClockDomain::Storage, &[100_000, 250_000, 500_000, 1_000_000], blk_clk.unwrap_or(500_000));
        register_and_seed(gov, ClockDomain::Bus, &[400_000, 800_000, 1_600_000, 2_000_000], 800_000);
        register_and_seed(gov, ClockDomain::Display, &[60_000, 120_000, 240_000], 120_000);
        register_and_seed(gov, ClockDomain::Npu, &[400_000, 1_000_000, 1_800_000], 400_000);
    } else if id.starts_with("apple-") {
        register_and_seed(gov, ClockDomain::Cpu, &[600_000, 1_200_000, 2_400_000, 3_500_000, 4_400_000], 2_400_000);
        register_and_seed(gov, ClockDomain::DramEmc, &[800_000, 1_600_000, 3_200_000, 4_266_000], 3_200_000);
        register_and_seed(gov, ClockDomain::Gpu, &[396_000, 792_000, 1_200_000, 1_580_000], 792_000);
        register_and_seed(gov, ClockDomain::Storage, &[100_000, 250_000, 500_000, 800_000], blk_clk.unwrap_or(500_000));
        register_and_seed(gov, ClockDomain::Bus, &[400_000, 800_000, 1_600_000], 800_000);
        register_and_seed(gov, ClockDomain::Display, &[60_000, 120_000], 120_000);
        register_and_seed(gov, ClockDomain::Npu, &[400_000, 1_000_000, 1_600_000], 400_000);
    } else if id.starts_with("samsung-")
        || id.starts_with("moto-")
        || id.starts_with("qcom-")
        || id.starts_with("android-")
    {
        register_and_seed(gov, ClockDomain::Cpu, &[300_000, 800_000, 1_600_000, 2_400_000, 3_500_000, 4_320_000], 1_600_000);
        register_and_seed(gov, ClockDomain::DramEmc, &[547_200, 1_017_600, 1_555_200, 2_736_000, 4_200_000], 1_555_200);
        register_and_seed(gov, ClockDomain::Gpu, &[220_000, 450_000, 750_000, 1_100_000], 450_000);
        register_and_seed(gov, ClockDomain::Storage, &[50_000, 100_000, 200_000, 400_000], blk_clk.unwrap_or(200_000));
        register_and_seed(gov, ClockDomain::Bus, &[200_000, 400_000, 800_000, 1_200_000], 400_000);
        register_and_seed(gov, ClockDomain::Display, &[60_000, 120_000], 120_000);
        register_and_seed(gov, ClockDomain::Npu, &[300_000, 800_000, 1_400_000], 300_000);
    } else {
        register_and_seed(gov, ClockDomain::Cpu, &[500_000, 1_000_000, 2_000_000, 3_000_000], 1_000_000);
        register_and_seed(gov, ClockDomain::DramEmc, &[400_000, 800_000, 1_600_000], 800_000);
        register_and_seed(gov, ClockDomain::Gpu, &[200_000, 500_000, 1_000_000], 500_000);
        register_and_seed(gov, ClockDomain::Storage, &[25_000, 50_000, 100_000, 200_000], blk_clk.unwrap_or(100_000));
        register_and_seed(gov, ClockDomain::Bus, &[100_000, 200_000, 400_000], 200_000);
        register_and_seed(gov, ClockDomain::Display, &[60_000, 120_000], 60_000);
    }
}

fn apply_dvfs_decision<P: PlatformDevices>(decision: DvfsTickDecision, devices: &mut P) {
    for domain in ClockDomain::ALL {
        if let Some(target_khz) = decision.updates_khz[domain.idx()]
            && let Ok(actual_khz) = devices.set_domain_freq_khz(domain as u8, target_khz)
        {
            DEFAULT_DVFS_BUS.record_applied_freq(domain, target_khz, actual_khz);
        }
    }
    if let Some(gated) = decision.storage_clock_gate {
        devices.set_storage_clock_gated(gated);
    }
}

/// Initializes the kernel DVFS governor with platform OPPs and loads any CRC-verified
/// bootloader [`runtime_abi::DramOppTable`] handoff mapped at [`DRAM_OPP_HANDOFF_VADDR`].
pub fn init_from_boot_info<P: PlatformDevices>(boot_info: &BootInfo, devices: &mut P) {
    let _ = init_from_boot_info_with_handoff::<P>(
        boot_info,
        devices,
        DRAM_OPP_HANDOFF_VADDR as *const u8,
    );
}

/// Testable entry point of [`init_from_boot_info`] accepting an explicit handoff pointer.
/// Returns `true` when a valid CRC32-sealed `DramOppTable` was loaded from `handoff_ptr`.
pub fn init_from_boot_info_with_handoff<P: PlatformDevices>(
    boot_info: &BootInfo,
    devices: &mut P,
    handoff_ptr: *const u8,
) -> bool {
    {
        let mut st = POWER_STATE.lock();
        st.governor = DvfsGovernor::new();
        let interval = st.eval_interval_ns;
        st.governor.set_min_eval_interval_ns(interval);
        register_platform_default_opps(&mut st.governor, devices);
        st.initialized = true;
    }
    register_dvfs_tick_ops::<P>();

    if !boot_info.has_dram_opp_handoff() {
        return false;
    }

    let Some(table) = (unsafe { read_raw_dram_opp_table(handoff_ptr) }) else {
        let mut con = PlatformConsole(devices);
        let _ = writeln!(
            con,
            "[dram] WARN: DramOppTable handoff CRC/header validation failed — keeping static OPPs"
        );
        return false;
    };

    let allow_docked = P::Info::MACHINE_ID != "nintendo-switch-1";
    {
        let mut st = POWER_STATE.lock();
        st.governor
            .register_dram_opp_table(&table, allow_docked, &DEFAULT_DVFS_BUS);
    }
    devices.load_dram_opp_table(&table);

    let active_khz = table.active_entry().map(|e| e.freq_khz).unwrap_or(0);
    let mut con = PlatformConsole(devices);
    let _ = writeln!(
        con,
        "[dram] DramOppTable loaded: platform={:?} dram_id={} trained={}/{} active={}kHz",
        DramPlatformKind::from_u8(table.platform),
        table.dram_id,
        table.usable_count(),
        table.opp_count,
        active_khz,
    );
    true
}

/// Registers the monomorphized non-blocking timer-tick DVFS evaluator for `<P: PlatformDevices>`.
pub fn register_dvfs_tick_ops<P: PlatformDevices>() {
    fn tick_impl<P: PlatformDevices>(now_ns: u64) {
        // Strict lock-order DAG (`SYSCALL_STATE` -> `FS_IO_STATE`) via `try_lock()` prevents
        // any IRQ deadlock or `&mut P` aliasing with in-flight syscalls/block I/O.
        let Some(st) = SYSCALL_STATE.try_lock() else {
            return;
        };
        let dev_ptr = st.devices_ptr;
        if dev_ptr == 0 {
            return;
        }
        let Some(_fs_guard) = crate::syscall::fs::try_lock_fs_io() else {
            return;
        };
        let decision = {
            let Some(mut pwr) = POWER_STATE.try_lock() else {
                return;
            };
            if !pwr.initialized {
                return;
            }
            pwr.governor.evaluate_tick(now_ns, &DEFAULT_DVFS_BUS)
        };
        let devices = unsafe { &mut *(dev_ptr as *mut P) };
        apply_dvfs_decision(decision, devices);
    }

    DVFS_TICK_FN.store(tick_impl::<P> as *const () as usize as u64, Ordering::Release);
}

/// Invoked on live hardware timer ticks (`on_kernel_timer_tick`) when `SCHEDULER` is unlocked.
pub(crate) fn tick_dvfs_registered(now_ns: u64) {
    let addr = DVFS_TICK_FN.load(Ordering::Acquire);
    if addr != 0 {
        let f: fn(u64) = unsafe { core::mem::transmute(addr as usize) };
        f(now_ns);
    }
}

/// Evaluates the DVFS governor at `now_ns` and applies any domain frequency updates and
/// idle storage bus clock-gating decisions directly to `devices`.
pub fn tick_dvfs<P: PlatformDevices>(now_ns: u64, devices: &mut P) {
    let decision = {
        let mut st = POWER_STATE.lock();
        st.governor.evaluate_tick(now_ns, &DEFAULT_DVFS_BUS)
    };
    apply_dvfs_decision(decision, devices);
}

/// Validates and applies a new [`SystemPowerMode`] (`0=UltraSaver..=4=Turbo`) across hardware
/// (`devices.set_power_mode`), [`DEFAULT_DVFS_BUS`], `mm::reclaim`, and forces an immediate
/// DVFS governor re-evaluation.
pub fn set_system_power_mode<P: PlatformDevices>(
    mode_raw: u8,
    now_ns: u64,
    devices: &mut P,
) -> Result<(), Errno> {
    if mode_raw > 4 {
        return Err(Errno::Inval);
    }
    let mode = SystemPowerMode::from_u8(mode_raw);
    devices.set_power_mode(mode_raw).map_err(|e| match e {
        HalError::Unsupported => Errno::NoSys,
        _ => Errno::Inval,
    })?;
    DEFAULT_DVFS_BUS.set_power_mode(mode);
    crate::mm::reclaim::set_live_reclaim_power_mode(crate::mm::reclaim::PowerMode::from(mode));

    let decision = {
        let mut st = POWER_STATE.lock();
        let saved = st.eval_interval_ns;
        st.governor.set_min_eval_interval_ns(0);
        let d = st.governor.evaluate_tick(now_ns, &DEFAULT_DVFS_BUS);
        st.governor.set_min_eval_interval_ns(saved);
        d
    };
    apply_dvfs_decision(decision, devices);
    Ok(())
}

/// Detached fallback used when `PowerSetMode` is invoked before a live `PlatformDevices` pointer
/// is bound (e.g., host unit tests).
pub(crate) fn set_system_power_mode_detached(mode_raw: u8) -> Result<(), Errno> {
    if mode_raw > 4 {
        return Err(Errno::Inval);
    }
    let mode = SystemPowerMode::from_u8(mode_raw);
    DEFAULT_DVFS_BUS.set_power_mode(mode);
    crate::mm::reclaim::set_live_reclaim_power_mode(crate::mm::reclaim::PowerMode::from(mode));
    Ok(())
}

/// Applies (or clears when `min_khz == 0`) a hardware clock floor vote in `slot` for `domain_raw`.
pub fn apply_dvfs_vote(slot: usize, domain_raw: u8, min_khz: u32) -> Result<(), Errno> {
    if slot >= MAX_DVFS_VOTE_SLOTS {
        return Err(Errno::Inval);
    }
    let Some(domain) = ClockDomain::from_u8(domain_raw) else {
        return Err(Errno::Inval);
    };
    if DEFAULT_DVFS_BUS.set_floor_vote(slot, domain, min_khz) {
        Ok(())
    } else {
        Err(Errno::Inval)
    }
}

/// Returns the live userspace-visible multi-domain DVFS & DRAM OPP snapshot (`PowerStateAbi`).
pub fn snapshot_power_state() -> PowerStateAbi {
    DEFAULT_DVFS_BUS.snapshot_power_state()
}

/// Returns the governor's currently tracked frequency (in kHz) for `domain`.
pub fn current_domain_freq_khz(domain: ClockDomain) -> u32 {
    POWER_STATE.lock().governor.current_freq_khz(domain)
}

/// Configures the governor evaluation interval for deterministic host integration tests.
pub fn set_eval_interval_ns_for_test(interval_ns: u64) {
    let mut st = POWER_STATE.lock();
    st.eval_interval_ns = interval_ns;
    st.governor.set_min_eval_interval_ns(interval_ns);
}

/// Resets global kernel power & DVFS governor state cleanly between host tests.
pub fn reset_power_for_test() {
    DVFS_TICK_FN.store(0, Ordering::Release);
    *POWER_STATE.lock() = KernelPowerState::new();
    DEFAULT_DVFS_BUS.set_power_mode(SystemPowerMode::Balanced);
    DEFAULT_DVFS_BUS.set_thermal_cap_pct(100, false);
    DEFAULT_DVFS_BUS.set_storage_clock_gated(false);
    DEFAULT_DVFS_BUS.record_sched_load(0, 0, false, 1, 1);
    for domain in ClockDomain::ALL {
        DEFAULT_DVFS_BUS.record_pending_queue_hint(domain, 0, 0);
    }
    for slot in 0..MAX_DVFS_VOTE_SLOTS {
        DEFAULT_DVFS_BUS.clear_floor_vote(slot);
    }
}
