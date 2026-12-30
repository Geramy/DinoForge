use kernel_driver_kit::power_crtp::{
    ClockDomain, DvfsGovernor, GlobalDvfsBus, SystemPowerMode,
};
use runtime_abi::{
    DRAM_OPP_FLAG_BOOT_ACTIVE, DRAM_OPP_FLAG_DOCKED_ONLY, DRAM_OPP_FLAG_TRAINED,
    DRAM_STEP_KHZ_133MHZ, DramOppEntry, DramOppTable, DramPlatformKind,
};

fn build_switch_dram_table() -> DramOppTable {
    let mut table = DramOppTable::new(
        DramPlatformKind::Tegra210Erista,
        0x03,
        4096,
        DRAM_STEP_KHZ_133MHZ,
    );
    for &(f, flags) in &[
        (204_000u32, DRAM_OPP_FLAG_TRAINED | DRAM_OPP_FLAG_BOOT_ACTIVE),
        (408_000, DRAM_OPP_FLAG_TRAINED),
        (665_600, DRAM_OPP_FLAG_TRAINED),
        (800_000, DRAM_OPP_FLAG_TRAINED),
        (1_331_200, DRAM_OPP_FLAG_TRAINED),
        (1_600_000, DRAM_OPP_FLAG_TRAINED | DRAM_OPP_FLAG_DOCKED_ONLY),
    ] {
        let mut e = DramOppEntry::zeroed();
        e.freq_khz = f;
        e.flags = flags;
        table.push_opp(e);
    }
    table.seal();
    table
}

#[test]
fn proactive_queue_hint_prebursts_storage_and_dram_then_ramps_down_and_gates_at_idle() {
    let bus = GlobalDvfsBus::new();
    let mut gov = DvfsGovernor::new();
    gov.set_min_eval_interval_ns(1_000);
    gov.register_domain_opps(ClockDomain::Cpu, &[306_000, 714_000, 1_020_000, 1_581_000], 306_000);
    gov.register_domain_opps(ClockDomain::Storage, &[25_000, 50_000, 102_000, 204_000], 25_000);
    let dram_table = build_switch_dram_table();
    gov.register_dram_opp_table(&dram_table, false, &bus);

    // Scheduler/IO queue reports 8 pending writes totaling 128 KiB ahead of dispatch.
    bus.record_pending_queue_hint(ClockDomain::Storage, 8, 131_072);
    let d1 = gov.evaluate_tick(10_000, &bus);
    assert_eq!(d1.updates_khz[ClockDomain::Storage.idx()], Some(204_000));
    assert_eq!(d1.updates_khz[ClockDomain::DramEmc.idx()], Some(1_331_200));
    assert_eq!(d1.storage_clock_gate, None);

    // Queue drains -> sustained idle -> damped step-down and SDCLK gating.
    bus.record_pending_queue_hint(ClockDomain::Storage, 0, 0);
    bus.record_sched_load(0, 0, false, 4, 4);
    let mut now = 20_000u64;
    let mut gated = false;
    for _ in 0..20 {
        let d = gov.evaluate_tick(now, &bus);
        if d.storage_clock_gate == Some(true) {
            gated = true;
        }
        now += 10_000;
    }
    assert!(gated, "storage bus clock should gate after sustained idle");
    assert_eq!(gov.current_freq_khz(ClockDomain::Storage), 25_000);
    assert_eq!(gov.current_freq_khz(ClockDomain::DramEmc), 204_000);

    // New storage activity immediately ungates and ramps.
    bus.record_driver_activity(ClockDomain::Storage, 65_536, 4);
    let d_wake = gov.evaluate_tick(now + 10_000, &bus);
    assert_eq!(d_wake.storage_clock_gate, Some(false));
    assert_eq!(d_wake.updates_khz[ClockDomain::Storage.idx()], Some(204_000));
}

#[test]
fn power_mode_clamps_ceilings_and_driver_floor_vote_honors_thermal_cap() {
    let bus = GlobalDvfsBus::new();
    let mut gov = DvfsGovernor::new();
    gov.set_min_eval_interval_ns(1_000);
    gov.register_domain_opps(ClockDomain::Cpu, &[306_000, 714_000, 1_020_000, 1_581_000], 306_000);
    gov.register_domain_opps(ClockDomain::Storage, &[25_000, 50_000, 102_000, 204_000], 25_000);

    // UltraSaver caps peak frequency even under 100% scheduler demand.
    bus.set_power_mode(SystemPowerMode::UltraSaver);
    bus.record_sched_load(100, 8, true, 0, 4);
    let d = gov.evaluate_tick(10_000, &bus);
    assert_eq!(d.updates_khz[ClockDomain::Cpu.idx()], Some(1_020_000));

    // A driver floor vote (e.g. Display/Audio DMA) raises floor up to thermal cap.
    bus.set_thermal_cap_pct(70, true);
    assert!(bus.set_floor_vote(0, ClockDomain::Storage, 204_000));
    let d2 = gov.evaluate_tick(20_000, &bus);
    assert_eq!(d2.updates_khz[ClockDomain::Storage.idx()], Some(204_000));
    bus.clear_floor_vote(0);
}
