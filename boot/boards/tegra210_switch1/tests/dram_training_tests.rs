use boot_board_tegra210_switch1::{
    HANDHELD_MAX_KHZ, MockDramTrainBus, SWITCH1_OPP_LADDER_KHZ, TEGRA210_OSC_KHZ,
    TegraDramOppTrainer, compute_pllm_dividers, format_dram_opp_summary,
};
use boot_stage_core::config::SocRevision;
use runtime_abi::{
    DRAM_OPP_FLAG_BOOT_ACTIVE, DRAM_OPP_FLAG_DOCKED_ONLY, DRAM_OPP_FLAG_NEEDS_PERIODIC_COMP,
    DRAM_OPP_FLAG_TRAINED, DRAM_OPP_FLAG_VERIFIED_CANARY, DRAM_OPP_MAGIC, DRAM_STEP_KHZ_133MHZ,
    DramPlatformKind, read_raw_dram_opp_table, write_raw_dram_opp_table,
};

#[test]
fn switch1_133mhz_ladder_pll_math_and_flags() {
    let expected = [
        204_000u32, 408_000, 665_600, 800_000, 931_200, 1_065_600, 1_198_400, 1_331_200,
        1_465_600, 1_600_000,
    ];
    assert_eq!(SWITCH1_OPP_LADDER_KHZ, expected);

    for (idx, &freq_khz) in expected.iter().enumerate() {
        let (divm, divn, divp) = compute_pllm_dividers(freq_khz);
        assert!((1..=4).contains(&divm), "divm out of range at {freq_khz}");
        assert!((16..=255).contains(&divn), "divn out of range at {freq_khz}");
        assert!(divp == 1 || divp == 2, "divp invalid at {freq_khz}");

        let actual_khz = (TEGRA210_OSC_KHZ as u64 * divn as u64) / (divm as u64 * divp as u64);
        let diff_khz = actual_khz.abs_diff(freq_khz as u64);
        // Must be strictly within < 2% (actual table is <= 0.4%)
        assert!(
            diff_khz * 100 < (freq_khz as u64) * 2,
            "PLL error too large at {freq_khz}: actual={actual_khz} (m={divm}, n={divn}, p={divp})"
        );

        for soc in [SocRevision::T210, SocRevision::T210B01] {
            let trainer = TegraDramOppTrainer::new(soc, 0x00, 4096);
            let e = trainer.build_candidate_entry(idx, freq_khz);
            assert_eq!(e.freq_khz, freq_khz);
            assert!((950..=1125).contains(&e.vdd_core_mv));
            if freq_khz <= 800_000 {
                assert_eq!(e.fsp_op, 0);
                assert_eq!(e.flags & DRAM_OPP_FLAG_NEEDS_PERIODIC_COMP, 0);
            } else {
                assert_eq!(e.fsp_op, 1);
                assert_ne!(e.flags & DRAM_OPP_FLAG_NEEDS_PERIODIC_COMP, 0);
            }
            if freq_khz > HANDHELD_MAX_KHZ {
                assert_ne!(e.flags & DRAM_OPP_FLAG_DOCKED_ONLY, 0);
            } else {
                assert_eq!(e.flags & DRAM_OPP_FLAG_DOCKED_ONLY, 0);
            }
        }
    }
}

#[test]
fn jedec_tck_timings_are_monotonic_and_parameterized_by_soc_and_dram_id() {
    let t210_samsung = TegraDramOppTrainer::new(SocRevision::T210, 0x00, 4096);
    let t210_hynix = TegraDramOppTrainer::new(SocRevision::T210, 0x01, 4096);
    let mariko_8g = TegraDramOppTrainer::new(SocRevision::T210B01, 0x04, 8192);

    let mut prev = t210_samsung.build_candidate_entry(0, SWITCH1_OPP_LADDER_KHZ[0]);
    for (idx, &freq) in SWITCH1_OPP_LADDER_KHZ.iter().enumerate().skip(1) {
        let cur = t210_samsung.build_candidate_entry(idx, freq);
        assert!(cur.vdd_core_mv >= prev.vdd_core_mv);
        assert!(cur.emc_rc >= prev.emc_rc);
        assert!(cur.emc_rfc >= prev.emc_rfc);
        assert!(cur.emc_ras >= prev.emc_ras);
        assert!(cur.emc_rp >= prev.emc_rp);
        assert!(cur.emc_rd_rcd >= prev.emc_rd_rcd);
        assert!(cur.emc_wr_rcd >= prev.emc_wr_rcd);
        assert!(cur.emc_r2w >= prev.emc_r2w);
        assert!(cur.emc_w2r >= prev.emc_w2r);
        assert!(cur.emc_r2p >= prev.emc_r2p);
        assert!(cur.emc_w2p >= prev.emc_w2p);
        assert!(cur.emc_rrd >= prev.emc_rrd);
        assert!(cur.emc_rext >= prev.emc_rext);
        assert!(cur.emc_wdv >= prev.emc_wdv);
        assert!(cur.emc_quse >= prev.emc_quse);
        assert!(cur.emc_refresh >= prev.emc_refresh);
        assert!(cur.mc_emem_arb_cfg >= prev.mc_emem_arb_cfg);
        assert!(cur.mc_emem_arb_outstanding_req >= prev.mc_emem_arb_outstanding_req);
        assert!(cur.emc_mrs_wait_cnt >= prev.emc_mrs_wait_cnt);
        prev = cur;
    }

    // Hynix strap adds conservative tRC/tRCD margin vs Samsung at 1600 MHz
    let sam_1600 = t210_samsung.build_candidate_entry(9, 1_600_000);
    let hyn_1600 = t210_hynix.build_candidate_entry(9, 1_600_000);
    assert!(hyn_1600.emc_rc > sam_1600.emc_rc);
    assert!(hyn_1600.emc_rd_rcd > sam_1600.emc_rd_rcd);

    // Mariko 8 GiB LPDDR4X uses higher tRFC and LPDDR4X Vref (0x5D vs 0x4D)
    let mar_1600 = mariko_8g.build_candidate_entry(9, 1_600_000);
    assert!(mar_1600.emc_rfc > sam_1600.emc_rfc);
    assert_eq!(sam_1600.vref_dq, 0x4D);
    assert_eq!(mar_1600.vref_dq, 0x5D);
    assert_eq!(t210_samsung.platform_kind(), DramPlatformKind::Tegra210Erista);
    assert_eq!(mariko_8g.platform_kind(), DramPlatformKind::Tegra210B01Mariko);
}

#[test]
fn mock_hardware_trains_all_10_opps_and_crc32_roundtrips() {
    let trainer = TegraDramOppTrainer::new(SocRevision::T210B01, 0x03, 4096);
    let mut bus = MockDramTrainBus::responsive_hardware();
    let table = trainer.train_and_build_table(&mut bus);

    assert_eq!(table.magic, DRAM_OPP_MAGIC);
    assert_eq!(table.platform, DramPlatformKind::Tegra210B01Mariko as u8);
    assert_eq!(table.dram_id, 0x03);
    assert_eq!(table.ram_size_mb, 4096);
    assert_eq!(table.step_khz_nominal, DRAM_STEP_KHZ_133MHZ);
    assert_eq!(table.opp_count, 10);
    assert_eq!(table.usable_count(), 10);
    assert!(table.is_valid());

    for i in 0..10 {
        let e = table.entries[i];
        assert_eq!(e.freq_khz, SWITCH1_OPP_LADDER_KHZ[i]);
        assert_ne!(e.flags & DRAM_OPP_FLAG_TRAINED, 0);
        assert_ne!(e.flags & DRAM_OPP_FLAG_VERIFIED_CANARY, 0);
        if i > 0 {
            assert_eq!(e.ca_delay, 0x18);
            assert_eq!(e.wl_delay, 0x20);
        }
    }

    // Active boot OPP must be handheld-safe max (1331.2 MHz, idx 7), not DOCKED_ONLY 1600 MHz
    assert_eq!(table.active_opp_idx, 7);
    assert_eq!(table.active_entry().unwrap().freq_khz, 1_331_200);
    assert_ne!(table.entries[7].flags & DRAM_OPP_FLAG_BOOT_ACTIVE, 0);
    assert_eq!(table.entries[0].flags & DRAM_OPP_FLAG_BOOT_ACTIVE, 0);
    assert_eq!(bus.training_triggers, 9);
    assert_eq!(bus.canary_checks, 9);

    // CRC32 raw handoff round-trip + tamper detection
    let mut raw = vec![0u8; 4096];
    unsafe { write_raw_dram_opp_table(raw.as_mut_ptr(), &table) };
    let decoded = unsafe { read_raw_dram_opp_table(raw.as_ptr()) }.expect("valid CRC32 table");
    assert_eq!(decoded, table);
    raw[128] ^= 0xFF;
    assert!(unsafe { read_raw_dram_opp_table(raw.as_ptr()) }.is_none());

    let mut line_buf = [0u8; 128];
    let line = format_dram_opp_summary(SocRevision::T210B01, &table, &mut line_buf);
    assert_eq!(line, "[stage1] dram-opp: soc=T210B01 dram_id=3 trained=10/10 active=1331MHz\n");
}

#[test]
fn unresponsive_qemu_emc_leaves_204mhz_active_and_never_touches_clk_src_emc() {
    let trainer = TegraDramOppTrainer::new(SocRevision::T210, 0x00, 4096);
    let mut bus = MockDramTrainBus::unresponsive_qemu();
    let table = trainer.train_and_build_table(&mut bus);

    assert!(table.is_valid());
    assert_eq!(table.opp_count, 10);
    assert_eq!(table.usable_count(), 1);
    assert_eq!(table.active_opp_idx, 0);
    assert_eq!(table.active_entry().unwrap().freq_khz, 204_000);
    assert_eq!(
        table.entries[0].flags
            & (DRAM_OPP_FLAG_TRAINED | DRAM_OPP_FLAG_VERIFIED_CANARY | DRAM_OPP_FLAG_BOOT_ACTIVE),
        DRAM_OPP_FLAG_TRAINED | DRAM_OPP_FLAG_VERIFIED_CANARY | DRAM_OPP_FLAG_BOOT_ACTIVE
    );

    // Every higher OPP must remain untrained, and live CLK_SOURCE_EMC must never be touched
    for i in 1..10 {
        assert_eq!(table.entries[i].flags & DRAM_OPP_FLAG_TRAINED, 0);
        assert_eq!(table.entries[i].flags & DRAM_OPP_FLAG_VERIFIED_CANARY, 0);
    }
    assert_eq!(bus.clk_src_emc_writes, 0);
    assert_eq!(bus.emc_timing_control_writes, 0);
    assert_eq!(bus.canary_checks, 0);

    let mut line_buf = [0u8; 128];
    let line = format_dram_opp_summary(SocRevision::T210, &table, &mut line_buf);
    assert_eq!(line, "[stage1] dram-opp: soc=T210 dram_id=0 trained=1/10 active=204MHz\n");
}

#[test]
fn partial_canary_failure_keeps_highest_verified_opp_active() {
    let trainer = TegraDramOppTrainer::new(SocRevision::T210, 0x02, 4096);
    let mut bus = MockDramTrainBus::responsive_hardware();
    bus.fail_canary_above_khz = Some(931_200);
    let table = trainer.train_and_build_table(&mut bus);

    assert!(table.is_valid());
    assert_eq!(table.usable_count(), 5);
    assert_eq!(table.active_opp_idx, 4);
    assert_eq!(table.active_entry().unwrap().freq_khz, 931_200);
    for i in 0..=4 {
        assert_ne!(table.entries[i].flags & DRAM_OPP_FLAG_TRAINED, 0);
    }
    for i in 5..10 {
        assert_eq!(table.entries[i].flags & DRAM_OPP_FLAG_TRAINED, 0);
    }
}
