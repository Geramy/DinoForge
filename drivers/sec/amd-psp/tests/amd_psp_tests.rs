use core::sync::atomic::{AtomicBool, Ordering, fence};
use drv_sec_amd_psp::{
    AmdPspHw, CCP_TRNG_OUT_REG, PSP_C2P_READY_BIT, PSP_C2PMSG_32, PSP_C2PMSG_33, PSP_C2PMSG_34,
    PSP_CMD_DERIVE_HUK, PSP_CMD_GET_RANDOM, PSP_CMD_PCR_EXTEND, PSP_CMD_SEV_SNP_REPORT,
    PSP_STATUS_SUCCESS, PspC2pCmd, PspDeriveHukPayload, PspGetRandomPayload, PspPcrExtendPayload,
    PspSnpReportPayload, RmpEntry, SevSnpAttestationReport, SevSnpCpuidProbe, SevSnpInfo,
    SnpAttestationReport, new_amd_psp_engine_with_cpuid, probe_cpuid_8000_001f,
    probe_cpuid_8000_001f_with, register_sev_snp_cpuid_provider,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::sec_crtp::{SecurityHw, hash_256};
use std::sync::{Arc, Barrier};
use std::thread;

fn spawn_mock_psp(
    base: usize,
    enable_ccp_trng: bool,
) -> (
    Arc<AtomicBool>,
    Arc<Barrier>,
    thread::JoinHandle<(Vec<u8>, Vec<(u8, [u8; 32])>)>,
) {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let ready = Arc::new(Barrier::new(2));
    let ready_bg = Arc::clone(&ready);

    let handle = thread::spawn(move || {
        let m = MmioRegion::new(base as u64);
        m.write32(PSP_C2PMSG_32, PSP_C2P_READY_BIT);
        if enable_ccp_trng {
            m.write32(CCP_TRNG_OUT_REG, 0x7E57_91A3);
        }
        fence(Ordering::SeqCst);

        let mut seen_cmds = Vec::new();
        let mut extended_pcrs = Vec::new();
        let mut trng_tick: u32 = 0x1357_2468;
        ready_bg.wait();

        while !stop_bg.load(Ordering::Acquire) {
            if enable_ccp_trng && m.read32(CCP_TRNG_OUT_REG) == 0 {
                trng_tick = trng_tick.wrapping_mul(1664525).wrapping_add(1013904223) | 1;
                m.write32(CCP_TRNG_OUT_REG, trng_tick);
                fence(Ordering::SeqCst);
            }
            let reg32 = m.read32(PSP_C2PMSG_32);
            if (reg32 & PSP_C2P_READY_BIT) == 0 {
                fence(Ordering::SeqCst);
                let cmd_id = ((reg32 >> 16) & 0xFF) as u8;
                let lo = m.read32(PSP_C2PMSG_33) as u64;
                let hi = m.read32(PSP_C2PMSG_34) as u64;
                let buf_addr = (hi << 32) | lo;
                seen_cmds.push(cmd_id);

                let status: u16 = match cmd_id {
                    PSP_CMD_PCR_EXTEND => {
                        let p = buf_addr as *const PspPcrExtendPayload;
                        let payload = unsafe { core::ptr::read_volatile(p) };
                        extended_pcrs.push((payload.pcr_index as u8, payload.digest));
                        PSP_STATUS_SUCCESS
                    }
                    PSP_CMD_DERIVE_HUK => {
                        let p = buf_addr as *mut PspDeriveHukPayload;
                        let huk = hash_256(b"amd-psp-fuse-root-key", b"mock-psp-huk");
                        for (i, &b) in huk.iter().enumerate() {
                            unsafe { core::ptr::write_volatile(&mut (*p).huk_out[i], b) };
                        }
                        PSP_STATUS_SUCCESS
                    }
                    PSP_CMD_GET_RANDOM => {
                        let p = buf_addr as *mut PspGetRandomPayload;
                        let rnd = hash_256(&trng_tick.to_le_bytes(), b"mock-psp-c2p-rng");
                        for (i, &b) in rnd.iter().enumerate() {
                            unsafe { core::ptr::write_volatile(&mut (*p).random_out[i], b) };
                        }
                        PSP_STATUS_SUCCESS
                    }
                    PSP_CMD_SEV_SNP_REPORT => {
                        let p = buf_addr as *mut PspSnpReportPayload;
                        let req = unsafe { core::ptr::read_volatile(p) };
                        let mut body = [0u8; 112];
                        body[0..48].copy_from_slice(&req.measurement);
                        body[48..112].copy_from_slice(&req.report_data);
                        let sig_r = hash_256(&body, b"mock-hw-vcek-r");
                        let sig_s = hash_256(&body, b"mock-hw-vcek-s");
                        for i in 0..32 {
                            unsafe {
                                core::ptr::write_volatile(&mut (*p).vcek_sig_out[i], sig_r[i]);
                                core::ptr::write_volatile(
                                    &mut (*p).vcek_sig_out[32 + i],
                                    sig_s[i],
                                );
                            }
                        }
                        PSP_STATUS_SUCCESS
                    }
                    _ => 0x0001,
                };

                fence(Ordering::SeqCst);
                m.write32(PSP_C2PMSG_32, PSP_C2P_READY_BIT | (status as u32));
                fence(Ordering::SeqCst);
            } else {
                thread::yield_now();
            }
        }
        (seen_cmds, extended_pcrs)
    });

    (stop, ready, handle)
}

#[test]
fn sev_snp_pte_mask_and_cpuid_decoding() {
    let hw51 = AmdPspHw::new(None, 51);
    assert_eq!(hw51.sev_snp_pte_mask(), 1u64 << 51);

    let hw47 = AmdPspHw::new(None, 47);
    assert_eq!(hw47.sev_snp_pte_mask(), 1u64 << 47);

    let hw0 = AmdPspHw::new_with_cpuid(None, 0, SevSnpInfo::default());
    assert_eq!(hw0.sev_snp_pte_mask(), 0);
    assert_eq!(
        AmdPspHw::new_with_cpuid(None, 64, SevSnpInfo::default()).sev_snp_pte_mask(),
        0
    );

    let eax = (1 << 0) | (1 << 1) | (1 << 3) | (1 << 4);
    let ebx = 51u32 | (1u32 << 6);
    let info = SevSnpInfo::from_cpuid_regs(eax, ebx);
    assert!(info.sme_supported);
    assert!(info.sev_supported);
    assert!(info.sev_es);
    assert!(info.sev_snp);
    assert_eq!(info.c_bit_pos, 51);
    assert_eq!(info.phys_addr_reduction, 1);
    assert_eq!(info.c_bit_mask(), 1u64 << 51);

    struct MockCpuidProbe;
    impl SevSnpCpuidProbe for MockCpuidProbe {
        fn probe_sev_snp(&self) -> SevSnpInfo {
            SevSnpInfo::from_cpuid_regs((1 << 4) | 1, 51)
        }
    }
    let probed = probe_cpuid_8000_001f_with(&MockCpuidProbe);
    assert!(probed.sev_snp);
    assert_eq!(probed.c_bit_pos, 51);

    fn mock_provider() -> SevSnpInfo {
        SevSnpInfo::from_cpuid_regs(1 << 4, 47)
    }
    assert_eq!(probe_cpuid_8000_001f(), SevSnpInfo::default());
    register_sev_snp_cpuid_provider(mock_provider);
    let reg = probe_cpuid_8000_001f();
    assert!(reg.sev_snp);
    assert_eq!(reg.c_bit_pos, 47);
}

#[test]
fn rmp_entry_and_psp_c2p_cmd_encoding() {
    assert_eq!(core::mem::size_of::<RmpEntry>(), 16);
    let entry = RmpEntry::new(0x0000_0001_2345_6000, 42, true, true, false).with_immutable(true);
    assert!(entry.is_assigned());
    assert!(entry.is_validated());
    assert!(entry.is_immutable());
    assert!(!entry.is_large_page());
    assert_eq!(entry.gpa(), 0x0000_0001_2345_6000);
    assert_eq!(entry.asid(), 42);
    assert_eq!(entry.to_le_bytes().len(), 16);

    let cmd = PspC2pCmd::new(PSP_CMD_SEV_SNP_REPORT, 0x03, 0x0040, 0x1000_2000);
    let reg32 = cmd.encode_c2pmsg32();
    let reg33 = cmd.encode_c2pmsg33();
    assert_eq!(
        reg32,
        (0x03u32 << 24) | ((PSP_CMD_SEV_SNP_REPORT as u32) << 16) | 0x0040
    );
    assert_eq!(reg33, 0x1000_2000);
    assert_eq!(PspC2pCmd::decode_response(reg32), (false, 0x0040));
    assert_eq!(
        PspC2pCmd::decode_response(PSP_C2P_READY_BIT | 0x0000),
        (true, 0)
    );
}

#[test]
fn amd_psp_honest_sw_fallback_never_forges_vcek_or_claims_sev_snp() {
    let mut engine = new_amd_psp_engine_with_cpuid(None, 51, SevSnpInfo::default());
    let caps = engine.capabilities();
    assert!(!caps.amd_sev_snp);
    assert!(!caps.hw_rng);
    assert!(!caps.hw_tpm2);
    assert!(caps.measured_boot);
    assert!(!engine.hw.huk_was_hw_derived());

    engine.hw.seed_entropy(b"boot-timer-rdseed-entropy");
    assert!(engine.hw.is_rng_seeded());
    let r1 = engine.hw.hw_random_32();
    let r2 = engine.hw.hw_random_32();
    assert_ne!(r1, r2);

    engine.measure_pcr(0, b"strix-halo-firmware").unwrap();
    let pcr_root = engine.pcr_root();
    let report_data = [0x5Au8; 64];
    let report: SnpAttestationReport = engine
        .hw
        .build_attestation_report(3, 0x0003_0000, &pcr_root, &report_data);
    assert_eq!(report.version, SevSnpAttestationReport::VERSION_2);
    assert_eq!(report.guest_svn, 3);
    assert_eq!(report.policy, 0x0003_0000);
    assert_eq!(&report.measurement[..32], &pcr_root);
    assert_eq!(report.report_data, report_data);
    assert!(!report.is_hardware_attested);
    assert_eq!(report.vcek_sig, [0u8; 64]);
}

#[test]
fn amd_psp_mock_c2p_mmio_roundtrip_and_hw_attestation() {
    let mmio_buf = vec![0u64; 0x11000 / 8].into_boxed_slice();
    let base = mmio_buf.as_ptr() as usize;
    let (stop, ready, bg) = spawn_mock_psp(base, true);
    ready.wait();

    let cpuid_snp = SevSnpInfo::from_cpuid_regs(
        (1 << 0) | (1 << 1) | (1 << 3) | (1 << 4),
        51u32 | (1u32 << 6),
    );
    let mut engine = new_amd_psp_engine_with_cpuid(Some(base as u64), 51, cpuid_snp);
    engine.hw.set_trng_clear_on_read(true);

    let caps = engine.capabilities();
    assert!(caps.amd_sev_snp);
    assert!(caps.hw_rng);
    assert!(caps.hw_tpm2);
    assert!(engine.hw.huk_was_hw_derived());

    let r1 = engine.hw.hw_random_32();
    let r2 = engine.hw.hw_random_32();
    assert_ne!(r1, [0u8; 32]);
    assert_ne!(r1, r2);

    let digest = hash_256(b"strix-halo-kernel-v1", b"pcr-digest");
    engine.hw.hw_extend_pcr(2, &digest).unwrap();

    engine.measure_pcr(0, b"strix-halo-firmware").unwrap();
    let pcr_root = engine.pcr_root();
    let report_data = [0x3Cu8; 64];
    let report = engine
        .hw
        .build_attestation_report(5, 0x0003_0000, &pcr_root, &report_data);
    assert!(report.is_hardware_attested);
    assert_ne!(report.vcek_sig, [0u8; 64]);

    let q1 = engine.attest(&[0xAAu8; 16]);
    let q2 = engine.attest(&[0xBBu8; 16]);
    assert!(q1.sev_snp_active);
    assert_ne!(q1.signature, q2.signature);

    stop.store(true, Ordering::Release);
    let (seen_cmds, extended_pcrs) = bg.join().unwrap();
    drop(mmio_buf);

    assert!(seen_cmds.contains(&PSP_CMD_DERIVE_HUK));
    assert!(seen_cmds.contains(&PSP_CMD_PCR_EXTEND));
    assert!(seen_cmds.contains(&PSP_CMD_SEV_SNP_REPORT));
    assert!(extended_pcrs.contains(&(2, digest)));
}

#[test]
fn amd_psp_mmio_without_sev_snp_cpuid_stays_honest_and_uses_c2p_rng() {
    let mmio_buf = vec![0u64; 0x11000 / 8].into_boxed_slice();
    let base = mmio_buf.as_ptr() as usize;
    let (stop, ready, bg) = spawn_mock_psp(base, false);
    ready.wait();

    let mut engine = new_amd_psp_engine_with_cpuid(Some(base as u64), 0, SevSnpInfo::default());
    let caps = engine.capabilities();
    assert!(!caps.amd_sev_snp);
    assert!(caps.hw_rng);

    let rnd = engine.hw.hw_random_32();
    assert_ne!(rnd, [0u8; 32]);

    let report = engine
        .hw
        .build_attestation_report(1, 0, &[0x11u8; 32], &[0x22u8; 64]);
    assert!(!report.is_hardware_attested);
    assert_eq!(report.vcek_sig, [0u8; 64]);

    stop.store(true, Ordering::Release);
    let (seen_cmds, _) = bg.join().unwrap();
    drop(mmio_buf);

    assert!(seen_cmds.contains(&PSP_CMD_GET_RANDOM));
    assert!(!seen_cmds.contains(&PSP_CMD_SEV_SNP_REPORT));
}
