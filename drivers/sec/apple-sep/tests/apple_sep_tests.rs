use core::sync::atomic::{Ordering, fence};
use drv_sec_apple_sep::*;
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::sec_crtp::{ProtectionClass, SecurityEngine, SecurityHw, hash_256};
use kernel_hal::HalError;
use std::boxed::Box;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Barrier};
use std::thread;

#[repr(C, align(4096))]
struct MockAkfMailbox {
    regs: [u8; 0x1000],
}

impl MockAkfMailbox {
    fn new_boxed() -> Box<Self> {
        Box::new(Self { regs: [0u8; 0x1000] })
    }
}

struct MockSepTrace {
    hello_acked: bool,
    epmap_acked: bool,
    started_eps: std::vec::Vec<u8>,
    buffer_response_iova: u64,
    iop_pwr_on_acked: bool,
    ops_seen: std::vec::Vec<u8>,
    extended_pcrs: std::vec::Vec<(u8, [u8; 32])>,
}

fn mock_push_i2a(m: &MmioRegion, stop: &AtomicBool, msg: SepRtkitMsg) -> bool {
    while !stop.load(AtomicOrdering::Acquire) {
        if (m.read32(SEP_AKF_I2A_CONTROL) & AKF_CTRL_EMPTY) != 0 {
            m.write64_lo_hi(SEP_AKF_I2A_RECV0, msg.msg0);
            m.write64_lo_hi(SEP_AKF_I2A_RECV1, msg.msg1);
            fence(Ordering::SeqCst);
            m.write32(SEP_AKF_I2A_CONTROL, 0);
            fence(Ordering::SeqCst);
            return true;
        }
        core::hint::spin_loop();
        thread::yield_now();
    }
    false
}

fn mock_pop_a2i(m: &MmioRegion, stop: &AtomicBool) -> Option<SepRtkitMsg> {
    while !stop.load(AtomicOrdering::Acquire) {
        if (m.read32(SEP_AKF_A2I_CONTROL) & AKF_CTRL_FULL) != 0 {
            fence(Ordering::SeqCst);
            let msg0 = m.read64_lo_hi(SEP_AKF_A2I_SEND0);
            let msg1 = m.read64_lo_hi(SEP_AKF_A2I_SEND1);
            fence(Ordering::SeqCst);
            m.write32(SEP_AKF_A2I_CONTROL, AKF_CTRL_EMPTY);
            fence(Ordering::SeqCst);
            return Some(SepRtkitMsg { msg0, msg1 });
        }
        core::hint::spin_loop();
        thread::yield_now();
    }
    None
}

fn spawn_mock_sep(
    base: usize,
) -> (Arc<AtomicBool>, Arc<Barrier>, thread::JoinHandle<MockSepTrace>) {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let ready = Arc::new(Barrier::new(2));
    let ready_bg = Arc::clone(&ready);

    let handle = thread::spawn(move || {
        let m = MmioRegion::new(base as u64);
        m.write32(SEP_AKF_A2I_CONTROL, AKF_CTRL_EMPTY);
        m.write32(SEP_AKF_I2A_CONTROL, AKF_CTRL_EMPTY);
        fence(Ordering::SeqCst);

        let mut trace = MockSepTrace {
            hello_acked: false,
            epmap_acked: false,
            started_eps: std::vec::Vec::new(),
            buffer_response_iova: 0,
            iop_pwr_on_acked: false,
            ops_seen: std::vec::Vec::new(),
            extended_pcrs: std::vec::Vec::new(),
        };

        let mut rng_ctr: u64 = 0x5EED_0001;
        ready_bg.wait();

        // 1. Send RTKit v12 HELLO (min=11, max=12)
        if !mock_push_i2a(
            &m,
            &stop_bg,
            SepRtkitMsg::rtkit_hello(RTKIT_MGMT_HELLO, 11, RTKIT_VERSION_12),
        ) {
            return trace;
        }

        // 2. Receive HELLO_ACK
        if let Some(msg) = mock_pop_a2i(&m, &stop_bg) {
            if msg.endpoint() == RTKIT_EP_MGMT && msg.opcode() == RTKIT_MGMT_HELLO_ACK {
                trace.hello_acked = true;
            }
        } else {
            return trace;
        }

        // 3. Send EPMAP advertising MGMT, SYSLOG, EP_KEYSTORE, EP_ATTEST
        let bitmap = (1u64 << RTKIT_EP_MGMT)
            | (1u64 << RTKIT_EP_SYSLOG)
            | (1u64 << EP_KEYSTORE)
            | (1u64 << EP_ATTEST);
        if !mock_push_i2a(&m, &stop_bg, SepRtkitMsg::rtkit_epmap(0, true, bitmap)) {
            return trace;
        }

        // 4. Receive EPMAP_ACK
        if let Some(msg) = mock_pop_a2i(&m, &stop_bg) {
            if msg.endpoint() == RTKIT_EP_MGMT && msg.opcode() == RTKIT_MGMT_EPMAP_ACK {
                trace.epmap_acked = true;
            }
        } else {
            return trace;
        }

        // 5. Service STARTEP, IOP_PWR_STATE(ON) (with interleaved BUFFER_REQUEST), and SEP ops
        let mut sent_buf_req = false;
        while let Some(msg) = mock_pop_a2i(&m, &stop_bg) {
            match msg.endpoint() {
                RTKIT_EP_MGMT => match msg.opcode() {
                    RTKIT_MGMT_STARTEP => {
                        trace.started_eps.push(msg.param());
                        if msg.param() == RTKIT_EP_SYSLOG && !sent_buf_req {
                            sent_buf_req = true;
                            // Request a 256-byte syslog buffer from AP
                            let _ = mock_push_i2a(
                                &m,
                                &stop_bg,
                                SepRtkitMsg::rtkit_buffer(RTKIT_EP_SYSLOG, 0x77, 256, 0),
                            );
                        }
                    }
                    RTKIT_MGMT_IOP_PWR_STATE => {
                        let state = msg.data_lo() as u16;
                        if state == RTKIT_PWR_STATE_ON {
                            trace.iop_pwr_on_acked = true;
                            let _ = mock_push_i2a(
                                &m,
                                &stop_bg,
                                SepRtkitMsg::rtkit_iop_pwr_state(
                                    RTKIT_MGMT_IOP_PWR_STATE_ACK,
                                    msg.tag(),
                                    RTKIT_PWR_STATE_ON,
                                ),
                            );
                        }
                    }
                    _ => {}
                },
                RTKIT_EP_SYSLOG => {
                    if msg.opcode() == RTKIT_OP_BUFFER_RESPONSE {
                        trace.buffer_response_iova = msg.data_hi();
                    }
                }
                EP_KEYSTORE => {
                    trace.ops_seen.push(msg.opcode());
                    match msg.opcode() {
                        SEP_OP_GET_RANDOM => {
                            rng_ctr = rng_ctr.wrapping_add(1);
                            let rnd = hash_256(&rng_ctr.to_le_bytes(), b"mock-sep-trng");
                            let buf = msg.data_hi() as *mut SepBuf32;
                            for (i, &b) in rnd.iter().enumerate() {
                                unsafe { core::ptr::write_volatile(&mut (*buf).bytes[i], b) };
                            }
                            fence(Ordering::SeqCst);
                            let _ = mock_push_i2a(
                                &m,
                                &stop_bg,
                                SepRtkitMsg::new(
                                    EP_KEYSTORE,
                                    msg.tag(),
                                    SEP_OP_GET_RANDOM,
                                    0,
                                    32,
                                    0,
                                ),
                            );
                        }
                        SEP_OP_DERIVE_HUK => {
                            let huk = hash_256(b"apple-sep-silicon-uid-fuse", b"mock-sep-huk");
                            let buf = msg.data_hi() as *mut SepBuf32;
                            for (i, &b) in huk.iter().enumerate() {
                                unsafe { core::ptr::write_volatile(&mut (*buf).bytes[i], b) };
                            }
                            fence(Ordering::SeqCst);
                            let _ = mock_push_i2a(
                                &m,
                                &stop_bg,
                                SepRtkitMsg::new(
                                    EP_KEYSTORE,
                                    msg.tag(),
                                    SEP_OP_DERIVE_HUK,
                                    0,
                                    32,
                                    0,
                                ),
                            );
                        }
                        _ => {}
                    }
                }
                EP_ATTEST => {
                    trace.ops_seen.push(msg.opcode());
                    match msg.opcode() {
                        SEP_OP_EXTEND_PCR => {
                            let p = msg.data_hi() as *const SepPcrExtendPayload;
                            let payload = unsafe { core::ptr::read_volatile(p) };
                            trace
                                .extended_pcrs
                                .push((payload.pcr_index as u8, payload.digest));
                            let _ = mock_push_i2a(
                                &m,
                                &stop_bg,
                                SepRtkitMsg::new(
                                    EP_ATTEST,
                                    msg.tag(),
                                    SEP_OP_EXTEND_PCR,
                                    0,
                                    0,
                                    0,
                                ),
                            );
                        }
                        SEP_OP_SIGN_QUOTE => {
                            let p = msg.data_hi() as *mut SepQuotePayload;
                            let req = unsafe { core::ptr::read_volatile(p) };
                            let mut body = [0u8; 48];
                            body[..32].copy_from_slice(&req.pcr_root);
                            body[32..48].copy_from_slice(&req.nonce);
                            let sig = hash_256(&body, b"mock-sep-hw-attest-key");
                            for (i, &b) in sig.iter().enumerate() {
                                unsafe {
                                    core::ptr::write_volatile(&mut (*p).signature_out[i], b)
                                };
                            }
                            fence(Ordering::SeqCst);
                            let _ = mock_push_i2a(
                                &m,
                                &stop_bg,
                                SepRtkitMsg::new(
                                    EP_ATTEST,
                                    msg.tag(),
                                    SEP_OP_SIGN_QUOTE,
                                    0,
                                    32,
                                    0,
                                ),
                            );
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        trace
    });

    (stop, ready, handle)
}

#[test]
fn sep_rtkit_128bit_framing_and_5x128_pac_bti_config() {
    assert_eq!(core::mem::size_of::<SepRtkitMsg>(), 16);

    let disc = SepRtkitMsg::discovery(7);
    assert_eq!(disc.endpoint(), EP_DISCOVERY);
    assert_eq!(disc.tag(), 7);
    assert_eq!(disc.opcode(), SEP_OP_PING);

    let ks = SepRtkitMsg::keystore(3, SEP_OP_DERIVE_KEY, 4, 1000, 0x0000_0002_0000_4000);
    assert_eq!(ks.endpoint(), EP_KEYSTORE);
    assert_eq!(ks.tag(), 3);
    assert_eq!(ks.opcode(), SEP_OP_DERIVE_KEY);
    assert_eq!(ks.param(), 4);
    assert_eq!(ks.data_lo(), 1000);
    assert_eq!(ks.data_hi(), 0x0000_0002_0000_4000);
    assert_eq!(SepRtkitMsg::from_le_bytes(ks.to_le_bytes()), ks);

    let att = SepRtkitMsg::attest(9, SEP_OP_SIGN_QUOTE, 0x00FF, 0xDEAD_BEEF_CAFE_BABE);
    assert_eq!(att.endpoint(), EP_ATTEST);
    assert_eq!(att.data_lo(), 0x00FF);
    assert_eq!(att.data_hi(), 0xDEAD_BEEF_CAFE_BABE);

    let mut hw = AppleSepHw::new(None);
    assert!(!hw.is_hw_present());
    assert_eq!(hw.send_rtkit_msg(disc), Err(HalError::Unsupported));

    // Honest capabilities when running offline
    let caps = hw.hw_capabilities();
    assert!(!caps.apple_sep_pac);
    assert!(!caps.hw_rng);

    // 5x128-bit PAC key pairs + honest hardware_programmed == false
    hw.seed_entropy(b"apple-boot-cntpct-entropy");
    assert!(hw.is_rng_seeded());
    let mut pac1 = configure_pac_keys(&mut hw, true, true);
    let pac2 = configure_pac_keys(&mut hw, true, false);
    assert!(pac1.pac_enabled && pac1.bti_enabled);
    assert!(pac2.pac_enabled && !pac2.bti_enabled);
    assert!(!pac1.hardware_programmed);
    assert!(!pac2.hardware_programmed);
    assert_eq!(
        pac1.sctlr_el1_pac_bits,
        SCTLR_EL1_ENIA
            | SCTLR_EL1_ENIB
            | SCTLR_EL1_ENDA
            | SCTLR_EL1_ENDB
            | SCTLR_EL1_BT0
            | SCTLR_EL1_BT1
    );
    assert_eq!(
        pac2.sctlr_el1_pac_bits,
        SCTLR_EL1_ENIA | SCTLR_EL1_ENIB | SCTLR_EL1_ENDA | SCTLR_EL1_ENDB
    );

    let keys1 = [pac1.apia, pac1.apib, pac1.apda, pac1.apdb, pac1.apga];
    for key in &keys1 {
        assert!(key.is_nonzero());
    }
    // All 5 PAC keys are mutually distinct
    for i in 0..keys1.len() {
        for j in (i + 1)..keys1.len() {
            assert_ne!(keys1[i], keys1[j]);
        }
    }
    assert_eq!(pac1.apia_key_lo, pac1.apia.lo);
    assert_eq!(pac1.apia_key_hi, pac1.apia.hi);
    assert_ne!(pac1.apia, pac2.apia);

    pac1.mark_hardware_programmed();
    assert!(pac1.hardware_programmed);
}

#[test]
fn apple_sep_mock_akf_rtkit_v12_handshake_and_crypto_roundtrip() {
    let mbox = MockAkfMailbox::new_boxed();
    let base = mbox.regs.as_ptr() as usize;
    let (stop, ready, bg) = spawn_mock_sep(base);
    ready.wait();

    let mut engine = SecurityEngine::new(AppleSepHw::probe_emulated(Some(base as u64)));
    let caps = engine.capabilities();
    assert!(caps.apple_sep_pac);
    assert!(caps.hw_rng);
    assert!(caps.measured_boot);
    assert!(engine.hw.is_hw_present());
    assert!(engine.hw.huk_was_hw_derived());

    let hs = engine.hw.handshake_state();
    assert_eq!(hs.negotiated_version, RTKIT_VERSION_12);
    assert!(hs.iop_power_on);
    assert!(hs.buffers_provisioned >= 1);
    assert_ne!(hs.started_endpoints_mask & (1u64 << RTKIT_EP_SYSLOG), 0);
    assert_ne!(hs.started_endpoints_mask & (1u64 << EP_KEYSTORE), 0);
    assert_ne!(hs.started_endpoints_mask & (1u64 << EP_ATTEST), 0);

    // Hardware SEP TRNG
    let r1 = engine.hw.hw_random_32();
    let r2 = engine.hw.hw_random_32();
    assert_ne!(r1, [0u8; 32]);
    assert_ne!(r1, r2);

    // Full 32-byte PCR extend via SEP_OP_EXTEND_PCR
    let digest = hash_256(b"apple-m5-boot-manifest", b"pcr-digest");
    engine.hw.hw_extend_pcr(3, &digest).unwrap();

    // Hardware attestation quote via SEP_OP_SIGN_QUOTE
    engine.measure_pcr(0, b"apple-iboot-stage2").unwrap();
    let q1 = engine.attest(&[0x12u8; 16]);
    assert!(engine.hw.last_quote_was_hw());
    let q2 = engine.attest(&[0x34u8; 16]);
    assert!(engine.hw.last_quote_was_hw());
    assert_ne!(q1.signature, q2.signature);

    stop.store(true, AtomicOrdering::Release);
    let trace = bg.join().unwrap();
    drop(mbox);

    assert!(trace.hello_acked);
    assert!(trace.epmap_acked);
    assert!(trace.iop_pwr_on_acked);
    assert_ne!(trace.buffer_response_iova, 0);
    assert!(trace.started_eps.contains(&RTKIT_EP_SYSLOG));
    assert!(trace.started_eps.contains(&EP_KEYSTORE));
    assert!(trace.started_eps.contains(&EP_ATTEST));
    assert!(trace.ops_seen.contains(&SEP_OP_GET_RANDOM));
    assert!(trace.ops_seen.contains(&SEP_OP_DERIVE_HUK));
    assert!(trace.ops_seen.contains(&SEP_OP_EXTEND_PCR));
    assert!(trace.ops_seen.contains(&SEP_OP_SIGN_QUOTE));
    assert!(trace.extended_pcrs.contains(&(3, digest)));
}

#[test]
fn apple_sep_engine_4class_fbe_vault_zeroization() {
    let mut engine = new_apple_sep_engine(None);
    // Honest offline capabilities: no hardware SEP or HW RNG
    assert!(!engine.capabilities().apple_sep_pac);
    assert!(!engine.capabilities().hw_rng);
    assert!(engine.capabilities().measured_boot);
    assert!(!engine.hw.huk_was_hw_derived());

    // Unlock user 1000 -> activates Class C (AFU) and Class A (Vault)
    engine
        .unlock_user(1000, b"apple-sep-biometric-secret")
        .unwrap();
    assert!(engine.key_for(ProtectionClass::DeviceD, 0).is_some());
    assert!(engine.key_for(ProtectionClass::UserAfuC, 1000).is_some());
    assert!(engine.key_for(ProtectionClass::UserVaultA, 1000).is_some());

    let mut vault_secret = *b"top-secret-vault-payload";
    let plaintext = vault_secret;
    engine
        .transform_fbe(ProtectionClass::UserVaultA, 1000, 99, &mut vault_secret)
        .unwrap();
    assert_ne!(vault_secret, plaintext);

    let mut afu_doc = *b"background-sync-notes";
    let afu_plain = afu_doc;
    engine
        .transform_fbe(ProtectionClass::UserAfuC, 1000, 100, &mut afu_doc)
        .unwrap();
    assert_ne!(afu_doc, afu_plain);

    // Lock screen -> immediately zeroizes Class A Vault key while keeping Class C alive
    assert!(engine.lock_user_vault(1000));
    assert!(engine.key_for(ProtectionClass::UserVaultA, 1000).is_none());
    assert!(engine.key_for(ProtectionClass::UserAfuC, 1000).is_some());

    // Vault access must now fail with HalError::Unsupported (EPERM)
    assert_eq!(
        engine.transform_fbe(ProtectionClass::UserVaultA, 1000, 99, &mut vault_secret),
        Err(HalError::Unsupported)
    );

    // Class C (AFU) still decrypts cleanly while locked
    engine
        .transform_fbe(ProtectionClass::UserAfuC, 1000, 100, &mut afu_doc)
        .unwrap();
    assert_eq!(afu_doc, afu_plain);

    // Re-unlocking user restores Class A key and decrypts original vault ciphertext
    engine
        .unlock_user(1000, b"apple-sep-biometric-secret")
        .unwrap();
    engine
        .transform_fbe(ProtectionClass::UserVaultA, 1000, 99, &mut vault_secret)
        .unwrap();
    assert_eq!(vault_secret, plaintext);
}

#[test]
fn apple_sep_reuses_shared_rtkit_crtp_registers_and_opcodes() {
    use kernel_driver_kit::rtkit_crtp;

    assert_eq!(SEP_AKF_A2I_CONTROL, rtkit_crtp::A2I_CONTROL);
    assert_eq!(SEP_AKF_I2A_CONTROL, rtkit_crtp::I2A_CONTROL);
    assert_eq!(SEP_AKF_A2I_SEND0, rtkit_crtp::A2I_SEND0);
    assert_eq!(SEP_AKF_A2I_SEND1, rtkit_crtp::A2I_SEND1);
    assert_eq!(SEP_AKF_I2A_RECV0, rtkit_crtp::I2A_RECV0);
    assert_eq!(SEP_AKF_I2A_RECV1, rtkit_crtp::I2A_RECV1);
    assert_eq!(AKF_CTRL_FULL, rtkit_crtp::CTRL_FULL);
    assert_eq!(AKF_CTRL_EMPTY, rtkit_crtp::CTRL_EMPTY);

    assert_eq!(RTKIT_EP_MGMT, rtkit_crtp::EP_MGMT);
    assert_eq!(RTKIT_EP_CRASHLOG, rtkit_crtp::EP_CRASHLOG);
    assert_eq!(RTKIT_EP_SYSLOG, rtkit_crtp::EP_SYSLOG);
    assert_eq!(RTKIT_EP_DEBUG, rtkit_crtp::EP_DEBUG);
    assert_eq!(RTKIT_EP_IOREPORT, rtkit_crtp::EP_IOREPORT);

    assert_eq!(RTKIT_MGMT_HELLO, rtkit_crtp::HELLO);
    assert_eq!(RTKIT_MGMT_HELLO_ACK, rtkit_crtp::HELLO_ACK);
    assert_eq!(RTKIT_MGMT_STARTEP, rtkit_crtp::STARTEP);
    assert_eq!(RTKIT_MGMT_IOP_PWR_STATE, rtkit_crtp::IOP_PWR_STATE);
    assert_eq!(RTKIT_MGMT_IOP_PWR_STATE_ACK, rtkit_crtp::IOP_PWR_STATE_ACK);
    assert_eq!(RTKIT_MGMT_EPMAP, rtkit_crtp::EPMAP);
    assert_eq!(RTKIT_MGMT_EPMAP_ACK, rtkit_crtp::EPMAP_ACK);
    assert_eq!(RTKIT_OP_BUFFER_REQUEST, rtkit_crtp::BUFFER_REQUEST);
    assert_eq!(RTKIT_OP_BUFFER_RESPONSE, rtkit_crtp::BUFFER_RESPONSE);
    assert_eq!(RTKIT_VERSION_12, rtkit_crtp::RTKIT_MAX_VERSION);
    assert_eq!(RTKIT_PWR_STATE_SLEEP, rtkit_crtp::RTKIT_PWR_STATE_SLEEP);
    assert_eq!(RTKIT_PWR_STATE_ON, rtkit_crtp::RTKIT_PWR_STATE_ON);

    assert_eq!(SEP_RTKIT_ENDPOINTS.len(), 3);
    assert!(SEP_RTKIT_ENDPOINTS.iter().any(|e| e.id == EP_KEYSTORE));
    assert!(SEP_RTKIT_ENDPOINTS.iter().any(|e| e.id == EP_ATTEST));
}
