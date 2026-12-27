use core::sync::atomic::{Ordering, fence};
use drv_sec_tpm2::*;
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::sec_crtp::{ProtectionClass, SecurityHw};
use kernel_hal::HalError;
use std::boxed::Box;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Barrier};
use std::thread;

#[repr(C, align(4096))]
struct MockCrbMmio {
    regs: [u8; 0x1000],
}

impl MockCrbMmio {
    fn new_boxed() -> Box<Self> {
        let mut b = Box::new(Self { regs: [0u8; 0x1000] });
        // CRB_INTF_ID: InterfaceType = 1 (CRB), InterfaceVersion = 1
        b.write32(CRB_INTF_ID as usize, 0x0000_0011);
        // Locality 0 starts unassigned until requested
        b.write32(CRB_LOC_STATE as usize, CRB_LOC_STATE_VALID);
        b
    }

    fn write32(&mut self, off: usize, val: u32) {
        let bytes = val.to_ne_bytes();
        self.regs[off..off + 4].copy_from_slice(&bytes);
    }
}

fn spawn_mock_tpm2(
    base: usize,
    startup_rc: u32,
    enable_nv_huk: bool,
) -> (Arc<AtomicBool>, Arc<Barrier>, thread::JoinHandle<std::vec::Vec<u32>>) {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let ready = Arc::new(Barrier::new(2));
    let ready_bg = Arc::clone(&ready);

    let handle = thread::spawn(move || {
        let m = MmioRegion::new(base as u64);
        let mut pcrs = [[0u8; 32]; 24];
        let mut cmd_log = std::vec::Vec::new();
        let mut rng_seq: u32 = 0xA55A_1234;
        ready_bg.wait();

        while !stop_bg.load(AtomicOrdering::Acquire) {
            // Handle locality request
            if (m.read32(CRB_LOC_CTRL) & CRB_LOC_CTRL_REQUEST_ACCESS) != 0 {
                m.write32(CRB_LOC_CTRL, 0);
                m.write32(CRB_LOC_STATE, CRB_LOC_STATE_VALID | CRB_LOC_STATE_ASSIGNED);
                fence(Ordering::SeqCst);
            }
            // Handle cmdReady request
            if (m.read32(CRB_CTRL_REQ) & CRB_CTRL_REQ_CMD_READY) != 0 {
                m.write32(CRB_CTRL_REQ, 0);
                fence(Ordering::SeqCst);
            }
            // Handle command execution
            if (m.read32(CRB_CTRL_START) & CRB_CTRL_START_EXEC) != 0 {
                fence(Ordering::SeqCst);
                let mut hdr_raw = [0u8; 10];
                for (i, b) in hdr_raw.iter_mut().enumerate() {
                    *b = m.read8(CRB_DATA_BUFFER + i as u64);
                }
                let hdr = Tpm2CmdHeader::from_be_bytes(&hdr_raw).unwrap();
                let cmd_len = (hdr.size as usize).min(CRB_DATA_BUFFER_LEN);
                let mut cmd = [0u8; 256];
                for i in 0..cmd_len.min(cmd.len()) {
                    cmd[i] = m.read8(CRB_DATA_BUFFER + i as u64);
                }
                cmd_log.push(hdr.code);

                let mut resp = [0u8; 256];
                let resp_len: usize = match hdr.code {
                    TPM_CC_STARTUP => {
                        let rh = Tpm2CmdHeader::new(TPM_ST_NO_SESSIONS, 10, startup_rc);
                        resp[0..10].copy_from_slice(&rh.to_be_bytes());
                        10
                    }
                    TPM_CC_SELF_TEST => {
                        let rc = if cmd[10] == 1 { TPM_RC_SUCCESS } else { 0x101 };
                        let rh = Tpm2CmdHeader::new(TPM_ST_NO_SESSIONS, 10, rc);
                        resp[0..10].copy_from_slice(&rh.to_be_bytes());
                        10
                    }
                    TPM_CC_GET_RANDOM => {
                        let req_bytes = u16::from_be_bytes([cmd[10], cmd[11]]) as usize;
                        let n = req_bytes.min(32);
                        let total = 12 + n;
                        let rh = Tpm2CmdHeader::new(
                            TPM_ST_NO_SESSIONS,
                            total as u32,
                            TPM_RC_SUCCESS,
                        );
                        resp[0..10].copy_from_slice(&rh.to_be_bytes());
                        resp[10..12].copy_from_slice(&(n as u16).to_be_bytes());
                        rng_seq = rng_seq.wrapping_add(1);
                        let rand = sha256_chunks(&[b"mock-tpm2-trng", &rng_seq.to_le_bytes()]);
                        resp[12..12 + n].copy_from_slice(&rand[..n]);
                        total
                    }
                    TPM_CC_PCR_EXTEND => {
                        let pcr_idx =
                            u32::from_be_bytes([cmd[10], cmd[11], cmd[12], cmd[13]]) as usize;
                        if pcr_idx < 24 && cmd_len >= 65 {
                            let mut digest = [0u8; 32];
                            digest.copy_from_slice(&cmd[33..65]);
                            pcrs[pcr_idx] = sha256_chunks(&[&pcrs[pcr_idx], &digest]);
                            let rh = Tpm2CmdHeader::new(TPM_ST_SESSIONS, 14, TPM_RC_SUCCESS);
                            resp[0..10].copy_from_slice(&rh.to_be_bytes());
                            resp[10..14].copy_from_slice(&0u32.to_be_bytes());
                            14
                        } else {
                            let rh = Tpm2CmdHeader::new(TPM_ST_NO_SESSIONS, 10, 0x1D5);
                            resp[0..10].copy_from_slice(&rh.to_be_bytes());
                            10
                        }
                    }
                    TPM_CC_PCR_READ => {
                        // Find first selected PCR bit in pcrSelect[3] at cmd[17..20]
                        let mut idx = 0usize;
                        for bit in 0..24usize {
                            if (cmd[17 + bit / 8] & (1u8 << (bit & 7))) != 0 {
                                idx = bit;
                                break;
                            }
                        }
                        // 10B hdr + 4B updateCtr + 4B selCount + (2B alg + 1B size + 3B sel) + 4B digCount + 2B digLen + 32B digest = 62B
                        let total = 62usize;
                        let rh = Tpm2CmdHeader::new(
                            TPM_ST_NO_SESSIONS,
                            total as u32,
                            TPM_RC_SUCCESS,
                        );
                        resp[0..10].copy_from_slice(&rh.to_be_bytes());
                        resp[10..14].copy_from_slice(&1u32.to_be_bytes()); // updateCounter
                        resp[14..18].copy_from_slice(&1u32.to_be_bytes()); // selCount=1
                        resp[18..20].copy_from_slice(&TPM_ALG_SHA256.to_be_bytes());
                        resp[20] = 3;
                        resp[21 + idx / 8] = 1u8 << (idx & 7);
                        resp[24..28].copy_from_slice(&1u32.to_be_bytes()); // digest count=1
                        resp[28..30].copy_from_slice(&32u16.to_be_bytes());
                        resp[30..62].copy_from_slice(&pcrs[idx]);
                        total
                    }
                    TPM_CC_NV_READ => {
                        if enable_nv_huk {
                            let total = 16 + 32;
                            let rh = Tpm2CmdHeader::new(
                                TPM_ST_SESSIONS,
                                total as u32,
                                TPM_RC_SUCCESS,
                            );
                            resp[0..10].copy_from_slice(&rh.to_be_bytes());
                            resp[10..14].copy_from_slice(&34u32.to_be_bytes()); // parameterSize
                            resp[14..16].copy_from_slice(&32u16.to_be_bytes());
                            let secret = sha256(b"mock-tpm2-nv-sealed-huk-secret");
                            resp[16..48].copy_from_slice(&secret);
                            total
                        } else {
                            // TPM_RC_HANDLE (0x18B) - NV index not defined, forcing SRK path
                            let rh =
                                Tpm2CmdHeader::new(TPM_ST_NO_SESSIONS, 10, 0x0000_018B);
                            resp[0..10].copy_from_slice(&rh.to_be_bytes());
                            10
                        }
                    }
                    TPM_CC_CREATE_PRIMARY => {
                        // 10B hdr + 4B handle + 4B paramSize + 2B outPublic.size(32) + 32B SRK unique pub
                        let total = 18 + 34;
                        let rh =
                            Tpm2CmdHeader::new(TPM_ST_SESSIONS, total as u32, TPM_RC_SUCCESS);
                        resp[0..10].copy_from_slice(&rh.to_be_bytes());
                        resp[10..14].copy_from_slice(&0x8000_0001u32.to_be_bytes());
                        resp[14..18].copy_from_slice(&34u32.to_be_bytes());
                        resp[18..20].copy_from_slice(&32u16.to_be_bytes());
                        let srk_pub = sha256(b"mock-tpm2-owner-primary-seed-srk-pub");
                        resp[20..52].copy_from_slice(&srk_pub);
                        total
                    }
                    TPM_CC_FLUSH_CONTEXT => {
                        let rh = Tpm2CmdHeader::new(TPM_ST_NO_SESSIONS, 10, TPM_RC_SUCCESS);
                        resp[0..10].copy_from_slice(&rh.to_be_bytes());
                        10
                    }
                    TPM_CC_QUOTE => {
                        // Extract 16B nonce from cmd[29..45]
                        let mut nonce = [0u8; 16];
                        nonce.copy_from_slice(&cmd[29..45]);
                        let quoted = sha256_chunks(&[b"TPMS_ATTEST", &pcrs[0], &nonce]);
                        let sig = sha256_chunks(&[b"TPM2_AK_SIG", &quoted, &nonce]);
                        // 10B hdr + 4B paramSize + 2B quoted.size(32) + 32B quoted + 2B sigAlg + 32B sig
                        let param_size = 2 + 32 + 2 + 32;
                        let total = 14 + param_size;
                        let rh =
                            Tpm2CmdHeader::new(TPM_ST_SESSIONS, total as u32, TPM_RC_SUCCESS);
                        resp[0..10].copy_from_slice(&rh.to_be_bytes());
                        resp[10..14].copy_from_slice(&(param_size as u32).to_be_bytes());
                        resp[14..16].copy_from_slice(&32u16.to_be_bytes());
                        resp[16..48].copy_from_slice(&quoted);
                        resp[48..50].copy_from_slice(&TPM_ALG_ECC.to_be_bytes());
                        resp[50..82].copy_from_slice(&sig);
                        total
                    }
                    _ => {
                        let rh = Tpm2CmdHeader::new(TPM_ST_NO_SESSIONS, 10, 0x0000_0143);
                        resp[0..10].copy_from_slice(&rh.to_be_bytes());
                        10
                    }
                };

                for i in 0..resp_len {
                    m.write8(CRB_DATA_BUFFER + i as u64, resp[i]);
                }
                fence(Ordering::SeqCst);
                m.write32(CRB_CTRL_START, 0);
                fence(Ordering::SeqCst);
            } else {
                core::hint::spin_loop();
                thread::yield_now();
            }
        }
        cmd_log
    });

    (stop, ready, handle)
}

#[test]
fn sha256_matches_nist_vector() {
    let digest = sha256(b"abc");
    assert_eq!(
        digest,
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad
        ]
    );
}

#[test]
fn tpm2_header_and_command_marshaling() {
    let startup = build_startup_clear();
    let hdr = Tpm2CmdHeader::from_be_bytes(&startup).unwrap();
    assert_eq!(hdr.tag, TPM_ST_NO_SESSIONS);
    assert_eq!(hdr.size, 12);
    assert_eq!(hdr.code, TPM_CC_STARTUP);
    assert_eq!(u16::from_be_bytes([startup[10], startup[11]]), TPM_SU_CLEAR);

    let st = build_self_test(true);
    let hdr = Tpm2CmdHeader::from_be_bytes(&st).unwrap();
    assert_eq!(hdr.tag, TPM_ST_NO_SESSIONS);
    assert_eq!(hdr.size, 11);
    assert_eq!(hdr.code, TPM_CC_SELF_TEST);
    assert_eq!(st[10], 1);

    let rng = build_get_random(32);
    let hdr = Tpm2CmdHeader::from_be_bytes(&rng).unwrap();
    assert_eq!(hdr.tag, TPM_ST_NO_SESSIONS);
    assert_eq!(hdr.size, 12);
    assert_eq!(hdr.code, TPM_CC_GET_RANDOM);
    assert_eq!(u16::from_be_bytes([rng[10], rng[11]]), 32);

    let digest = [0xABu8; 32];
    let ext = build_pcr_extend(7, &digest);
    let hdr = Tpm2CmdHeader::from_be_bytes(&ext).unwrap();
    assert_eq!(hdr.tag, TPM_ST_SESSIONS);
    assert_eq!(hdr.size, 65);
    assert_eq!(hdr.code, TPM_CC_PCR_EXTEND);
    assert_eq!(u32::from_be_bytes([ext[10], ext[11], ext[12], ext[13]]), 7);
    assert_eq!(u32::from_be_bytes([ext[14], ext[15], ext[16], ext[17]]), 9);
    assert_eq!(
        u32::from_be_bytes([ext[18], ext[19], ext[20], ext[21]]),
        TPM_RS_PW
    );
    assert_eq!(u16::from_be_bytes([ext[31], ext[32]]), TPM_ALG_SHA256);
    assert_eq!(&ext[33..65], &digest);

    let read = build_pcr_read(10);
    let hdr = Tpm2CmdHeader::from_be_bytes(&read).unwrap();
    assert_eq!(hdr.tag, TPM_ST_NO_SESSIONS);
    assert_eq!(hdr.size, 20);
    assert_eq!(hdr.code, TPM_CC_PCR_READ);
    assert_eq!(read[16], 3);
    assert_eq!(read[17], 0);
    assert_eq!(read[18], 1 << 2); // PCR 10 => byte 1, bit 2
    assert_eq!(read[19], 0);

    let srk = build_create_primary_srk();
    let hdr = Tpm2CmdHeader::from_be_bytes(&srk).unwrap();
    assert_eq!(hdr.tag, TPM_ST_SESSIONS);
    assert_eq!(hdr.size, 67);
    assert_eq!(hdr.code, TPM_CC_CREATE_PRIMARY);
    assert_eq!(
        u32::from_be_bytes([srk[10], srk[11], srk[12], srk[13]]),
        TPM_RH_OWNER
    );

    let nv = build_nv_read(TPM_NV_HUK_INDEX, 32, 0);
    let hdr = Tpm2CmdHeader::from_be_bytes(&nv).unwrap();
    assert_eq!(hdr.tag, TPM_ST_SESSIONS);
    assert_eq!(hdr.size, 35);
    assert_eq!(hdr.code, TPM_CC_NV_READ);

    let nonce = [0x42u8; 16];
    let quote = build_quote(0x00_00FF, &nonce);
    let hdr = Tpm2CmdHeader::from_be_bytes(&quote).unwrap();
    assert_eq!(hdr.tag, TPM_ST_SESSIONS);
    assert_eq!(hdr.size, 57);
    assert_eq!(hdr.code, TPM_CC_QUOTE);
    assert_eq!(u16::from_be_bytes([quote[27], quote[28]]), 16);
    assert_eq!(&quote[29..45], &nonce);
    assert_eq!(quote[54], 0xFF);
    assert_eq!(quote[55], 0x00);
    assert_eq!(quote[56], 0x00);
}

#[test]
fn tpm2_vtpm_honest_capabilities_and_reseedable_csprng() {
    let mut hw = Tpm2Hw::probe(None);
    assert!(!hw.is_hw_present());
    assert!(!hw.is_startup_ok());
    assert!(!hw.is_self_test_ok());
    assert!(!hw.is_rng_seeded());

    // Honest capabilities: no hardware TPM or hardware RNG when crb_virt is None!
    let caps = hw.hw_capabilities();
    assert!(!caps.hw_tpm2);
    assert!(!caps.hw_rng);
    assert!(caps.measured_boot);

    let cmd = build_startup_clear();
    let mut resp = [0u8; 32];
    assert_eq!(
        hw.submit_crb_command(&cmd, &mut resp),
        Err(HalError::Unsupported)
    );

    // Reseedable CSPRNG diverges cleanly when seeded with external entropy
    let r1 = hw.hw_random_32();
    hw.seed_entropy(b"boot-tsc-0x9f1234-rdseed-entropy");
    assert!(hw.is_rng_seeded());
    let r2 = hw.hw_random_32();
    let r3 = hw.hw_random_32();
    assert_ne!(r1, r2);
    assert_ne!(r2, r3);
    assert_ne!(r1, r3);
}

#[test]
fn tpm2_mock_crb_full_hardware_roundtrip() {
    let mmio = MockCrbMmio::new_boxed();
    let base = mmio.regs.as_ptr() as usize;
    // Tolerates TPM_RC_INITIALIZE (firmware already called TPM2_Startup) and uses SRK path
    let (stop, ready, bg) = spawn_mock_tpm2(base, TPM_RC_INITIALIZE, false);
    ready.wait();

    let mut engine = new_tpm2_engine(Some(base as u64));
    let caps = engine.capabilities();
    assert!(caps.hw_tpm2);
    assert!(caps.hw_rng);
    assert!(caps.measured_boot);
    assert!(engine.hw.is_hw_present());
    assert!(engine.hw.is_startup_ok());
    assert!(engine.hw.is_self_test_ok());
    assert!(engine.hw.is_rng_seeded());
    assert!(engine.hw.huk_was_hw_derived());

    // Real TPM2_GetRandom over CRB
    let rand1 = engine.hw.hw_random_32();
    let rand2 = engine.hw.hw_random_32();
    assert_ne!(rand1, [0u8; 32]);
    assert_ne!(rand1, rand2);

    // Real TPM2_PCR_Extend + TPM2_PCR_Read roundtrip
    let pcr0_before = engine.hw.pcr_read(0).unwrap();
    assert_eq!(pcr0_before, [0u8; 32]);
    let ext_digest = sha256(b"dinoforge-kernel-image-v2");
    engine.hw.hw_extend_pcr(0, &ext_digest).unwrap();
    let pcr0_after = engine.hw.pcr_read(0).unwrap();
    let expected_pcr0 = sha256_chunks(&[&[0u8; 32], &ext_digest]);
    assert_eq!(pcr0_after, expected_pcr0);

    // Real TPM2_Quote roundtrip
    let q1 = engine.attest(&[0x11u8; 16]);
    assert!(engine.hw.last_quote_was_hw());
    let q2 = engine.attest(&[0x22u8; 16]);
    assert!(engine.hw.last_quote_was_hw());
    assert_ne!(q1.signature, q2.signature);

    stop.store(true, AtomicOrdering::Release);
    let log = bg.join().unwrap();
    drop(mmio);

    // Verify every real TPM 2.0 command actually traversed CRB MMIO
    assert!(log.contains(&TPM_CC_STARTUP));
    assert!(log.contains(&TPM_CC_SELF_TEST));
    assert!(log.contains(&TPM_CC_GET_RANDOM));
    assert!(log.contains(&TPM_CC_NV_READ));
    assert!(log.contains(&TPM_CC_CREATE_PRIMARY));
    assert!(log.contains(&TPM_CC_FLUSH_CONTEXT));
    assert!(log.contains(&TPM_CC_PCR_EXTEND));
    assert!(log.contains(&TPM_CC_PCR_READ));
    assert!(log.contains(&TPM_CC_QUOTE));
}

#[test]
fn tpm2_mock_crb_nv_huk_and_startup_success() {
    let mmio = MockCrbMmio::new_boxed();
    let base = mmio.regs.as_ptr() as usize;
    // Cold boot TPM_RC_SUCCESS + NV-sealed HUK index present
    let (stop, ready, bg) = spawn_mock_tpm2(base, TPM_RC_SUCCESS, true);
    ready.wait();

    let mut hw = Tpm2Hw::probe(Some(base as u64));
    assert!(hw.is_hw_present());
    assert!(hw.is_startup_ok());
    assert!(hw.is_self_test_ok());

    let huk = hw.hw_derive_huk();
    assert!(hw.huk_was_hw_derived());
    assert_ne!(huk, [0u8; 32]);
    // Must NEVER be a hash of public CRB_INTF_ID
    let fake_id_hash = sha256(&0x0000_0011u32.to_le_bytes());
    assert_ne!(huk, fake_id_hash);

    stop.store(true, AtomicOrdering::Release);
    let log = bg.join().unwrap();
    drop(mmio);

    assert!(log.contains(&TPM_CC_STARTUP));
    assert!(log.contains(&TPM_CC_SELF_TEST));
    assert!(log.contains(&TPM_CC_NV_READ));
    assert!(!log.contains(&TPM_CC_CREATE_PRIMARY));
}

#[test]
fn tpm2_engine_pcr_measurement_and_4class_fbe() {
    let mut engine = new_tpm2_engine(None);
    // Software fallback must honestly report hw_tpm2 == false, hw_rng == false
    assert!(!engine.capabilities().hw_tpm2);
    assert!(!engine.capabilities().hw_rng);
    assert!(engine.capabilities().measured_boot);

    // PCR measurement updates PCR root and attestation quote
    let root0 = engine.pcr_root();
    let pcr0 = engine.measure_pcr(0, b"dinoforge-kernel-v1").unwrap();
    assert_ne!(pcr0, [0u8; 32]);
    let root1 = engine.pcr_root();
    assert_ne!(root0, root1);

    let quote = engine.attest(&[0x11u8; 16]);
    assert_eq!(quote.pcr_root, root1);
    assert!(quote.measured_boot);
    assert!(!engine.hw.last_quote_was_hw());

    // Class D (Device) is unlocked at boot
    let mut buf_d = *b"device-config-secret";
    let orig_d = buf_d;
    engine
        .transform_fbe(ProtectionClass::DeviceD, 0, 1, &mut buf_d)
        .unwrap();
    assert_ne!(buf_d, orig_d);
    engine
        .transform_fbe(ProtectionClass::DeviceD, 0, 1, &mut buf_d)
        .unwrap();
    assert_eq!(buf_d, orig_d);

    // Class S (Per-Service) starts locked, unlocks with binary hash
    let mut buf_s = *b"service-db-record";
    assert_eq!(
        engine.transform_fbe(ProtectionClass::ServiceS, 1, 2, &mut buf_s),
        Err(HalError::Unsupported)
    );
    engine.unlock_service_class_s(1, &[0x55u8; 32]).unwrap();
    engine
        .transform_fbe(ProtectionClass::ServiceS, 1, 2, &mut buf_s)
        .unwrap();
    assert_ne!(&buf_s, b"service-db-record");
    engine
        .transform_fbe(ProtectionClass::ServiceS, 1, 2, &mut buf_s)
        .unwrap();
    assert_eq!(&buf_s, b"service-db-record");

    // Class C (User AFU) & Class A (User Vault) unlock together; lock_user_vault zeroes ONLY Class A
    let mut buf_c = *b"user-afu-document";
    let mut buf_a = *b"user-vault-keymat";
    assert_eq!(
        engine.transform_fbe(ProtectionClass::UserAfuC, 1000, 3, &mut buf_c),
        Err(HalError::Unsupported)
    );
    assert_eq!(
        engine.transform_fbe(ProtectionClass::UserVaultA, 1000, 4, &mut buf_a),
        Err(HalError::Unsupported)
    );

    engine.unlock_user(1000, b"hunter2-dino").unwrap();
    assert_eq!(engine.unlocked_mask() & 0b1_1110, 0b1_1110);

    engine
        .transform_fbe(ProtectionClass::UserAfuC, 1000, 3, &mut buf_c)
        .unwrap();
    engine
        .transform_fbe(ProtectionClass::UserVaultA, 1000, 4, &mut buf_a)
        .unwrap();

    assert!(engine.lock_user_vault(1000));
    // Class A is now locked/zeroized
    assert_eq!(
        engine.transform_fbe(ProtectionClass::UserVaultA, 1000, 4, &mut buf_a),
        Err(HalError::Unsupported)
    );
    // Class C remains accessible after lock
    engine
        .transform_fbe(ProtectionClass::UserAfuC, 1000, 3, &mut buf_c)
        .unwrap();
    assert_eq!(&buf_c, b"user-afu-document");
}
