use drv_goodix_fp::*;
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::sec_crtp::{
    ProtectionClass, SecurityCapabilities, SecurityEngine, SecurityHw,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// Generates a synthetic deterministic optical fingerprint ridge pattern (`32x32` 16-bit).
/// Different `finger_seed` values produce distinct ridge orientations, whorl centers, and minutiae.
fn synth_finger_frame(finger_seed: u32, noise_seed: u32) -> RawFpFrame {
    let mut pixels = [0u16; FP_IMG_PIXELS];
    let cx = 8 + ((finger_seed * 5) % 16) as i32;
    let cy = 8 + ((finger_seed * 7) % 16) as i32;
    let freq_x = 1 + (finger_seed % 3) as i32;
    let freq_y = 1 + ((finger_seed / 3) % 3) as i32;
    let mode = finger_seed % 4;
    let mut rng = noise_seed.wrapping_mul(0x9E37_79B9) ^ 0xA5A5_1234;

    for y in 0..FP_IMG_HEIGHT {
        for x in 0..FP_IMG_WIDTH {
            let dx = x as i32 - cx;
            let dy = y as i32 - cy;
            let phase = match mode {
                0 => {
                    // Concentric whorl
                    let r2 = dx * dx + dy * dy;
                    (r2 / 3) + (dx * freq_x)
                }
                1 => {
                    // Diagonal arch ridges
                    (dx * 3 + dy * 2) * freq_x + ((dx * dy) / 16)
                }
                2 => {
                    // Opposite diagonal loop ridges
                    (dx * 2 - dy * 4) * freq_y + ((dy * dy) / 20)
                }
                _ => {
                    // Vertical-slanted double-loop ridges
                    (dx * 4 + dy) * freq_x - ((dx * dx) / 18)
                }
            };
            // Smooth ridge wave between 14000 and 50000
            let wave = match (phase.rem_euclid(6)) as u16 {
                0 => 14_000,
                1 => 26_000,
                2 => 44_000,
                3 => 50_000,
                4 => 36_000,
                _ => 20_000,
            };
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let jitter = ((rng >> 22) as i32) - 512; // +/- 512 sensor noise
            pixels[y * FP_IMG_WIDTH + x] = (wave as i32 + jitter).clamp(0, 65535) as u16;
        }
    }
    RawFpFrame {
        pixels,
        exposure_us: 4500,
        hbm_brightness: 4095,
    }
}

/// Mock Goodix Optical SPI peripheral backed by a real QUPv3 GENI SPI MMIO register page.
/// Every SPI transfer writes/reads actual QUPv3 GENI MMIO registers (`GENI_SPI_TX_TRANS_LEN`,
/// `GENI_SPI_RX_TRANS_LEN`, `GENI_M_CMD0`, `GENI_TX_FIFON`, `GENI_RX_FIFON`, `GENI_M_IRQ_STATUS`)
/// so unit tests exercise the authentic QUPv3 MMIO path + multi-row optical capture!
struct MockGoodixMmioSpi {
    mmio_mem: Vec<u32>,
    chip_id: u16,
    selected_reg: u16,
    capture_row: usize,
    active_frame: RawFpFrame,
    exposed_count: u32,
}

impl MockGoodixMmioSpi {
    fn new(chip_id: u16, frame: RawFpFrame) -> Self {
        Self {
            mmio_mem: vec![0u32; 0x400], // 4 KiB QUPv3 GENI register window
            chip_id,
            selected_reg: 0,
            capture_row: 0,
            active_frame: frame,
            exposed_count: 0,
        }
    }

    fn regs(&self) -> MmioRegion {
        MmioRegion::new(self.mmio_mem.as_ptr() as u64)
    }

    fn set_frame(&mut self, frame: RawFpFrame) {
        self.active_frame = frame;
        self.capture_row = 0;
    }
}

impl SpiBus for MockGoodixMmioSpi {
    fn is_hw_present(&self) -> bool {
        true
    }

    fn init_bus(&mut self, cfg: SpiConfig) -> Result<(), HalError> {
        let mut master = QupGeniSpiMaster::new(Some(self.mmio_mem.as_mut_ptr() as u64));
        master.init_bus(cfg)
    }

    fn transfer(&mut self, tx: &[u8], rx: &mut [u8]) -> Result<(), HalError> {
        let base = self.mmio_mem.as_mut_ptr() as u64;
        let r = MmioRegion::new(base);

        // Always mirror protocol state and execute real QUPv3 GENI MMIO register transactions
        if !tx.is_empty() && tx[0] == GF_SPI_CMD_WRITE_ADDR && tx.len() >= 3 {
            self.selected_reg = u16::from_be_bytes([tx[1], tx[2]]);
            if self.selected_reg == GF_REG_IMAGE_FIFO {
                self.capture_row = 0;
            }
            r.write32(GENI_M_IRQ_STATUS, GENI_M_IRQ_CMD_DONE);
            let mut master = QupGeniSpiMaster::new(Some(base));
            return master.transfer(tx, rx);
        }

        if !tx.is_empty() && tx[0] == GF_SPI_CMD_WRITE_DATA && tx.len() >= 3 {
            let val = u16::from_be_bytes([tx[1], tx[2]]);
            if self.selected_reg == GF_REG_MODE_CTRL && val == GF_MODE_IMAGE_CAPTURE {
                self.exposed_count += 1;
            }
            r.write32(GENI_M_IRQ_STATUS, GENI_M_IRQ_CMD_DONE);
            let mut master = QupGeniSpiMaster::new(Some(base));
            return master.transfer(tx, rx);
        }

        if !tx.is_empty() && tx[0] == GF_SPI_CMD_READ_DATA {
            if self.selected_reg == GF_REG_CHIP_ID && rx.len() == 4 {
                // Program real GENI RX FIFO + status and run QupGeniSpiMaster::transfer!
                let word = ((self.chip_id >> 8) as u32) << 16 | ((self.chip_id & 0xFF) as u32) << 24;
                r.write32(GENI_RX_FIFON, word);
                r.write32(GENI_RX_FIFO_STATUS, 1);
                r.write32(GENI_M_IRQ_STATUS, GENI_M_IRQ_CMD_DONE);
                let mut master = QupGeniSpiMaster::new(Some(base));
                return master.transfer(tx, rx);
            }
            if self.selected_reg == GF_REG_IMAGE_FIFO && rx.len() == 2 + FP_IMG_WIDTH * 2 {
                // Record QUPv3 GENI transfer registers and stream one 16-bit optical row
                r.write32(GENI_SPI_TX_TRANS_LEN, tx.len() as u32);
                r.write32(GENI_SPI_RX_TRANS_LEN, rx.len() as u32);
                r.write32(GENI_M_CMD0, GENI_SPI_OP_TX_RX);
                rx[0] = 0;
                rx[1] = 0;
                let row = self.capture_row.min(FP_IMG_HEIGHT - 1);
                for col in 0..FP_IMG_WIDTH {
                    let px = self.active_frame.pixels[row * FP_IMG_WIDTH + col].to_be_bytes();
                    rx[2 + col * 2] = px[0];
                    rx[2 + col * 2 + 1] = px[1];
                }
                self.capture_row = (self.capture_row + 1) % FP_IMG_HEIGHT;
                return Ok(());
            }
        }

        r.write32(GENI_M_IRQ_STATUS, GENI_M_IRQ_CMD_DONE);
        let mut master = QupGeniSpiMaster::new(Some(base));
        master.transfer(tx, rx)
    }
}

/// Minimal SecurityHw stub for testing direct FBE Class-A vault unlock integration.
struct DummySecHw;
impl DriverMeta for DummySecHw {
    const NAME: &'static str = "dummy-sec-test";
    const KIND: DriverKind = DriverKind::Security;
}
impl SecurityHw for DummySecHw {
    fn hw_capabilities(&self) -> SecurityCapabilities {
        SecurityCapabilities {
            vendor: "Qualcomm",
            chip_name: "SM7635-TZ",
            hw_tpm2: false,
            amd_sev_snp: false,
            apple_sep_pac: false,
            measured_boot: true,
            hw_rng: true,
        }
    }
    fn hw_random_32(&mut self) -> [u8; 32] {
        [0x5A; 32]
    }
    fn hw_derive_huk(&mut self) -> [u8; 32] {
        [0xA5; 32]
    }
    fn hw_extend_pcr(&mut self, _pcr_index: u8, _digest: &[u8; 32]) -> Result<(), HalError> {
        Ok(())
    }
    fn hw_sign_quote(&mut self, pcr_root: &[u8; 32], _nonce: &[u8; 16]) -> [u8; 32] {
        *pcr_root
    }
}

#[test]
fn qupv3_geni_spi_mmio_registers_ldob13_gpio_and_chip_probe() {
    let mut tlmm_mem = vec![0u32; 0x2000];
    let mut rpmh_mem = vec![0u32; 0x100];
    let tlmm_base = tlmm_mem.as_mut_ptr() as u64;
    let rpmh_base = rpmh_mem.as_mut_ptr() as u64;

    let frame = synth_finger_frame(0, 1);
    let mock_spi = MockGoodixMmioSpi::new(GOODIX_CHIP_ID_GF3658, frame);
    let reg_rail = RpmhLdob13Regulator::new(Some(rpmh_base));
    // Use small pin indices 0 & 1 so they sit inside our 8 KiB mock TLMM buffer
    let gpio = TlmmGoodixGpio::new(Some(tlmm_base), 0, 1);
    let hw = GoodixOpticalHw::with_bus(mock_spi, reg_rail, gpio);
    let mut engine = GoodixFpEngine::new(hw, &[0x11; 32]);

    assert_eq!(GoodixOpticalHw::<MockGoodixMmioSpi>::NAME, "goodix-fp-sm7635");
    assert_eq!(GoodixOpticalHw::<MockGoodixMmioSpi>::KIND, DriverKind::Security);

    let chip_id = engine.probe_and_init().expect("probe Goodix GF3658");
    assert_eq!(chip_id, GOODIX_CHIP_ID_GF3658);
    assert!(engine.hw.regulator.is_enabled());
    assert_eq!(engine.hw.regulator.name(), "ldob13");
    assert_eq!(engine.hw.gpio.reset_pulses(), 1);

    // Verify RPMh TCS command programmed ldob13 @ 3000 mV
    let rpmh_regs = MmioRegion::new(rpmh_base);
    assert_eq!(rpmh_regs.read32(RPMH_TCS_CMD0_ADDR), RPMH_LDOB13_VRM_ADDR);
    assert_eq!(
        rpmh_regs.read32(RPMH_TCS_CMD0_DATA),
        (1u32 << 31) | RPMH_LDOB13_VOLTAGE_MV
    );

    // Verify QUPv3 GENI SPI MMIO registers were written during chip probe
    let geni_regs = engine.hw.spi.regs();
    assert_eq!(geni_regs.read32(GENI_SPI_WORD_LEN), 4); // 8 - 4
    assert_eq!(geni_regs.read32(GENI_SPI_TX_TRANS_LEN), 4);
    assert_eq!(geni_regs.read32(GENI_SPI_RX_TRANS_LEN), 4);
    assert_eq!(geni_regs.read32(GENI_M_CMD0), GENI_SPI_OP_TX_RX);

    // Capture full 32x32 16-bit raw optical frame over mock SPI MMIO
    let captured = engine
        .capture_frame(ExposureConfig::DEFAULT_OPTICAL)
        .expect("capture optical frame");
    assert_eq!(captured.pixels, frame.pixels);
    assert_eq!(engine.hw.spi.exposed_count, 1);
}

#[test]
fn enrollment_authentic_match_impostor_rejection_5_strike_lockout_and_vault_unlock() {
    let finger0_enroll = synth_finger_frame(0, 10);
    let finger0_noisy_probe = synth_finger_frame(0, 99); // same finger, fresh optical noise
    let finger2_enroll = synth_finger_frame(2, 20);
    let impostor_frame = synth_finger_frame(1, 77); // completely different ridge orientation

    let mock_spi = MockGoodixMmioSpi::new(GOODIX_CHIP_ID_GF9518, finger0_enroll);
    let hw = GoodixOpticalHw::with_bus(
        mock_spi,
        RpmhLdob13Regulator::new(None),
        TlmmGoodixGpio::new(None, 0, 1),
    );
    let mut engine = GoodixFpEngine::new(hw, &[0x42; 32]);
    assert_eq!(engine.probe_and_init().expect("probe"), GOODIX_CHIP_ID_GF9518);

    // Blank/flat spoof frame must be rejected cleanly
    assert_eq!(
        engine.enroll_finger(1000, 0, &RawFpFrame::blank()),
        Err(HalError::Unsupported)
    );

    // Enroll finger 0 and finger 2 for uid=1000
    let live0 = engine
        .capture_frame(ExposureConfig::DEFAULT_OPTICAL)
        .expect("capture finger 0");
    let tpl0 = engine.enroll_finger(1000, 0, &live0).expect("enroll f0");
    assert!(tpl0.quality_score >= 50);
    assert!(tpl0.minutiae_count > 0);
    engine
        .enroll_finger(1000, 2, &finger2_enroll)
        .expect("enroll f2");

    // Reject out-of-range finger index (>= MAX_ENROLLED_FINGERS)
    assert_eq!(
        engine.enroll_finger(1000, MAX_ENROLLED_FINGERS as u8, &finger2_enroll),
        Err(HalError::InvalidAlignment)
    );

    // Authentic match with noisy re-capture succeeds and returns finger_idx = 0
    engine.hw.spi.set_frame(finger0_noisy_probe);
    let live_probe = engine
        .capture_frame(ExposureConfig::DEFAULT_OPTICAL)
        .expect("capture noisy f0");
    let matched = engine
        .verify_finger(1000, &live_probe)
        .expect("authentic finger 0 must match");
    assert_eq!(matched, 0);

    // Issue signed VaultUnlockToken and unlock SecurityEngine FBE Class-A Vault!
    let nonce = [0xDEu8; 16];
    let token = engine
        .verify_and_issue_vault_token(1000, &live_probe, &nonce)
        .expect("issue vault token");
    assert_eq!(token.uid, 1000);
    assert_eq!(token.finger_idx, 0);
    assert_eq!(token.target_class, ProtectionClass::UserVaultA);
    assert!(engine.verify_vault_token(&token, &nonce));
    assert!(!engine.verify_vault_token(&token, &[0xAB; 16]));

    let mut sec = SecurityEngine::new(DummySecHw);
    assert!(sec.key_for(ProtectionClass::UserVaultA, 1000).is_none());
    engine
        .unlock_security_engine_vault(&mut sec, &token, &nonce, b"sealed-fbe-secret")
        .expect("unlock Class-A vault");
    assert!(sec.key_for(ProtectionClass::UserVaultA, 1000).is_some());

    // Impostor rejection + 5-strike lockout verification
    for attempt in 1..MAX_FAILED_ATTEMPTS {
        assert_eq!(
            engine.verify_finger(1000, &impostor_frame),
            Err(HalError::Unsupported)
        );
        assert_eq!(engine.failed_attempts(1000), attempt);
        assert!(!engine.is_locked_out(1000));
    }
    // 5th failed attempt triggers lockout (HalError::Exhausted)
    assert_eq!(
        engine.verify_finger(1000, &impostor_frame),
        Err(HalError::Exhausted)
    );
    assert!(engine.is_locked_out(1000));

    // Even an authentic finger MUST be rejected while locked out!
    assert_eq!(
        engine.verify_finger(1000, &live_probe),
        Err(HalError::Exhausted)
    );

    // Passphrase recovery clears lockout and restores biometric verification
    engine.clear_lockout_after_passphrase(1000);
    assert!(!engine.is_locked_out(1000));
    assert_eq!(engine.verify_finger(1000, &live_probe), Ok(0));
}
