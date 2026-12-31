//! Deterministic host tests for Nintendo Switch 1 physical input drivers:
//! - Tegra210 I2C Normal & Packet Mode `I2C_CONFIG_LOAD` timeout propagation
//! - STMicroelectronics FingerTip S (`FTS4`, `0x49`) touch decoding, `GPIO_PX1` IRQ gating,
//!   and multi-event FIFO drain
//! - Switch 1 console buttons (`Power` GPIO_X5/MAX77620, `Vol+` GPIO_X6, `Vol-` GPIO_X7)
//!   with initial baseline capture and 20 ms multi-sample debouncing
//! - Switch 1 Joy-Con Rail wired handshake & `0x30` HID -> `InputEventAbi` translation

use drv_touch_hid::*;
use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::HalError;
use std::collections::VecDeque;
use std::sync::Mutex;

static MMIO_TEST_LOCK: Mutex<()> = Mutex::new(());

#[derive(Default)]
struct MockTegraI2cState {
    base: u64,
    auto_clear_cfg: bool,
    tx_count: usize,
    rx_words: VecDeque<u32>,
    tx_phase_len: u32,
    pkt_go_seen: bool,
    normal_go_seen: bool,
    next_normal_read_word: Option<u32>,
    fts4_fifo_replies: VecDeque<[u8; 8]>,
    fts4_chip_id_served: bool,
    fts4_ready_served: bool,
    last_tx_bytes: Vec<u8>,
    tx_fifo_stage: usize,
    tx_payload_bytes_expected: usize,
}

static MOCK_I2C: Mutex<MockTegraI2cState> = Mutex::new(MockTegraI2cState {
    base: 0,
    auto_clear_cfg: false,
    tx_count: 0,
    rx_words: VecDeque::new(),
    tx_phase_len: 0,
    pkt_go_seen: false,
    normal_go_seen: false,
    next_normal_read_word: None,
    fts4_fifo_replies: VecDeque::new(),
    fts4_chip_id_served: false,
    fts4_ready_served: false,
    last_tx_bytes: Vec::new(),
    tx_fifo_stage: 0,
    tx_payload_bytes_expected: 0,
});

unsafe fn mock_rd8(a: u64) -> u8 {
    unsafe { core::ptr::read_volatile(a as *const u8) }
}
unsafe fn mock_wr8(a: u64, v: u8) {
    unsafe { core::ptr::write_volatile(a as *mut u8, v) }
}
unsafe fn mock_rd16(a: u64) -> u16 {
    unsafe { core::ptr::read_volatile(a as *const u16) }
}
unsafe fn mock_wr16(a: u64, v: u16) {
    unsafe { core::ptr::write_volatile(a as *mut u16, v) }
}
unsafe fn mock_rd64(a: u64) -> u64 {
    unsafe { core::ptr::read_volatile(a as *const u64) }
}
unsafe fn mock_wr64(a: u64, v: u64) {
    unsafe { core::ptr::write_volatile(a as *mut u64, v) }
}

unsafe fn mock_rd32(a: u64) -> u32 {
    let mut st = MOCK_I2C.lock().unwrap();
    if st.base != 0 && a >= st.base && a < st.base + 0x100 {
        let off = a - st.base;
        if off == TEGRA_I2C_PKT_XFER_STATUS {
            return st.tx_phase_len << 4;
        }
        if off == TEGRA_I2C_FIFO_STATUS {
            return if st.rx_words.is_empty() { 0 } else { 1 };
        }
        if off == TEGRA_I2C_RX_FIFO {
            return st.rx_words.pop_front().unwrap_or(0);
        }
        if off == TEGRA_I2C_CMD_DATA1
            && let Some(word) = st.next_normal_read_word.take()
        {
            return word;
        }
    }
    drop(st);
    unsafe { core::ptr::read_volatile(a as *const u32) }
}

unsafe fn mock_wr32(a: u64, v: u32) {
    let mut st = MOCK_I2C.lock().unwrap();
    let mut eff = v;
    if st.base != 0 && a >= st.base && a < st.base + 0x100 {
        let off = a - st.base;
        if off == TEGRA_I2C_CONFIG_LOAD && st.auto_clear_cfg {
            eff = v & !TEGRA_I2C_CFG_LOAD_MSTR;
        } else if off == TEGRA_I2C_CNFG {
            if (v & TEGRA_I2C_NORMAL_MODE_GO) != 0 {
                st.normal_go_seen = true;
                st.tx_count += 1;
            }
            if (v & TEGRA_I2C_PACKET_MODE_GO) != 0 {
                st.pkt_go_seen = true;
                st.tx_count += 1;
                st.tx_fifo_stage = 0;
                st.last_tx_bytes.clear();
            }
        } else if off == TEGRA_I2C_TX_FIFO {
            match st.tx_fifo_stage {
                0 => st.tx_fifo_stage = 1,
                1 => {
                    st.tx_phase_len = v & 0xFFF;
                    st.tx_payload_bytes_expected = (st.tx_phase_len as usize) + 1;
                    st.tx_fifo_stage = 2;
                }
                2 => {
                    if (v & TEGRA_I2C_HDR_READ) != 0 {
                        // Queue simulated FTS4 response words based on last TX command
                        st.rx_words.clear();
                        let reply: Vec<u8> = match st.last_tx_bytes.as_slice() {
                            [0xB6, 0x00, 0x04] => {
                                st.fts4_chip_id_served = true;
                                vec![0x00, 0x36, 0x70, 0x01, 0x02, 0x00, 0x00]
                            }
                            [0xB6, 0x00, 0x02] => vec![0x00, 0x00, 0x00, 0x36, 0x70, 0x00, 0x00],
                            [0xB6, 0x00, 0x23] => {
                                if !st.fts4_ready_served {
                                    vec![0x00, 0x02] // 1 pending event (controller ready)
                                } else {
                                    vec![0x00, 0x00]
                                }
                            }
                            [0x85] => {
                                if !st.fts4_ready_served {
                                    st.fts4_ready_served = true;
                                    vec![FTS4_EV_CONTROLLER_READY, 0, 0, 0, 0, 0, 0, 0]
                                } else if let Some(ev) = st.fts4_fifo_replies.pop_front() {
                                    ev.to_vec()
                                } else {
                                    vec![FTS4_EV_NO_EVENT; 8]
                                }
                            }
                            _ => vec![0u8; st.tx_payload_bytes_expected],
                        };
                        for chunk in reply.chunks(4) {
                            let mut w = 0u32;
                            for (i, &b) in chunk.iter().enumerate() {
                                w |= (b as u32) << (i * 8);
                            }
                            st.rx_words.push_back(w);
                        }
                        st.tx_fifo_stage = 0;
                    } else {
                        st.tx_fifo_stage = 3;
                    }
                }
                _ => {
                    for i in 0..4 {
                        if st.last_tx_bytes.len() < st.tx_payload_bytes_expected {
                            st.last_tx_bytes.push(((v >> (i * 8)) & 0xFF) as u8);
                        }
                    }
                    if st.last_tx_bytes.len() >= st.tx_payload_bytes_expected {
                        st.tx_fifo_stage = 0;
                    }
                }
            }
        }
    }
    drop(st);
    unsafe { core::ptr::write_volatile(a as *mut u32, eff) };
}

struct MockI2cGuard;
impl MockI2cGuard {
    fn install(base: u64, auto_clear_cfg: bool) -> (std::sync::MutexGuard<'static, ()>, Self) {
        let g = MMIO_TEST_LOCK.lock().unwrap();
        {
            let mut st = MOCK_I2C.lock().unwrap();
            *st = MockTegraI2cState::default();
            st.base = base;
            st.auto_clear_cfg = auto_clear_cfg;
        }
        kernel_hal::register_mmio_ops(kernel_hal::MmioOps {
            read8: mock_rd8,
            write8: mock_wr8,
            read16: mock_rd16,
            write16: mock_wr16,
            read32: mock_rd32,
            write32: mock_wr32,
            read64: mock_rd64,
            write64: mock_wr64,
        });
        (g, Self)
    }
}
impl Drop for MockI2cGuard {
    fn drop(&mut self) {
        {
            let mut st = MOCK_I2C.lock().unwrap();
            st.base = 0;
        }
        kernel_hal::clear_mmio_ops();
    }
}

#[test]
fn stm_fts4_decodes_enter_motion_leave_and_edge_compensation() {
    let mut engine = new_stm_fts4_engine(None, TegraTouchAuxMmio::default(), 1280, 720);

    let raw_enter = [
        (0u8 << 4) | FTS4_EV_MULTI_TOUCH_ENTER,
        (640u16 >> 4) as u8,
        (360u16 >> 4) as u8,
        (((640u16 & 0x0F) as u8) << 4) | ((360u16 & 0x0F) as u8),
        0x20,
        0x00,
        0x10,
        0x00,
    ];
    let dec = StmFts4TouchHw::decode_event(&raw_enter);
    let frame_down = engine.hw.apply_event(dec).expect("enter produces frame");
    assert_eq!(frame_down.count, 1);
    let (ev_down, _) = engine.process_frame(&frame_down);
    let ev_down = ev_down.expect("TouchDown event");
    assert_eq!(ev_down.kind, INPUT_KIND_TOUCH_DOWN);
    assert!((600..=680).contains(&ev_down.a));
    assert!((320..=400).contains(&ev_down.b));

    assert_eq!(StmFts4TouchHw::compensate_coords(0, 0), (0, 0));
    assert_eq!(StmFts4TouchHw::compensate_coords(1279, 719), (1279, 719));

    let raw_palm = [
        (0u8 << 4) | FTS4_EV_MULTI_TOUCH_MOTION,
        (640u16 >> 4) as u8,
        (360u16 >> 4) as u8,
        0x00,
        0xFF,
        0x0F,
        0x10,
        0x00,
    ];
    match StmFts4TouchHw::decode_event(&raw_palm) {
        Fts4DecodedEvent::Contact { palm, .. } => assert!(palm),
        other => panic!("expected palm contact, got {:?}", other),
    }

    let raw_leave = [FTS4_EV_MULTI_TOUCH_LEAVE, 0, 0, 0, 0, 0, 0, 0];
    let frame_up = engine
        .hw
        .apply_event(StmFts4TouchHw::decode_event(&raw_leave))
        .expect("leave produces empty frame");
    assert_eq!(frame_up.count, 0);
    let (ev_up, gesture) = engine.process_frame(&frame_up);
    assert_eq!(ev_up.expect("TouchUp").kind, INPUT_KIND_TOUCH_UP);
    assert!(matches!(gesture, TouchGesture::Tap { .. }));
}

#[test]
fn stm_fts4_touch_int_gating_skips_idle_i2c_and_drains_fifo_on_active_low_irq() {
    let mut i2c3 = vec![0u32; 0x100 / 4];
    let mut gpio = vec![0u32; 0x600 / 4];
    let mut pinmux = vec![0u32; 0x300 / 4];
    // Pre-populate GPIO_X OE=all outputs, OUT=sentinel, IN=all HIGH (idle, no IRQ)
    gpio[(TEGRA_GPIO_X_OE / 4) as usize] = 0xFFFF_FFFF;
    gpio[(TEGRA_GPIO_X_OUT / 4) as usize] = 0xA5A5_A5A5;
    gpio[(TEGRA_GPIO_X_IN / 4) as usize] = 0xFFFF_FFFF;

    let i2c_base = i2c3.as_mut_ptr() as u64;
    let gpio_base = gpio.as_mut_ptr() as u64;
    let pinmux_base = pinmux.as_mut_ptr() as u64;
    let _guard = MockI2cGuard::install(i2c_base, true);

    let aux = TegraTouchAuxMmio {
        car_base: None,
        pinmux_base: Some(pinmux_base),
        gpio_base: Some(gpio_base),
        pmic_i2c5_base: None,
        timer_base: None,
    };
    let mut engine = new_stm_fts4_engine(Some(i2c_base), aux, 1280, 720);
    engine.hw.init_hardware().expect("FTS4 init_hardware");
    assert!(engine.hw.is_online());
    assert_eq!(engine.hw.chip_id(), FTS4_CHIP_ID_EXPECTED);

    // Verify GPIO_PX1 configured safely as input (OE bit 1 cleared, CNF bit 1 set, OUT untouched)
    assert_eq!(gpio[(TEGRA_GPIO_X_OE / 4) as usize] & TEGRA_GPIO_X1_TOUCH_INT_BIT, 0);
    assert_ne!(gpio[(TEGRA_GPIO_X_CNF / 4) as usize] & TEGRA_GPIO_X1_TOUCH_INT_BIT, 0);
    assert_eq!(gpio[(TEGRA_GPIO_X_OUT / 4) as usize], 0xA5A5_A5A5);
    assert_eq!(pinmux[(0x220 / 4) as usize], 0x0058);

    // Reset TX counter and verify idle TOUCH_INT == HIGH skips I2C3 completely
    MOCK_I2C.lock().unwrap().tx_count = 0;
    assert_eq!(engine.poll_at(10_000_000).unwrap().0, None);
    assert_eq!(engine.poll_at(50_000_000).unwrap().0, None);
    assert_eq!(
        MOCK_I2C.lock().unwrap().tx_count,
        0,
        "idle TOUCH_INT == HIGH must not issue I2C3 transactions"
    );

    // Assert active-low TOUCH_INT (bit 1 = 0) with queued Enter + Motion + Leave burst
    let ev_enter = [
        FTS4_EV_MULTI_TOUCH_ENTER,
        (640u16 >> 4) as u8,
        (360u16 >> 4) as u8,
        (((640u16 & 0x0F) as u8) << 4) | ((360u16 & 0x0F) as u8),
        0x20,
        0x00,
        0x10,
        0x00,
    ];
    let ev_leave = [FTS4_EV_MULTI_TOUCH_LEAVE, 0, 0, 0, 0, 0, 0, 0];
    {
        let mut st = MOCK_I2C.lock().unwrap();
        st.fts4_fifo_replies.push_back(ev_enter);
        st.fts4_fifo_replies.push_back(ev_leave);
        st.fts4_fifo_replies.push_back([FTS4_EV_NO_EVENT; 8]);
    }
    gpio[(TEGRA_GPIO_X_IN / 4) as usize] &= !TEGRA_GPIO_X1_TOUCH_INT_BIT;

    let (down, _) = engine.poll_at(55_000_000).unwrap();
    let down = down.expect("active-low TOUCH_INT must trigger FIFO drain and TouchDown");
    assert_eq!(down.kind, INPUT_KIND_TOUCH_DOWN);
    assert!(MOCK_I2C.lock().unwrap().tx_count > 0);

    // Second poll emits preserved Leave (TouchUp + Tap) without losing rapid Enter->Leave
    gpio[(TEGRA_GPIO_X_IN / 4) as usize] |= TEGRA_GPIO_X1_TOUCH_INT_BIT;
    let (up, gesture) = engine.poll_at(56_000_000).unwrap();
    assert_eq!(up.expect("TouchUp").kind, INPUT_KIND_TOUCH_UP);
    assert!(matches!(gesture, TouchGesture::Tap { .. }));
}

#[test]
fn switch1_console_buttons_debounce_baseline_and_simultaneous_mock_mmio() {
    let _lock = MMIO_TEST_LOCK.lock().unwrap();
    kernel_hal::clear_mmio_ops();

    // 1. Detached (None) stays idle
    let mut detached = SwitchConsoleButtonsHw::new(None, None);
    assert!(detached.poll_event(1_000_000).is_none());
    assert!(detached.poll_event(50_000_000).is_none());

    // 2. Live mock-MMIO GPIO: Vol+ held at boot emits 0 phantom press events; OUT untouched
    let mut gpio = vec![0u32; 0x600 / 4];
    gpio[(TEGRA_GPIO_X_OE / 4) as usize] = 0xFFFF_FFFF;
    gpio[(TEGRA_GPIO_X_OUT / 4) as usize] = 0xCAFE_BABE;
    // Active-low: Vol+ (bit 6) held LOW at boot; Power (bit 5) and Vol- (bit 7) HIGH
    let all_released = TEGRA_GPIO_X5_POWER_BIT | TEGRA_GPIO_X6_VOL_UP_BIT | TEGRA_GPIO_X7_VOL_DOWN_BIT;
    gpio[(TEGRA_GPIO_X_IN / 4) as usize] = all_released & !TEGRA_GPIO_X6_VOL_UP_BIT;

    let mut btns = SwitchConsoleButtonsHw::new(Some(gpio.as_mut_ptr() as u64), None);
    assert!(btns.poll_event(1_000_000).is_none(), "initial baseline capture must emit 0 events");
    assert!(btns.poll_event(30_000_000).is_none(), "held boot button must emit 0 phantom presses");

    // Verify safe input config: OE bits 5/6/7 cleared, CNF bits 5/6/7 set, OUT untouched
    assert_eq!(gpio[(TEGRA_GPIO_X_OE / 4) as usize] & all_released, 0);
    assert_eq!(gpio[(TEGRA_GPIO_X_CNF / 4) as usize] & all_released, all_released);
    assert_eq!(gpio[(TEGRA_GPIO_X_OUT / 4) as usize], 0xCAFE_BABE);

    // Release Vol+ cleanly (>= 20 ms) -> emits VolUp Release
    gpio[(TEGRA_GPIO_X_IN / 4) as usize] = all_released;
    assert!(btns.poll_event(40_000_000).is_none());
    assert!(btns.poll_event(55_000_000).is_none(), "< 20 ms must not settle");
    let rel = btns.poll_event(60_000_000).expect("VolUp release at 20 ms");
    assert_eq!(rel.kind, INPUT_KIND_HW_BUTTON);
    assert_eq!(rel.a, HW_BTN_VOL_UP);
    assert_eq!(rel.b, HW_BTN_ACTION_RELEASE);

    // 3. Contact bounce (< 20 ms) emits 0 events
    gpio[(TEGRA_GPIO_X_IN / 4) as usize] = all_released & !TEGRA_GPIO_X7_VOL_DOWN_BIT;
    assert!(btns.poll_event(100_000_000).is_none());
    assert!(btns.poll_event(115_000_000).is_none());
    gpio[(TEGRA_GPIO_X_IN / 4) as usize] = all_released; // bounced back before 20 ms
    assert!(btns.poll_event(118_000_000).is_none());
    assert!(btns.poll_event(150_000_000).is_none(), "bounced contact must emit 0 events");

    // 4. Simultaneous active-low presses on Power (PX5) and Vol- (PX7) >= 20 ms emit both presses
    gpio[(TEGRA_GPIO_X_IN / 4) as usize] =
        all_released & !(TEGRA_GPIO_X5_POWER_BIT | TEGRA_GPIO_X7_VOL_DOWN_BIT);
    assert!(btns.poll_event(200_000_000).is_none());
    assert!(btns.poll_event(219_999_999).is_none());
    let p1 = btns.poll_event(220_000_000).expect("Power press");
    assert_eq!((p1.kind, p1.a, p1.b), (INPUT_KIND_HW_BUTTON, HW_BTN_POWER, HW_BTN_ACTION_PRESS));
    let p2 = btns.poll_event(220_000_000).expect("VolDown press");
    assert_eq!((p2.kind, p2.a, p2.b), (INPUT_KIND_HW_BUTTON, HW_BTN_VOL_DOWN, HW_BTN_ACTION_PRESS));
    assert!(btns.poll_event(221_000_000).is_none());

    // 5. Sustained release >= 20 ms emits both Release edges
    gpio[(TEGRA_GPIO_X_IN / 4) as usize] = all_released;
    assert!(btns.poll_event(300_000_000).is_none());
    let r1 = btns.poll_event(320_000_000).expect("Power release");
    assert_eq!((r1.kind, r1.a, r1.b), (INPUT_KIND_HW_BUTTON, HW_BTN_POWER, HW_BTN_ACTION_RELEASE));
    let r2 = btns.poll_event(320_000_000).expect("VolDown release");
    assert_eq!((r2.kind, r2.a, r2.b), (INPUT_KIND_HW_BUTTON, HW_BTN_VOL_DOWN, HW_BTN_ACTION_RELEASE));
}

#[test]
fn switch1_console_buttons_pmic_i2c5_power_button_throttled_for_erista_mariko() {
    let mut gpio = vec![0u32; 0x600 / 4];
    let mut i2c5 = vec![0u32; 0x100 / 4];
    let all_released =
        TEGRA_GPIO_X5_POWER_BIT | TEGRA_GPIO_X6_VOL_UP_BIT | TEGRA_GPIO_X7_VOL_DOWN_BIT;
    gpio[(TEGRA_GPIO_X_IN / 4) as usize] = all_released; // GPIO_PX5 stays HIGH (Erista/Mariko)

    let i2c5_base = i2c5.as_mut_ptr() as u64;
    let _guard = MockI2cGuard::install(i2c5_base, true);

    let mut btns = SwitchConsoleButtonsHw::new(Some(gpio.as_mut_ptr() as u64), Some(i2c5_base));

    // Initial baseline at t = 1ms with EN0 = 0 (released)
    MOCK_I2C.lock().unwrap().next_normal_read_word = Some(0);
    assert!(btns.poll_event(1_000_000).is_none());
    let tx_after_baseline = MOCK_I2C.lock().unwrap().tx_count;
    assert!(tx_after_baseline > 0);

    // Poll before 50 ms throttle window must NOT touch I2C5
    MOCK_I2C.lock().unwrap().next_normal_read_word = Some(MAX77620_ONOFFSTAT_EN0 as u32);
    assert!(btns.poll_event(30_000_000).is_none());
    assert_eq!(MOCK_I2C.lock().unwrap().tx_count, tx_after_baseline);

    // At t = 55 ms (>= 50 ms), I2C5 polls MAX77620_ONOFFSTAT and sees EN0 pressed -> candidate starts
    assert!(btns.poll_event(55_000_000).is_none());
    assert!(MOCK_I2C.lock().unwrap().tx_count > tx_after_baseline);

    // At t = 75 ms (20 ms debounce elapsed), emits Power Press
    let pwr = btns.poll_event(75_000_000).expect("Power press via MAX77620 EN0");
    assert_eq!((pwr.kind, pwr.a, pwr.b), (INPUT_KIND_HW_BUTTON, HW_BTN_POWER, HW_BTN_ACTION_PRESS));
}

#[test]
fn tegra_i2c_config_load_timeout_aborts_before_go_and_clear_succeeds() {
    // 1. Stuck I2C_CONFIG_LOAD (bit 0 stays 1 in plain RAM): every path returns Exhausted
    //    and NEVER asserts NORMAL_MODE_GO or PACKET_MODE_GO in I2C_CNFG.
    {
        let _lock = MMIO_TEST_LOCK.lock().unwrap();
        kernel_hal::clear_mmio_ops();
        let mut regs_mem = vec![0u32; 0x100 / 4];
        let r = MmioRegion::new(regs_mem.as_mut_ptr() as u64);

        assert_eq!(tegra_i2c_init(r), Err(HalError::Exhausted));
        assert_ne!(regs_mem[(TEGRA_I2C_CONFIG_LOAD / 4) as usize] & TEGRA_I2C_CFG_LOAD_MSTR, 0);

        assert_eq!(tegra_i2c_send_normal(r, 0x3C, &[0x15]), Err(HalError::Exhausted));
        assert_eq!(
            regs_mem[(TEGRA_I2C_CNFG / 4) as usize] & TEGRA_I2C_NORMAL_MODE_GO,
            0,
            "NORMAL_MODE_GO must never be set on config-load timeout"
        );

        let mut rx1 = [0u8; 1];
        assert_eq!(tegra_i2c_recv_normal(r, 0x3C, &mut rx1), Err(HalError::Exhausted));
        assert_eq!(regs_mem[(TEGRA_I2C_CNFG / 4) as usize] & TEGRA_I2C_NORMAL_MODE_GO, 0);

        let mut rx8 = [0u8; 8];
        assert_eq!(
            tegra_i2c_xfer_packet(r, FTS4_I2C_ADDR, &[FTS4_CMD_READ_ONE_EVENT], &mut rx8),
            Err(HalError::Exhausted)
        );
        assert_eq!(
            regs_mem[(TEGRA_I2C_CNFG / 4) as usize] & TEGRA_I2C_PACKET_MODE_GO,
            0,
            "PACKET_MODE_GO must never be set on config-load timeout"
        );
    }

    // 2. When I2C_CONFIG_LOAD clears and I2C_STATUS is idle (0), send_normal writes addr, data,
    //    and NORMAL_MODE_GO cleanly.
    let mut regs_mem = vec![0u32; 0x100 / 4];
    let base = regs_mem.as_mut_ptr() as u64;
    let r = MmioRegion::new(base);
    let _guard = MockI2cGuard::install(base, true);

    assert_eq!(tegra_i2c_init(r), Ok(()));
    assert_eq!(tegra_i2c_send_normal(r, 0x3C, &[0x27, 0xF2]), Ok(()));
    assert_eq!(regs_mem[(TEGRA_I2C_CMD_ADDR0 / 4) as usize], (0x3Cu32) << 1);
    assert_eq!(regs_mem[(TEGRA_I2C_CMD_DATA1 / 4) as usize], 0x0000_F227);
    assert_ne!(regs_mem[(TEGRA_I2C_CNFG / 4) as usize] & TEGRA_I2C_NORMAL_MODE_GO, 0);
}

#[test]
fn switch1_joycon_wired_handshake_and_hid_report_translation() {
    let mut jc = SwitchJoyConRailHw::new(None, None, TegraRailAuxMmio::default(), 1280, 720);
    assert!(!jc.right_connected());

    let mut pkt = [0u8; 32];
    pkt[0..3].copy_from_slice(&[0x19, 0x81, 0x03]);
    pkt[5] = 0xA5;
    jc.process_wired_reply(false, &pkt[..12], 1000);

    pkt[5] = 0x94;
    pkt[6] = 0x01;
    pkt[9] = 0x00;
    pkt[12] = 0x02;
    jc.process_wired_reply(false, &pkt[..19], 2000);

    pkt[6] = 0x20;
    jc.process_wired_reply(false, &pkt[..12], 3000);

    pkt[6] = 0x11;
    pkt[9] = 0x0F;
    jc.process_wired_reply(false, &pkt[..12], 4000);

    pkt[6] = 0x10;
    pkt[9] = 0x00;
    jc.process_wired_reply(false, &pkt[..12], 5000);

    pkt[6] = 0x12;
    jc.process_wired_reply(false, &pkt[..12], 6000);
    assert!(jc.right_connected());

    let mut hid_r = [0u8; 24];
    hid_r[0..3].copy_from_slice(&[0x19, 0x81, 0x03]);
    hid_r[5] = 0x92;
    hid_r[12] = 0x30;
    hid_r[15] = 1 << 3; // A button
    jc.process_wired_reply(false, &hid_r, 7000);

    let click_ev = jc
        .poll_input_event(20_000_000)
        .expect("A button -> left mouse down");
    assert_eq!(click_ev.kind, 5);
    assert_eq!(click_ev.a, 1);
    assert_eq!(click_ev.b, 1);

    let mut hid_l = [0u8; 24];
    hid_l[0..3].copy_from_slice(&[0x19, 0x81, 0x03]);
    hid_l[5] = 0x92;
    hid_l[12] = 0x30;
    hid_l[17] = 1 << 2; // BTN_RIGHT
    hid_l[18] = 0x00;
    hid_l[19] = 0x08;
    hid_l[20] = 0x80;
    jc.process_wired_reply(true, &hid_l, 8000);

    let move_ev = jc
        .poll_input_event(40_000_000)
        .expect("D-pad right -> MouseMove");
    assert_eq!(move_ev.kind, 4);
    assert!(move_ev.a > 640);
}

#[test]
fn switch1_joycon_stick_auto_calibrates_off_center_and_blocks_upward_drift() {
    let mut jc = SwitchJoyConRailHw::new(None, None, TegraRailAuxMmio::default(), 1280, 720);

    let make_left_hid = |rpt_id: u8, lx: u16, ly: u16| -> [u8; 24] {
        let mut p = [0u8; 24];
        p[0..3].copy_from_slice(&[0x19, 0x81, 0x03]);
        p[5] = 0x92;
        p[12] = rpt_id;
        let enc = encode_stick_12bit(lx, ly);
        p[18..21].copy_from_slice(&enc);
        p
    };

    // 1. Bogus report ID 0x00 and all-zero / all-0xFFF uninitialized stick samples must NOT move cursor
    jc.process_wired_reply(true, &make_left_hid(0x00, 0, 0), 1_000);
    jc.process_wired_reply(true, &make_left_hid(0x30, 0, 0), 2_000);
    jc.process_wired_reply(true, &make_left_hid(0x30, 4095, 4095), 3_000);
    assert!(jc.poll_input_event(10_000_000).is_none());

    // 2. Real Switch 1 Left Joy-Con resting off-center at (1980, 2460) (+412 Y above 2048 -> previously drifted UP!)
    for i in 0..8u32 {
        let pkt = make_left_hid(0x30, 1980 + (i % 2) as u16 * 8, 2460 - (i % 2) as u16 * 8);
        jc.process_wired_reply(true, &pkt, 10_000 + i * 15_000);
    }
    assert!(
        jc.poll_input_event(20_000_000).is_none(),
        "off-center resting Joy-Con stick must capture neutral baseline and emit zero drift"
    );
    let (cx, cy) = jc.left_stick_center();
    assert!((1976..=1992).contains(&cx));
    assert!((2452..=2468).contains(&cy));

    // 3. Small upward potentiometer wobble (+220 above resting center) stays inside 320 radial deadzone -> 0 drift
    jc.process_wired_reply(true, &make_left_hid(0x30, cx, cy + 220), 200_000);
    assert!(jc.poll_input_event(40_000_000).is_none());

    // 4. Leading stray UART byte + intentional upward deflection (+900 above center) moves cursor UP cleanly
    let mut stray_up = [0u8; 26];
    stray_up[0] = 0xFF;
    stray_up[1] = 0x00;
    stray_up[2..].copy_from_slice(&make_left_hid(0x30, cx, cy + 900));
    jc.process_wired_reply(true, &stray_up, 220_000);
    let up_ev = jc.poll_input_event(60_000_000).expect("intentional UP stick moves cursor up");
    assert_eq!(up_ev.kind, 4);
    assert!(up_ev.b < 360, "expected cursor_y < 360 on UP stick, got {}", up_ev.b);

    // 5. Intentional downward deflection (-900 below center) moves cursor DOWN cleanly
    jc.process_wired_reply(true, &make_left_hid(0x30, cx, cy - 900), 240_000);
    let down_ev = jc.poll_input_event(80_000_000).expect("intentional DOWN stick moves cursor down");
    assert_eq!(down_ev.kind, 4);
    assert!(down_ev.b > up_ev.b, "expected cursor_y to increase on DOWN stick");
}
