//! STMicroelectronics FingerTip S (`FTM4CD60DA1BE` / `FTS4`) Capacitive Multi-Touch Leaf
//! for Nintendo Switch 1 (`HAC-001` Erista `T210` & Mariko `T210B01` over Tegra210 `I2C3`).
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, zero `#[cfg(target_arch)]`.

use super::stm_fts4_regs::*;
use crate::gestures::{MAX_TOUCH_POINTS, PanelRotation, TouchEngine, TouchFrame, TouchPoint};
use crate::i2c::{I2cControllerKind, MmioI2cBus, TouchControllerHw};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// STMicroelectronics FingerTip S (`FTS4`, `0x49`) CRTP touchscreen hardware leaf.
pub struct StmFts4TouchHw {
    i2c: MmioI2cBus,
    aux: TegraTouchAuxMmio,
    init_attempted: bool,
    online: bool,
    is_clone: bool,
    chip_id: u16,
    fw_ver: u16,
    init_err_stage: u8,
    ldo6_fps_rb: u8,
    ldo6_cfg_rb: u8,
    last_i2c_status: u32,
    has_polled: bool,
    last_i2c_poll_ns: u64,
    active_contacts: [Option<TouchPoint>; MAX_TOUCH_POINTS],
    had_active_contact: bool,
    pending_frame: Option<TouchFrame>,
}

impl DriverMeta for StmFts4TouchHw {
    const NAME: &'static str = "stm-fts4";
    const KIND: DriverKind = DriverKind::Input;
}

impl StmFts4TouchHw {
    pub const fn new(i2c3_mmio_virt: Option<u64>, aux: TegraTouchAuxMmio) -> Self {
        Self {
            i2c: MmioI2cBus::with_kind(i2c3_mmio_virt, I2cControllerKind::Tegra210),
            aux,
            init_attempted: false,
            online: false,
            is_clone: false,
            chip_id: 0,
            fw_ver: 0,
            init_err_stage: 0,
            ldo6_fps_rb: 0,
            ldo6_cfg_rb: 0,
            last_i2c_status: 0,
            has_polled: false,
            last_i2c_poll_ns: 0,
            active_contacts: [None; MAX_TOUCH_POINTS],
            had_active_contact: false,
            pending_frame: None,
        }
    }

    pub const fn is_online(&self) -> bool { self.online }
    pub const fn chip_id(&self) -> u16 { self.chip_id }
    pub const fn fw_ver(&self) -> u16 { self.fw_ver }
    pub const fn is_clone(&self) -> bool { self.is_clone }

    /// Returns `(init_err_stage, last_i2c_status, ldo6_fps_rb, ldo6_cfg_rb, gpio_x_in)` for `/proc/bootdiag`.
    pub fn diag_summary(&self) -> (u8, u32, u8, u8, u32) {
        (self.init_err_stage, self.last_i2c_status, self.ldo6_fps_rb, self.ldo6_cfg_rb, self.aux.read_gpio_x_in())
    }

    pub fn compensate_coords(raw_x: u16, raw_y: u16) -> (u16, u16) { fts4_compensate_coords(raw_x, raw_y) }
    pub fn decode_event(raw: &[u8; 8]) -> Fts4DecodedEvent { fts4_decode_event(raw) }
    fn usleep(&self, us: u32) { self.aux.usleep(us); }

    /// Runs the complete Switch 1 cold-boot touch power, pinmux, I2C3 clock, reset,
    /// chip-ID verification, and multi-touch sense-enable sequence.
    pub fn init_hardware(&mut self) -> Result<(), HalError> {
        self.init_attempted = true;
        if !self.i2c.is_hw_present() {
            self.init_err_stage = 1;
            return Err(HalError::Unsupported);
        }

        if let Some(pbase) = self.aux.pinmux_base {
            MmioRegion::new(pbase).write32(PINMUX_DAP4_SCLK, PINMUX_PULL_DOWN | 1);
        }
        self.aux.configure_touch_int_input();
        self.aux.set_reset_pin(false);
        self.usleep(20);

        if let Some(i2c5_base) = self.aux.pmic_i2c5_base {
            let i2c5_r = MmioRegion::new(i2c5_base);
            let i2c5 = MmioI2cBus::with_kind(Some(i2c5_base), I2cControllerKind::Tegra210);
            // Detach LDO6 from MAX77620 FPS slot before enabling 2.9V touch rail (Hekate max7762x.c).
            let _ = i2c5.write(
                MAX77620_I2C_ADDR,
                &[MAX77620_REG_FPS_LDO6, MAX77620_FPS_LDO6_NONE],
            );
            let _ = i2c5.write(
                MAX77620_I2C_ADDR,
                &[MAX77620_REG_LDO6_CFG, MAX77620_LDO6_2V9_ENABLE],
            );
            self.usleep(1_000);
            self.ldo6_fps_rb = crate::i2c::tegra::tegra_i2c_read_reg_normal(
                i2c5_r,
                MAX77620_I2C_ADDR,
                MAX77620_REG_FPS_LDO6,
            )
            .unwrap_or(0);
            self.ldo6_cfg_rb = crate::i2c::tegra::tegra_i2c_read_reg_normal(
                i2c5_r,
                MAX77620_I2C_ADDR,
                MAX77620_REG_LDO6_CFG,
            )
            .unwrap_or(0);
        }

        if let Some(pbase) = self.aux.pinmux_base {
            let p = MmioRegion::new(pbase);
            p.write32(PINMUX_GEN3_I2C_SCL, PINMUX_INPUT_ENABLE);
            p.write32(PINMUX_GEN3_I2C_SDA, PINMUX_INPUT_ENABLE);
            // Detach I2C4 (`CAM_I2C`) pins from I2C3 function to avoid bus contention
            p.write32(PINMUX_CAM_I2C_SCL, p.read32(PINMUX_CAM_I2C_SCL) | 1);
            p.write32(PINMUX_CAM_I2C_SDA, p.read32(PINMUX_CAM_I2C_SDA) | 1);
        }

        if let Some(cbase) = self.aux.car_base {
            let c = MmioRegion::new(cbase);
            c.write32(CAR_RST_DEV_U_SET, CAR_BIT_I2C3);
            c.write32(CAR_CLK_ENB_U_CLR, CAR_BIT_I2C3);
            c.write32(CAR_CLK_SOURCE_I2C3, 6 << 29);
            c.write32(CAR_CLK_ENB_U_SET, CAR_BIT_I2C3);
            self.usleep(2);
            c.write32(CAR_RST_DEV_U_CLR, CAR_BIT_I2C3);
            let _ = c.read32(CAR_RST_DEV_U_SET);
        }

        if let Err(e) = self.i2c.init_tegra210() {
            self.init_err_stage = 2;
            return Err(e);
        }
        self.usleep(10_000);
        self.aux.set_reset_pin(true);
        self.usleep(15_000);
        let _ = self.wait_controller_ready(20);

        for _ in 0..3u8 {
            if self.probe_and_enable().is_ok() {
                self.init_err_stage = 0;
                self.online = true;
                return Ok(());
            }
            self.usleep(5_000);
        }
        Err(HalError::Unsupported)
    }

    fn probe_and_enable(&mut self) -> Result<(), HalError> {
        let mut info = [0u8; 7];
        if let Err(e) = self.i2c.write_read(
            FTS4_I2C_ADDR,
            &[FTS4_CMD_HW_REG_RW, 0x00, FTS4_HW_REG_CHIP_ID_INFO],
            &mut info,
        ) {
            self.init_err_stage = 3;
            self.last_i2c_status = if e == HalError::Exhausted { 0xEE } else { 0x0F };
            return Err(e);
        }
        let chip_id = ((info[1] as u16) << 8) | (info[2] as u16);
        self.chip_id = chip_id;
        self.fw_ver = ((info[3] as u16) << 8) | (info[4] as u16);
        if chip_id != FTS4_CHIP_ID_EXPECTED {
            self.init_err_stage = 4;
            return Err(HalError::Unsupported);
        }

        let mut probe2 = [0u8; 7];
        if self
            .i2c
            .write_read(FTS4_I2C_ADDR, &[FTS4_CMD_HW_REG_RW, 0x00, 0x02], &mut probe2)
            .is_ok()
        {
            self.is_clone = (((probe2[3] as u16) << 8) | (probe2[4] as u16)) != chip_id;
        }

        for _ in 0..3u8 {
            if self
                .i2c
                .write(
                    FTS4_I2C_ADDR,
                    &[FTS4_CMD_HW_REG_RW, 0x00, FTS4_HW_REG_SYS_RESET, 0x80],
                )
                .is_ok()
            {
                self.usleep(10_000);
                if self.wait_controller_ready(20) {
                    break;
                }
            } else {
                self.usleep(10_000);
            }
        }

        self.i2c
            .write(FTS4_I2C_ADDR, &[FTS4_CMD_SWITCH_SENSE_MODE, FTS4_FINGER_MODE])?;
        self.i2c.write(FTS4_I2C_ADDR, &[FTS4_CMD_MS_MT_SENSE_ON])?;
        self.i2c
            .write(FTS4_I2C_ADDR, &[FTS4_CMD_CLEAR_EVENT_STACK])?;
        Ok(())
    }

    fn event_count(&self) -> u8 {
        let mut buf = [0u8; 2];
        if self
            .i2c
            .write_read(
                FTS4_I2C_ADDR,
                &[FTS4_CMD_HW_REG_RW, 0x00, FTS4_HW_REG_EVENT_COUNT],
                &mut buf,
            )
            .is_err()
        {
            return 0;
        }
        buf[1] >> 1
    }

    fn wait_controller_ready(&self, timeout_ms: u32) -> bool {
        for _ in 0..timeout_ms.saturating_mul(2).max(1) {
            if self.event_count() > 0 {
                let mut raw = [0u8; 8];
                if self
                    .i2c
                    .write_read(FTS4_I2C_ADDR, &[FTS4_CMD_READ_ONE_EVENT], &mut raw)
                    .is_ok()
                    && raw[0] == FTS4_EV_CONTROLLER_READY
                    && raw[1] == 0
                {
                    return true;
                }
            }
            self.usleep(500);
        }
        false
    }

    /// Applies a decoded FIFO event to the internal 10-finger contact table and builds a `TouchFrame`.
    pub fn apply_event(&mut self, ev: Fts4DecodedEvent) -> Option<TouchFrame> {
        let mut changed = false;
        match ev {
            Fts4DecodedEvent::Contact {
                finger_id,
                x,
                y,
                pressure,
                palm,
            } => {
                let idx = (finger_id as usize).min(MAX_TOUCH_POINTS - 1);
                if palm {
                    changed = self.active_contacts[idx].take().is_some();
                } else {
                    self.active_contacts[idx] = Some(fts4_contact_point(finger_id, x, y, pressure));
                    changed = true;
                }
            }
            Fts4DecodedEvent::Leave { finger_id } => {
                let idx = (finger_id as usize).min(MAX_TOUCH_POINTS - 1);
                if self.active_contacts[idx].take().is_some() {
                    changed = true;
                } else if self.had_active_contact {
                    self.active_contacts = [None; MAX_TOUCH_POINTS];
                    changed = true;
                }
            }
            _ => {}
        }
        if !changed {
            return None;
        }
        let mut frame = TouchFrame::empty();
        for pt in self.active_contacts.iter().flatten() {
            if frame.count < MAX_TOUCH_POINTS {
                frame.points[frame.count] = *pt;
                frame.count += 1;
            }
        }
        self.had_active_contact = frame.count > 0;
        Some(frame)
    }

    /// Time-aware `GPIO_PX1` interrupt-gated multi-event FIFO poll using monotonic `now_ns`.
    pub fn poll_with_time(&mut self, now_ns: u64) -> Result<Option<TouchFrame>, HalError> {
        if let Some(pending) = self.pending_frame.take() {
            return Ok(Some(pending));
        }
        if !self.i2c.is_hw_present() {
            return Ok(None);
        }
        if !self.init_attempted {
            let _ = self.init_hardware();
        }
        if !self.online {
            return Ok(None);
        }

        let irq_asserted = self.aux.touch_int_asserted();
        if self.aux.gpio_base.is_some() && !irq_asserted && !self.had_active_contact {
            if !self.has_polled {
                self.has_polled = true;
                self.last_i2c_poll_ns = now_ns;
                return Ok(None);
            }
            if now_ns.saturating_sub(self.last_i2c_poll_ns) < IDLE_SAFETY_FALLBACK_NS {
                return Ok(None);
            }
        }
        if !irq_asserted
            && self.has_polled
            && now_ns.saturating_sub(self.last_i2c_poll_ns) < POLL_MIN_INTERVAL_NS
        {
            return Ok(None);
        }

        self.has_polled = true;
        self.last_i2c_poll_ns = now_ns;

        let mut latest_frame: Option<TouchFrame> = None;
        for _ in 0..FTS4_MAX_FIFO_DRAIN {
            let mut raw = [0u8; 8];
            if self
                .i2c
                .write_read(FTS4_I2C_ADDR, &[FTS4_CMD_READ_ONE_EVENT], &mut raw)
                .is_err()
            {
                break;
            }
            if (raw[0] & 0x0F) == FTS4_EV_NO_EVENT {
                break;
            }
            let decoded = fts4_decode_event(&raw);
            if let Some(frame) = self.apply_event(decoded) {
                if matches!(decoded, Fts4DecodedEvent::Leave { .. })
                    && latest_frame.is_some_and(|prev| prev.count > 0)
                {
                    self.pending_frame = Some(frame);
                    break;
                }
                latest_frame = Some(frame);
            }
        }
        Ok(latest_frame)
    }
}

impl TouchControllerHw for StmFts4TouchHw {
    const I2C_ADDR: u8 = FTS4_I2C_ADDR;
    const MAX_X: u16 = 1279;
    const MAX_Y: u16 = 719;
    const MAX_POINTS: usize = MAX_TOUCH_POINTS;

    fn poll_raw_frame(&mut self) -> Result<Option<TouchFrame>, HalError> {
        let synthetic_ns = self.last_i2c_poll_ns.saturating_add(POLL_MIN_INTERVAL_NS);
        self.poll_with_time(synthetic_ns)
    }

    fn poll_raw_frame_at(&mut self, now_ns: u64) -> Result<Option<TouchFrame>, HalError> {
        self.poll_with_time(now_ns)
    }
}

/// Instantiates a Nintendo Switch 1 STMicro FTS4 `TouchEngine` (`1280×720`, `Deg0` upright).
pub const fn new_stm_fts4_engine(
    i2c3_mmio_virt: Option<u64>,
    aux: TegraTouchAuxMmio,
    screen_w: u32,
    screen_h: u32,
) -> TouchEngine<StmFts4TouchHw> {
    TouchEngine::new(
        StmFts4TouchHw::new(i2c3_mmio_virt, aux),
        screen_w,
        screen_h,
        PanelRotation::Deg0,
    )
}
