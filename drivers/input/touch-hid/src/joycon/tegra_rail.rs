//! Real-silicon NVIDIA Tegra210 Switch 1 Joy-Con Rail UART state machine (`SwitchJoyConRailHw`).
//!
//! - **Right Joy-Con Rail:** `UART-B` (`0x7000_6040`), detect `GPIO_H6` (active-low), 5V `GPIO_K3`
//! - **Left Joy-Con Rail:** `UART-C` (`0x7000_6200`), detect `GPIO_E6` (active-low), 5V `GPIO_CC3`
//! - Translates live docked Joy-Con sticks & buttons directly into `InputEventAbi` (`MouseMove`,
//!   `MouseButton`, `KeyEnter`, `KeyBackspace`, `KeyChar`, `HW_BTN_POWER`).
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, zero `#[cfg(target_arch)]`.

use super::tegra_rail_hw::*;
use kernel_driver_kit::mmio::MmioRegion;
use runtime_abi::syscall::InputEventAbi;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RailState {
    Start,
    Handshaked,
    InfoParsed,
    BaudChanged,
    HidDisc,
    HidConn,
    Connected,
}

#[derive(Clone, Copy)]
struct RailChan {
    uart: Option<MmioRegion>,
    detected: bool,
    state: RailState,
    dev_type: u8,
    last_rx_us: u32,
}

impl RailChan {
    const fn new(uart_virt: Option<u64>) -> Self {
        Self {
            uart: match uart_virt {
                Some(v) => Some(MmioRegion::new(v)),
                None => None,
            },
            detected: false,
            state: RailState::Start,
            dev_type: 0,
            last_rx_us: 0,
        }
    }
}

/// Real-silicon Switch 1 docked Joy-Con Rail driver (`UART-B` Right + `UART-C` Left).
pub struct SwitchJoyConRailHw {
    left: RailChan,
    right: RailChan,
    aux: TegraRailAuxMmio,
    hw_initialized: bool,
    has_polled: bool,
    last_poll_ns: u64,
    buttons: u32,
    lstick_x: u16,
    lstick_y: u16,
    lstick_cal: StickCalibrator,
    rstick_x: u16,
    rstick_y: u16,
    cursor_x: u32,
    cursor_y: u32,
    screen_w: u32,
    screen_h: u32,
    ev_queue: [InputEventAbi; 16],
    ev_head: usize,
    ev_len: usize,
}

impl SwitchJoyConRailHw {
    pub const fn new(
        right_uart_b: Option<u64>,
        left_uart_c: Option<u64>,
        aux: TegraRailAuxMmio,
        screen_w: u32,
        screen_h: u32,
    ) -> Self {
        Self {
            left: RailChan::new(left_uart_c),
            right: RailChan::new(right_uart_b),
            aux,
            hw_initialized: false,
            has_polled: false,
            last_poll_ns: 0,
            buttons: 0,
            lstick_x: 2048,
            lstick_y: 2048,
            lstick_cal: StickCalibrator::new(),
            rstick_x: 2048,
            rstick_y: 2048,
            cursor_x: screen_w / 2,
            cursor_y: screen_h / 2,
            screen_w,
            screen_h,
            ev_queue: [InputEventAbi {
                kind: 0,
                a: 0,
                b: 0,
                _pad: 0,
            }; 16],
            ev_head: 0,
            ev_len: 0,
        }
    }

    pub const fn from_hhdm(hhdm: u64, screen_w: u32, screen_h: u32) -> Self {
        Self::new(
            Some(hhdm + 0x7000_6040),
            Some(hhdm + 0x7000_6200),
            TegraRailAuxMmio::switch1_from_hhdm(hhdm),
            screen_w,
            screen_h,
        )
    }

    /// Initializes Switch 1 5V rail regulator, Joy-Con detect GPIOs, UART-B/C pinmux & clocks.
    pub fn init_hardware(&mut self) {
        if !self.hw_initialized {
            self.hw_initialized = true;
            self.aux.init_rail_hw();
        }
    }

    pub const fn left_connected(&self) -> bool {
        matches!(self.left.state, RailState::Connected)
    }

    pub const fn right_connected(&self) -> bool {
        matches!(self.right.state, RailState::Connected)
    }

    pub const fn buttons(&self) -> u32 {
        self.buttons
    }

    pub const fn left_stick_center(&self) -> (u16, u16) {
        (self.lstick_cal.cx, self.lstick_cal.cy)
    }

    fn reset_left_calibration(&mut self) {
        self.lstick_x = 2048;
        self.lstick_y = 2048;
        self.lstick_cal.reset();
    }

    fn push_ev(&mut self, ev: InputEventAbi) {
        if self.ev_len == self.ev_queue.len() {
            self.ev_head = (self.ev_head + 1) % self.ev_queue.len();
            self.ev_len -= 1;
        }
        let tail = (self.ev_head + self.ev_len) % self.ev_queue.len();
        self.ev_queue[tail] = ev;
        self.ev_len += 1;
    }

    fn pop_ev(&mut self) -> Option<InputEventAbi> {
        if self.ev_len == 0 {
            return None;
        }
        let ev = self.ev_queue[self.ev_head];
        self.ev_head = (self.ev_head + 1) % self.ev_queue.len();
        self.ev_len -= 1;
        Some(ev)
    }

    fn detect_rails(&mut self) {
        if let Some(pb) = self.aux.pinmux_base {
            let p = MmioRegion::new(pb);
            p.write32(PINMUX_UART2_TX, PINMUX_INPUT_EN);
            p.write32(PINMUX_UART3_TX, PINMUX_INPUT_EN);
        }
        self.aux.gpio_dir_in(0x100, 0x08, 0);
        self.aux.gpio_dir_in(0x000, 0x0C, 1);
        self.aux.usleep(20);
        let _ = self.aux.gpio_read(0x100, 0x0C, 6);
        let _ = self.aux.gpio_read(0x100, 0x00, 6);
        self.right.detected = !self.aux.gpio_read(0x100, 0x0C, 6);
        self.left.detected = !self.aux.gpio_read(0x100, 0x00, 6);
        if let Some(pb) = self.aux.pinmux_base {
            let p = MmioRegion::new(pb);
            p.write32(PINMUX_UART2_TX, 0);
            p.write32(PINMUX_UART3_TX, 0);
        }
        self.aux.gpio_set_sfio(0x100, 0x08, 0);
        self.aux.gpio_set_sfio(0x000, 0x0C, 1);
        self.aux.usleep(20);
    }

    /// Parses a wired Joy-Con reply frame (`[0x19, 0x81, 0x03, ...]`) and queues `InputEventAbi`s.
    pub fn process_wired_reply(&mut self, is_left: bool, raw_pkt: &[u8], now_us: u32) {
        let Some(start) = raw_pkt.windows(3).position(|w| w == JC_RCV_MAGIC) else {
            return;
        };
        let pkt = &raw_pkt[start..];
        if pkt.len() < 12 {
            return;
        }
        let (cmd, subcmd, status) = (pkt[5], pkt[6], pkt[9]);
        let payload = &pkt[12..];

        let ch = if is_left { &mut self.left } else { &mut self.right };
        ch.last_rx_us = now_us;

        match cmd {
            JC_WIRED_HANDSHAKE => ch.state = RailState::Handshaked,
            JC_WIRED_INIT_REPLY => match subcmd {
                JC_CMD_GET_INFO if status == 0 && !payload.is_empty() => {
                    ch.dev_type = payload[0];
                    ch.state = RailState::InfoParsed;
                }
                JC_CMD_SET_BRATE if status == 0 => ch.state = RailState::BaudChanged,
                JC_CMD_HID_DISC if status == 0x0F => ch.state = RailState::HidDisc,
                JC_CMD_HID_CONN if status == 0 => ch.state = RailState::HidConn,
                JC_CMD_SET_HIDRATE => ch.state = RailState::Connected,
                _ => {}
            },
            JC_WIRED_HID | JC_HORI_INPUT_CMD => {
                if payload.len() >= 12
                    && (payload[0] == JC_HID_INPUT_RPT || payload[0] == JC_HID_SUBCMD_RPT)
                {
                    let b_raw = (payload[3] as u32)
                        | ((payload[4] as u32) << 8)
                        | ((payload[5] as u32) << 16);
                    let lx = (payload[6] as u16) | (((payload[7] & 0x0F) as u16) << 8);
                    let ly = ((payload[7] >> 4) as u16) | ((payload[8] as u16) << 4);
                    let rx = (payload[9] as u16) | (((payload[10] & 0x0F) as u16) << 8);
                    let ry = ((payload[10] >> 4) as u16) | ((payload[11] as u16) << 4);
                    self.apply_hid_state(is_left, b_raw, lx, ly, rx, ry);
                }
            }
            _ => {}
        }
    }

    fn apply_hid_state(&mut self, is_left: bool, raw_btns: u32, lx: u16, ly: u16, rx: u16, ry: u16) {
        let prev = self.buttons;
        let (mut dx, mut dy) = (0i32, 0i32);
        if is_left {
            self.buttons = (self.buttons & !BTN_MASK_L) | (raw_btns & BTN_MASK_L);
            if !(lx == 0 && ly == 0) && !(lx == 4095 && ly == 4095) {
                self.lstick_x = lx;
                self.lstick_y = ly;
            }
            let (sx, sy) = self.lstick_cal.update(lx, ly);
            dx += sx;
            dy += sy;
        } else {
            self.buttons = (self.buttons & !BTN_MASK_R) | (raw_btns & BTN_MASK_R);
            self.rstick_x = rx;
            self.rstick_y = ry;
        }
        let now = self.buttons;
        let changed = prev ^ now;

        if is_left {
            if (now & BTN_LEFT) != 0 { dx -= 14; }
            if (now & BTN_RIGHT) != 0 { dx += 14; }
            if (now & BTN_UP) != 0 { dy -= 14; }
            if (now & BTN_DOWN) != 0 { dy += 14; }
        }
        if dx != 0 || dy != 0 {
            let nx = (self.cursor_x as i32 + dx).clamp(0, self.screen_w.saturating_sub(1) as i32) as u32;
            let ny = (self.cursor_y as i32 + dy).clamp(0, self.screen_h.saturating_sub(1) as i32) as u32;
            if nx != self.cursor_x || ny != self.cursor_y {
                self.cursor_x = nx;
                self.cursor_y = ny;
                self.push_ev(InputEventAbi { kind: 4, a: nx, b: ny, _pad: 0 });
            }
        }

        if (changed & BTN_A) != 0 {
            self.push_ev(InputEventAbi { kind: 5, a: 1, b: ((now & BTN_A) != 0) as u32, _pad: 0 });
        }
        if (changed & BTN_B) != 0 && (now & BTN_B) != 0 {
            self.push_ev(InputEventAbi { kind: 3, a: 0, b: 0, _pad: 0 });
        }
        if (changed & BTN_PLUS) != 0 && (now & BTN_PLUS) != 0 {
            self.push_ev(InputEventAbi { kind: 2, a: 0, b: 0, _pad: 0 });
        }
        if (changed & BTN_MINUS) != 0 && (now & BTN_MINUS) != 0 {
            self.push_ev(InputEventAbi { kind: 1, a: b'k' as u32, b: 0, _pad: 0 });
        }
        if (changed & BTN_HOME) != 0 && (now & BTN_HOME) != 0 {
            self.push_ev(InputEventAbi {
                kind: crate::devices::INPUT_KIND_HW_BUTTON,
                a: crate::devices::HW_BTN_POWER,
                b: crate::devices::HW_BTN_ACTION_PRESS,
                _pad: 0,
            });
        }
    }

    fn step_rail(&mut self, is_left: bool, now_us: u32) {
        let ch = if is_left { self.left } else { self.right };
        let Some(u) = ch.uart else { return };
        if !ch.detected {
            let slot = if is_left { &mut self.left } else { &mut self.right };
            slot.state = RailState::Start;
            self.buttons &= if is_left { !BTN_MASK_L } else { !BTN_MASK_R };
            if is_left {
                self.reset_left_calibration();
            }
            return;
        }

        let mut rx = [0u8; 96];
        let n = self.aux.uart_recv(u, &mut rx);
        if n >= 12 {
            self.process_wired_reply(is_left, &rx[..n], now_us);
        }

        let ch = if is_left { self.left } else { self.right };
        if ch.state == RailState::Connected && now_us.wrapping_sub(ch.last_rx_us) > CONN_TIMEOUT_US {
            if is_left {
                self.left.state = RailState::Start;
                self.reset_left_calibration();
            } else {
                self.right.state = RailState::Start;
            }
        }

        let state = if is_left { self.left.state } else { self.right.state };
        match state {
            RailState::Start => {
                self.aux.config_uart(u, is_left, false);
                self.aux.uart_send(u, &JC_WAKE);
                let _ = self.aux.uart_recv(u, &mut rx);
                self.aux.uart_send(u, &JC_HANDSHAKE);
            }
            RailState::Handshaked => self.aux.uart_send(u, &JC_GET_INFO),
            RailState::InfoParsed => self.aux.uart_send(u, &JC_SET_3M),
            RailState::BaudChanged => {
                self.aux.config_uart(u, is_left, true);
                self.aux.uart_send(u, &JC_HID_DISC);
            }
            RailState::HidDisc => self.aux.uart_send(u, &JC_HID_CONN),
            RailState::HidConn => self.aux.uart_send(u, &JC_SET_RATE),
            RailState::Connected => self.aux.uart_send(u, &JC_PAD_STATUS),
        }
    }

    /// Non-blocking Joy-Con rail poll (~66 Hz cadence using monotonic `now_ns`) returning the next
    /// translated `InputEventAbi`.
    pub fn poll_input_event(&mut self, now_ns: u64) -> Option<InputEventAbi> {
        if let Some(ev) = self.pop_ev() {
            return Some(ev);
        }
        if self.left.uart.is_none() && self.right.uart.is_none() {
            return None;
        }
        if !self.hw_initialized {
            self.hw_initialized = true;
            self.aux.init_rail_hw();
        }
        if self.has_polled && now_ns.saturating_sub(self.last_poll_ns) < POLL_CADENCE_NS {
            return None;
        }
        self.has_polled = true;
        self.last_poll_ns = now_ns;
        let now_us = (now_ns / 1_000) as u32;

        self.detect_rails();
        self.step_rail(false, now_us);
        self.step_rail(true, now_us);
        self.pop_ev()
    }
}
