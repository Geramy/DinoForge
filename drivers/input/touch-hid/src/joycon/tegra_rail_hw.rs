//! Tegra210 Joy-Con Rail UART/CAR/PINMUX/GPIO/PMC register constants and wired protocol frames.

use kernel_driver_kit::mmio::MmioRegion;

pub(crate) const UART_THR_DLAB: u64 = 0x00;
pub(crate) const UART_IER_DLAB: u64 = 0x04;
pub(crate) const UART_IIR_FCR: u64 = 0x08;
pub(crate) const UART_LCR: u64 = 0x0C;
pub(crate) const UART_MCR: u64 = 0x10;
pub(crate) const UART_LSR: u64 = 0x14;
pub(crate) const UART_SPR: u64 = 0x1C;
pub(crate) const UART_IRDA_CSR: u64 = 0x20;

pub(crate) const UART_LCR_8N1: u32 = 0x03;
pub(crate) const UART_LCR_STOP: u32 = 1 << 2;
pub(crate) const UART_LCR_DLAB: u32 = 1 << 7;
pub(crate) const UART_FCR_EN_FIFO: u32 = 1 << 0;
pub(crate) const UART_FCR_RX_CLR: u32 = 1 << 1;
pub(crate) const UART_FCR_TX_CLR: u32 = 1 << 2;
pub(crate) const UART_MCR_RTS: u32 = 1 << 1;
pub(crate) const UART_LSR_RDR: u32 = 1 << 0;
pub(crate) const UART_LSR_THRE: u32 = 1 << 5;
pub(crate) const UART_LSR_TMTY: u32 = 1 << 6;
pub(crate) const UART_INVERT_TXD: u32 = 1 << 1;
pub(crate) const UART_INVERT_RTS: u32 = 1 << 3;

pub(crate) const CAR_CLK_SOURCE_UARTB: u64 = 0x17C;
pub(crate) const CAR_CLK_SOURCE_UARTC: u64 = 0x1A0;
pub(crate) const CAR_RST_DEV_L_SET: u64 = 0x300;
pub(crate) const CAR_RST_DEV_L_CLR: u64 = 0x304;
pub(crate) const CAR_RST_DEV_H_SET: u64 = 0x308;
pub(crate) const CAR_RST_DEV_H_CLR: u64 = 0x30C;
pub(crate) const CAR_CLK_ENB_L_SET: u64 = 0x320;
pub(crate) const CAR_CLK_ENB_L_CLR: u64 = 0x324;
pub(crate) const CAR_CLK_ENB_H_SET: u64 = 0x328;
pub(crate) const CAR_CLK_ENB_H_CLR: u64 = 0x32C;
pub(crate) const CAR_BIT_UARTB: u32 = 1 << 7;
pub(crate) const CAR_BIT_UARTC: u32 = 1 << 23;
pub(crate) const UART_SRC_DIV_1M: u32 = (1 << 24) | 49;
pub(crate) const UART_SRC_DIV_3M: u32 = (1 << 24) | 15;

pub(crate) const PINMUX_SATA_LED_ACTIVE: u64 = 0x04C;
pub(crate) const PINMUX_UART2_TX: u64 = 0x0F4;
pub(crate) const PINMUX_UART3_TX: u64 = 0x104;
pub(crate) const PINMUX_SPDIF_IN: u64 = 0x1A4;
pub(crate) const PINMUX_USB_VBUS_EN0: u64 = 0x1A8;
pub(crate) const PINMUX_GPIO_PE6: u64 = 0x248;
pub(crate) const PINMUX_GPIO_PH6: u64 = 0x250;
pub(crate) const PINMUX_GPIO_PK3: u64 = 0x260;
pub(crate) const PINMUX_INPUT_EN: u32 = 1 << 6;
pub(crate) const PINMUX_TRISTATE: u32 = 1 << 4;
pub(crate) const PINMUX_PULL_DOWN: u32 = 1 << 2;
pub(crate) const PINMUX_LPDR: u32 = 1 << 8;
pub(crate) const PINMUX_DRIVE_4X: u32 = 3 << 13;

pub(crate) const PMC_NO_IOPOWER: u64 = 0x044;
pub(crate) const PMC_PWR_DET_VAL: u64 = 0x0E4;
pub(crate) const PMC_GPIO_BIT: u32 = 1 << 27;

pub(crate) const TMRUS_CNTR_1US_OFF: u64 = 0x10;
pub(crate) const POLL_CADENCE_NS: u64 = 15_000_000;
pub(crate) const CONN_TIMEOUT_US: u32 = 1_800_000;

pub(crate) const JC_RCV_MAGIC: [u8; 3] = [0x19, 0x81, 0x03];
pub(crate) const JC_WIRED_HID: u8 = 0x92;
pub(crate) const JC_WIRED_INIT_REPLY: u8 = 0x94;
pub(crate) const JC_WIRED_HANDSHAKE: u8 = 0xA5;
pub(crate) const JC_HORI_INPUT_CMD: u8 = 0x9A;

pub(crate) const JC_CMD_GET_INFO: u8 = 0x01;
pub(crate) const JC_CMD_HID_CONN: u8 = 0x10;
pub(crate) const JC_CMD_HID_DISC: u8 = 0x11;
pub(crate) const JC_CMD_SET_HIDRATE: u8 = 0x12;
pub(crate) const JC_CMD_SET_BRATE: u8 = 0x20;
pub(crate) const JC_HID_INPUT_RPT: u8 = 0x30;
pub(crate) const JC_HID_SUBCMD_RPT: u8 = 0x21;

pub(crate) const JC_WAKE: [u8; 4] = [0xA1, 0xA2, 0xA3, 0xA4];
pub(crate) const JC_HANDSHAKE: [u8; 12] = [0x19, 0x01, 0x03, 0x07, 0x00, 0xA5, 0x02, 0x01, 0x7E, 0x00, 0x00, 0x00];
pub(crate) const JC_GET_INFO: [u8; 12] = [0x19, 0x01, 0x03, 0x07, 0x00, 0x91, 0x01, 0x00, 0x00, 0x00, 0x00, 0x24];
pub(crate) const JC_SET_3M: [u8; 20] = [
    0x19, 0x01, 0x03, 0x0F, 0x00, 0x91, 0x20, 0x08, 0x00, 0x00, 0xBD, 0xB1,
    0xC0, 0xC6, 0x2D, 0x00, 0x00, 0x00, 0x00, 0x00,
];
pub(crate) const JC_HID_DISC: [u8; 12] = [0x19, 0x01, 0x03, 0x07, 0x00, 0x91, 0x11, 0x00, 0x00, 0x00, 0x00, 0x0E];
pub(crate) const JC_HID_CONN: [u8; 12] = [0x19, 0x01, 0x03, 0x07, 0x00, 0x91, 0x10, 0x00, 0x00, 0x00, 0x00, 0x3D];
pub(crate) const JC_SET_RATE: [u8; 16] = [
    0x19, 0x01, 0x03, 0x0B, 0x00, 0x91, 0x12, 0x04, 0x00, 0x00, 0x12, 0xA6, 0x0F, 0x00, 0x00, 0x00,
];
pub(crate) const JC_PAD_STATUS: [u8; 13] = [0x19, 0x01, 0x03, 0x08, 0x00, 0x92, 0x00, 0x01, 0x00, 0x00, 0x69, 0x2D, 0x1F];

pub(crate) const BTN_B: u32 = 1 << 2;
pub(crate) const BTN_A: u32 = 1 << 3;
pub(crate) const BTN_MINUS: u32 = 1 << 8;
pub(crate) const BTN_PLUS: u32 = 1 << 9;
pub(crate) const BTN_HOME: u32 = 1 << 12;
pub(crate) const BTN_DOWN: u32 = 1 << 16;
pub(crate) const BTN_UP: u32 = 1 << 17;
pub(crate) const BTN_RIGHT: u32 = 1 << 18;
pub(crate) const BTN_LEFT: u32 = 1 << 19;
pub(crate) const BTN_MASK_L: u32 = 0xFF2900;
pub(crate) const BTN_MASK_R: u32 = 0x0056FF;

/// Tegra210 Joy-Con Rail auxiliary MMIO bases (HHDM-mapped).
#[derive(Debug, Clone, Copy, Default)]
pub struct TegraRailAuxMmio {
    pub car_base: Option<u64>,
    pub pinmux_base: Option<u64>,
    pub gpio_base: Option<u64>,
    pub pmc_base: Option<u64>,
    pub timer_base: Option<u64>,
}

impl TegraRailAuxMmio {
    pub const fn switch1_from_hhdm(hhdm: u64) -> Self {
        Self {
            car_base: Some(hhdm + 0x6000_6000),
            pinmux_base: Some(hhdm + 0x7000_3000),
            gpio_base: Some(hhdm + 0x6000_D000),
            pmc_base: Some(hhdm + 0x7000_E400),
            timer_base: Some(hhdm + 0x6000_5000),
        }
    }

    pub(crate) fn usleep(&self, us: u32) {
        if let Some(tbase) = self.timer_base {
            let t = MmioRegion::new(tbase);
            let start = t.read32(TMRUS_CNTR_1US_OFF);
            let mut spins = 0u32;
            let limit = us.saturating_mul(256).saturating_add(4_096);
            while t.read32(TMRUS_CNTR_1US_OFF).wrapping_sub(start) < us {
                spins = spins.wrapping_add(1);
                if spins >= limit {
                    break;
                }
                core::hint::spin_loop();
            }
        }
    }

    pub(crate) fn gpio_dir_out(&self, bank: u64, port: u64, bit: u8, high: bool) {
        if let Some(gb) = self.gpio_base {
            let g = MmioRegion::new(gb);
            let m = 1u32 << bit;
            g.write32(bank + port, g.read32(bank + port) | m);
            let cur = g.read32(bank + 0x20 + port);
            g.write32(bank + 0x20 + port, if high { cur | m } else { cur & !m });
            g.write32(bank + 0x10 + port, g.read32(bank + 0x10 + port) | m);
        }
    }

    pub(crate) fn gpio_dir_in(&self, bank: u64, port: u64, bit: u8) {
        if let Some(gb) = self.gpio_base {
            let g = MmioRegion::new(gb);
            let m = 1u32 << bit;
            // Clear OE first, then set CNF; never read or write OUT on input pins.
            g.write32(bank + 0x10 + port, g.read32(bank + 0x10 + port) & !m);
            g.write32(bank + port, g.read32(bank + port) | m);
        }
    }

    pub(crate) fn gpio_set_sfio(&self, bank: u64, port: u64, bit: u8) {
        if let Some(gb) = self.gpio_base {
            let g = MmioRegion::new(gb);
            g.write32(bank + port, g.read32(bank + port) & !(1u32 << bit));
        }
    }

    pub(crate) fn gpio_read(&self, bank: u64, port: u64, bit: u8) -> bool {
        self.gpio_base
            .map(|gb| (MmioRegion::new(gb).read32(bank + 0x30 + port) & (1u32 << bit)) != 0)
            .unwrap_or(true)
    }

    /// Initializes Switch 1 5V rail regulator, Joy-Con detect GPIOs, UART-B/UART-C pinmux & clocks.
    pub(crate) fn init_rail_hw(&self) {
        if let Some(pb) = self.pinmux_base {
            let p = MmioRegion::new(pb);
            p.write32(PINMUX_SATA_LED_ACTIVE, 1);
            p.write32(PINMUX_USB_VBUS_EN0, PINMUX_LPDR | 1);
            p.write32(PINMUX_SPDIF_IN, PINMUX_PULL_DOWN | 1);
            p.write32(PINMUX_GPIO_PK3, PINMUX_DRIVE_4X | PINMUX_PULL_DOWN | 2);
            p.write32(PINMUX_GPIO_PE6, PINMUX_INPUT_EN | PINMUX_TRISTATE);
            p.write32(PINMUX_GPIO_PH6, PINMUX_INPUT_EN | PINMUX_TRISTATE);
            for base in [PINMUX_UART2_TX, PINMUX_UART3_TX] {
                p.write32(base, 0);
                p.write32(base + 4, PINMUX_INPUT_EN | PINMUX_TRISTATE);
                p.write32(base + 8, 0);
                p.write32(base + 12, PINMUX_INPUT_EN | PINMUX_TRISTATE);
            }
        }
        self.gpio_dir_out(0x000, 0x00, 5, true);
        self.gpio_dir_out(0x700, 0x00, 4, false);
        self.gpio_dir_out(0x700, 0x00, 3, true);
        self.gpio_dir_out(0x200, 0x08, 3, true);
        self.gpio_dir_in(0x100, 0x00, 6);
        self.gpio_dir_in(0x100, 0x0C, 6);

        if let Some(pmc_b) = self.pmc_base {
            let pmc = MmioRegion::new(pmc_b);
            pmc.write32(PMC_NO_IOPOWER, pmc.read32(PMC_NO_IOPOWER) & !PMC_GPIO_BIT);
            let _ = pmc.read32(PMC_NO_IOPOWER);
            pmc.write32(PMC_PWR_DET_VAL, pmc.read32(PMC_PWR_DET_VAL) & !PMC_GPIO_BIT);
            let _ = pmc.read32(PMC_PWR_DET_VAL);
        }
        if let Some(cb) = self.car_base {
            let c = MmioRegion::new(cb);
            c.write32(CAR_RST_DEV_L_SET, CAR_BIT_UARTB);
            c.write32(CAR_CLK_ENB_L_CLR, CAR_BIT_UARTB);
            c.write32(CAR_CLK_SOURCE_UARTB, UART_SRC_DIV_1M);
            c.write32(CAR_CLK_ENB_L_SET, CAR_BIT_UARTB);
            self.usleep(2);
            c.write32(CAR_RST_DEV_L_CLR, CAR_BIT_UARTB);

            c.write32(CAR_RST_DEV_H_SET, CAR_BIT_UARTC);
            c.write32(CAR_CLK_ENB_H_CLR, CAR_BIT_UARTC);
            c.write32(CAR_CLK_SOURCE_UARTC, UART_SRC_DIV_1M);
            c.write32(CAR_CLK_ENB_H_SET, CAR_BIT_UARTC);
            self.usleep(2);
            c.write32(CAR_RST_DEV_H_CLR, CAR_BIT_UARTC);
        }
    }

    pub(crate) fn config_uart(&self, u: MmioRegion, is_left: bool, high_3m: bool) {
        if let Some(cb) = self.car_base {
            let c = MmioRegion::new(cb);
            let src = if is_left { CAR_CLK_SOURCE_UARTC } else { CAR_CLK_SOURCE_UARTB };
            c.write32(src, if high_3m { UART_SRC_DIV_3M } else { UART_SRC_DIV_1M });
        }
        let stop = if high_3m { UART_LCR_STOP } else { 0 };
        u.write32(UART_IER_DLAB, 0);
        u.write32(UART_LCR, UART_LCR_DLAB | UART_LCR_8N1);
        u.write32(UART_THR_DLAB, 1);
        u.write32(UART_IER_DLAB, 0);
        u.write32(UART_LCR, stop | UART_LCR_8N1);
        let _ = u.read32(UART_SPR);
        u.write32(UART_IIR_FCR, UART_FCR_EN_FIFO);
        let _ = u.read32(UART_SPR);
        self.usleep(20);
        u.write32(UART_MCR, 0);
        self.usleep(96);
        u.write32(UART_IIR_FCR, UART_FCR_EN_FIFO | UART_FCR_TX_CLR | UART_FCR_RX_CLR);
        u.write32(UART_MCR, UART_MCR_RTS);
        u.write32(UART_IRDA_CSR, UART_INVERT_TXD | UART_INVERT_RTS);
        let _ = u.read32(UART_SPR);
    }

    pub(crate) fn uart_send(&self, u: MmioRegion, data: &[u8]) {
        for &b in data {
            for _ in 0..50_000u32 {
                if (u.read32(UART_LSR) & UART_LSR_THRE) != 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            u.write32(UART_THR_DLAB, b as u32);
        }
        for _ in 0..50_000u32 {
            if (u.read32(UART_LSR) & UART_LSR_TMTY) != 0 {
                break;
            }
            core::hint::spin_loop();
        }
    }

    pub(crate) fn uart_recv(&self, u: MmioRegion, buf: &mut [u8]) -> usize {
        let manual = (u.read32(UART_MCR) & UART_MCR_RTS) != 0;
        if manual {
            u.write32(UART_MCR, u.read32(UART_MCR) & !UART_MCR_RTS);
        }
        let mut n = 0usize;
        while n < buf.len() {
            let mut got = false;
            if let Some(tbase) = self.timer_base {
                let t = MmioRegion::new(tbase);
                let start = t.read32(TMRUS_CNTR_1US_OFF);
                let mut spins = 0u32;
                while t.read32(TMRUS_CNTR_1US_OFF).wrapping_sub(start) < 250 && spins < 8_192 {
                    if (u.read32(UART_LSR) & UART_LSR_RDR) != 0 {
                        got = true;
                        break;
                    }
                    spins = spins.wrapping_add(1);
                    core::hint::spin_loop();
                }
            } else if (u.read32(UART_LSR) & UART_LSR_RDR) != 0 {
                got = true;
            }
            if !got {
                break;
            }
            buf[n] = (u.read32(UART_THR_DLAB) & 0xFF) as u8;
            n += 1;
        }
        if manual {
            u.write32(UART_MCR, u.read32(UART_MCR) | UART_MCR_RTS);
        }
        n
    }
}

const STICK_CAL_SAMPLES: u8 = 4;
const STICK_CAL_MIN: u16 = 800;
const STICK_CAL_MAX: u16 = 3300;
const STICK_CAL_JITTER: i32 = 96;
const STICK_DEADZONE: i32 = 320;

#[inline]
fn isqrt_u64(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let mut x = n >> ((63 - n.leading_zeros()) / 2);
    for _ in 0..8 {
        let next = (x + n / x) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
    x
}

/// Self-calibrating 12-bit analog stick neutral tracker with 360-degree radial deadzone.
#[derive(Clone, Copy)]
pub(crate) struct StickCalibrator {
    pub(crate) cx: u16,
    pub(crate) cy: u16,
    done: bool,
    samples: u8,
    sum_x: u32,
    sum_y: u32,
    prev_x: u16,
    prev_y: u16,
}

impl StickCalibrator {
    pub(crate) const fn new() -> Self {
        Self {
            cx: 2048,
            cy: 2048,
            done: false,
            samples: 0,
            sum_x: 0,
            sum_y: 0,
            prev_x: 2048,
            prev_y: 2048,
        }
    }

    pub(crate) fn reset(&mut self) {
        *self = Self::new();
    }

    pub(crate) fn update(&mut self, lx: u16, ly: u16) -> (i32, i32) {
        if (lx == 0 && ly == 0) || (lx == 4095 && ly == 4095) {
            return (0, 0);
        }
        if !self.done {
            if (STICK_CAL_MIN..=STICK_CAL_MAX).contains(&lx)
                && (STICK_CAL_MIN..=STICK_CAL_MAX).contains(&ly)
            {
                let stable = self.samples == 0
                    || ((lx as i32 - self.prev_x as i32).abs() <= STICK_CAL_JITTER
                        && (ly as i32 - self.prev_y as i32).abs() <= STICK_CAL_JITTER);
                if stable {
                    self.sum_x += lx as u32;
                    self.sum_y += ly as u32;
                    self.samples += 1;
                } else {
                    self.sum_x = lx as u32;
                    self.sum_y = ly as u32;
                    self.samples = 1;
                }
                self.prev_x = lx;
                self.prev_y = ly;
                if self.samples >= STICK_CAL_SAMPLES {
                    self.cx = (self.sum_x / STICK_CAL_SAMPLES as u32) as u16;
                    self.cy = (self.sum_y / STICK_CAL_SAMPLES as u32) as u16;
                    self.done = true;
                }
            }
            return (0, 0);
        }
        let sx = lx as i32 - self.cx as i32;
        let sy = self.cy as i32 - ly as i32;
        let dist_sq = (sx as i64 * sx as i64 + sy as i64 * sy as i64) as u64;
        if dist_sq <= (STICK_DEADZONE as u64) * (STICK_DEADZONE as u64) {
            return (0, 0);
        }
        let dist = isqrt_u64(dist_sq).max(1) as i32;
        let excess = dist - STICK_DEADZONE;
        ((sx * excess) / (dist * 68), (sy * excess) / (dist * 68))
    }
}
