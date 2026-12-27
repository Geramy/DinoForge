//! Qualcomm Spectra Camera Control Interface (CCI) I2C Master Driver.
//!
//! Drives both probed CCI blocks on Motorola Edge 70 Fusion (`marvel`, Qualcomm `SM7635`):
//! - `CAM_CCI0_BASE = 0x0AC1_5000`: Master0 = Rear Main (Sony LYT-710 + VCM + OIS),
//!                                  Master1 = Rear Ultrawide/Macro (13 MP + Macro VCM)
//! - `CAM_CCI1_BASE = 0x0AC1_6000`: Master0 = Front Selfie (32 MP)
//!
//! Implements hardware soft-reset (`CCI_RESET_CMD`), 100 kHz / 400 kHz / 1 MHz SCL/SDA
//! clock timing presets, command-queue FIFO packing (`CCI_I2C_M0_Q0_EXEC_WORD_CNT` etc.),
//! 8-bit and 16-bit big-endian sensor register reads/writes, synchronized dual-master
//! event triggering, and IRQ status polling/clearing.

use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::HalError;

/// Probed physical MMIO base for CCI0 (Rear Main + Rear Ultrawide I2C master) on SM7635.
pub const CAM_CCI0_BASE: u64 = 0x0AC1_5000;
/// Probed physical MMIO base for CCI1 (Front Selfie I2C master) on SM7635.
pub const CAM_CCI1_BASE: u64 = 0x0AC1_6000;

// --- Core & Reset Registers ---
pub const CCI_HW_VERSION: u64 = 0x0000;
pub const CCI_RESET_CMD: u64 = 0x0004;
pub const CCI_RESET_STATUS: u64 = 0x0008;

/// Reset command bitmask covering Core + Master0/1 + Queue0/1 + IRQ logic.
pub const CCI_RESET_CMD_RMSK: u32 = 0x0F73_F3F7;
pub const CCI_RESET_CMD_M0_MASK: u32 = 0x0000_03F1;
pub const CCI_RESET_CMD_M1_MASK: u32 = 0x0003_F001;

// --- Master 0 Timing & Read FIFO Registers ---
pub const CCI_I2C_M0_SCL_CTL: u64 = 0x0100;
pub const CCI_I2C_M0_SDA_CTL_0: u64 = 0x0104;
pub const CCI_I2C_M0_SDA_CTL_1: u64 = 0x0108;
pub const CCI_I2C_M0_SDA_CTL_2: u64 = 0x010C;
pub const CCI_I2C_M0_MISC_CTL: u64 = 0x0110;
pub const CCI_I2C_M0_READ_DATA: u64 = 0x0118;
pub const CCI_I2C_M0_READ_BUF_LEVEL: u64 = 0x011C;

/// Register stride between Master 0 (`0x0100`) and Master 1 (`0x0200`) control blocks.
pub const CCI_I2C_MASTER_STRIDE: u64 = 0x0100;

// --- Master 1 Timing & Read FIFO Registers ---
pub const CCI_I2C_M1_SCL_CTL: u64 = CCI_I2C_M0_SCL_CTL + CCI_I2C_MASTER_STRIDE;
pub const CCI_I2C_M1_SDA_CTL_0: u64 = CCI_I2C_M0_SDA_CTL_0 + CCI_I2C_MASTER_STRIDE;
pub const CCI_I2C_M1_SDA_CTL_1: u64 = CCI_I2C_M0_SDA_CTL_1 + CCI_I2C_MASTER_STRIDE;
pub const CCI_I2C_M1_SDA_CTL_2: u64 = CCI_I2C_M0_SDA_CTL_2 + CCI_I2C_MASTER_STRIDE;
pub const CCI_I2C_M1_MISC_CTL: u64 = CCI_I2C_M0_MISC_CTL + CCI_I2C_MASTER_STRIDE;
pub const CCI_I2C_M1_READ_DATA: u64 = CCI_I2C_M0_READ_DATA + CCI_I2C_MASTER_STRIDE;
pub const CCI_I2C_M1_READ_BUF_LEVEL: u64 = CCI_I2C_M0_READ_BUF_LEVEL + CCI_I2C_MASTER_STRIDE;

// --- Command Queue Registers (M0 Q0 = 0x0300, M0 Q1 = 0x0400, M1 Q0 = 0x0500, M1 Q1 = 0x0600) ---
pub const CCI_I2C_M0_Q0_EXEC_WORD_CNT: u64 = 0x0300;
pub const CCI_I2C_M0_Q0_CUR_WORD_CNT: u64 = 0x0304;
pub const CCI_I2C_M0_Q0_CUR_CMD: u64 = 0x0308;
pub const CCI_I2C_M0_Q0_REPORT_STATUS: u64 = 0x030C;
pub const CCI_I2C_M0_Q0_LOAD_DATA: u64 = 0x0310;

pub const CCI_I2C_Q_BASE_M0_Q0: u64 = 0x0300;
pub const CCI_I2C_Q_STRIDE: u64 = 0x0100;
pub const CCI_I2C_Q_MASTER_STRIDE: u64 = 0x0200;

pub const CCI_Q_OFF_EXEC_WORD_CNT: u64 = 0x00;
pub const CCI_Q_OFF_CUR_WORD_CNT: u64 = 0x04;
pub const CCI_Q_OFF_CUR_CMD: u64 = 0x08;
pub const CCI_Q_OFF_REPORT_STATUS: u64 = 0x0C;
pub const CCI_Q_OFF_LOAD_DATA: u64 = 0x10;

// --- Queue Execution & Halt Control ---
pub const CCI_HALT_REQ: u64 = 0x0700;
pub const CCI_QUEUE_START: u64 = 0x0704;

// --- Interrupt Controller Registers ---
pub const CCI_IRQ_GLOBAL_CLEAR_CMD: u64 = 0x0C00;
pub const CCI_IRQ_MASK_0: u64 = 0x0C04;
pub const CCI_IRQ_CLEAR_0: u64 = 0x0C08;
pub const CCI_IRQ_STATUS_0: u64 = 0x0C0C;

// --- IRQ0 Status Bits ---
pub const CCI_IRQ_RST_DONE_ACK: u32 = 1 << 0;
pub const CCI_IRQ_M0_Q0Q1_HALT_ACK: u32 = 1 << 2;
pub const CCI_IRQ_M1_Q0Q1_HALT_ACK: u32 = 1 << 3;
pub const CCI_IRQ_M0_Q0_REPORT: u32 = 1 << 4;
pub const CCI_IRQ_M0_Q1_REPORT: u32 = 1 << 8;
pub const CCI_IRQ_M1_Q0_REPORT: u32 = 1 << 12;
pub const CCI_IRQ_M1_Q1_REPORT: u32 = 1 << 16;
pub const CCI_IRQ_M0_RD_DONE: u32 = 1 << 24;
pub const CCI_IRQ_M1_RD_DONE: u32 = 1 << 25;
pub const CCI_IRQ_M0_NACK_ERR: u32 = 1 << 27;
pub const CCI_IRQ_M1_NACK_ERR: u32 = 1 << 28;
pub const CCI_IRQ_M0_Q0Q1_ERROR: u32 = 1 << 29;
pub const CCI_IRQ_M1_Q0Q1_ERROR: u32 = 1 << 30;

pub const CCI_IRQ_MASK_0_DEFAULT: u32 = CCI_IRQ_RST_DONE_ACK
    | CCI_IRQ_M0_Q0Q1_HALT_ACK
    | CCI_IRQ_M1_Q0Q1_HALT_ACK
    | CCI_IRQ_M0_Q0_REPORT
    | CCI_IRQ_M0_Q1_REPORT
    | CCI_IRQ_M1_Q0_REPORT
    | CCI_IRQ_M1_Q1_REPORT
    | CCI_IRQ_M0_RD_DONE
    | CCI_IRQ_M1_RD_DONE
    | CCI_IRQ_M0_NACK_ERR
    | CCI_IRQ_M1_NACK_ERR
    | CCI_IRQ_M0_Q0Q1_ERROR
    | CCI_IRQ_M1_Q0Q1_ERROR;

// --- CCI Command Word Opcodes (bits [3:0]) ---
pub const CCI_CMD_SET_PARAM: u32 = 0x0;
pub const CCI_CMD_WAIT: u32 = 0x1;
pub const CCI_CMD_WAIT_SYNC: u32 = 0x2;
pub const CCI_CMD_WAIT_GPIO_EVENT: u32 = 0x3;
pub const CCI_CMD_TRIG_I2C_EVENT: u32 = 0x4;
pub const CCI_CMD_LOCK: u32 = 0x5;
pub const CCI_CMD_UNLOCK: u32 = 0x6;
pub const CCI_CMD_REPORT: u32 = 0x7;
pub const CCI_CMD_WRITE: u32 = 0x8;
pub const CCI_CMD_READ: u32 = 0x9;
pub const CCI_CMD_WRITE_DISABLE_P: u32 = 0xA;

/// Maximum bytes in a single CCI burst payload (fits comfortably in 16-word Q0 FIFO).
pub const CCI_MAX_BURST_BYTES: usize = 24;

const POLL_LIMIT: u32 = 50_000;

/// Qualcomm CCI physical I2C master index (each CCI controller has 2 independent masters).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CciMaster {
    Master0 = 0,
    Master1 = 1,
}

/// Qualcomm CCI command queue index per master (`Queue0` = high-priority/bulk, `Queue1` = sync/aux).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CciQueue {
    Queue0 = 0,
    Queue1 = 1,
}

/// Supported Qualcomm CCI I2C bus clock presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CciClockFreq {
    /// 100 kHz Standard Mode
    Standard100kHz,
    /// 400 kHz Fast Mode (default for VCM/OIS/EEPROM and sensor bring-up)
    Fast400kHz,
    /// 1 MHz Fast-Mode Plus (high-speed sensor register bursts and dual-back streaming)
    FastPlus1MHz,
}

/// Hardware SCL/SDA clock timing parameters for a 37.5 MHz CCI source clock (SM7635).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CciClockParams {
    pub hw_thigh: u16,
    pub hw_tlow: u16,
    pub hw_tsu_sto: u16,
    pub hw_tsu_sta: u16,
    pub hw_thd_dat: u16,
    pub hw_thd_sta: u16,
    pub hw_tbuf: u16,
    pub hw_scl_stretch_en: bool,
    pub hw_trdhld: u8,
    pub hw_tsp: u8,
}

impl CciClockFreq {
    /// Returns SM7635 Spectra CCI clock divider presets (37.5 MHz source clock).
    pub const fn params(self) -> CciClockParams {
        match self {
            CciClockFreq::Standard100kHz => CciClockParams {
                hw_thigh: 201,
                hw_tlow: 174,
                hw_tsu_sto: 204,
                hw_tsu_sta: 231,
                hw_thd_dat: 22,
                hw_thd_sta: 162,
                hw_tbuf: 227,
                hw_scl_stretch_en: false,
                hw_trdhld: 6,
                hw_tsp: 3,
            },
            CciClockFreq::Fast400kHz => CciClockParams {
                hw_thigh: 38,
                hw_tlow: 56,
                hw_tsu_sto: 40,
                hw_tsu_sta: 40,
                hw_thd_dat: 22,
                hw_thd_sta: 35,
                hw_tbuf: 62,
                hw_scl_stretch_en: false,
                hw_trdhld: 6,
                hw_tsp: 3,
            },
            CciClockFreq::FastPlus1MHz => CciClockParams {
                hw_thigh: 16,
                hw_tlow: 22,
                hw_tsu_sto: 17,
                hw_tsu_sta: 18,
                hw_thd_dat: 8,
                hw_thd_sta: 15,
                hw_tbuf: 24,
                hw_scl_stretch_en: false,
                hw_trdhld: 6,
                hw_tsp: 1,
            },
        }
    }

    pub const fn hz(self) -> u32 {
        match self {
            CciClockFreq::Standard100kHz => 100_000,
            CciClockFreq::Fast400kHz => 400_000,
            CciClockFreq::FastPlus1MHz => 1_000_000,
        }
    }
}

/// Qualcomm Spectra CCI MMIO I2C Master Controller.
#[derive(Debug, Clone, Copy)]
pub struct CciController {
    regs: MmioRegion,
    bus_idx: u8,
    freq_m0: CciClockFreq,
    freq_m1: CciClockFreq,
    initialized: bool,
}

impl CciController {
    /// Creates a CCI controller handle bound to a mapped virtual MMIO base address.
    pub const fn new(mmio_virt: u64, bus_idx: u8) -> Self {
        Self {
            regs: MmioRegion::new(mmio_virt),
            bus_idx,
            freq_m0: CciClockFreq::Fast400kHz,
            freq_m1: CciClockFreq::Fast400kHz,
            initialized: false,
        }
    }

    pub const fn bus_idx(&self) -> u8 {
        self.bus_idx
    }

    pub const fn mmio_base(&self) -> u64 {
        self.regs.base()
    }

    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    pub const fn master_freq(&self, master: CciMaster) -> CciClockFreq {
        match master {
            CciMaster::Master0 => self.freq_m0,
            CciMaster::Master1 => self.freq_m1,
        }
    }

    pub fn hw_version(&self) -> u32 {
        self.regs.read32(CCI_HW_VERSION)
    }

    #[inline]
    const fn master_base(master: CciMaster) -> u64 {
        CCI_I2C_M0_SCL_CTL + (master as u64) * CCI_I2C_MASTER_STRIDE
    }

    #[inline]
    const fn queue_base(master: CciMaster, queue: CciQueue) -> u64 {
        CCI_I2C_Q_BASE_M0_Q0
            + (master as u64) * CCI_I2C_Q_MASTER_STRIDE
            + (queue as u64) * CCI_I2C_Q_STRIDE
    }

    #[inline]
    const fn queue_start_bit(master: CciMaster, queue: CciQueue) -> u32 {
        1u32 << (((master as u32) * 2) + (queue as u32))
    }

    #[inline]
    const fn report_irq_bit(master: CciMaster, queue: CciQueue) -> u32 {
        match (master, queue) {
            (CciMaster::Master0, CciQueue::Queue0) => CCI_IRQ_M0_Q0_REPORT,
            (CciMaster::Master0, CciQueue::Queue1) => CCI_IRQ_M0_Q1_REPORT,
            (CciMaster::Master1, CciQueue::Queue0) => CCI_IRQ_M1_Q0_REPORT,
            (CciMaster::Master1, CciQueue::Queue1) => CCI_IRQ_M1_Q1_REPORT,
        }
    }

    #[inline]
    const fn rd_done_irq_bit(master: CciMaster) -> u32 {
        match master {
            CciMaster::Master0 => CCI_IRQ_M0_RD_DONE,
            CciMaster::Master1 => CCI_IRQ_M1_RD_DONE,
        }
    }

    #[inline]
    const fn error_irq_mask(master: CciMaster) -> u32 {
        match master {
            CciMaster::Master0 => CCI_IRQ_M0_NACK_ERR | CCI_IRQ_M0_Q0Q1_ERROR,
            CciMaster::Master1 => CCI_IRQ_M1_NACK_ERR | CCI_IRQ_M1_Q0Q1_ERROR,
        }
    }

    /// Issues a full CCI hardware soft reset via `CCI_RESET_CMD` and waits for `RST_DONE_ACK`.
    pub fn reset(&mut self) -> Result<(), HalError> {
        self.regs.write32(CCI_IRQ_MASK_0, CCI_IRQ_MASK_0_DEFAULT);
        self.regs.write32(CCI_IRQ_CLEAR_0, CCI_IRQ_RST_DONE_ACK);
        self.regs.write32(CCI_IRQ_GLOBAL_CLEAR_CMD, 1);

        self.regs.write32(CCI_RESET_CMD, CCI_RESET_CMD_RMSK);

        for _ in 0..POLL_LIMIT {
            let status = self.regs.read32(CCI_IRQ_STATUS_0);
            if (status & CCI_IRQ_RST_DONE_ACK) != 0 {
                self.regs.write32(CCI_IRQ_CLEAR_0, CCI_IRQ_RST_DONE_ACK);
                self.regs.write32(CCI_IRQ_GLOBAL_CLEAR_CMD, 1);
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(HalError::Exhausted)
    }

    /// Programs SCL/SDA timing registers for `master` at the requested I2C clock frequency.
    pub fn configure_clock(&mut self, master: CciMaster, freq: CciClockFreq) {
        let p = freq.params();
        let base = Self::master_base(master);

        let scl_ctl = ((p.hw_tlow as u32) << 16) | (p.hw_thigh as u32);
        let sda_ctl_0 = ((p.hw_tsu_sta as u32) << 16) | (p.hw_tsu_sto as u32);
        let sda_ctl_1 = ((p.hw_thd_sta as u32) << 16) | (p.hw_thd_dat as u32);
        let sda_ctl_2 = p.hw_tbuf as u32;
        let misc_ctl = ((p.hw_scl_stretch_en as u32) << 8)
            | (((p.hw_trdhld as u32) & 0xF) << 4)
            | ((p.hw_tsp as u32) & 0x3);

        self.regs.write32(base + 0x00, scl_ctl);
        self.regs.write32(base + 0x04, sda_ctl_0);
        self.regs.write32(base + 0x08, sda_ctl_1);
        self.regs.write32(base + 0x0C, sda_ctl_2);
        self.regs.write32(base + 0x10, misc_ctl);

        match master {
            CciMaster::Master0 => self.freq_m0 = freq,
            CciMaster::Master1 => self.freq_m1 = freq,
        }
    }

    /// Resets CCI and configures both Master0 and Master1 with `freq`.
    pub fn init(&mut self, freq: CciClockFreq) -> Result<(), HalError> {
        self.reset()?;
        self.configure_clock(CciMaster::Master0, freq);
        self.configure_clock(CciMaster::Master1, freq);
        self.initialized = true;
        Ok(())
    }

    /// Encodes a `SET_PARAM` command word targeting a 7-bit I2C slave address.
    pub const fn pack_set_param_cmd(slave_addr_7bit: u8, retries: u8) -> u32 {
        CCI_CMD_SET_PARAM
            | (((slave_addr_7bit as u32) & 0x7F) << 4)
            | (((retries as u32) & 0x7) << 16)
    }

    /// Encodes a `REPORT` command word that triggers a queue-completion IRQ.
    pub const fn pack_report_cmd(report_id: u8) -> u32 {
        CCI_CMD_REPORT | (((report_id as u32) & 0xFF) << 4) | (1 << 8)
    }

    /// Encodes a `READ` command word requesting `len` bytes from the slave.
    pub const fn pack_read_cmd(len: usize) -> u32 {
        CCI_CMD_READ | (((len as u32) & 0x3FF) << 4)
    }

    /// Encodes a `TRIG_I2C_EVENT` command word for hardware dual-master synchronization.
    pub const fn pack_trig_event_cmd(event_id: u8) -> u32 {
        CCI_CMD_TRIG_I2C_EVENT | (((event_id as u32) & 0xF) << 4)
    }

    /// Packs up to `CCI_MAX_BURST_BYTES + 2` write bytes into 32-bit CCI `WRITE` FIFO words.
    ///
    /// First word layout: `[opcode(3:0) | len(7:4) | byte0(15:8) | byte1(23:16) | byte2(31:24)]`.
    /// Subsequent words carry 4 little-endian payload bytes each.
    pub fn pack_write_words(
        bytes: &[u8],
        disable_stop: bool,
        out: &mut [u32; 10],
    ) -> Result<usize, HalError> {
        if bytes.is_empty() || bytes.len() > CCI_MAX_BURST_BYTES + 2 {
            return Err(HalError::InvalidAlignment);
        }
        let op = if disable_stop {
            CCI_CMD_WRITE_DISABLE_P
        } else {
            CCI_CMD_WRITE
        };
        let mut word_idx = 0usize;
        let mut w0 = op | (((bytes.len() as u32) & 0xF) << 4);
        let first_take = bytes.len().min(3);
        for (i, &b) in bytes[..first_take].iter().enumerate() {
            w0 |= (b as u32) << ((i + 1) * 8);
        }
        out[word_idx] = w0;
        word_idx += 1;

        let mut pos = first_take;
        while pos < bytes.len() {
            let mut w = 0u32;
            let take = (bytes.len() - pos).min(4);
            for i in 0..take {
                w |= (bytes[pos + i] as u32) << (i * 8);
            }
            out[word_idx] = w;
            word_idx += 1;
            pos += take;
        }
        Ok(word_idx)
    }

    /// Loads `words` into `(master, queue)`, writes `EXEC_WORD_CNT`, starts execution, and polls IRQ0.
    fn execute_queue(
        &self,
        master: CciMaster,
        queue: CciQueue,
        words: &[u32],
        expect_read_done: bool,
    ) -> Result<(), HalError> {
        if words.is_empty() {
            return Err(HalError::InvalidAlignment);
        }
        let qbase = Self::queue_base(master, queue);
        let done_mask = if expect_read_done {
            Self::report_irq_bit(master, queue) | Self::rd_done_irq_bit(master)
        } else {
            Self::report_irq_bit(master, queue)
        };
        let err_mask = Self::error_irq_mask(master);

        // Load command words into queue FIFO
        for &w in words {
            self.regs.write32(qbase + CCI_Q_OFF_LOAD_DATA, w);
        }

        // Program execution word count (Qualcomm HW expects word_count - 1 in bits [15:0])
        self.regs
            .write32(qbase + CCI_Q_OFF_EXEC_WORD_CNT, (words.len() as u32).saturating_sub(1));

        // Trigger queue execution
        self.regs
            .write32(CCI_QUEUE_START, Self::queue_start_bit(master, queue));

        // Poll IRQ status for completion or NACK/bus error
        for _ in 0..POLL_LIMIT {
            let status = self.regs.read32(CCI_IRQ_STATUS_0);
            if (status & err_mask) != 0 {
                self.regs.write32(CCI_IRQ_CLEAR_0, status & err_mask);
                self.regs.write32(CCI_IRQ_GLOBAL_CLEAR_CMD, 1);
                return Err(HalError::Unsupported);
            }
            if (status & done_mask) == done_mask {
                self.regs.write32(CCI_IRQ_CLEAR_0, done_mask);
                self.regs.write32(CCI_IRQ_GLOBAL_CLEAR_CMD, 1);
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(HalError::Exhausted)
    }

    /// Writes a burst of bytes starting at a 16-bit big-endian sensor register address.
    pub fn write_reg16_burst(
        &self,
        master: CciMaster,
        slave_7bit: u8,
        reg: u16,
        data: &[u8],
    ) -> Result<(), HalError> {
        if data.is_empty() || data.len() > CCI_MAX_BURST_BYTES {
            return Err(HalError::InvalidAlignment);
        }
        let mut payload = [0u8; CCI_MAX_BURST_BYTES + 2];
        payload[0] = (reg >> 8) as u8;
        payload[1] = (reg & 0xFF) as u8;
        payload[2..2 + data.len()].copy_from_slice(data);

        let mut write_words = [0u32; 10];
        let nw = Self::pack_write_words(&payload[..2 + data.len()], false, &mut write_words)?;

        let mut cmd_buf = [0u32; 12];
        cmd_buf[0] = Self::pack_set_param_cmd(slave_7bit, 2);
        cmd_buf[1..1 + nw].copy_from_slice(&write_words[..nw]);
        cmd_buf[1 + nw] = Self::pack_report_cmd(1);

        self.execute_queue(master, CciQueue::Queue0, &cmd_buf[..nw + 2], false)
    }

    /// Writes a single byte to a 16-bit big-endian sensor register.
    pub fn write_reg16_u8(
        &self,
        master: CciMaster,
        slave_7bit: u8,
        reg: u16,
        val: u8,
    ) -> Result<(), HalError> {
        self.write_reg16_burst(master, slave_7bit, reg, &[val])
    }

    /// Writes a 16-bit big-endian value to a 16-bit big-endian sensor register.
    pub fn write_reg16_u16(
        &self,
        master: CciMaster,
        slave_7bit: u8,
        reg: u16,
        val: u16,
    ) -> Result<(), HalError> {
        self.write_reg16_burst(master, slave_7bit, reg, &val.to_be_bytes())
    }

    /// Writes a single byte to an 8-bit register (e.g., VCM AF / OIS actuator I2C slave).
    pub fn write_reg8_u8(
        &self,
        master: CciMaster,
        slave_7bit: u8,
        reg: u8,
        val: u8,
    ) -> Result<(), HalError> {
        let mut write_words = [0u32; 10];
        let nw = Self::pack_write_words(&[reg, val], false, &mut write_words)?;
        let mut cmd_buf = [0u32; 12];
        cmd_buf[0] = Self::pack_set_param_cmd(slave_7bit, 2);
        cmd_buf[1..1 + nw].copy_from_slice(&write_words[..nw]);
        cmd_buf[1 + nw] = Self::pack_report_cmd(2);
        self.execute_queue(master, CciQueue::Queue0, &cmd_buf[..nw + 2], false)
    }

    /// Reads `out.len()` bytes from a 16-bit big-endian sensor register via repeated-START.
    pub fn read_reg16_burst(
        &self,
        master: CciMaster,
        slave_7bit: u8,
        reg: u16,
        out: &mut [u8],
    ) -> Result<(), HalError> {
        if out.is_empty() || out.len() > CCI_MAX_BURST_BYTES {
            return Err(HalError::InvalidAlignment);
        }
        let addr_bytes = [(reg >> 8) as u8, (reg & 0xFF) as u8];
        let mut addr_words = [0u32; 10];
        let nw = Self::pack_write_words(&addr_bytes, true, &mut addr_words)?;

        let mut cmd_buf = [0u32; 14];
        cmd_buf[0] = Self::pack_set_param_cmd(slave_7bit, 2);
        cmd_buf[1..1 + nw].copy_from_slice(&addr_words[..nw]);
        cmd_buf[1 + nw] = Self::pack_read_cmd(out.len());
        cmd_buf[2 + nw] = Self::pack_report_cmd(3);

        self.execute_queue(master, CciQueue::Queue0, &cmd_buf[..nw + 3], true)?;

        // Drain the hardware 32-bit read FIFO
        let read_data_reg = Self::master_base(master) + 0x18;
        let mut pos = 0usize;
        while pos < out.len() {
            let word = self.regs.read32(read_data_reg);
            let take = (out.len() - pos).min(4);
            for i in 0..take {
                out[pos + i] = ((word >> (i * 8)) & 0xFF) as u8;
            }
            pos += take;
        }
        Ok(())
    }

    /// Reads a single byte from a 16-bit big-endian sensor register.
    pub fn read_reg16_u8(
        &self,
        master: CciMaster,
        slave_7bit: u8,
        reg: u16,
    ) -> Result<u8, HalError> {
        let mut buf = [0u8; 1];
        self.read_reg16_burst(master, slave_7bit, reg, &mut buf)?;
        Ok(buf[0])
    }

    /// Reads a 16-bit big-endian value from a 16-bit big-endian sensor register.
    pub fn read_reg16_u16(
        &self,
        master: CciMaster,
        slave_7bit: u8,
        reg: u16,
    ) -> Result<u16, HalError> {
        let mut buf = [0u8; 2];
        self.read_reg16_burst(master, slave_7bit, reg, &mut buf)?;
        Ok(u16::from_be_bytes(buf))
    }

    /// Reads a single byte from an 8-bit register (e.g., VCM / OIS status).
    pub fn read_reg8_u8(
        &self,
        master: CciMaster,
        slave_7bit: u8,
        reg: u8,
    ) -> Result<u8, HalError> {
        let mut addr_words = [0u32; 10];
        let nw = Self::pack_write_words(&[reg], true, &mut addr_words)?;
        let mut cmd_buf = [0u32; 14];
        cmd_buf[0] = Self::pack_set_param_cmd(slave_7bit, 2);
        cmd_buf[1..1 + nw].copy_from_slice(&addr_words[..nw]);
        cmd_buf[1 + nw] = Self::pack_read_cmd(1);
        cmd_buf[2 + nw] = Self::pack_report_cmd(4);
        self.execute_queue(master, CciQueue::Queue0, &cmd_buf[..nw + 3], true)?;
        let word = self.regs.read32(Self::master_base(master) + 0x18);
        Ok((word & 0xFF) as u8)
    }

    /// Emits a hardware CCI sync event on `(master, queue)` to align dual-back camera stream-on.
    pub fn emit_sync_trigger(&self, master: CciMaster, queue: CciQueue) -> Result<(), HalError> {
        let cmds = [Self::pack_trig_event_cmd(0), Self::pack_report_cmd(0x10)];
        self.execute_queue(master, queue, &cmds, false)
    }
}
