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


mod regs;
mod xfer;
pub use regs::*;

use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::HalError;

/// Qualcomm Spectra CCI MMIO I2C Master Controller.
#[derive(Debug, Clone, Copy)]
pub struct CciController {
    pub(super) regs: MmioRegion,
    pub(super) bus_idx: u8,
    pub(super) freq_m0: CciClockFreq,
    pub(super) freq_m1: CciClockFreq,
    pub(super) initialized: bool,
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

}
