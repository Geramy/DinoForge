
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

pub(super) const POLL_LIMIT: u32 = 50_000;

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

