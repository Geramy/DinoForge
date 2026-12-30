use kernel_driver_kit::power_crtp::{
    BACKLIGHT_MAX, 
    
};

/// Qualcomm PMIC GLink protocol owner IDs (matches upstream `pmic_glink`).
pub const PMIC_GLINK_OWNER_BATTMGR: u32 = 32778;
pub const PMIC_GLINK_OWNER_UCSI: u32 = 32779;
pub const PMIC_GLINK_OWNER_ALTMODE: u32 = 32780;
/// Qualcomm RPMh BCM / EPSS / Adreno GMU DVFS transport owner ID.
pub const PMIC_GLINK_OWNER_RPMH_DVFS: u32 = 32781;

/// Qualcomm PMIC GLink message types.
pub const PMIC_GLINK_MSG_TYPE_REQ_RESP: u32 = 1;
pub const PMIC_GLINK_MSG_TYPE_NOTIFY: u32 = 2;

/// Qualcomm BATTMGR GLink opcodes.
pub const BATTMGR_OP_BAT_STATUS: u32 = 0x0001;
pub const BATTMGR_OP_BAT_INFO: u32 = 0x0002;
pub const BATTMGR_OP_THERM_READ: u32 = 0x0010;
pub const BATTMGR_OP_CHG_CTRL_LIMIT: u32 = 0x0048;
pub const BATTMGR_OP_WIRELESS_CHG: u32 = 0x0049;

/// Qualcomm multi-domain DVFS opcodes (EPSS CPU, RPMh BCM DDR, Adreno GMU GPU).
pub const QCOM_DVFS_OP_EPSS_CPU: u32 = 0x0060;
pub const QCOM_DVFS_OP_RPMH_BCM_DDR: u32 = 0x0061;
pub const QCOM_DVFS_OP_ADRENO_GMU: u32 = 0x0062;

/// PMIC GLink MMIO staging aperture offsets.
pub const PMIC_GLINK_HDR_OWNER_OFF: u64 = 0x00;
pub const PMIC_GLINK_HDR_TYPE_OFF: u64 = 0x04;
pub const PMIC_GLINK_HDR_OPCODE_OFF: u64 = 0x08;
pub const PMIC_GLINK_PAYLOAD0_OFF: u64 = 0x0C;
pub const PMIC_GLINK_PAYLOAD1_OFF: u64 = 0x10;
pub const PMIC_GLINK_DOORBELL_OFF: u64 = 0x14;

/// Qualcomm QPNP LRA Haptics SPMI/MMIO register offsets (`PM8550B` / `PM7550BA`).
pub const QPNP_HAP_REG_EN_CTL: u64 = 0x0046;
pub const QPNP_HAP_REG_VMAX_CFG: u64 = 0x0048;
pub const QPNP_HAP_REG_PLAY_PATTERN: u64 = 0x0050;
pub const QPNP_HAP_REG_PLAY_TRIG: u64 = 0x0070;

pub const QPNP_HAP_EN_BIT: u8 = 1 << 7;
pub const QPNP_HAP_PLAY_BIT: u8 = 1 << 7;

/// MIPI DCS `0x51` (`WRDISBV` — Write Display Brightness Value) opcode and DSI FIFO MMIO offset.
pub const MIPI_DCS_SET_DISPLAY_BRIGHTNESS: u8 = 0x51;
pub const MIPI_DCS_FIFO_OFF: u64 = 0x0080;

pub const GLINK_TX_LOG_CAP: usize = 32;

/// Real 12-byte Qualcomm PMIC GLink wire header (`#[repr(C)]`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PmicGlinkHdr {
    pub owner: u32,
    pub r#type: u32,
    pub opcode: u32,
}

const _: () = assert!(core::mem::size_of::<PmicGlinkHdr>() == 12);

/// Recorded PMIC GLink packet transmission.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PmicGlinkPacket {
    pub hdr: PmicGlinkHdr,
    pub arg0: u32,
    pub arg1: u32,
}

/// Encodes a 12-bit OLED/LCD display brightness value (`0..=4095`) into a 3-byte
/// MIPI DCS `0x51` (`WRDISBV`) command frame: `[0x51, high_4bits, low_8bits]`.
#[inline]
pub const fn encode_mipi_dcs_wrdisbv_12bit(level_12bit: u16) -> [u8; 3] {
    let clamped = if level_12bit > BACKLIGHT_MAX {
        BACKLIGHT_MAX
    } else {
        level_12bit
    };
    [
        MIPI_DCS_SET_DISPLAY_BRIGHTNESS,
        ((clamped >> 8) & 0x0F) as u8,
        (clamped & 0xFF) as u8,
    ]
}

/// Supported Qualcomm PMIC platform variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QcomPmicVariant {
    /// Samsung Galaxy S25 Ultra (`SM-S938W`) SM8750: 45W SFC 2.0 + 15W Qi2 wireless.
    Sm8750S25Ultra,
    /// Motorola Edge 70 Fusion SM7635: 68W TurboPower.
    Sm7635Edge70Fusion,
}

impl QcomPmicVariant {
    #[inline]
    pub const fn max_charge_watts(self) -> u16 {
        match self {
            Self::Sm8750S25Ultra => 45,
            Self::Sm7635Edge70Fusion => 68,
        }
    }

    #[inline]
    pub const fn supports_qi2(self) -> bool {
        matches!(self, Self::Sm8750S25Ultra)
    }

    /// Computes charger input current limit in milliamps (`mA`) for `watts` at PPS bus voltage.
    #[inline]
    pub const fn watts_to_charger_ma(self, watts: u16) -> u32 {
        // SM8750 SFC 2.0 uses 9V PPS (45W = 5000mA); SM7635 TurboPower uses 11V PPS (68W ≈ 6181mA)
        let bus_mv: u32 = match self {
            Self::Sm8750S25Ultra => 9_000,
            Self::Sm7635Edge70Fusion => 11_000,
        };
        ((watts as u32) * 1_000_000) / bus_mv
    }
}

