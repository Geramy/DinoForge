//! Silicon register offsets within NVIDIA Tegra X1 (`T210` / `T210B01`) peripheral blocks.
//!
//! All controller physical base addresses, DRAM timing tables, PMIC init sequences, and
//! display geometry come exclusively from `boot_stage_core::config::BootStageConfig`.

// --- APB_MISC & FUSE register offsets ---
pub const APB_MISC_GP_HIDREV: u64 = 0x804;
pub const HIDREV_CHIP_ID_SHIFT: u32 = 8;
pub const HIDREV_CHIP_ID_MASK: u32 = 0xFF;
pub const HIDREV_CHIP_ID_T210: u32 = 0x21;
pub const HIDREV_MAJOR_REV_SHIFT: u32 = 4;
pub const HIDREV_MAJOR_REV_MASK: u32 = 0xF;
pub const HIDREV_MAJOR_ERISTA: u32 = 0x1;
pub const HIDREV_MAJOR_MARIKO: u32 = 0x2;

pub const FUSE_SKU_INFO: u64 = 0x110;
pub const FUSE_SKU_T210B01_MARIKO: u32 = 0x83;

// --- CAR (Clock and Reset Controller) register offsets ---
pub const CAR_CCLK_BURST_POLICY: u64 = 0x020;
pub const CAR_SUPER_CCLK_DIVIDER: u64 = 0x024;
pub const CAR_SCLK_BURST_POLICY: u64 = 0x028;
pub const CAR_SUPER_SCLK_DIVIDER: u64 = 0x02C;
pub const CAR_PLLC_BASE: u64 = 0x080;
pub const CAR_PLLM_BASE: u64 = 0x090;
pub const CAR_PLLP_BASE: u64 = 0x0A0;
pub const CAR_PLLD_BASE: u64 = 0x0D0;
pub const CAR_PLLX_BASE: u64 = 0x0E0;
pub const CAR_PLLX_MISC: u64 = 0x0E4;
pub const CAR_CLK_SOURCE_I2C1: u64 = 0x124;
pub const CAR_CLK_SOURCE_I2C5: u64 = 0x128;
pub const CAR_CLK_SOURCE_DISP1: u64 = 0x138;
pub const CAR_CLK_SOURCE_SDMMC1: u64 = 0x150;
pub const CAR_CLK_SOURCE_UARTA: u64 = 0x178;
pub const CAR_CLK_SOURCE_EMC: u64 = 0x19C;
pub const CAR_RST_DEV_L_SET: u64 = 0x300;
pub const CAR_RST_DEV_L_CLR: u64 = 0x304;
pub const CAR_RST_DEV_H_SET: u64 = 0x308;
pub const CAR_RST_DEV_H_CLR: u64 = 0x30C;
pub const CAR_CLK_ENB_L_SET: u64 = 0x320;
pub const CAR_CLK_ENB_H_SET: u64 = 0x328;
pub const CAR_CPU_SOFTRST_CTRL2: u64 = 0x388;
pub const CAR_RST_CPUG_CMPLX_SET: u64 = 0x450;
pub const CAR_RST_CPUG_CMPLX_CLR: u64 = 0x454;
pub const CAR_CLK_CPUG_CMPLX_SET: u64 = 0x460;
pub const CAR_PLL_ENABLE: u32 = 1 << 30;

pub const CAR_DEV_L_UARTA: u32 = 1 << 6;
pub const CAR_DEV_L_I2C1: u32 = 1 << 12;
pub const CAR_DEV_L_SDMMC1: u32 = 1 << 14;
pub const CAR_DEV_L_DISP1: u32 = 1 << 27;
pub const CAR_DEV_H_MC: u32 = 1 << 0;
pub const CAR_DEV_H_I2C5: u32 = 1 << 15;
pub const CAR_DEV_H_DSI: u32 = 1 << 16;
pub const CAR_DEV_H_EMC: u32 = 1 << 25;

// --- PMC (Power Management Controller) register offsets ---
pub const PMC_CNTRL: u64 = 0x000;
pub const PMC_PWRGATE_TOGGLE: u64 = 0x030;
pub const PMC_PWRGATE_STATUS: u64 = 0x038;
pub const PMC_SCRATCH0: u64 = 0x050;
pub const PMC_STRAPPING_OPT_A: u64 = 0x464;
pub const PMC_PWRGATE_START: u32 = 1 << 8;
pub const PMC_PARTID_CRAIL: u32 = 0;
pub const PMC_PARTID_CE0: u32 = 14;
pub const PMC_PARTID_CE1: u32 = 9;
pub const PMC_PARTID_CE2: u32 = 10;
pub const PMC_PARTID_CE3: u32 = 11;
pub const PMC_PARTID_SOR: u32 = 17;
pub const PMC_PARTID_DISA: u32 = 18;
pub const PMC_STRAPPING_SDRAM_SHIFT: u32 = 4;

// --- FLOW_CTLR & SB register offsets ---
pub const FLOW_CTLR_HALT_CPU0_EVENTS: u64 = 0x000;
pub const FLOW_CTLR_HALT_COP_EVENTS: u64 = 0x004;
pub const FLOW_CTLR_CPU0_CSR: u64 = 0x008;
pub const FLOW_CTLR_HALT_CPU1_EVENTS: u64 = 0x014;
pub const FLOW_CTLR_CPU1_CSR: u64 = 0x018;
pub const FLOW_CTLR_HALT_CPU2_EVENTS: u64 = 0x01C;
pub const FLOW_CTLR_CPU2_CSR: u64 = 0x020;
pub const FLOW_CTLR_HALT_CPU3_EVENTS: u64 = 0x024;
pub const FLOW_CTLR_CPU3_CSR: u64 = 0x028;

pub const SB_AA64_RESET_LOW: u64 = 0x030;
pub const SB_AA64_RESET_HIGH: u64 = 0x034;

// --- UARTA (NS16550) register offsets ---
pub const UART_THR_RBR: u64 = 0x00;
pub const UART_LSR: u64 = 0x14;
pub const UART_LSR_THRE: u32 = 1 << 5;

// --- GICv2 (GIC-400) register offsets ---
pub const GICD_CTLR: u64 = 0x000;
pub const GICD_TYPER: u64 = 0x004;
pub const GICD_IGROUPR0: u64 = 0x080;
pub const GICD_ICENABLER0: u64 = 0x180;
pub const GICD_IPRIORITYR0: u64 = 0x400;
pub const GICD_ITARGETSR0: u64 = 0x800;
pub const GICC_CTLR: u64 = 0x000;
pub const GICC_PMR: u64 = 0x004;
pub const GICC_BPR: u64 = 0x008;
