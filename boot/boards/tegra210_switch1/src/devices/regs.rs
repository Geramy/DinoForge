//! Silicon register offsets within NVIDIA Tegra X1 (`T210` / `T210B01`) peripheral blocks.
//!
//! All controller physical base addresses, DRAM timing tables, PMIC init sequences, and
//! display geometry come exclusively from `boot_stage_core::config::BootStageConfig`.

// --- APB_MISC & FUSE register offsets ---
pub const APB_MISC_GP_HIDREV: u64 = 0x804;
pub const APB_MISC_GP_SDMMC1_PAD_CFGPADCTRL: u64 = 0xA98;
pub const HIDREV_CHIP_ID_SHIFT: u32 = 8;
pub const HIDREV_CHIP_ID_MASK: u32 = 0xFF;
pub const HIDREV_CHIP_ID_T210: u32 = 0x21;
pub const HIDREV_MAJOR_REV_SHIFT: u32 = 4;
pub const HIDREV_MAJOR_REV_MASK: u32 = 0xF;
pub const HIDREV_MAJOR_ERISTA: u32 = 0x1;
pub const HIDREV_MAJOR_MARIKO: u32 = 0x2;

pub const FUSE_SKU_INFO: u64 = 0x110;
pub const FUSE_SKU_T210B01_MARIKO: u32 = 0x83;

// --- PINMUX_AUX (`0x7000_3000`) & GPIO Bank 2 (`0x6000_D100`) register offsets ---
pub const PINMUX_AUX_BASE: u64 = 0x7000_3000;
pub const PINMUX_AUX_SDMMC1_CLK: u64 = 0x000;
pub const PINMUX_AUX_SDMMC1_CMD: u64 = 0x004;
pub const PINMUX_AUX_SDMMC1_DAT3: u64 = 0x008;
pub const PINMUX_AUX_SDMMC1_DAT2: u64 = 0x00C;
pub const PINMUX_AUX_SDMMC1_DAT1: u64 = 0x010;
pub const PINMUX_AUX_SDMMC1_DAT0: u64 = 0x014;
pub const PINMUX_AUX_DMIC3_CLK: u64 = 0x0B4; // GPIO_E4 (Switch 1 microSD 3.3V power switch)
pub const PINMUX_PULL_DOWN: u32 = 1 << 2;
pub const PINMUX_PULL_UP: u32 = 2 << 2;
pub const PINMUX_TRISTATE: u32 = 1 << 4;
pub const PINMUX_PARK: u32 = 1 << 5;
pub const PINMUX_E_INPUT: u32 = 1 << 6;
pub const PINMUX_SDMMC1_CLK_VAL: u32 = PINMUX_E_INPUT | PINMUX_PULL_DOWN;
pub const PINMUX_SDMMC1_DATA_VAL: u32 = PINMUX_E_INPUT | PINMUX_PULL_UP;

pub const GPIO_BANK2_BASE: u64 = 0x6000_D100; // Ports E (0), F (1), G (2), H (3)
pub const GPIO_CNF_PORT_E: u64 = 0x00;
pub const GPIO_OE_PORT_E: u64 = 0x10;
pub const GPIO_OUT_PORT_E: u64 = 0x20;
pub const GPIO_E4_BIT: u32 = 1 << 4;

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
pub const CAR_CLK_SOURCE_EMC_PLLMB: u32 = 0x6001_0000;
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
pub const CAR_PLLMB_BASE: u64 = 0x5E8;
pub const CAR_PLLMB_MISC1: u64 = 0x5EC;
pub const CAR_PLL_LOCK: u32 = 1 << 27;
pub const CAR_PLL_ENABLE: u32 = 1 << 30;
pub const CAR_PLLMB_204MHZ_BASE: u32 = CAR_PLL_ENABLE | (1 << 20) | (0x20 << 8) | 0x03;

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
pub const PMC_NO_IOPOWER: u64 = 0x044;
pub const PMC_PWR_DET: u64 = 0x048;
pub const PMC_SCRATCH0: u64 = 0x050;
pub const PMC_SCRATCH0_MODE_RCM: u32 = 1 << 1;
pub const PMC_PWR_DET_VAL: u64 = 0x0E4;
pub const PMC_STRAPPING_OPT_A: u64 = 0x464;
pub const PMC_PWRGATE_START: u32 = 1 << 8;
pub const PMC_SDMMC1_IO_RAIL_BIT: u32 = 1 << 12;

// --- Tegra210 System Counter (`SYSCTR0` @ `0x700F_0000`) ---
pub const SYSCTR0_BASE: u64 = 0x700F_0000;
pub const SYSCTR0_CNTCR: u64 = 0x00;
pub const SYSCTR0_CNTFID0: u64 = 0x20;
pub const SYSCTR0_CNTCR_EN_HDBG: u32 = 0x0000_0003; // EN | HDBG
pub const SYSCTR0_FREQ_19_2MHZ: u32 = 19_200_000; // 0x0124_F800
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

// --- SDHCI + Tegra210 vendor SDMMC register offsets & flags (`sdmmc_t210.h`) ---
pub const SDHCI_DMA_ADDR: u64 = 0x00;
pub const SDHCI_BLOCK_SIZE: u64 = 0x04;
pub const SDHCI_BLOCK_COUNT: u64 = 0x06;
pub const SDHCI_ARGUMENT: u64 = 0x08;
pub const SDHCI_XFER_MODE: u64 = 0x0C;
pub const SDHCI_CMD: u64 = 0x0E;
pub const SDHCI_RESPONSE_0: u64 = 0x10;
pub const SDHCI_RESPONSE_1: u64 = 0x14;
pub const SDHCI_RESPONSE_2: u64 = 0x18;
pub const SDHCI_RESPONSE_3: u64 = 0x1C;
pub const SDHCI_BUF_DATA_PORT: u64 = 0x20;
pub const SDHCI_PRESENT_STATE: u64 = 0x24;
pub const SDHCI_HOST_CTRL: u64 = 0x28;
pub const SDHCI_PWR_CTRL: u64 = 0x29;
pub const SDHCI_CLK_CTRL: u64 = 0x2C;
pub const SDHCI_TIMEOUT_CTRL: u64 = 0x2E;
pub const SDHCI_SW_RESET: u64 = 0x2F;
pub const SDHCI_INT_STATUS: u64 = 0x30;
pub const SDHCI_INT_STATUS_EN: u64 = 0x34;
pub const SDHCI_INT_SIG_EN: u64 = 0x38;
pub const SDHCI_HOST_CTRL2: u64 = 0x3E;

pub const TEGRA_SDMMC_VENDOR_CLOCK_CNTRL: u64 = 0x100;
pub const TEGRA_SDMMC_VENDOR_SYS_SW_CNTRL: u64 = 0x104;
pub const TEGRA_SDMMC_VENIOTRIMCTL: u64 = 0x1AC;
pub const TEGRA_SDMMC_VENTUNCTL0: u64 = 0x1C0;
pub const TEGRA_SDMMC_VENTUNCTL1: u64 = 0x1C4;
pub const TEGRA_SDMMC_SDMEMCOMPPADCTRL: u64 = 0x1E0;
pub const TEGRA_SDMMC_AUTO_CAL_CONFIG: u64 = 0x1E4;
pub const TEGRA_SDMMC_AUTO_CAL_STATUS: u64 = 0x1EC;
pub const TEGRA_SDMMC_IOSPARE: u64 = 0x1F0;

pub const SDHCI_RESET_ALL: u8 = 0x01;
pub const SDHCI_RESET_CMD: u8 = 0x02;
pub const SDHCI_RESET_DAT: u8 = 0x04;
pub const SDHCI_CMD_INHIBIT: u32 = 1 << 0;
pub const SDHCI_DATA_INHIBIT: u32 = 1 << 1;
pub const SDHCI_DATA_LVL_MASK: u32 = 0x00F0_0000;
pub const SDHCI_BUFFER_READ_READY: u32 = 1 << 5;
pub const SDHCI_INT_CMD_COMPLETE: u32 = 1 << 0;
pub const SDHCI_INT_XFER_COMPLETE: u32 = 1 << 1;
pub const SDHCI_INT_ERR_MASK: u32 = 0xFFFF_8000;
pub const SDHCI_XFER_SINGLE_READ: u16 = 1 << 4;
pub const SDHCI_XFER_MULTI_READ_ACMD12: u16 = 0x0036;
pub const SDHCI_HOST_4BIT: u8 = 1 << 1;
pub const SDHCI_HOST_HIGHSPEED: u8 = 1 << 2;
pub const SDHCI_PWR_ON_3V3: u8 = (0x07 << 1) | 0x01;
pub const SDHCI_PWR_ON_1V8: u8 = (0x05 << 1) | 0x01;
pub const SDHCI_CTRL2_UHS_MASK: u16 = 0x0007;
pub const SDHCI_CTRL2_UHS_SDR12: u16 = 0x0000;
pub const SDHCI_CTRL2_UHS_SDR25: u16 = 0x0001;
pub const SDHCI_CTRL2_UHS_SDR50: u16 = 0x0002;
pub const SDHCI_CTRL2_UHS_SDR104: u16 = 0x0003;
pub const SDHCI_CTRL2_VDD_180: u16 = 1 << 3;
pub const SDHCI_CTRL2_EXEC_TUNING: u16 = 1 << 6;
pub const SDHCI_CTRL2_TUNED_CLK: u16 = 1 << 7;
pub const TEGRA_TUNING_TAP_HW_UPDATED: u32 = 1 << 17;
pub const TEGRA_PADCTRL_E_INPUT_PWRD: u32 = 1 << 31;
pub const TEGRA_AUTOCAL_ENABLE: u32 = 1 << 29;
pub const TEGRA_AUTOCAL_START: u32 = 1 << 31;
pub const TEGRA_AUTOCAL_ACTIVE: u32 = 1 << 31;
