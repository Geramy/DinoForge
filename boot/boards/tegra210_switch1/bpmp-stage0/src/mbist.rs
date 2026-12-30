//! Tegra210 (`T210` Erista) cold-boot DFT MBIST errata workaround, AHB arbiter setup,
//! and clean RCM USB pull-up disconnect for BPMP Stage-0.
//!
//! Matches verified Tegra X1 cold-boot requirements: clears stuck `MBIST_EN` in `I2S`,
//! `DISPLAY_A`, and `VIC`, disables unneeded BootROM clocks + `LVL2_CLK_GATE_OVRA..E`,
//! and detaches the BootROM RCM USBD pull-up (`USBCMD.RS = 0`) so the host immediately
//! observes clean RCM exit.

use crate::bringup::{mmio_read32, mmio_write32, usleep};

const USB_USBCMD: u32 = 0x7D00_0140;
const ARB_PRI_BASE: u32 = 0x6000_3000;
const DISPLAY_A_BASE: u32 = 0x5420_0000;
const VIC_BASE: u32 = 0x5434_0000;
const I2S_BASE: u32 = 0x702D_1000;

const DC_COM_DSC_TOP_CTL: u32 = 0x0CF8; // 0x33E * 4
const VIC_THI_SLCG_OVERRIDE_LOW_A: u32 = 0x008C;

const CAR_CLK_OUT_ENB_L: u32 = 0x010;
const CAR_CLK_OUT_ENB_H: u32 = 0x014;
const CAR_CLK_OUT_ENB_U: u32 = 0x018;
const CAR_PLLD_BASE: u32 = 0x0D0;
const CAR_LVL2_OVRA: u32 = 0x0F8;
const CAR_LVL2_OVRB: u32 = 0x0FC;
const CAR_CLK_SRC_VI: u32 = 0x148;
const CAR_CLK_SRC_HOST1X: u32 = 0x180;
const CAR_CLK_OUT_ENB_X: u32 = 0x280;
const CAR_RST_DEV_X_SET: u32 = 0x290;
const CAR_RST_DEV_X_CLR: u32 = 0x294;
const CAR_CLK_OUT_ENB_Y: u32 = 0x298;
const CAR_CLK_ENB_Y_SET: u32 = 0x29C;
const CAR_RST_DEV_Y_SET: u32 = 0x2A8;
const CAR_RST_DEV_Y_CLR: u32 = 0x2AC;
const CAR_RST_DEV_L_SET: u32 = 0x300;
const CAR_RST_DEV_L_CLR: u32 = 0x304;
const CAR_CLK_OUT_ENB_V: u32 = 0x360;
const CAR_CLK_OUT_ENB_W: u32 = 0x364;
const CAR_LVL2_OVRC: u32 = 0x3A0;
const CAR_LVL2_OVRD: u32 = 0x3A4;
const CAR_CLK_SRC_SOR1: u32 = 0x410;
const CAR_CLK_ENB_V_SET: u32 = 0x440;
const CAR_LVL2_OVRE: u32 = 0x554;
const CAR_CLK_SRC_NVENC: u32 = 0x6A0;

/// Drops the BootROM RCM USBD pull-up (`USBCMD.RS = 0`) cleanly on Stage-0 entry.
pub fn disconnect_rcm_usb() {
    let cmd = mmio_read32(USB_USBCMD);
    if (cmd & 1) != 0 {
        mmio_write32(USB_USBCMD, cmd & !1);
    }
}

/// Programs Tegra210 AHB arbiter priorities for BPMP bootloader execution.
pub fn config_ahb_arbiter() {
    mmio_write32(ARB_PRI_BASE + 0x00, 0x0124_12D1);
    mmio_write32(ARB_PRI_BASE + 0x04, 0x0000_0000);
    mmio_write32(ARB_PRI_BASE + 0x08, 0x0220_244A);
    mmio_write32(ARB_PRI_BASE + 0x0C, 0x0320_369B);
}

/// Runs the mandatory T210 Erista cold-boot DFT MBIST errata workaround before display/DRAM.
pub fn mbist_workaround_t210(car: u32) {
    let sor1 = mmio_read32(car + CAR_CLK_SRC_SOR1);
    mmio_write32(car + CAR_CLK_SRC_SOR1, (sor1 & !(1 << 14)) | (1 << 15));
    mmio_write32(car + CAR_PLLD_BASE, mmio_read32(car + CAR_PLLD_BASE) | (1 << 30) | (1 << 23));

    mmio_write32(car + CAR_CLK_ENB_V_SET, 1 << 10); // AHUB
    mmio_write32(car + CAR_CLK_ENB_Y_SET, 1 << 6);  // APE
    mmio_write32(car + CAR_RST_DEV_Y_CLR, 1 << 6);  // APE
    mmio_write32(car + CAR_RST_DEV_X_CLR, 1 << 18); // VIC
    mmio_write32(car + CAR_RST_DEV_L_CLR, (1 << 28) | (1 << 27)); // HOST1X | DISP1
    usleep(2);

    for i in 0..5u32 {
        let base = I2S_BASE + (i << 8);
        mmio_write32(base + 0xA0, mmio_read32(base + 0xA0) | (1 << 10));
        mmio_write32(base + 0x88, 0);
    }
    mmio_write32(DISPLAY_A_BASE + DC_COM_DSC_TOP_CTL, mmio_read32(DISPLAY_A_BASE + DC_COM_DSC_TOP_CTL) | (1 << 2));
    mmio_write32(VIC_BASE + VIC_THI_SLCG_OVERRIDE_LOW_A, 0xFFFF_FFFF);
    usleep(2);

    mmio_write32(car + CAR_RST_DEV_Y_SET, 1 << 6);
    mmio_write32(car + CAR_RST_DEV_L_SET, (1 << 28) | (1 << 27));
    mmio_write32(car + CAR_RST_DEV_X_SET, 1 << 18);

    mmio_write32(car + CAR_CLK_OUT_ENB_H, (1 << 6) | (1 << 7)); // PMC | FUSE
    mmio_write32(car + CAR_CLK_OUT_ENB_L, (1 << 4) | (1 << 5) | (1 << 8) | (1 << 31)); // RTC|TMR|GPIO|BPMP_CACHE
    mmio_write32(car + CAR_CLK_OUT_ENB_U, (1 << 9) | (1 << 20) | (1 << 21) | (1 << 22) | (1 << 23) | (1 << 31));
    mmio_write32(car + CAR_CLK_OUT_ENB_V, (1 << 3) | (1 << 11) | (1 << 22) | (1 << 31));
    mmio_write32(car + CAR_CLK_OUT_ENB_W, 0x0000_0FC0 | (1 << 21) | (1 << 30));
    mmio_write32(car + CAR_CLK_OUT_ENB_X, (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 24) | (1 << 25) | (1 << 29));
    mmio_write32(car + CAR_CLK_OUT_ENB_Y, (1 << 8) | (1 << 9));

    for o in [CAR_LVL2_OVRA, CAR_LVL2_OVRB, CAR_LVL2_OVRC, CAR_LVL2_OVRD, CAR_LVL2_OVRE] {
        mmio_write32(car + o, 0);
    }
    mmio_write32(car + CAR_PLLD_BASE, mmio_read32(car + CAR_PLLD_BASE) & 0x1F7F_FFFF);
    mmio_write32(car + CAR_CLK_SRC_SOR1, mmio_read32(car + CAR_CLK_SRC_SOR1) & !((1 << 15) | (1 << 14)));
    for o in [CAR_CLK_SRC_VI, CAR_CLK_SRC_HOST1X, CAR_CLK_SRC_NVENC] {
        mmio_write32(car + o, (mmio_read32(car + o) & 0x1FFF_FFFF) | (4 << 29));
    }
}
