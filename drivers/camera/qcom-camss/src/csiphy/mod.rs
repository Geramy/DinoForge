//! Qualcomm Spectra CPAS, MIPI CSI-2 PHY (`csiphy0..3`), and TFE CSID (`tfe_csid0..2`) Driver.
//!
//! Exact probed physical MMIO bases on Motorola Edge 70 Fusion (`marvel`, Qualcomm `SM7635`):
//! - `CAM_CPAS_BASE      = 0x0AC1_3000` (AHB/AXI bridge + CamNOC QoS)
//! - `CAM_TFE_CSID0_BASE = 0x0AC6_2000` (Rear Main 50 MP ISP front-end)
//! - `CAM_TFE_CSID1_BASE = 0x0AC7_1000` (Rear Ultrawide/Macro 13 MP ISP front-end)
//! - `CAM_TFE_CSID2_BASE = 0x0AC8_0000` (Front Selfie 32 MP ISP front-end)
//! - `CAM_CSIPHY0_BASE   = 0x0ACE_4000` (Rear Main 4-lane MIPI CSI-2 PHY)
//! - `CAM_CSIPHY1_BASE   = 0x0ACE_6000` (Rear Ultrawide 4-lane MIPI CSI-2 PHY)
//! - `CAM_CSIPHY2_BASE   = 0x0ACE_8000` (Front Selfie 4-lane MIPI CSI-2 PHY)
//! - `CAM_CSIPHY3_BASE   = 0x0ACE_A000` (Aux/Depth CSI-2 PHY)


mod cpas_phy;
mod tfe_csid;
pub use cpas_phy::*;
pub use tfe_csid::*;

use kernel_driver_kit::mmio::MmioRegion;
use kernel_hal::HalError;

/// Qualcomm Spectra TFE CSID + DMA Write Master hardware controller (`tfe_csid0..2`).
#[derive(Clone, Copy)]
pub struct TfeCsid {
    regs: MmioRegion,
    index: TfeCsidIndex,
    cfg: Option<TfeCsidConfig>,
    ring: PingPongFrameRing,
    streaming: bool,
    eof_hook: Option<EofCallback>,
    last_frame: Option<CompletedFrame>,
}

impl TfeCsid {
    pub const fn new(mmio_virt: u64, index: TfeCsidIndex) -> Self {
        Self {
            regs: MmioRegion::new(mmio_virt),
            index,
            cfg: None,
            ring: PingPongFrameRing::empty(),
            streaming: false,
            eof_hook: None,
            last_frame: None,
        }
    }

    pub const fn index(&self) -> TfeCsidIndex {
        self.index
    }

    pub const fn mmio_base(&self) -> u64 {
        self.regs.base()
    }

    pub const fn is_streaming(&self) -> bool {
        self.streaming
    }

    pub const fn config(&self) -> Option<TfeCsidConfig> {
        self.cfg
    }

    pub const fn ring(&self) -> &PingPongFrameRing {
        &self.ring
    }

    pub const fn last_frame(&self) -> Option<CompletedFrame> {
        self.last_frame
    }

    pub fn set_eof_hook(&mut self, hook: Option<EofCallback>) {
        self.eof_hook = hook;
    }

    pub fn hw_version(&self) -> u32 {
        self.regs.read32(CSID_HW_VERSION)
    }

    /// Performs a TFE CSID top-level software reset.
    pub fn reset(&mut self) -> Result<(), HalError> {
        self.regs.write32(CSID_TOP_IRQ_MASK, CSID_TOP_IRQ_RST_DONE);
        self.regs.write32(CSID_RST_STROBES, 0x0000_0001);
        for _ in 0..10_000u32 {
            if (self.regs.read32(CSID_TOP_IRQ_STATUS) & CSID_TOP_IRQ_RST_DONE) != 0 {
                self.regs.write32(CSID_TOP_IRQ_CLEAR, CSID_TOP_IRQ_RST_DONE);
                self.regs.write32(CSID_IRQ_CMD, 1);
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(HalError::Exhausted)
    }

    /// Configures CSI-2 RX packet decoder, RDI0 RAW10/RAW12 Bayer formatter, and WM0 Ping-Pong DMA.
    pub fn configure(
        &mut self,
        cfg: &TfeCsidConfig,
        dma_ring_addrs: &[u64],
    ) -> Result<(), HalError> {
        if cfg.width == 0 || cfg.height == 0 || cfg.num_lanes == 0 || cfg.num_lanes > 4 {
            return Err(HalError::InvalidAlignment);
        }
        let (ping_addr, pong_addr) = self.ring.init(dma_ring_addrs)?;

        // 1. Top-level CSID config (PHY routing + timestamp latch enable)
        let cfg0 = ((cfg.phy_idx as u32) & 0x7) | (1 << 8);
        self.regs.write32(CSID_CFG0, cfg0);

        // 2. MIPI CSI-2 RX decoder config
        let phy_type_bit = match cfg.phy_mode {
            MipiPhyMode::DPhy4Lane => 0u32,
            MipiPhyMode::CPhy3Phase => 1u32 << 4,
        };
        let rx_cfg0 = (((cfg.num_lanes - 1) as u32) & 0x3)
            | phy_type_bit
            | (((cfg.phy_idx as u32) & 0x7) << 20);
        // Enable ECC + CRC packet verification & virtual channel filtering
        let rx_cfg1 = (1 << 0) | (1 << 1) | (((cfg.virtual_channel as u32) & 0x3) << 4);
        self.regs.write32(CSID_CSI2_RX_CFG0, rx_cfg0);
        self.regs.write32(CSID_CSI2_RX_CFG1, rx_cfg1);

        // 3. RDI0 Bayer RAW10 / RAW12 packet decoder + crop window
        let dt = cfg.format.mipi_data_type() as u32;
        let dec = cfg.format.decode_format_code();
        let plain_bit = match cfg.format {
            RawPixelFormat::Raw10Plain16 | RawPixelFormat::Raw12Plain16 => 1u32 << 16,
            _ => 0,
        };
        let rdi_cfg0 = (1 << 31) // RDI0_ENABLE
            | (dt << 16)
            | (dec << 12)
            | plain_bit
            | (((cfg.virtual_channel as u32) & 0x3) << 22);
        let rdi_cfg1 = (1 << 0) | (1 << 2); // TIMESTAMP_EN | DROP_H_EN
        self.regs.write32(CSID_RDI0_CFG0, rdi_cfg0);
        self.regs.write32(CSID_RDI0_CFG1, rdi_cfg1);
        self.regs.write32(CSID_RDI0_FRM_DROP_PATTERN, 0);
        self.regs.write32(CSID_RDI0_FRM_DROP_PERIOD, 0);
        self.regs
            .write32(CSID_RDI0_H_CROP, (cfg.width as u32) << 16);
        self.regs
            .write32(CSID_RDI0_V_CROP, (cfg.height as u32) << 16);

        // 4. TFE Bus Write Master WM0 Ping-Pong DMA geometry
        let stride = cfg.format.dma_stride_bytes(cfg.width);
        let row_bytes = cfg.format.raw_row_bytes(cfg.width);
        let frame_bytes = cfg.format.frame_bytes(cfg.width, cfg.height) as u32;

        self.regs
            .write32(TFE_BUS_WR_WM0_IMAGE_ADDR, ping_addr as u32);
        self.regs
            .write32(TFE_BUS_WR_WM0_IMAGE_ADDR_HI, (ping_addr >> 32) as u32);
        self.regs.write32(TFE_BUS_WR_WM0_FRAME_INCR, frame_bytes);
        self.regs.write32(
            TFE_BUS_WR_WM0_IMAGE_CFG_0,
            ((cfg.height as u32) << 16) | (row_bytes & 0xFFFF),
        );
        self.regs.write32(TFE_BUS_WR_WM0_IMAGE_CFG_1, 0);
        self.regs.write32(TFE_BUS_WR_WM0_IMAGE_CFG_2, stride);
        self.regs
            .write32(TFE_BUS_WR_WM0_PACKER_CFG, cfg.format.packer_cfg());
        self.regs
            .write32(TFE_BUS_WR_WM0_PING_ADDR, ping_addr as u32);
        self.regs
            .write32(TFE_BUS_WR_WM0_PONG_ADDR, pong_addr as u32);

        // 5. Unmask SOF/EOF/Overflow & Bus Write Master EOF IRQs
        self.regs.write32(
            CSID_RDI0_IRQ_MASK,
            CSID_RDI_IRQ_SOF | CSID_RDI_IRQ_EOF | CSID_RDI_IRQ_OVERFLOW,
        );
        self.regs.write32(
            TFE_BUS_WR_IRQ_MASK,
            TFE_BUS_WR_IRQ_COMP_BUF_DONE | TFE_BUS_WR_IRQ_WM0_EOF,
        );

        self.cfg = Some(*cfg);
        Ok(())
    }

    /// Starts RDI0 packet capture and enables the WM0 Ping-Pong DMA Write Master.
    pub fn start_stream(&mut self) -> Result<(), HalError> {
        if self.cfg.is_none() || self.ring.count < 2 {
            return Err(HalError::Unsupported);
        }
        self.regs
            .write32(TFE_BUS_WR_WM0_CFG, TFE_WM0_CFG_ENABLE_PING_PONG);
        self.regs
            .write32(CSID_RDI0_CTRL, CSID_RDI_CTRL_RESUME_FRAME_BOUNDARY);
        self.streaming = true;
        Ok(())
    }

    /// Halts RDI0 packet capture and disables the WM0 DMA Write Master.
    pub fn stop_stream(&mut self) {
        self.regs
            .write32(CSID_RDI0_CTRL, CSID_RDI_CTRL_HALT_IMMEDIATE);
        self.regs.write32(TFE_BUS_WR_WM0_CFG, 0);
        self.streaming = false;
    }

    /// Reads the hardware 64-bit QTimer SOF/EOF timestamps latched by TFE CSID RDI0.
    ///
    /// Qualcomm QTimer runs at 19.2 MHz (`52.083 ns/tick`, exact: `ticks * 125 / 2400` * 1000 = `ticks * 625 / 12`).
    pub fn read_hw_timestamps_ns(&self, fallback_ts_ns: u64) -> (u64, u64) {
        let sof_lo = self.regs.read32(CSID_RDI0_TS_CURR0_SOF) as u64;
        let sof_hi = self.regs.read32(CSID_RDI0_TS_CURR1_SOF) as u64;
        let eof_lo = self.regs.read32(CSID_RDI0_TS_PREV0_EOF) as u64;
        let eof_hi = self.regs.read32(CSID_RDI0_TS_PREV1_EOF) as u64;

        let sof_ticks = (sof_hi << 32) | sof_lo;
        let eof_ticks = (eof_hi << 32) | eof_lo;

        let sof_ns = if sof_ticks != 0 {
            ((sof_ticks as u128 * 625) / 12) as u64
        } else {
            fallback_ts_ns
        };
        let eof_ns = if eof_ticks != 0 {
            ((eof_ticks as u128 * 625) / 12) as u64
        } else {
            fallback_ts_ns
        };
        (sof_ns, eof_ns)
    }

    /// TFE CSID / DMA Write Master End-Of-Frame (EOF) IRQ handler.
    ///
    /// Acknowledges RDI0 + Bus WR interrupts, latches SOF/EOF timestamps, rotates the
    /// ping-pong DMA ring buffer, invokes any registered `eof_hook`, and returns the completed frame.
    pub fn handle_eof_irq(&mut self, fallback_ts_ns: u64) -> Option<CompletedFrame> {
        let cfg = self.cfg?;
        if !self.streaming {
            return None;
        }
        let rdi_irq = self.regs.read32(CSID_RDI0_IRQ_STATUS);
        let bus_irq = self.regs.read32(TFE_BUS_WR_IRQ_STATUS);

        if (rdi_irq & CSID_RDI_IRQ_OVERFLOW) != 0 {
            self.ring.overflow_drops = self.ring.overflow_drops.wrapping_add(1);
        }

        let is_eof = (rdi_irq & CSID_RDI_IRQ_EOF) != 0
            || (bus_irq & (TFE_BUS_WR_IRQ_WM0_EOF | TFE_BUS_WR_IRQ_COMP_BUF_DONE)) != 0;

        if rdi_irq != 0 {
            self.regs.write32(CSID_RDI0_IRQ_CLEAR, rdi_irq);
            self.regs.write32(CSID_IRQ_CMD, 1);
        }
        if bus_irq != 0 {
            self.regs.write32(TFE_BUS_WR_IRQ_CLEAR, bus_irq);
        }

        if !is_eof {
            return None;
        }

        let (sof_ns, eof_ns) = self.read_hw_timestamps_ns(fallback_ts_ns);
        let (slot, phys_addr, reload_pong, reload_addr) = self.ring.advance_on_eof()?;

        // Program the next buffer into the ping or pong register that just completed
        if reload_pong {
            self.regs
                .write32(TFE_BUS_WR_WM0_PONG_ADDR, reload_addr as u32);
        } else {
            self.regs
                .write32(TFE_BUS_WR_WM0_PING_ADDR, reload_addr as u32);
        }
        self.regs
            .write32(TFE_BUS_WR_WM0_IMAGE_ADDR, reload_addr as u32);
        self.regs
            .write32(TFE_BUS_WR_WM0_IMAGE_ADDR_HI, (reload_addr >> 32) as u32);

        let completed = CompletedFrame {
            csid: self.index,
            slot,
            phys_addr,
            frame_seq: self.ring.frame_seq,
            sof_timestamp_ns: sof_ns,
            eof_timestamp_ns: eof_ns,
            width: cfg.width,
            height: cfg.height,
            stride_bytes: cfg.format.dma_stride_bytes(cfg.width),
            format: cfg.format,
        };
        self.last_frame = Some(completed);

        if let Some(hook) = self.eof_hook {
            hook(self.index, &completed);
        }
        Some(completed)
    }
}
