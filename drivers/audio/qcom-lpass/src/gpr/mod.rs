//! Qualcomm GPR v2 (Generic Packet Router) command framing, LPASS/LPAIF MMIO
//! registers, WSA883x/WSA884x smart speaker amp state, and `QcomLpassHw` leaf driver.


mod proto;
pub use proto::*;

use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// Silicon-specific CRTP leaf trait for audio hardware engines.
pub trait AudioHw: DriverMeta {
    fn hw_is_present(&self) -> bool;
    fn hw_init(&mut self) -> Result<(), HalError>;
    fn hw_send_gpr(&mut self, pkt: &GprPacket) -> Result<(), HalError>;
    fn hw_set_wsa_amps(&mut self, state: WsaAmpState) -> Result<(), HalError>;
    fn hw_configure_dma(
        &mut self,
        format: PcmSampleFormat,
        period_frames: usize,
        playback_en: bool,
        capture_en: bool,
    ) -> Result<(), HalError>;
    fn hw_poll_dma_irq(&mut self) -> DmaIrqStatus;
    fn hw_last_gpr_opcode(&self) -> u32;
    fn hw_gpr_tx_count(&self) -> u64;
}

/// Qualcomm SM7635 LPASS Audio DSP + LPAIF + WSA883x/WSA884x hardware leaf driver.
pub struct QcomLpassHw {
    lpass_regs: Option<MmioRegion>,
    gpio_regs: Option<MmioRegion>,
    wsa_state: WsaAmpState,
    last_gpr_opcode: u32,
    gpr_tx_count: u64,
    initialized: bool,
}

impl DriverMeta for QcomLpassHw {
    const NAME: &'static str = "qcom-lpass-sm7635";
    const KIND: DriverKind = DriverKind::Bus;
}

impl QcomLpassHw {
    pub const fn new(lpass_mmio_virt: Option<u64>, gpio_mmio_virt: Option<u64>) -> Self {
        Self {
            lpass_regs: match lpass_mmio_virt {
                Some(addr) => Some(MmioRegion::new(addr)),
                None => None,
            },
            gpio_regs: match gpio_mmio_virt {
                Some(addr) => Some(MmioRegion::new(addr)),
                None => None,
            },
            wsa_state: WsaAmpState::for_route(AudioOutputRoute::StereoSpeakers),
            last_gpr_opcode: 0,
            gpr_tx_count: 0,
            initialized: false,
        }
    }

    pub const fn wsa_state(&self) -> WsaAmpState {
        self.wsa_state
    }

    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Returns a static `kernel_driver_kit::audio_crtp::AudioChipDescriptor` describing this
    /// Qualcomm SM7635 LPASS hardware instance for interoperability with `audio_crtp::AudioEngine`.
    pub const fn universal_descriptor() -> kernel_driver_kit::audio_crtp::AudioChipDescriptor {
        kernel_driver_kit::audio_crtp::AudioChipDescriptor {
            name: "qcom-sm7635-lpass",
            vendor: "Qualcomm",
            transport: kernel_driver_kit::audio_crtp::AudioTransport::QcomGpr,
            mmio_base: SM7635_LPASS_BASE,
            irq: 194,
            max_sample_rate: 96_000,
            amp_count: 2,
            dmic_count: 2,
            firmware_path: "firmware/audio/qcom/sm7635_adsp.mbn",
            reg_knobs: &[],
        }
    }

    /// Bridges this `QcomLpassHw` instance into a `kernel_driver_kit::audio_crtp::AudioChipDescriptor`.
    pub const fn into_universal_descriptor(
        &self,
    ) -> kernel_driver_kit::audio_crtp::AudioChipDescriptor {
        let mut desc = Self::universal_descriptor();
        if let Some(r) = self.lpass_regs {
            desc.mmio_base = r.base();
        }
        desc
    }
}

impl AudioHw for QcomLpassHw {
    fn hw_is_present(&self) -> bool {
        self.lpass_regs.is_some()
    }

    fn hw_init(&mut self) -> Result<(), HalError> {
        if let Some(r) = self.lpass_regs {
            r.write32(
                LPAIF_IRQ_EN0,
                LPAIF_IRQ_RDMA_PER_DONE | LPAIF_IRQ_WRDMA_PER_DONE | LPAIF_IRQ_VOICE_PER_DONE,
            );
            r.write32(LPAIF_IRQ_CLEAR0, 0xFFFF_FFFF);
            r.write32(LPAIF_SWR_WSA_CTL, self.wsa_state.register_bits());
        }
        self.initialized = true;
        Ok(())
    }

    fn hw_send_gpr(&mut self, pkt: &GprPacket) -> Result<(), HalError> {
        let mut wire = [0u8; GPR_MAX_PACKET_BYTES];
        let len = pkt.to_wire(&mut wire)?;
        if let Some(r) = self.lpass_regs {
            let words = len.div_ceil(4).min(LPASS_GPR_TX_FIFO_WORDS);
            for w in 0..words {
                let off = w * 4;
                let mut val = 0u32;
                for b in 0..4 {
                    if off + b < len {
                        val |= (wire[off + b] as u32) << (b * 8);
                    }
                }
                r.write32(LPASS_GPR_TX_FIFO_BASE + (w as u64) * 4, val);
            }
            r.write32(LPASS_GPR_TX_CMD_LO, pkt.hdr.opcode);
            r.write32(LPASS_GPR_TX_CMD_HI, pkt.hdr.dst_port);
            r.write32(LPASS_GPR_TX_LEN, len as u32);
            r.write32(LPASS_GPR_TX_DOORBELL, 1);
        }
        self.last_gpr_opcode = pkt.hdr.opcode;
        self.gpr_tx_count = self.gpr_tx_count.saturating_add(1);
        Ok(())
    }

    fn hw_set_wsa_amps(&mut self, state: WsaAmpState) -> Result<(), HalError> {
        self.wsa_state = state;
        let bits = state.register_bits();
        if let Some(r) = self.lpass_regs {
            r.write32(LPAIF_SWR_WSA_CTL, bits);
        }
        // Mirror wsa_spkr_en1/en2 enable lines to TLMM GPIO control window if mapped.
        if let Some(gpio) = self.gpio_regs {
            gpio.write32(0x04, bits & (WSA_SPKR_EN1_BIT | WSA_SPKR_EN2_BIT));
        }
        Ok(())
    }

    fn hw_configure_dma(
        &mut self,
        format: PcmSampleFormat,
        period_frames: usize,
        playback_en: bool,
        capture_en: bool,
    ) -> Result<(), HalError> {
        if let Some(r) = self.lpass_regs {
            let fmt_bit = match format {
                PcmSampleFormat::Pcm16 => 0,
                PcmSampleFormat::Pcm24 => LPAIF_DMA_FORMAT_24BIT,
            };
            let bytes_per_frame = match format {
                PcmSampleFormat::Pcm16 => 4u32,
                PcmSampleFormat::Pcm24 => 8u32,
            };
            let rdma_ctl = if playback_en {
                LPAIF_DMA_ENABLE | LPAIF_DMA_WPSCNT_STEREO | fmt_bit
            } else {
                0
            };
            r.write32(LPAIF_RDMA_PER_LEN0, (period_frames as u32) * bytes_per_frame);
            r.write32(LPAIF_RDMA_CTL0, rdma_ctl);

            let wrdma_ctl = if capture_en {
                LPAIF_DMA_ENABLE | LPAIF_DMA_WPSCNT_STEREO
            } else {
                0
            };
            r.write32(LPAIF_WRDMA_PER_LEN0, (period_frames as u32) * 4);
            r.write32(LPAIF_WRDMA_CTL0, wrdma_ctl);
        }
        Ok(())
    }

    fn hw_poll_dma_irq(&mut self) -> DmaIrqStatus {
        let Some(r) = self.lpass_regs else {
            return DmaIrqStatus::default();
        };
        let stat = r.read32(LPAIF_IRQ_STAT0);
        if stat != 0 {
            r.write32(LPAIF_IRQ_CLEAR0, stat);
        }
        DmaIrqStatus {
            playback_period_done: (stat & LPAIF_IRQ_RDMA_PER_DONE) != 0,
            capture_period_done: (stat & LPAIF_IRQ_WRDMA_PER_DONE) != 0,
            voice_period_done: (stat & LPAIF_IRQ_VOICE_PER_DONE) != 0,
            playback_xrun: (stat & LPAIF_IRQ_RDMA_XRUN) != 0,
            capture_xrun: (stat & LPAIF_IRQ_WRDMA_XRUN) != 0,
        }
    }

    fn hw_last_gpr_opcode(&self) -> u32 {
        self.last_gpr_opcode
    }

    fn hw_gpr_tx_count(&self) -> u64 {
        self.gpr_tx_count
    }
}
