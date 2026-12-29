use crate::devices::intel_hda::{HDA_REG_INTCTL, HdaBdlEntry, INTCTL_CIE, INTCTL_GIE, SD_BDPL, SD_CTL, hda_sd_offset};
use crate::profiles::{AUDIO_REG_CAP_CTL, AUDIO_REG_PB_CTL, AUDIO_REG_PB_DOORBELL};
use kernel_driver_kit::audio_crtp::PcmFormat;
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::zc_dma_crtp::{
    ZC_PAGE_SIZE, 
    ZcIrqStatus, ZcRxMeta, ZcTransportMode, 
    ZcTxFlags, ZeroCopyDmaHw,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::{HalError};

/// Default zero-copy audio BDL/period ring depth.
pub const AUDIO_ZC_RING_LEN: usize = 16;

/// Explicit microphone capture consent state mirroring `PendingConsentQueue`.
///
/// Per `AGENTS.md` Rule 5, microphone capture NEVER silently auto-approves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioConsentStatus {
    Pending,
    Approved { consent_epoch: u64 },
    Denied,
}

/// Silicon audio controller family bound to `AudioZeroCopyHw`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioZcTransport {
    IntelHda { stream_idx: u8 },
    AmdAcp,
    AppleMca,
    QcomLpass,
    TegraAlc5639,
}

/// Hardware PCM capture (RX) descriptor wrapping real `HdaBdlEntry` (16B) + period metadata.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AudioZcRxDesc {
    pub bdl: HdaBdlEntry,
    pub period_frames: u16,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<AudioZcRxDesc>() * AUDIO_ZC_RING_LEN <= 4096);

/// Hardware PCM playback (TX) descriptor wrapping real `HdaBdlEntry` (16B) + period metadata.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct AudioZcTxDesc {
    pub bdl: HdaBdlEntry,
    pub period_frames: u16,
    pub done: bool,
}

const _: () = assert!(core::mem::size_of::<AudioZcTxDesc>() * AUDIO_ZC_RING_LEN <= 4096);

/// Audio hardware leaf implementing `ZeroCopyDmaHw`.
pub struct AudioZeroCopyHw {
    transport: AudioZcTransport,
    mode: ZcTransportMode,
    regs: Option<MmioRegion>,
    sample_rate_hz: u32,
    channels: u8,
    format: PcmSampleWidth,
    irq_enabled: bool,
    pending_irq: ZcIrqStatus,
    bind_count: usize,
    detach_count: usize,
}

/// PCM sample width tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcmSampleWidth {
    S16Le,
    S24Le,
    S32Le,
}

impl From<PcmFormat> for PcmSampleWidth {
    fn from(fmt: PcmFormat) -> Self {
        match fmt {
            PcmFormat::S16Le => Self::S16Le,
            PcmFormat::S24Le => Self::S24Le,
            PcmFormat::S32Le | PcmFormat::F32Le => Self::S32Le,
        }
    }
}

impl DriverMeta for AudioZeroCopyHw {
    const NAME: &'static str = "audio-universal-zc";
    const KIND: DriverKind = DriverKind::Audio;
}

impl AudioZeroCopyHw {
    pub const fn new_detached(transport: AudioZcTransport, sample_rate_hz: u32, channels: u8) -> Self {
        Self {
            transport,
            mode: ZcTransportMode::DetachedMock,
            regs: None,
            sample_rate_hz,
            channels,
            format: PcmSampleWidth::S16Le,
            irq_enabled: false,
            pending_irq: ZcIrqStatus {
                rx_ready: false,
                tx_done: false,
                iommu_fault: false,
                raw_cause: 0,
            },
            bind_count: 0,
            detach_count: 0,
        }
    }

    #[inline]
    pub const fn transport(&self) -> AudioZcTransport {
        self.transport
    }

    #[inline]
    pub const fn sample_rate_hz(&self) -> u32 {
        self.sample_rate_hz
    }

    #[inline]
    pub const fn channels(&self) -> u8 {
        self.channels
    }

    #[inline]
    pub const fn format(&self) -> PcmSampleWidth {
        self.format
    }

    #[inline]
    pub const fn bind_count(&self) -> usize {
        self.bind_count
    }

    #[inline]
    pub const fn detach_count(&self) -> usize {
        self.detach_count
    }

    pub fn set_pending_irq(&mut self, status: ZcIrqStatus) {
        self.pending_irq = status;
    }
}

impl ZeroCopyDmaHw for AudioZeroCopyHw {
    type RxDesc = AudioZcRxDesc;
    type TxDesc = AudioZcTxDesc;
    const RING_LEN: usize = AUDIO_ZC_RING_LEN;

    fn hw_mode(&self) -> ZcTransportMode {
        self.mode
    }

    fn hw_program_rings(
        &mut self,
        tx_ring_iova: u64,
        rx_ring_iova: u64,
        _ring_len: u16,
    ) -> Result<(), HalError> {
        let Some(regs) = self.regs else {
            return Ok(());
        };
        match self.transport {
            AudioZcTransport::IntelHda { stream_idx } => {
                regs.write64_lo_hi(hda_sd_offset(stream_idx, SD_BDPL), tx_ring_iova);
                regs.write64_lo_hi(hda_sd_offset(stream_idx.saturating_add(1), SD_BDPL), rx_ring_iova);
            }
            _ => {
                regs.write32(AUDIO_REG_PB_CTL as u64, tx_ring_iova as u32);
                regs.write32(AUDIO_REG_CAP_CTL as u64, rx_ring_iova as u32);
            }
        }
        Ok(())
    }

    fn encode_rx_desc(buf_iova: u64) -> Self::RxDesc {
        AudioZcRxDesc {
            bdl: HdaBdlEntry {
                addr: buf_iova,
                len: ZC_PAGE_SIZE as u32,
                ioc: 1,
            },
            period_frames: (ZC_PAGE_SIZE / 4) as u16,
            done: false,
        }
    }

    fn decode_rx_desc(desc: &Self::RxDesc) -> Option<ZcRxMeta> {
        if !desc.done {
            return None;
        }
        Some(ZcRxMeta {
            len: (desc.bdl.len as usize).min(ZC_PAGE_SIZE) as u16,
            offset: 0,
            csum_good: true,
            end_of_packet: true,
        })
    }

    fn encode_tx_desc(buf_iova: u64, len: u16, _flags: ZcTxFlags) -> Self::TxDesc {
        AudioZcTxDesc {
            bdl: HdaBdlEntry {
                addr: buf_iova,
                len: len as u32,
                ioc: 1,
            },
            period_frames: (len / 4).max(1),
            done: false,
        }
    }

    fn tx_desc_done(desc: &Self::TxDesc) -> bool {
        desc.done
    }

    fn hw_ring_rx_doorbell(&mut self, tail: u16) {
        if let Some(regs) = self.regs {
            match self.transport {
                AudioZcTransport::IntelHda { stream_idx } => {
                    regs.write32(hda_sd_offset(stream_idx.saturating_add(1), SD_CTL), 0x06 | ((tail as u32) << 8));
                }
                _ => {
                    regs.write32(AUDIO_REG_CAP_CTL as u64, 0x1 | ((tail as u32) << 8));
                }
            }
        }
    }

    fn hw_ring_tx_doorbell(&mut self, tail: u16) {
        if let Some(regs) = self.regs {
            match self.transport {
                AudioZcTransport::IntelHda { stream_idx } => {
                    regs.write32(hda_sd_offset(stream_idx, SD_CTL), 0x06 | ((tail as u32) << 8));
                }
                _ => {
                    regs.write32(AUDIO_REG_PB_DOORBELL as u64, tail as u32);
                }
            }
        }
    }

    fn hw_enable_irqs(&mut self) {
        self.irq_enabled = true;
        if let Some(regs) = self.regs
            && matches!(self.transport, AudioZcTransport::IntelHda { .. })
        {
            regs.write32(HDA_REG_INTCTL, INTCTL_GIE | INTCTL_CIE | 0x3);
        }
    }

    fn hw_disable_irqs(&mut self) {
        self.irq_enabled = false;
        if let Some(regs) = self.regs
            && matches!(self.transport, AudioZcTransport::IntelHda { .. })
        {
            regs.write32(HDA_REG_INTCTL, 0);
        }
    }

    fn hw_ack_irq(&mut self) -> ZcIrqStatus {
        if !self.irq_enabled {
            return ZcIrqStatus::default();
        }
        let st = self.pending_irq;
        self.pending_irq = ZcIrqStatus::default();
        st
    }

    fn hw_bind_mmio(&mut self, mmio: MmioRegion) -> Result<(), HalError> {
        self.mode = ZcTransportMode::LiveMmio {
            mmio_base: mmio.base(),
        };
        self.regs = Some(mmio);
        self.bind_count += 1;
        Ok(())
    }

    fn hw_detach_mock(&mut self) {
        self.mode = ZcTransportMode::DetachedMock;
        self.regs = None;
        self.detach_count += 1;
    }
}

