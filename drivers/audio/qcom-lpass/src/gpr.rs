//! Qualcomm GPR v2 (Generic Packet Router) command framing, LPASS/LPAIF MMIO
//! registers, WSA883x/WSA884x smart speaker amp state, and `QcomLpassHw` leaf driver.

use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// Probed Qualcomm SM7635 (`volcano` / Motorola Edge 70 Fusion `marvel`) hardware bases.
pub const SM7635_LPASS_BASE: u64 = 0x0680_0000;
pub const SM7635_LPASS_LPAIF_BASE: u64 = 0x06B0_0000;
pub const SM7635_TLMM_GPIO_BASE: u64 = 0x0F00_0000;

/// LPASS GPR/Audio-Pkt-Core mailbox & LPAIF DMA MMIO register offsets.
pub const LPASS_GPR_TX_CMD_LO: u64 = 0x0000;
pub const LPASS_GPR_TX_CMD_HI: u64 = 0x0004;
pub const LPASS_GPR_TX_LEN: u64 = 0x0008;
pub const LPASS_GPR_TX_DOORBELL: u64 = 0x000C;
pub const LPASS_GPR_RX_STATUS: u64 = 0x0010;
pub const LPASS_GPR_RX_OPCODE: u64 = 0x0014;
pub const LPASS_GPR_RX_TOKEN: u64 = 0x0018;
pub const LPASS_GPR_RX_ACK: u64 = 0x001C;
pub const LPASS_GPR_TX_FIFO_BASE: u64 = 0x0040;
pub const LPASS_GPR_TX_FIFO_WORDS: usize = 16;

/// LPASS LPAIF RDMA (playback) / WRDMA (capture) & IRQ register offsets.
pub const LPAIF_IRQ_EN0: u64 = 0x0100;
pub const LPAIF_IRQ_STAT0: u64 = 0x0104;
pub const LPAIF_IRQ_CLEAR0: u64 = 0x0108;
pub const LPAIF_RDMA_CTL0: u64 = 0x0200;
pub const LPAIF_RDMA_BASE0: u64 = 0x0204;
pub const LPAIF_RDMA_BUFF_LEN0: u64 = 0x0208;
pub const LPAIF_RDMA_PER_LEN0: u64 = 0x020C;
pub const LPAIF_RDMA_CURR_ADDR0: u64 = 0x0210;
pub const LPAIF_WRDMA_CTL0: u64 = 0x0300;
pub const LPAIF_WRDMA_BASE0: u64 = 0x0304;
pub const LPAIF_WRDMA_BUFF_LEN0: u64 = 0x0308;
pub const LPAIF_WRDMA_PER_LEN0: u64 = 0x030C;
pub const LPAIF_WRDMA_CURR_ADDR0: u64 = 0x0310;
pub const LPAIF_SWR_WSA_CTL: u64 = 0x0400;

/// LPAIF DMA IRQ status bits (period completion wakeup interrupts).
pub const LPAIF_IRQ_RDMA_PER_DONE: u32 = 1 << 0;
pub const LPAIF_IRQ_RDMA_XRUN: u32 = 1 << 1;
pub const LPAIF_IRQ_WRDMA_PER_DONE: u32 = 1 << 3;
pub const LPAIF_IRQ_WRDMA_XRUN: u32 = 1 << 4;
pub const LPAIF_IRQ_VOICE_PER_DONE: u32 = 1 << 6;

/// LPAIF RDMA/WRDMA control register flags.
pub const LPAIF_DMA_ENABLE: u32 = 1 << 0;
pub const LPAIF_DMA_WPSCNT_STEREO: u32 = 1 << 1;
pub const LPAIF_DMA_FORMAT_24BIT: u32 = 1 << 4;

/// SoundWire / WSA883x-WSA884x smart speaker amp enable bits (`wsa_spkr_en1`, `wsa_spkr_en2`).
pub const WSA_SPKR_EN1_BIT: u32 = 1 << 0;
pub const WSA_SPKR_EN2_BIT: u32 = 1 << 1;
pub const WSA_EARPIECE_GAIN_MODE: u32 = 1 << 4;
pub const WSA_USBC_BYPASS_MODE: u32 = 1 << 5;

/// Qualcomm GPR v2 domain & static service port identifiers (24-byte 6-word wire header).
pub const GPR_VERSION_V2: u8 = 0;
pub const GPR_HDR_SIZE_WORDS: u8 = 6;
pub const GPR_HDR_BYTES: usize = 24;
pub const GPR_MAX_PAYLOAD_BYTES: usize = 40;
pub const GPR_MAX_PACKET_BYTES: usize = GPR_HDR_BYTES + GPR_MAX_PAYLOAD_BYTES;

pub const GPR_DOMAIN_ADSP: u8 = 0x01;
pub const GPR_DOMAIN_APPS: u8 = 0x02;
pub const GPR_DOMAIN_MODEM: u8 = 0x03;

pub const GPR_PORT_APPS_CLIENT: u32 = 0x0000_2001;
pub const GPR_SVC_APM: u32 = 0x0000_0001;
pub const GPR_SVC_AUDPROC: u32 = 0x0000_0002;
pub const GPR_SVC_VOICE: u32 = 0x0000_0003;

/// APM (Audio Process Manager) GPR opcodes.
pub const APM_CMD_GRAPH_OPEN: u32 = 0x0100_1000;
pub const APM_CMD_GRAPH_PREPARE: u32 = 0x0100_1001;
pub const APM_CMD_GRAPH_START: u32 = 0x0100_1002;
pub const APM_CMD_GRAPH_STOP: u32 = 0x0100_1003;
pub const APM_CMD_GRAPH_CLOSE: u32 = 0x0100_1004;
pub const APM_CMD_SET_CFG: u32 = 0x0100_1006;
pub const APM_CMD_RSP_BASIC: u32 = 0x0200_1005;

/// AUDPROC (Audio Processing) GPR opcodes.
pub const AUDPROC_CMD_SET_VOLUME: u32 = 0x0100_2001;
pub const AUDPROC_CMD_SET_MUTE: u32 = 0x0100_2002;
pub const AUDPROC_CMD_SET_MIC_GAIN: u32 = 0x0100_2003;
pub const AUDPROC_CMD_SET_NS_MODE: u32 = 0x0100_2004;
pub const AUDPROC_CMD_SET_ROUTE: u32 = 0x0100_2005;

/// VOICE (CVS / CVP / MVM Cellular Voice) GPR opcodes.
pub const VOICE_CMD_START_CALL: u32 = 0x0100_3001;
pub const VOICE_CMD_STOP_CALL: u32 = 0x0100_3002;
pub const VOICE_CMD_SET_CODEC: u32 = 0x0100_3003;
pub const VOICE_CMD_SET_ECNS: u32 = 0x0100_3004;
pub const VOICE_CMD_SET_RX_VOLUME: u32 = 0x0100_3005;

/// Target Qualcomm GPR audio DSP service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GprService {
    Apm,
    AudProc,
    Voice,
}

impl GprService {
    pub const fn dst_port(self) -> u32 {
        match self {
            Self::Apm => GPR_SVC_APM,
            Self::AudProc => GPR_SVC_AUDPROC,
            Self::Voice => GPR_SVC_VOICE,
        }
    }

    pub const fn dst_domain(self) -> u8 {
        match self {
            Self::Apm | Self::AudProc => GPR_DOMAIN_ADSP,
            Self::Voice => GPR_DOMAIN_MODEM,
        }
    }
}

/// Qualcomm GPR v2 packet header (24 bytes / 6 x 32-bit words wire format, little-endian).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GprPktHeader {
    /// Low nibble = version (`0`), high nibble = header size in 32-bit words (`6`).
    pub version_hdr_size: u8,
    /// Reserved / packet type flags.
    pub flags: u8,
    /// Total packet size in bytes (header + payload).
    pub pkt_size: u16,
    pub src_domain_id: u8,
    pub dst_domain_id: u8,
    pub _reserved: u16,
    pub src_port: u32,
    pub dst_port: u32,
    pub token: u32,
    pub opcode: u32,
}

const _: () = assert!(core::mem::size_of::<GprPktHeader>() == GPR_HDR_BYTES);

impl GprPktHeader {
    pub const fn new(service: GprService, opcode: u32, token: u32, payload_len: usize) -> Self {
        let total = GPR_HDR_BYTES + payload_len;
        Self {
            version_hdr_size: (GPR_HDR_SIZE_WORDS << 4) | (GPR_VERSION_V2 & 0x0F),
            flags: 0,
            pkt_size: total as u16,
            src_domain_id: GPR_DOMAIN_APPS,
            dst_domain_id: service.dst_domain(),
            _reserved: 0,
            src_port: GPR_PORT_APPS_CLIENT,
            dst_port: service.dst_port(),
            token,
            opcode,
        }
    }

    pub const fn version(&self) -> u8 {
        self.version_hdr_size & 0x0F
    }

    pub const fn header_words(&self) -> u8 {
        self.version_hdr_size >> 4
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, HalError> {
        if out.len() < GPR_HDR_BYTES {
            return Err(HalError::OutOfMemory);
        }
        out[0] = self.version_hdr_size;
        out[1] = self.flags;
        out[2..4].copy_from_slice(&self.pkt_size.to_le_bytes());
        out[4] = self.src_domain_id;
        out[5] = self.dst_domain_id;
        out[6..8].copy_from_slice(&self._reserved.to_le_bytes());
        out[8..12].copy_from_slice(&self.src_port.to_le_bytes());
        out[12..16].copy_from_slice(&self.dst_port.to_le_bytes());
        out[16..20].copy_from_slice(&self.token.to_le_bytes());
        out[20..24].copy_from_slice(&self.opcode.to_le_bytes());
        Ok(GPR_HDR_BYTES)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, HalError> {
        if raw.len() < GPR_HDR_BYTES {
            return Err(HalError::InvalidAlignment);
        }
        let version_hdr_size = raw[0];
        if (version_hdr_size >> 4) != GPR_HDR_SIZE_WORDS
            || (version_hdr_size & 0x0F) != GPR_VERSION_V2
        {
            return Err(HalError::Unsupported);
        }
        let pkt_size = u16::from_le_bytes([raw[2], raw[3]]);
        if (pkt_size as usize) < GPR_HDR_BYTES || (pkt_size as usize) > raw.len() {
            return Err(HalError::InvalidAlignment);
        }
        Ok(Self {
            version_hdr_size,
            flags: raw[1],
            pkt_size,
            src_domain_id: raw[4],
            dst_domain_id: raw[5],
            _reserved: u16::from_le_bytes([raw[6], raw[7]]),
            src_port: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            dst_port: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            token: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            opcode: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
        })
    }
}

/// Complete framed GPR command packet (24B wire header + payload).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GprPacket {
    pub hdr: GprPktHeader,
    pub payload: [u8; GPR_MAX_PAYLOAD_BYTES],
    pub payload_len: usize,
}

impl GprPacket {
    pub fn new(
        service: GprService,
        opcode: u32,
        token: u32,
        payload: &[u8],
    ) -> Result<Self, HalError> {
        if payload.len() > GPR_MAX_PAYLOAD_BYTES {
            return Err(HalError::OutOfMemory);
        }
        let mut buf = [0u8; GPR_MAX_PAYLOAD_BYTES];
        buf[..payload.len()].copy_from_slice(payload);
        let hdr = GprPktHeader::new(service, opcode, token, payload.len());
        Ok(Self {
            hdr,
            payload: buf,
            payload_len: payload.len(),
        })
    }

    /// Serializes the GPR packet to wire bytes (24B header + payload).
    pub fn to_wire(&self, out: &mut [u8]) -> Result<usize, HalError> {
        let total = GPR_HDR_BYTES + self.payload_len;
        if out.len() < total {
            return Err(HalError::OutOfMemory);
        }
        let mut wire_hdr = self.hdr;
        wire_hdr.pkt_size = total as u16;
        wire_hdr.encode(&mut out[..GPR_HDR_BYTES])?;
        out[GPR_HDR_BYTES..total].copy_from_slice(&self.payload[..self.payload_len]);
        Ok(total)
    }

    /// Parses a wire-encoded GPR packet and validates lengths and header fields.
    pub fn from_wire(raw: &[u8]) -> Result<Self, HalError> {
        let hdr = GprPktHeader::decode(raw)?;
        let total = hdr.pkt_size as usize;
        if total < GPR_HDR_BYTES || total > GPR_MAX_PACKET_BYTES {
            return Err(HalError::InvalidAlignment);
        }
        let payload_len = total - GPR_HDR_BYTES;
        let mut payload = [0u8; GPR_MAX_PAYLOAD_BYTES];
        payload[..payload_len].copy_from_slice(&raw[GPR_HDR_BYTES..total]);
        Ok(Self {
            hdr,
            payload,
            payload_len,
        })
    }

    pub fn payload_bytes(&self) -> &[u8] {
        &self.payload[..self.payload_len]
    }
}

/// Output speaker/receiver routing modes for Motorola Edge 70 Fusion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioOutputRoute {
    /// Top receiver (`wsa_spkr_en1` active in low-power earpiece profile).
    Earpiece,
    /// Dual stereo smart speaker amplifiers (`WSA883x/WSA884x`: `wsa_spkr_en1` + `wsa_spkr_en2`).
    StereoSpeakers,
    /// USB-C digital audio output (WSA amps disabled).
    UsbC,
}

/// Active microphone source configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MicSource {
    /// Primary bottom PDM/DMIC near the user's mouth.
    MicPrimaryBottom,
    /// Secondary top PDM/DMIC for ambient noise reference / camera stereo.
    MicSecondaryTop,
    /// Dual-mic adaptive NLMS noise subtraction / speech beamformer.
    DualBeamform,
}

/// PCM sample bit depth for 48 kHz stereo DMA playback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcmSampleFormat {
    Pcm16,
    Pcm24,
}

/// State of Motorola Edge 70 Fusion dual WSA883x/WSA884x smart speaker amplifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsaAmpState {
    pub wsa_spkr_en1: bool,
    pub wsa_spkr_en2: bool,
    pub earpiece_mode: bool,
    pub usbc_bypass: bool,
    pub route: AudioOutputRoute,
}

impl WsaAmpState {
    pub const fn for_route(route: AudioOutputRoute) -> Self {
        match route {
            AudioOutputRoute::Earpiece => Self {
                wsa_spkr_en1: true,
                wsa_spkr_en2: false,
                earpiece_mode: true,
                usbc_bypass: false,
                route,
            },
            AudioOutputRoute::StereoSpeakers => Self {
                wsa_spkr_en1: true,
                wsa_spkr_en2: true,
                earpiece_mode: false,
                usbc_bypass: false,
                route,
            },
            AudioOutputRoute::UsbC => Self {
                wsa_spkr_en1: false,
                wsa_spkr_en2: false,
                earpiece_mode: false,
                usbc_bypass: true,
                route,
            },
        }
    }

    pub const fn register_bits(&self) -> u32 {
        let mut bits = 0u32;
        if self.wsa_spkr_en1 {
            bits |= WSA_SPKR_EN1_BIT;
        }
        if self.wsa_spkr_en2 {
            bits |= WSA_SPKR_EN2_BIT;
        }
        if self.earpiece_mode {
            bits |= WSA_EARPIECE_GAIN_MODE;
        }
        if self.usbc_bypass {
            bits |= WSA_USBC_BYPASS_MODE;
        }
        bits
    }
}

/// Decoded LPASS LPAIF DMA interrupt status returned by `handle_dma_irq`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DmaIrqStatus {
    pub playback_period_done: bool,
    pub capture_period_done: bool,
    pub voice_period_done: bool,
    pub playback_xrun: bool,
    pub capture_xrun: bool,
}

impl DmaIrqStatus {
    pub const fn any_wakeup(&self) -> bool {
        self.playback_period_done || self.capture_period_done || self.voice_period_done
    }
}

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
