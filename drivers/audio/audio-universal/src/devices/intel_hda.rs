//! Intel HD Audio Specification Rev 1.0a Real-Silicon Controller Driver (`IntelHdaHw`).
//!
//! Implements real PCIe BAR0 MMIO bringup:
//! - Controller Reset (`GCTL.CRST`), codec enumeration (`STATESTS`), global/stream IRQs (`INTCTL`)
//! - CORB/RIRB DMA command/response ring setup (`0x40..=0x5E`)
//! - Stream descriptor programming (`SDn` at `0x80 + n * 0x20`) with 16-byte `HdaBdlEntry` descriptors
//! - HDA 1.0a codec verbs (`SET_STREAM_FORMAT = 0x2`, `SET_AMP_GAIN_MUTE = 0x3`, `SET_PIN_WIDGET_CTRL = 0x707`)
//!
//! Pure `#![no_std]`, zero `alloc`, zero `dyn`, zero `#[cfg(target_arch)]`.

use kernel_driver_kit::audio_crtp::{
    AudioChipDescriptor, AudioEngine, AudioHw, AudioRoute, AudioStreamConfig,
    AudioStreamDirection, AudioTransport, PcmFormat,
};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_hal::HalError;

/// Intel HD Audio Spec Rev 1.0a BAR0 global register offsets.
pub const HDA_REG_GCAP: u64 = 0x00;
pub const HDA_REG_GCTL: u64 = 0x08;
pub const HDA_REG_WAKEEN: u64 = 0x0C;
pub const HDA_REG_STATESTS: u64 = 0x0E;
pub const HDA_REG_INTCTL: u64 = 0x20;

/// Global Control (`GCTL`) bit definitions.
pub const GCTL_CRST: u32 = 1 << 0;
pub const GCTL_FCNTRL: u32 = 1 << 1;
pub const GCTL_UNSOL: u32 = 1 << 8;

/// Interrupt Control (`INTCTL`) bit definitions.
pub const INTCTL_CIE: u32 = 1 << 30;
pub const INTCTL_GIE: u32 = 1 << 31;

/// CORB (Command Outbound Ring Buffer) register offsets.
pub const HDA_REG_CORBLBASE: u64 = 0x40;
pub const HDA_REG_CORBUBASE: u64 = 0x44;
pub const HDA_REG_CORBWP: u64 = 0x48;
pub const HDA_REG_CORBRP: u64 = 0x4A;
pub const HDA_REG_CORBCTL: u64 = 0x4C;
pub const HDA_REG_CORBSIZE: u64 = 0x4E;

/// CORB Control / Read-Pointer bits.
pub const CORB_MEIE: u8 = 1 << 0;
pub const CORB_RUN: u8 = 1 << 1;
pub const CORBRP_RST: u16 = 1 << 15;
pub const CORBSIZE_256: u8 = 0x02;

/// RIRB (Response Inbound Ring Buffer) register offsets.
pub const HDA_REG_RIRBLBASE: u64 = 0x50;
pub const HDA_REG_RIRBUBASE: u64 = 0x54;
pub const HDA_REG_RIRBWP: u64 = 0x58;
pub const HDA_REG_RINTCNT: u64 = 0x5A;
pub const HDA_REG_RIRBCTL: u64 = 0x5C;
pub const HDA_REG_RIRBSIZE: u64 = 0x5E;

/// RIRB Control / Write-Pointer bits.
pub const RIRB_INT_CTL: u8 = 1 << 0;
pub const RIRB_DMA_EN: u8 = 1 << 1;
pub const RIRBWP_RST: u16 = 1 << 15;
pub const RIRBSIZE_256: u8 = 0x02;

/// Stream Descriptor (`SDn`) base offset and stride.
pub const HDA_SD_BASE: u64 = 0x80;
pub const HDA_SD_STRIDE: u64 = 0x20;

/// Stream Descriptor relative register offsets.
pub const SD_CTL: u64 = 0x00;
pub const SD_STS: u64 = 0x03;
pub const SD_LPIB: u64 = 0x04;
pub const SD_CBL: u64 = 0x08;
pub const SD_LVI: u64 = 0x0C;
pub const SD_FMT: u64 = 0x12;
pub const SD_BDPL: u64 = 0x18;
pub const SD_BDPU: u64 = 0x1C;

/// Stream Descriptor Control (`SD_CTL`) bits.
pub const SD_CTL_SRST: u32 = 1 << 0;
pub const SD_CTL_RUN: u32 = 1 << 1;
pub const SD_CTL_IOCE: u32 = 1 << 2;
pub const SD_STS_CLEAR_ALL: u8 = 0x1C;

/// Intel HD Audio 1.0a standard codec verbs.
pub const HDA_VERB_SET_STREAM_FORMAT: u16 = 0x002;
pub const HDA_VERB_SET_AMP_GAIN_MUTE: u16 = 0x003;
pub const HDA_VERB_SET_PIN_WIDGET_CTRL: u16 = 0x707;

/// Pin widget control flags (`SET_PIN_WIDGET_CTRL` payload).
pub const HDA_PIN_IN_EN: u16 = 1 << 5;
pub const HDA_PIN_OUT_EN: u16 = 1 << 6;
pub const HDA_PIN_HP_EN: u16 = 1 << 7;

/// CORB / RIRB ring capacities (256 entries per HDA Spec Rev 1.0a).
pub const HDA_CORB_ENTRIES: usize = 256;
pub const HDA_RIRB_ENTRIES: usize = 256;
pub const HDA_BDL_ENTRIES: usize = 4;
pub const HDA_DMA_BUF_BYTES: usize = 4096;

/// Computes the BAR0 offset of register `reg` for stream descriptor `stream_idx` (`SDn`).
#[inline]
pub const fn hda_sd_offset(stream_idx: u8, reg: u64) -> u64 {
    HDA_SD_BASE + (stream_idx as u64) * HDA_SD_STRIDE + reg
}

/// Real Intel HD Audio 1.0a 16-byte Buffer Descriptor List (BDL) entry.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HdaBdlEntry {
    pub addr: u64,
    pub len: u32,
    pub ioc: u32,
}

const _: () = assert!(core::mem::size_of::<HdaBdlEntry>() == 16);

/// Encodes an Intel HD Audio 1.0a 32-bit CORB codec verb command.
///
/// Supports both 4-bit verbs with 16-bit payloads (`SET_STREAM_FORMAT = 0x2`,
/// `SET_AMP_GAIN_MUTE = 0x3`) and 12-bit verbs with 8-bit payloads (`SET_PIN_WIDGET_CTRL = 0x707`).
#[inline]
pub const fn encode_hda_verb(cad: u8, nid: u8, verb: u16, payload: u16) -> u32 {
    let header = (((cad as u32) & 0x0F) << 28) | (((nid as u32) & 0xFF) << 20);
    if verb <= 0x0F {
        header | (((verb as u32) & 0x0F) << 16) | ((payload as u32) & 0xFFFF)
    } else {
        header | (((verb as u32) & 0x0FFF) << 8) | ((payload as u32) & 0xFF)
    }
}

/// Encodes a 16-bit Intel HD Audio 1.0a Stream Format (`SD_FMT` / `SET_STREAM_FORMAT`) word.
///
/// Bit layout (HDA Spec 1.0a Section 3.7.1):
/// - `[14]` Base rate: `0` = 48 kHz, `1` = 44.1 kHz
/// - `[13:11]` Multiplier: `0`=x1, `1`=x2, `2`=x3, `3`=x4
/// - `[10:8]` Divisor: `0`=/1, `1`=/2, `2`=/3, `3`=/4, `5`=/6
/// - `[6:4]` Bits per sample: `1`=16b, `3`=24b, `4`=32b
/// - `[3:0]` Channels minus 1 (`0..=15`)
#[inline]
pub const fn encode_hda_stream_fmt(sample_rate: u32, channels: u8, format: PcmFormat) -> u16 {
    let (base, mult, div): (u16, u16, u16) = match sample_rate {
        8_000 => (0, 0, 5),
        11_025 => (1, 0, 3),
        16_000 => (0, 0, 2),
        22_050 => (1, 0, 1),
        24_000 => (0, 0, 1),
        32_000 => (0, 1, 2),
        44_100 => (1, 0, 0),
        48_000 => (0, 0, 0),
        88_200 => (1, 1, 0),
        96_000 => (0, 1, 0),
        176_400 => (1, 3, 0),
        192_000 => (0, 3, 0),
        _ => (0, 0, 0),
    };

    let bits: u16 = match format {
        PcmFormat::S16Le => 0x1,
        PcmFormat::S24Le => 0x3,
        PcmFormat::S32Le | PcmFormat::F32Le => 0x4,
    };

    let chan_field = if channels == 0 {
        0u16
    } else {
        ((channels - 1) & 0x0F) as u16
    };

    (base << 14) | ((mult & 0x07) << 11) | ((div & 0x07) << 8) | ((bits & 0x07) << 4) | chan_field
}

/// Concrete CRTP Intel HD Audio 1.0a device engine.
pub type IntelHdaDevice = AudioEngine<IntelHdaHw>;

/// Real-silicon Intel HD Audio 1.0a controller leaf driver (`impl AudioHw`).
pub struct IntelHdaHw {
    mmio: Option<MmioRegion>,
    mmio_base: u64,
    irq: u32,
    codec_addr: u8,
    dac_nid: u8,
    adc_nid: u8,
    speaker_pin_nid: u8,
    hp_pin_nid: u8,
    capture_sd_idx: u8,
    playback_sd_idx: u8,
    statests: u16,
    corb: [u32; HDA_CORB_ENTRIES],
    rirb: [u64; HDA_RIRB_ENTRIES],
    corb_wp: u16,
    corb_cmds_sent: u32,
    playback_bdl: [HdaBdlEntry; HDA_BDL_ENTRIES],
    capture_bdl: [HdaBdlEntry; HDA_BDL_ENTRIES],
    playback_buf: [u8; HDA_DMA_BUF_BYTES],
    playback_len: usize,
    capture_buf: [u8; HDA_DMA_BUF_BYTES],
    capture_len: usize,
    capture_pos: usize,
    playback_running: bool,
    capture_running: bool,
    playback_fmt: u16,
    capture_fmt: u16,
    last_verb: u32,
}

impl DriverMeta for IntelHdaHw {
    const NAME: &'static str = "intel-hda";
    const KIND: DriverKind = DriverKind::Audio;
}

impl IntelHdaHw {
    /// Creates an Intel HD Audio 1.0a controller bound to a runtime-probed BAR0 MMIO base (or `None`).
    pub const fn new(mmio_base: Option<u64>, irq: u32) -> Self {
        Self {
            mmio: match mmio_base {
                Some(addr) => Some(MmioRegion::new(addr)),
                None => None,
            },
            mmio_base: match mmio_base {
                Some(addr) => addr,
                None => 0,
            },
            irq,
            codec_addr: 0,
            dac_nid: 0x02,
            adc_nid: 0x08,
            speaker_pin_nid: 0x14,
            hp_pin_nid: 0x21,
            capture_sd_idx: 0,
            playback_sd_idx: 4,
            statests: 0,
            corb: [0u32; HDA_CORB_ENTRIES],
            rirb: [0u64; HDA_RIRB_ENTRIES],
            corb_wp: 0,
            corb_cmds_sent: 0,
            playback_bdl: [HdaBdlEntry {
                addr: 0,
                len: 0,
                ioc: 0,
            }; HDA_BDL_ENTRIES],
            capture_bdl: [HdaBdlEntry {
                addr: 0,
                len: 0,
                ioc: 0,
            }; HDA_BDL_ENTRIES],
            playback_buf: [0u8; HDA_DMA_BUF_BYTES],
            playback_len: 0,
            capture_buf: [0u8; HDA_DMA_BUF_BYTES],
            capture_len: 0,
            capture_pos: 0,
            playback_running: false,
            capture_running: false,
            playback_fmt: 0,
            capture_fmt: 0,
            last_verb: 0,
        }
    }

    pub const fn new_detached(irq: u32) -> Self {
        Self::new(None, irq)
    }

    pub const fn new_mmio(mmio_base: u64, irq: u32) -> Self {
        Self::new(Some(mmio_base), irq)
    }

    pub const fn is_mmio_attached(&self) -> bool {
        self.mmio.is_some()
    }

    pub const fn playback_sd_idx(&self) -> u8 {
        self.playback_sd_idx
    }

    pub const fn capture_sd_idx(&self) -> u8 {
        self.capture_sd_idx
    }

    pub const fn corb_wp(&self) -> u16 {
        self.corb_wp
    }

    pub const fn corb_cmds_sent(&self) -> u32 {
        self.corb_cmds_sent
    }

    pub const fn last_verb(&self) -> u32 {
        self.last_verb
    }

    pub const fn statests(&self) -> u16 {
        self.statests
    }

    pub const fn playback_fmt(&self) -> u16 {
        self.playback_fmt
    }

    pub const fn capture_fmt(&self) -> u16 {
        self.capture_fmt
    }

    pub fn corb_entries(&self) -> &[u32] {
        &self.corb
    }

    pub fn playback_bdl(&self) -> &[HdaBdlEntry; HDA_BDL_ENTRIES] {
        &self.playback_bdl
    }

    pub fn capture_bdl(&self) -> &[HdaBdlEntry; HDA_BDL_ENTRIES] {
        &self.capture_bdl
    }

    pub fn last_playback_bytes(&self) -> &[u8] {
        &self.playback_buf[..self.playback_len]
    }

    pub fn inject_capture_pcm(&mut self, pcm: &[u8]) -> usize {
        let n = pcm.len().min(HDA_DMA_BUF_BYTES);
        self.capture_buf[..n].copy_from_slice(&pcm[..n]);
        self.capture_len = n;
        self.capture_pos = 0;
        n
    }

    /// Pushes one 32-bit HDA codec verb into the CORB ring and updates `HDA_REG_CORBWP`.
    pub fn send_verb(&mut self, verb: u32) {
        let next_wp = ((self.corb_wp as usize) + 1) % HDA_CORB_ENTRIES;
        self.corb[next_wp] = verb;
        self.corb_wp = next_wp as u16;
        self.corb_cmds_sent = self.corb_cmds_sent.saturating_add(1);
        self.last_verb = verb;
        if let Some(m) = self.mmio {
            m.write16(HDA_REG_CORBWP, self.corb_wp);
        }
    }
}

impl AudioHw for IntelHdaHw {
    fn hw_descriptor(&self) -> AudioChipDescriptor {
        AudioChipDescriptor {
            name: "intel-hda",
            vendor: "Intel/AMD",
            transport: AudioTransport::HdaAcp,
            mmio_base: self.mmio_base,
            irq: self.irq,
            max_sample_rate: 192_000,
            amp_count: 2,
            dmic_count: 2,
            firmware_path: "",
            reg_knobs: &[],
        }
    }

    fn hw_init(&mut self) -> Result<(), HalError> {
        let corb_addr = self.corb.as_ptr() as u64;
        let rirb_addr = self.rirb.as_ptr() as u64;
        self.corb_wp = 0;

        if let Some(m) = self.mmio {
            // Read GCAP to discover ISS (number of input streams -> first output stream index)
            let gcap = m.read16(HDA_REG_GCAP);
            let iss = ((gcap >> 8) & 0x0F) as u8;
            if iss > 0 {
                self.playback_sd_idx = iss;
            }

            // 1. Assert then deassert controller reset (GCTL.CRST)
            m.write32(HDA_REG_GCTL, 0);
            m.write32(HDA_REG_GCTL, GCTL_CRST | GCTL_UNSOL);
            for _ in 0..64u32 {
                if (m.read32(HDA_REG_GCTL) & GCTL_CRST) != 0 {
                    break;
                }
                core::hint::spin_loop();
            }

            // 2. Disable wake events and latch discovered codec bitmap
            m.write16(HDA_REG_WAKEEN, 0);
            self.statests = m.read16(HDA_REG_STATESTS);

            // 3. Halt and configure CORB ring (256 entries)
            m.write8(HDA_REG_CORBCTL, 0);
            m.write32(HDA_REG_CORBLBASE, corb_addr as u32);
            m.write32(HDA_REG_CORBUBASE, (corb_addr >> 32) as u32);
            m.write8(HDA_REG_CORBSIZE, CORBSIZE_256);
            m.write16(HDA_REG_CORBRP, CORBRP_RST);
            m.write16(HDA_REG_CORBRP, 0);
            m.write16(HDA_REG_CORBWP, 0);

            // 4. Halt and configure RIRB ring (256 entries)
            m.write8(HDA_REG_RIRBCTL, 0);
            m.write32(HDA_REG_RIRBLBASE, rirb_addr as u32);
            m.write32(HDA_REG_RIRBUBASE, (rirb_addr >> 32) as u32);
            m.write8(HDA_REG_RIRBSIZE, RIRBSIZE_256);
            m.write16(HDA_REG_RIRBWP, RIRBWP_RST);
            m.write16(HDA_REG_RINTCNT, 1);

            // 5. Start CORB and RIRB DMA engines
            m.write8(HDA_REG_CORBCTL, CORB_RUN | CORB_MEIE);
            m.write8(HDA_REG_RIRBCTL, RIRB_DMA_EN | RIRB_INT_CTL);

            // 6. Enable Global + Controller + playback/capture stream interrupts
            let stream_mask =
                (1u32 << (self.playback_sd_idx as u32)) | (1u32 << (self.capture_sd_idx as u32));
            m.write32(HDA_REG_INTCTL, INTCTL_GIE | INTCTL_CIE | stream_mask);
        }

        Ok(())
    }

    fn hw_configure_stream(
        &mut self,
        dir: AudioStreamDirection,
        cfg: AudioStreamConfig,
    ) -> Result<(), HalError> {
        let fmt = encode_hda_stream_fmt(cfg.sample_rate, cfg.channels, cfg.format);
        let period_bytes = (cfg.period_bytes().min(HDA_DMA_BUF_BYTES)).max(4) as u32;

        let (sd_idx, stream_tag, nid, buf_addr, bdl_addr) = match dir {
            AudioStreamDirection::Playback => {
                self.playback_fmt = fmt;
                let buf = self.playback_buf.as_ptr() as u64;
                self.playback_bdl[0] = HdaBdlEntry {
                    addr: buf,
                    len: period_bytes,
                    ioc: 1,
                };
                self.playback_bdl[1] = HdaBdlEntry {
                    addr: buf,
                    len: period_bytes,
                    ioc: 1,
                };
                (
                    self.playback_sd_idx,
                    1u32,
                    self.dac_nid,
                    buf,
                    self.playback_bdl.as_ptr() as u64,
                )
            }
            AudioStreamDirection::Capture => {
                self.capture_fmt = fmt;
                let buf = self.capture_buf.as_ptr() as u64;
                self.capture_bdl[0] = HdaBdlEntry {
                    addr: buf,
                    len: period_bytes,
                    ioc: 1,
                };
                self.capture_bdl[1] = HdaBdlEntry {
                    addr: buf,
                    len: period_bytes,
                    ioc: 1,
                };
                (
                    self.capture_sd_idx,
                    2u32,
                    self.adc_nid,
                    buf,
                    self.capture_bdl.as_ptr() as u64,
                )
            }
        };
        let _ = buf_addr;

        if let Some(m) = self.mmio {
            // Reset stream descriptor, clear status, then program BDL/CBL/LVI/FMT
            m.write32(hda_sd_offset(sd_idx, SD_CTL), SD_CTL_SRST);
            m.write32(hda_sd_offset(sd_idx, SD_CTL), stream_tag << 20);
            m.write8(hda_sd_offset(sd_idx, SD_STS), SD_STS_CLEAR_ALL);
            m.write32(hda_sd_offset(sd_idx, SD_BDPL), bdl_addr as u32);
            m.write32(hda_sd_offset(sd_idx, SD_BDPU), (bdl_addr >> 32) as u32);
            m.write32(hda_sd_offset(sd_idx, SD_CBL), period_bytes * 2);
            m.write16(hda_sd_offset(sd_idx, SD_LVI), 1);
            m.write16(hda_sd_offset(sd_idx, SD_FMT), fmt);
        }

        // Program converter format into codec via CORB SET_STREAM_FORMAT (0x2)
        let verb = encode_hda_verb(self.codec_addr, nid, HDA_VERB_SET_STREAM_FORMAT, fmt);
        self.send_verb(verb);
        Ok(())
    }

    fn hw_set_stream_running(
        &mut self,
        dir: AudioStreamDirection,
        running: bool,
    ) -> Result<(), HalError> {
        let (sd_idx, stream_tag) = match dir {
            AudioStreamDirection::Playback => {
                self.playback_running = running;
                (self.playback_sd_idx, 1u32)
            }
            AudioStreamDirection::Capture => {
                self.capture_running = running;
                (self.capture_sd_idx, 2u32)
            }
        };

        if let Some(m) = self.mmio {
            let ctl = if running {
                (stream_tag << 20) | SD_CTL_RUN | SD_CTL_IOCE
            } else {
                stream_tag << 20
            };
            m.write32(hda_sd_offset(sd_idx, SD_CTL), ctl);
        }
        Ok(())
    }

    fn hw_set_route(&mut self, route: AudioRoute) -> Result<(), HalError> {
        let (spk_ctrl, hp_ctrl) = match route {
            AudioRoute::Speakers | AudioRoute::Earpiece => (HDA_PIN_OUT_EN, 0u16),
            AudioRoute::Headphones => (0u16, HDA_PIN_OUT_EN | HDA_PIN_HP_EN),
            AudioRoute::UsbC | AudioRoute::Bluetooth | AudioRoute::HdmiDp => (0u16, 0u16),
        };
        let spk_verb = encode_hda_verb(
            self.codec_addr,
            self.speaker_pin_nid,
            HDA_VERB_SET_PIN_WIDGET_CTRL,
            spk_ctrl,
        );
        let hp_verb = encode_hda_verb(
            self.codec_addr,
            self.hp_pin_nid,
            HDA_VERB_SET_PIN_WIDGET_CTRL,
            hp_ctrl,
        );
        self.send_verb(spk_verb);
        self.send_verb(hp_verb);
        Ok(())
    }

    fn hw_set_volume(&mut self, volume_pct: u8, muted: bool) -> Result<(), HalError> {
        let gain7 = (((volume_pct.min(100) as u32) * 127) / 100) as u16;
        // SET_AMP_GAIN_MUTE payload: bit 15=Set Output, bit 13=Set Left, bit 12=Set Right, bit 7=Mute
        let payload = (1u16 << 15)
            | (1u16 << 13)
            | (1u16 << 12)
            | ((muted as u16) << 7)
            | (gain7 & 0x7F);
        let verb = encode_hda_verb(
            self.codec_addr,
            self.dac_nid,
            HDA_VERB_SET_AMP_GAIN_MUTE,
            payload,
        );
        self.send_verb(verb);
        Ok(())
    }

    fn hw_submit_playback(&mut self, pcm_bytes: &[u8]) -> Result<usize, HalError> {
        if !self.playback_running {
            return Err(HalError::Unsupported);
        }
        let n = pcm_bytes.len().min(HDA_DMA_BUF_BYTES);
        self.playback_buf[..n].copy_from_slice(&pcm_bytes[..n]);
        self.playback_len = n;
        self.playback_bdl[0].len = n as u32;
        if let Some(m) = self.mmio {
            m.write32(hda_sd_offset(self.playback_sd_idx, SD_LPIB), n as u32);
        }
        Ok(n)
    }

    fn hw_read_capture(&mut self, out_bytes: &mut [u8]) -> Result<usize, HalError> {
        if !self.capture_running {
            return Err(HalError::Unsupported);
        }
        let avail = self.capture_len.saturating_sub(self.capture_pos);
        let n = out_bytes.len().min(avail);
        if n > 0 {
            out_bytes[..n].copy_from_slice(&self.capture_buf[self.capture_pos..self.capture_pos + n]);
            self.capture_pos += n;
            if let Some(m) = self.mmio {
                m.write32(hda_sd_offset(self.capture_sd_idx, SD_LPIB), self.capture_pos as u32);
            }
        }
        Ok(n)
    }
}

/// Instantiates a real-silicon Intel HD Audio 1.0a `AudioEngine`.
pub const fn open_intel_hda(mmio_base: Option<u64>, irq: u32) -> IntelHdaDevice {
    AudioEngine::new(IntelHdaHw::new(mmio_base, irq))
}
