use super::*;
use kernel_driver_kit::audio_crtp::{
    AudioChipDescriptor, AudioEngine, AudioHw, AudioRoute, AudioStreamConfig,
    AudioStreamDirection, AudioTransport, 
};
use kernel_hal::HalError;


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
