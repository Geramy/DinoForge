use super::descs::*;
use crate::profiles::{CmdTransport, WifiChipDescriptor, lookup_pci};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::pci_crtp::PciBindCtx;
use kernel_hal::{FrameAllocator, HalError, PageTable};
use kernel_net::wifi::{
    ChannelWidth, SecurityMode, WifiBand, WifiControlKnob, 
};

impl WifiPciDevice {
    /// Binds a non-PCI integrated platform Wi-Fi SoC (such as Qualcomm `WCN6450` @ `0x1711_0040`
    /// on SM7635) whose MMIO aperture is mapped at `mmio_virt`, reusing the exact same universal
    /// DMA ring, firmware scatter/gather, and control-plane knob engine as PCIe Wi-Fi cards!
    pub fn bind_mmio_platform<FA: FrameAllocator>(
        desc: &'static WifiChipDescriptor,
        mmio_virt: u64,
        hhdm_offset: u64,
        alloc: &mut FA,
    ) -> Result<Self, HalError> {
        if mmio_virt == 0 {
            return Err(HalError::NotMapped);
        }
        let regs = MmioRegion::new(mmio_virt);
        let backing = Self::allocate_dma_backing(regs, hhdm_offset, alloc)?;
        let dev_id = desc.pci_devices.first().copied().unwrap_or(0x6450);
        let mac = [
            0x02,
            (desc.pci_vendor >> 8) as u8,
            (desc.pci_vendor & 0xFF) as u8,
            (dev_id >> 8) as u8,
            (dev_id & 0xFF) as u8,
            0x01,
        ];
        Ok(unsafe { Self::new_with_dma_backing(desc, mac, backing) })
    }

    /// Binds a real PCIe Wi-Fi 5/6/6E/7/8 card using its declarative `WifiChipDescriptor`:
    /// maps its BAR MMIO via `VirtualMmioBridge`, allocates real CMD/TX/RX DMA rings + 16×2048B
    /// CMD/TX/RX DMA buffers + multi-page firmware staging pool + FWDL scatter descriptor table,
    /// silences IRQs, triggers silicon reset, and programs the ring base addresses.
    pub fn bind<PT: PageTable, FA: FrameAllocator>(
        ctx: &mut PciBindCtx<'_, PT, FA>,
    ) -> Result<Self, HalError> {
        let desc = lookup_pci(ctx.dev).ok_or(HalError::Unsupported)?;
        let r = &desc.reg_map;
        let bar_idx = (r.bar_idx as usize).min(5);
        let bar = ctx.dev.bars[bar_idx]
            .or(ctx.dev.bars[0])
            .ok_or(HalError::NotMapped)?;
        if !bar.is_mmio || bar.base == 0 {
            return Err(HalError::NotMapped);
        }

        ctx.ecam.enable_bus_master_and_mmio(ctx.dev.bdf);

        let mmio_len = (bar.size as usize).clamp(4096, r.mmio_len.max(4096));
        let va = ctx
            .mmio_bridge
            .map_aperture(bar.base, mmio_len, false, ctx.pt, ctx.alloc)?;
        let regs = MmioRegion::new(va.as_u64());
        let backing = Self::allocate_dma_backing(regs, ctx.hhdm_offset, ctx.alloc)?;

        let mac = [
            0x02,
            (desc.pci_vendor >> 8) as u8,
            (desc.pci_vendor & 0xFF) as u8,
            (ctx.dev.device_id >> 8) as u8,
            (ctx.dev.device_id & 0xFF) as u8,
            ctx.dev.bdf.bus ^ (ctx.dev.bdf.device << 3) ^ ctx.dev.bdf.function,
        ];

        Ok(unsafe { Self::new_with_dma_backing(desc, mac, backing) })
    }

    /// Reads the live hardware status register (or `ready_mask` when detached).
    pub fn hw_status_ready(&self) -> bool {
        match self.regs {
            Some(regs) => {
                (regs.read32(self.desc.reg_map.status_reg) & self.desc.reg_map.ready_mask) != 0
            }
            None => self.fw_loaded,
        }
    }

    /// Encodes a vendor-agnostic `WifiControlKnob` into this card's exact firmware command wire
    /// format, copies it into `cmd_bufs_virt`, writes a real CMD DMA ring descriptor into
    /// `cmd_ring_virt`, advances `cmd_tail`, issues `fence(Ordering::Release)`, and rings
    /// `cmd_doorbell_reg`!
    pub fn encode_knob_cmd(
        &mut self,
        knob: WifiControlKnob,
        out: &mut [u8],
    ) -> Result<usize, HalError> {
        let mut payload = [0u8; 40];
        let (knob_code, plen) = match knob {
            WifiControlKnob::Scan { bands_mask, active } => {
                payload[0] = bands_mask;
                payload[1] = active as u8;
                (0x01u16, 2usize)
            }
            WifiControlKnob::SetChannel {
                band,
                channel,
                width,
            } => {
                payload[0] = match band {
                    WifiBand::Band2_4GHz => 0,
                    WifiBand::Band5GHz => 1,
                    WifiBand::Band6GHz => 2,
                };
                payload[1..3].copy_from_slice(&channel.to_le_bytes());
                payload[3] = match width {
                    ChannelWidth::Mhz20 => 20,
                    ChannelWidth::Mhz40 => 40,
                    ChannelWidth::Mhz80 => 80,
                    ChannelWidth::Mhz160 => 160,
                    ChannelWidth::Mhz320 => 255,
                };
                self.active_band = band;
                self.active_channel = channel;
                self.active_width = width;
                (0x02u16, 4usize)
            }
            WifiControlKnob::Associate { bssid, security } => {
                payload[0..6].copy_from_slice(&bssid);
                payload[6] = match security {
                    SecurityMode::Open => 0,
                    SecurityMode::Wpa2PskCcmp128 => 1,
                    SecurityMode::Wpa3SaeGcmp256 => 2,
                };
                (0x03u16, 7usize)
            }
            WifiControlKnob::InstallKey { mode, key } => {
                payload[0] = match mode {
                    SecurityMode::Open => 0,
                    SecurityMode::Wpa2PskCcmp128 => 1,
                    SecurityMode::Wpa3SaeGcmp256 => 2,
                };
                payload[1..33].copy_from_slice(&key);
                self.hw_crypto_ready = true;
                (0x04u16, 33usize)
            }
            WifiControlKnob::EnableMlo { links } => {
                let clamped = links.clamp(1, self.desc.mlo_links);
                payload[0] = clamped;
                self.active_mlo_links = clamped;
                (0x05u16, 1usize)
            }
            WifiControlKnob::SetTxPowerDbm(dbm) => {
                payload[0] = dbm as u8;
                self.tx_power_dbm = dbm;
                (0x06u16, 1usize)
            }
            WifiControlKnob::SetRegDomain(cc) => {
                payload[0..2].copy_from_slice(&cc);
                self.reg_domain = cc;
                (0x07u16, 2usize)
            }
        };

        let seq = self.cmd_seq;
        self.cmd_seq = self.cmd_seq.wrapping_add(1);

        let hdr_len = 8usize;
        let total = hdr_len + plen;
        if out.len() < total {
            return Err(HalError::InvalidAlignment);
        }

        match self.desc.dma_knobs.cmd_transport {
            CmdTransport::IntelHcmd => {
                out[0] = knob_code as u8;
                out[1] = 0x01; // PHY/MAC group
                out[2..4].copy_from_slice(&seq.to_le_bytes());
                out[4..6].copy_from_slice(&(total as u16).to_le_bytes());
                out[6..8].copy_from_slice(&0x0001u16.to_le_bytes());
            }
            CmdTransport::QcomWmiHtc => {
                out[0..2].copy_from_slice(&0x0100u16.to_le_bytes());
                out[2..4].copy_from_slice(&(0x9000u16 | knob_code).to_le_bytes());
                out[4..6].copy_from_slice(&(plen as u16).to_le_bytes());
                out[6..8].copy_from_slice(&seq.to_le_bytes());
            }
            CmdTransport::MediatekWfsysMcu => {
                out[0..2].copy_from_slice(&(total as u16).to_le_bytes());
                out[2] = 0xA0; // MT_MCU_PKT
                out[3] = 0xED; // EXT_CMD
                out[4] = knob_code as u8;
                out[5] = seq as u8;
                out[6..8].copy_from_slice(&0u16.to_le_bytes());
            }
            CmdTransport::RealtekH2c => {
                out[0] = 0x02;
                out[1] = knob_code as u8;
                out[2..4].copy_from_slice(&seq.to_le_bytes());
                out[4..6].copy_from_slice(&(plen as u16).to_le_bytes());
                out[6..8].copy_from_slice(&0x0001u16.to_le_bytes());
            }
            CmdTransport::BroadcomDcmd => {
                let dcmd_id: u32 = 0x0000_0100u32 | (knob_code as u32);
                out[0..4].copy_from_slice(&dcmd_id.to_le_bytes());
                out[4..6].copy_from_slice(&(plen as u16).to_le_bytes());
                out[6..8].copy_from_slice(&seq.to_le_bytes());
            }
            CmdTransport::MarvellHostCmd => {
                out[0..2].copy_from_slice(&(0x0200u16 | knob_code).to_le_bytes());
                out[2..4].copy_from_slice(&(total as u16).to_le_bytes());
                out[4..6].copy_from_slice(&seq.to_le_bytes());
                out[6..8].copy_from_slice(&0u16.to_le_bytes());
            }
            CmdTransport::AppleN1MsgBuf => {
                // Apple N1 custom MsgBuf command frame (magic_cmd, payload_len, seq)
                let n1_cmd_id: u32 = 0x0000_A100u32 | (knob_code as u32);
                out[0..4].copy_from_slice(&n1_cmd_id.to_le_bytes());
                out[4..6].copy_from_slice(&(plen as u16).to_le_bytes());
                out[6..8].copy_from_slice(&seq.to_le_bytes());
            }
        }

        out[hdr_len..total].copy_from_slice(&payload[..plen]);
        self.last_cmd_wire_len = total;

        // Write actual CMD buffer & DMA ring descriptor into `cmd_ring_virt`!
        let slot = (self.cmd_tail as usize) % WIFI_DMA_RING_LEN;
        if self.cmd_ring_virt != 0 && self.cmd_bufs_virt[slot] != 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    out.as_ptr(),
                    self.cmd_bufs_virt[slot] as *mut u8,
                    total,
                );
                let d = WifiDmaDesc16B {
                    buf_phys: self.cmd_bufs_phys[slot],
                    len_flags: DESC_FLAG_VALID | DESC_FLAG_LAST | (total as u32),
                    meta: ((self.desc.dma_knobs.cmd_transport.tag() as u32) << 16) | (seq as u32),
                };
                core::ptr::write_volatile(
                    (self.cmd_ring_virt as *mut WifiDmaDesc16B).add(slot),
                    d,
                );
            }
            fence(Ordering::Release);
        }
        self.cmd_tail = ((slot + 1) % WIFI_DMA_RING_LEN) as u16;

        if let Some(regs) = self.regs {
            regs.write32(self.desc.reg_map.cmd_doorbell_reg, self.cmd_tail as u32);
        }

        Ok(total)
    }

    /// Wraps an 802.11 frame with this chip's declarative `dma_knobs.tx_hdr_len` silicon TXD
    /// header (MediaTek Connac3 32B `MT_TXD0..7`, Intel Gen3/4 `iwl_tx_cmd`, Qualcomm TCL/HTT,
    /// Realtek TXBD/WD, Broadcom MsgBuf, Marvell TXPD).
    pub fn frame_tx_packet(&self, dot11: &[u8], out: &mut [u8]) -> Option<usize> {
        let hdr_len = self.desc.dma_knobs.tx_hdr_len as usize;
        let total = hdr_len + dot11.len();
        if hdr_len < 16 || out.len() < total {
            return None;
        }
        out[..hdr_len].fill(0);
        // Common compact prefix [0..8] + silicon-native TXD fields in [8..hdr_len]:
        out[0..2].copy_from_slice(&self.desc.dma_knobs.cmd_transport.tag().to_le_bytes());
        out[2..4].copy_from_slice(&(dot11.len() as u16).to_le_bytes());
        out[4] = self.desc.dma_knobs.tx_hdr_len;
        out[5] = self.active_mlo_links;
        out[6] = self.hw_crypto_ready as u8;
        out[7] = if dot11.len() >= 2 { dot11[0] } else { 0 };

        let fc0 = if !dot11.is_empty() { dot11[0] } else { 0 };
        match self.desc.dma_knobs.cmd_transport {
            CmdTransport::MediatekWfsysMcu if hdr_len >= 32 => {
                // MediaTek Connac3 MT_TXD2..7 fields
                let txd2: u32 = ((fc0 as u32 & 0x0C) << 12) | ((fc0 as u32 & 0xF0) << 12);
                let txd3: u32 = if self.hw_crypto_ready { 1 << 30 } else { 0 };
                let txd7: u32 = ((self.active_mlo_links as u32) << 16) | (total as u32);
                out[8..12].copy_from_slice(&txd2.to_le_bytes());
                out[12..16].copy_from_slice(&txd3.to_le_bytes());
                out[28..32].copy_from_slice(&txd7.to_le_bytes());
            }
            CmdTransport::IntelHcmd if hdr_len >= 24 => {
                // Intel iwl_tx_cmd (flags, rate_n_flags, sta_id, sec_ctl)
                let tx_flags: u32 =
                    0x0000_0001 | if self.hw_crypto_ready { 0x0000_0010 } else { 0 };
                out[8..12].copy_from_slice(&tx_flags.to_le_bytes());
                out[12..16].copy_from_slice(&0x0004_000Cu32.to_le_bytes()); // HE/EHT MCS rate
                out[16] = if self.hw_crypto_ready { 0x02 } else { 0x00 }; // sec_ctl (CCMP/GCMP)
            }
            CmdTransport::QcomWmiHtc if hdr_len >= 20 => {
                // Qualcomm HTT/TCL data TX command (encap=RAW_80211, data_len, tid)
                out[8..12].copy_from_slice(&((dot11.len() as u32) | (0x01 << 24)).to_le_bytes());
                out[12..16].copy_from_slice(&(self.active_channel as u32).to_le_bytes());
            }
            CmdTransport::RealtekH2c if hdr_len >= 24 => {
                // Realtek rtw89 TXWD (txpktsize, wp_offset, sec_en)
                out[8..10].copy_from_slice(&(dot11.len() as u16).to_le_bytes());
                out[10] = self.desc.dma_knobs.tx_hdr_len;
                out[11] = if self.hw_crypto_ready { 0x80 } else { 0x00 };
            }
            CmdTransport::BroadcomDcmd if hdr_len >= 20 => {
                // Broadcom MsgBuf TX post header (msgtype=0x11, data_len)
                out[8] = 0x11; // MSGBUF_TYPE_TX_POST
                out[9] = 0x00; // ifidx
                out[10..12].copy_from_slice(&(dot11.len() as u16).to_le_bytes());
            }
            CmdTransport::MarvellHostCmd if hdr_len >= 20 => {
                // Marvell TXPD (tx_pkt_len, tx_pkt_offset)
                out[8..10].copy_from_slice(&(dot11.len() as u16).to_le_bytes());
                out[10..12].copy_from_slice(&(hdr_len as u16).to_le_bytes());
            }
            CmdTransport::AppleN1MsgBuf if hdr_len >= 24 => {
                // Apple N1 Wi-Fi 7 MLO TX post header (msgtype=0x21, mlo_links, data_len)
                out[8] = 0x21; // APPLE_N1_TX_POST
                out[9] = self.active_mlo_links;
                out[10..12].copy_from_slice(&(dot11.len() as u16).to_le_bytes());
                out[12..16].copy_from_slice(&(self.active_channel as u32).to_le_bytes());
            }
            _ => {}
        }

        out[hdr_len..total].copy_from_slice(dot11);
        Some(total)
    }

    /// Strips this chip's declarative `dma_knobs.rx_hdr_len` vendor RX prefix to recover clean 802.11 bytes.
    pub fn unframe_rx_packet<'a>(&self, raw: &'a [u8]) -> Option<&'a [u8]> {
        let hdr_len = self.desc.dma_knobs.rx_hdr_len as usize;
        if raw.len() <= hdr_len {
            return None;
        }
        Some(&raw[hdr_len..])
    }

    pub fn last_tx_wire_len(&self) -> usize {
        self.last_tx_wire_len
    }

    pub fn last_cmd_wire_len(&self) -> usize {
        self.last_cmd_wire_len
    }

    pub fn ring_phys_addrs(&self) -> (u64, u64, u64) {
        (self.cmd_ring_phys, self.tx_ring_phys, self.rx_ring_phys)
    }

    pub fn cmd_tail(&self) -> u16 {
        self.cmd_tail
    }

    pub fn tx_tail(&self) -> u16 {
        self.tx_tail
    }

    pub fn rx_head(&self) -> u16 {
        self.rx_head
    }

    pub fn rx_80211_count(&self) -> u64 {
        self.rx_80211_count
    }
}

