
mod bind;
mod descs;
pub use descs::*;

use core::sync::atomic::{Ordering, fence};
use kernel_hal::{HalError};
use kernel_net::wifi::{
    ChannelWidth, SecurityMode, WifiBand, WifiControlKnob, WifiHw,
};

impl WifiHw for WifiPciDevice {
    const CHIP_NAME: &'static str = "wifi-universal-5-6-7-8";
    const SUPPORTS_WIFI7_MLO: bool = true;

    fn hw_mac_addr(&self) -> [u8; 6] {
        self.mac
    }

    fn hw_set_channel(
        &mut self,
        band: WifiBand,
        channel: u16,
        width: ChannelWidth,
    ) -> Result<(), HalError> {
        let mut cmd_buf = [0u8; 64];
        let _ = self.encode_knob_cmd(
            WifiControlKnob::SetChannel {
                band,
                channel,
                width,
            },
            &mut cmd_buf,
        )?;
        Ok(())
    }

    fn hw_install_hw_key(&mut self, mode: SecurityMode, key: &[u8; 32]) -> Result<(), HalError> {
        let mut cmd_buf = [0u8; 64];
        let _ = self.encode_knob_cmd(
            WifiControlKnob::InstallKey { mode, key: *key },
            &mut cmd_buf,
        )?;
        Ok(())
    }

    fn hw_apply_knob(&mut self, knob: WifiControlKnob) -> Result<(), HalError> {
        let mut cmd_buf = [0u8; 64];
        let _ = self.encode_knob_cmd(knob, &mut cmd_buf)?;
        Ok(())
    }

    fn hw_tx_80211(&mut self, frame: &[u8]) -> Result<(), HalError> {
        let mut wire = [0u8; WIFI_DMA_BUF_SIZE];
        let wire_len = self
            .frame_tx_packet(frame, &mut wire)
            .ok_or(HalError::InvalidAlignment)?;
        self.last_tx_wire_len = wire_len;

        let slot = (self.tx_tail as usize) % WIFI_DMA_RING_LEN;
        if self.tx_ring_virt != 0 && self.tx_bufs_virt[slot] != 0 {
            // 1. Copy framed TXD + 802.11 packet into DMA TX buffer
            unsafe {
                core::ptr::copy_nonoverlapping(
                    wire.as_ptr(),
                    self.tx_bufs_virt[slot] as *mut u8,
                    wire_len,
                );
                // 2. Write real silicon TX DMA ring descriptor
                let d = WifiDmaDesc16B {
                    buf_phys: self.tx_bufs_phys[slot],
                    len_flags: DESC_FLAG_VALID | DESC_FLAG_LAST | (wire_len as u32),
                    meta: ((self.desc.dma_knobs.cmd_transport.tag() as u32) << 16)
                        | (self.tx_tail as u32),
                };
                core::ptr::write_volatile(
                    (self.tx_ring_virt as *mut WifiDmaDesc16B).add(slot),
                    d,
                );
            }
            fence(Ordering::Release);
        }

        self.tx_tail = ((slot + 1) % WIFI_DMA_RING_LEN) as u16;
        if let Some(regs) = self.regs {
            regs.write32(self.desc.reg_map.tx_doorbell_reg, self.tx_tail as u32);
        }
        Ok(())
    }

    fn hw_rx_80211(&mut self, out: &mut [u8]) -> Option<usize> {
        if self.rx_ring_virt == 0 || out.is_empty() {
            return None;
        }
        let idx = (self.rx_head as usize) % WIFI_DMA_RING_LEN;
        let desc = unsafe {
            core::ptr::read_volatile((self.rx_ring_virt as *const WifiDmaDesc16B).add(idx))
        };
        if (desc.len_flags & DESC_FLAG_DONE) == 0 {
            return None;
        }
        fence(Ordering::Acquire);

        let raw_len = ((desc.len_flags & 0xFFFF) as usize).min(WIFI_DMA_BUF_SIZE);
        let rxh = self.desc.dma_knobs.rx_hdr_len as usize;
        if raw_len <= rxh {
            unsafe { self.replenish_rx_desc(idx) };
            fence(Ordering::Release);
            self.rx_head = ((idx + 1) % WIFI_DMA_RING_LEN) as u16;
            return None;
        }

        // Copy raw RX buffer, strip silicon RXD header, and deliver clean 802.11 frame bytes!
        let mut raw_buf = [0u8; WIFI_DMA_BUF_SIZE];
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.rx_bufs_virt[idx] as *const u8,
                raw_buf.as_mut_ptr(),
                raw_len,
            );
            self.replenish_rx_desc(idx);
        }
        fence(Ordering::Release);

        self.rx_head = ((idx + 1) % WIFI_DMA_RING_LEN) as u16;
        if let Some(regs) = self.regs {
            regs.write32(self.desc.reg_map.rx_doorbell_reg, idx as u32);
        }

        let dot11 = self.unframe_rx_packet(&raw_buf[..raw_len])?;
        let copy_len = dot11.len().min(out.len());
        out[..copy_len].copy_from_slice(&dot11[..copy_len]);
        self.rx_80211_count = self.rx_80211_count.saturating_add(1);
        Some(copy_len)
    }
}
