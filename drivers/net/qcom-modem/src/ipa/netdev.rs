use super::qmap::*;
use super::{IpaGsiDevice};
use core::sync::atomic::{Ordering, fence};
use kernel_hal::{HalError};
use kernel_net::eth_arp::{ArpPacket, ETH_TYPE_ARP, ETH_TYPE_IPV4, EthHeader};
use kernel_net::nic::{NetDevice, NicOffloads};

impl IpaGsiDevice {
    /// Encapsulates a raw IPv4/IPv6 packet into a QMAP v1/v5 frame (4B-aligned with pad bytes)
    /// and commits it to the IPA GSI TX DMA ring!
    pub fn tx_ip_packet(&mut self, mux_id: u8, ip_pkt: &[u8]) -> Result<usize, HalError> {
        if ip_pkt.is_empty() {
            return Err(HalError::InvalidAlignment);
        }
        let hlen = if self.qmap_v5_enabled {
            QMAP_V5_HDR_LEN
        } else {
            QMAP_HDR_LEN
        };
        let pad_len = ((4 - (ip_pkt.len() & 3)) & 3) as u8;
        let wire_len = hlen + ip_pkt.len() + pad_len as usize;
        if wire_len > IPA_BUF_SIZE {
            return Err(HalError::InvalidAlignment);
        }

        let mut wire = [0u8; IPA_BUF_SIZE];
        wire[hlen..hlen + ip_pkt.len()].copy_from_slice(ip_pkt);

        let mut csum_offloaded = false;
        if self.qmap_v5_enabled && (ip_pkt[0] >> 4) == 4 {
            csum_offloaded = apply_ipv4_tx_csum_offload(&mut wire[hlen..hlen + ip_pkt.len()]);
            if csum_offloaded {
                self.csum_offload_tx = self.csum_offload_tx.saturating_add(1);
            }
        }

        let qmap = if self.qmap_v5_enabled {
            let ihl = if (ip_pkt[0] >> 4) == 4 {
                ((ip_pkt[0] & 0x0F) as u16) * 4
            } else {
                40
            };
            QmapHeader::new_v5_data(mux_id, ip_pkt.len() as u16, pad_len, csum_offloaded, ihl)
        } else {
            QmapHeader::new_v1_data(mux_id, ip_pkt.len() as u16, pad_len)
        };
        qmap.encode(&mut wire[..hlen]).ok_or(HalError::InvalidAlignment)?;

        let slot = (self.tx_tail as usize) % IPA_RING_LEN;
        if self.tx_ring_virt != 0 && self.tx_bufs_virt[slot] != 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    wire.as_ptr(),
                    self.tx_bufs_virt[slot] as *mut u8,
                    wire_len,
                );
                let tre = GsiTre {
                    buf_phys: self.tx_bufs_phys[slot],
                    len_flags: GSI_TRE_VALID | GSI_TRE_EOT | GSI_TRE_BEI | (wire_len as u32),
                    ctrl: GSI_TRE_TYPE_DMA
                        | ((mux_id as u32) << 8)
                        | if self.qmap_v5_enabled {
                            GSI_CTRL_QMAP_V5_CSUM
                        } else {
                            0
                        },
                };
                core::ptr::write_volatile((self.tx_ring_virt as *mut GsiTre).add(slot), tre);
            }
            fence(Ordering::Release);
        }

        self.tx_tail = ((slot + 1) % IPA_RING_LEN) as u16;
        self.tx_packets = self.tx_packets.saturating_add(1);
        self.tx_bytes = self.tx_bytes.saturating_add(ip_pkt.len() as u64);
        self.last_tx_wire_len = wire_len;

        if let Some(regs) = self.regs {
            regs.write32(gsi_ch_doorbell(GSI_CH_TX_DATA), self.tx_tail as u32);
        }

        Ok(wire_len)
    }

    /// Polls the IPA GSI RX DMA ring for a completed QMAP packet, strips the 4B/8B QMAP header
    /// and trailing pad bytes, verifies checksum offload status, replenishes the RX TRE, and
    /// returns `Ok(Some((mux_id, ip_payload_len)))`.
    pub fn rx_ip_packet(&mut self, out: &mut [u8]) -> Result<Option<(u8, usize)>, HalError> {
        if self.rx_ring_virt == 0 || out.is_empty() {
            return Ok(None);
        }
        let idx = (self.rx_head as usize) % IPA_RING_LEN;
        let tre =
            unsafe { core::ptr::read_volatile((self.rx_ring_virt as *const GsiTre).add(idx)) };
        if (tre.len_flags & GSI_TRE_DONE) == 0 {
            return Ok(None);
        }
        fence(Ordering::Acquire);

        let raw_len = ((tre.len_flags & 0xFFFF) as usize).min(IPA_BUF_SIZE);
        let mut raw_buf = [0u8; IPA_BUF_SIZE];
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.rx_bufs_virt[idx] as *const u8,
                raw_buf.as_mut_ptr(),
                raw_len,
            );
            self.replenish_rx_tre(idx);
        }
        fence(Ordering::Release);

        self.rx_head = ((idx + 1) % IPA_RING_LEN) as u16;
        if let Some(regs) = self.regs {
            regs.write32(gsi_ch_doorbell(GSI_CH_RX_DATA), idx as u32);
        }

        let Some((qmap, hlen)) = QmapHeader::decode(&raw_buf[..raw_len]) else {
            return Ok(None);
        };
        if qmap.is_command {
            return Ok(None);
        }
        let pkt_total = qmap.pkt_len as usize;
        if pkt_total < qmap.pad_len as usize || hlen + pkt_total > raw_len {
            return Ok(None);
        }
        let ip_len = pkt_total - qmap.pad_len as usize;
        let ip_slice = &raw_buf[hlen..hlen + ip_len];

        if let Some(ext) = qmap.v5_csum
            && ext.csum_valid_or_enable
            && ((ip_slice[0] >> 4) != 4 || verify_ipv4_rx_csum(ip_slice))
        {
            self.csum_offload_rx_ok = self.csum_offload_rx_ok.saturating_add(1);
        }

        if out.len() < ip_len {
            return Err(HalError::InvalidAlignment);
        }
        out[..ip_len].copy_from_slice(ip_slice);
        self.rx_packets = self.rx_packets.saturating_add(1);
        self.rx_bytes = self.rx_bytes.saturating_add(ip_len as u64);
        Ok(Some((qmap.mux_id, ip_len)))
    }

    pub fn tx_tail(&self) -> u16 {
        self.tx_tail
    }

    pub fn rx_head(&self) -> u16 {
        self.rx_head
    }

    pub fn tx_packets(&self) -> u64 {
        self.tx_packets
    }

    pub fn rx_packets(&self) -> u64 {
        self.rx_packets
    }

    pub fn csum_offload_stats(&self) -> (u64, u64) {
        (self.csum_offload_tx, self.csum_offload_rx_ok)
    }

    pub fn last_tx_wire_len(&self) -> usize {
        self.last_tx_wire_len
    }

    pub fn ring_phys_addrs(&self) -> (u64, u64) {
        (self.tx_ring_phys, self.rx_ring_phys)
    }
}

impl NetDevice for IpaGsiDevice {
    fn mac_addr(&self) -> [u8; 6] {
        self.mac
    }

    fn offloads(&self) -> NicOffloads {
        NicOffloads::CSUM_RX
            .union(NicOffloads::CSUM_TX)
            .union(NicOffloads::TSO_V4)
            .union(NicOffloads::TSO_V6)
            .union(NicOffloads::HW_FLOW_OFFLOAD)
    }

    fn tx_frame(&mut self, frame: &[u8]) -> Result<(), HalError> {
        if frame.is_empty() {
            return Err(HalError::InvalidAlignment);
        }
        if self.ethernet_encap
            && let Some(eth) = EthHeader::parse(frame)
        {
            match eth.ethertype {
                ETH_TYPE_IPV4 | ETH_TYPE_IPV6 => {
                    let ip_payload = &frame[eth.payload_offset..];
                    self.tx_ip_packet(self.default_mux_id, ip_payload)?;
                    return Ok(());
                }
                ETH_TYPE_ARP => {
                    // Cellular L3 point-to-point links have no physical ARP; synthesize a
                    // gateway ARP reply so VPP/TCP/IP resolves the cellular next hop cleanly.
                    if let Some(req) = ArpPacket::decode(&frame[eth.payload_offset..])
                        && req.op == 1
                    {
                        let mut reply = [0u8; 42];
                        let _ = EthHeader::write(
                            req.sender_mac,
                            CELLULAR_GW_MAC,
                            ETH_TYPE_ARP,
                            &mut reply[..14],
                        );
                        let arp_reply = ArpPacket {
                            op: 2,
                            sender_mac: CELLULAR_GW_MAC,
                            sender_ip: req.target_ip,
                            target_mac: req.sender_mac,
                            target_ip: req.sender_ip,
                        };
                        let _ = arp_reply.encode(&mut reply[14..42]);
                        self.pending_arp_reply = Some(reply);
                    }
                    return Ok(());
                }
                _ => {}
            }
        }
        // Raw IPv4 / IPv6 packet fallback
        let ver = frame[0] >> 4;
        if ver == 4 || ver == 6 {
            self.tx_ip_packet(self.default_mux_id, frame)?;
            Ok(())
        } else {
            Err(HalError::Unsupported)
        }
    }

    fn rx_poll(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError> {
        if let Some(arp) = self.pending_arp_reply.take() {
            if out.len() < arp.len() {
                return Err(HalError::InvalidAlignment);
            }
            out[..arp.len()].copy_from_slice(&arp);
            return Ok(Some(arp.len()));
        }

        if !self.ethernet_encap {
            return match self.rx_ip_packet(out)? {
                Some((_mux, len)) => Ok(Some(len)),
                None => Ok(None),
            };
        }

        let mut ip_buf = [0u8; IPA_BUF_SIZE];
        let Some((_mux, ip_len)) = self.rx_ip_packet(&mut ip_buf)? else {
            return Ok(None);
        };
        if ip_len == 0 {
            return Ok(None);
        }
        let ethertype = match ip_buf[0] >> 4 {
            4 => ETH_TYPE_IPV4,
            6 => ETH_TYPE_IPV6,
            _ => return Ok(None),
        };
        let total = 14 + ip_len;
        if out.len() < total {
            return Err(HalError::InvalidAlignment);
        }
        EthHeader::write(self.mac, CELLULAR_GW_MAC, ethertype, &mut out[..14])
            .ok_or(HalError::InvalidAlignment)?;
        out[14..total].copy_from_slice(&ip_buf[..ip_len]);
        Ok(Some(total))
    }
}
