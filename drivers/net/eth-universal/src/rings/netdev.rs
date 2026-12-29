use super::descs::*;
use super::EthPciDevice;
use crate::profiles::{AdminTransport};
use core::sync::atomic::{Ordering, fence};
use kernel_hal::{HalError};
use kernel_net::nic::{NetDevice, NicOffloads};

impl NetDevice for EthPciDevice {
    fn mac_addr(&self) -> [u8; 6] {
        self.mac
    }

    fn offloads(&self) -> NicOffloads {
        self.desc.offloads
    }

    fn tx_frame(&mut self, frame: &[u8]) -> Result<(), HalError> {
        if frame.is_empty() || frame.len() > DMA_BUF_SIZE || frame.len() > (self.mtu as usize + 18)
        {
            return Err(HalError::InvalidAlignment);
        }
        let idx = (self.tx_tail as usize) % DMA_RING_LEN;
        let is_last = idx + 1 == DMA_RING_LEN;

        if self.tx_ring_virt != 0 && self.tx_bufs_virt[idx] != 0 {
            let buf_virt = self.tx_bufs_virt[idx];
            let buf_phys = self.tx_bufs_phys[idx];
            let len = frame.len();

            // 1. Copy actual Ethernet frame bytes into DMA TX packet buffer
            unsafe {
                core::ptr::copy_nonoverlapping(frame.as_ptr(), buf_virt as *mut u8, len);
            }

            // 2. Write real silicon-formatted TX descriptor into tx_ring_virt
            match self.desc.admin_transport {
                AdminTransport::Mlx5Cmdq => {
                    let wqe_idx = self.tx_tail as u32;
                    let wqe = Mlx5Wqe64B {
                        opmod_idx_opcode: ((wqe_idx << 8) | 0x0Au32).to_be(), // MLX5_OPCODE_SEND
                        qpn_ds: ((1u32 << 8) | 3u32).to_be(),                 // SQN=1, DS=3 (48B)
                        signature_fm: 0,
                        imm_or_tis: 0,
                        eth_rsvd0: 0,
                        cs_flags_mss: (0x18u32 << 24).to_be(), // L3 + L4 CSUM offload flags
                        eth_rsvd1: 0,
                        inline_hdr_sz_and_start: 0,
                        byte_count: (len as u32).to_be(),
                        lkey: 0x0000_0100u32.to_be(),
                        addr_hi: ((buf_phys >> 32) as u32).to_be(),
                        addr_lo: (buf_phys as u32).to_be(),
                        pad: [0; 4],
                    };
                    unsafe {
                        let slot = (self.tx_ring_virt as *mut Mlx5Wqe64B).add(idx);
                        core::ptr::write_volatile(slot, wqe);
                    }
                }
                AdminTransport::IntelAdminQ => {
                    // Intel E810/X710/I225/I350: DTYPE=0 (DATA), CMD=EOP|ICRC|RS, TX_BUF_SZ at [47:34]
                    let cmd_bits: u64 = (1 << 4) | (1 << 5) | (1 << 6); // EOP | ICRC | RS
                    let desc = IntelIceTxDesc16B {
                        buf_addr: buf_phys,
                        cmd_type_offset_bsz: cmd_bits | ((len as u64) << 34),
                    };
                    unsafe {
                        let slot = (self.tx_ring_virt as *mut IntelIceTxDesc16B).add(idx);
                        core::ptr::write_volatile(slot, desc);
                    }
                }
                AdminTransport::RealtekOcp => {
                    // Realtek RTL8168/8125/8126: OWN(31) | [EOR(30)] | FS(29) | LS(28) | len
                    let eor = if is_last { 1u32 << 30 } else { 0 };
                    let opts1 = (1u32 << 31) | eor | (1u32 << 29) | (1u32 << 28) | (len as u32);
                    let desc = RealtekDesc16B {
                        opts1,
                        opts2: 0,
                        addr: buf_phys,
                    };
                    unsafe {
                        let slot = (self.tx_ring_virt as *mut RealtekDesc16B).add(idx);
                        core::ptr::write_volatile(slot, desc);
                    }
                }
                AdminTransport::BroadcomHwrm => {
                    let desc = BnxtBd16B {
                        len_flags_type: ((len as u32) << 16) | 0x0010 | 0x0040, // LONG_TX_BD | PACKET_END
                        opaque: idx as u32,
                        addr: buf_phys,
                    };
                    unsafe {
                        let slot = (self.tx_ring_virt as *mut BnxtBd16B).add(idx);
                        core::ptr::write_volatile(slot, desc);
                    }
                }
                AdminTransport::QlogicSpq => {
                    let desc = QedeBd16B {
                        addr: buf_phys,
                        nbytes: len as u16,
                        bitfields: 0x0003, // START | END
                        reserved: idx as u32,
                    };
                    unsafe {
                        let slot = (self.tx_ring_virt as *mut QedeBd16B).add(idx);
                        core::ptr::write_volatile(slot, desc);
                    }
                }
                AdminTransport::AquantiaMbox => {
                    let desc = AqcDesc16B {
                        addr: buf_phys,
                        ctl: 0x0000_0001 | (1 << 21) | ((len as u32) << 4), // TYPE_DESC | EOP | LEN
                        ctl2: (len as u32) << 14,
                    };
                    unsafe {
                        let slot = (self.tx_ring_virt as *mut AqcDesc16B).add(idx);
                        core::ptr::write_volatile(slot, desc);
                    }
                }
                AdminTransport::ChelsioFwCmd => {
                    let desc = CxgbDesc16B {
                        flags_len: ((1u32 << 31) | (len as u32)).to_be(),
                        reserved: 0,
                        addr: buf_phys.to_be(),
                    };
                    unsafe {
                        let slot = (self.tx_ring_virt as *mut CxgbDesc16B).add(idx);
                        core::ptr::write_volatile(slot, desc);
                    }
                }
                AdminTransport::SolarflareMcdi => {
                    let desc = SfcDesc16B {
                        addr: buf_phys,
                        len_flags: (len as u64) | (1u64 << 48), // TX_KER_CONT=0 | VALID
                    };
                    unsafe {
                        let slot = (self.tx_ring_virt as *mut SfcDesc16B).add(idx);
                        core::ptr::write_volatile(slot, desc);
                    }
                }
            }
            fence(Ordering::Release);
        }

        self.tx_tail = ((idx + 1) % DMA_RING_LEN) as u16;
        if let Some(regs) = self.regs {
            if self.desc.admin_transport == AdminTransport::RealtekOcp {
                // Realtek TxPoll (0x38) MUST be an 8-bit write (NPQ = 0x40)!
                regs.write8(self.desc.reg_map.tx_doorbell_reg, 0x40);
            } else if self.desc.admin_transport == AdminTransport::Mlx5Cmdq {
                // Mellanox BlueFlame UAR TX doorbell (big-endian WQEBB index)
                regs.write32(
                    self.desc.reg_map.tx_doorbell_reg,
                    (self.tx_tail as u32).to_be(),
                );
            } else {
                regs.write32(self.desc.reg_map.tx_doorbell_reg, self.tx_tail as u32);
            }
        }
        self.tx_packets = self.tx_packets.saturating_add(1);
        Ok(())
    }

    fn rx_poll(&mut self, out: &mut [u8]) -> Result<Option<usize>, HalError> {
        if self.rx_ring_virt == 0 || out.is_empty() {
            return Ok(None);
        }
        let idx = (self.rx_head as usize) % DMA_RING_LEN;

        // 1. Check silicon-specific RX descriptor completion / ownership bit
        let pkt_len: Option<usize> = match self.desc.admin_transport {
            AdminTransport::Mlx5Cmdq => {
                let d = unsafe {
                    core::ptr::read_volatile((self.rx_ring_virt as *const Mlx5RxSlot32B).add(idx))
                };
                let opcode = d.cqe_op_own >> 4;
                let n = u32::from_be(d.cqe_byte_cnt) as usize;
                if opcode != 0x0F && n > 0 {
                    Some(n)
                } else {
                    None
                }
            }
            AdminTransport::IntelAdminQ => {
                let d = unsafe {
                    core::ptr::read_volatile(
                        (self.rx_ring_virt as *const IntelIceRxDesc16B).add(idx),
                    )
                };
                // Check DD bit (bit 0)
                if (d.status_error_len & 1) != 0 {
                    let n = ((d.status_error_len >> 38) & 0x3FFF) as usize;
                    Some(n)
                } else {
                    None
                }
            }
            AdminTransport::RealtekOcp => {
                let d = unsafe {
                    core::ptr::read_volatile((self.rx_ring_virt as *const RealtekDesc16B).add(idx))
                };
                // Hardware clears OWN (bit 31) when RX DMA completes
                if (d.opts1 & (1u32 << 31)) == 0 {
                    let n = (d.opts1 & 0x3FFF) as usize;
                    if n > 0 { Some(n) } else { None }
                } else {
                    None
                }
            }
            AdminTransport::BroadcomHwrm => {
                let d = unsafe {
                    core::ptr::read_volatile((self.rx_ring_virt as *const BnxtBd16B).add(idx))
                };
                if (d.len_flags_type & 1) != 0 {
                    Some(((d.len_flags_type >> 16) & 0x3FFF) as usize)
                } else {
                    None
                }
            }
            AdminTransport::QlogicSpq => {
                let d = unsafe {
                    core::ptr::read_volatile((self.rx_ring_virt as *const QedeBd16B).add(idx))
                };
                if (d.bitfields & 1) != 0 {
                    Some(d.nbytes as usize)
                } else {
                    None
                }
            }
            AdminTransport::AquantiaMbox => {
                let d = unsafe {
                    core::ptr::read_volatile((self.rx_ring_virt as *const AqcDesc16B).add(idx))
                };
                if (d.ctl & 1) != 0 {
                    Some(((d.ctl >> 4) & 0x3FFF) as usize)
                } else {
                    None
                }
            }
            AdminTransport::ChelsioFwCmd => {
                let d = unsafe {
                    core::ptr::read_volatile((self.rx_ring_virt as *const CxgbDesc16B).add(idx))
                };
                let fl = u32::from_be(d.flags_len);
                if (fl & (1u32 << 31)) != 0 {
                    Some((fl & 0x3FFF) as usize)
                } else {
                    None
                }
            }
            AdminTransport::SolarflareMcdi => {
                let d = unsafe {
                    core::ptr::read_volatile((self.rx_ring_virt as *const SfcDesc16B).add(idx))
                };
                if (d.len_flags & (1u64 << 63)) != 0 {
                    Some((d.len_flags & 0x3FFF) as usize)
                } else {
                    None
                }
            }
        };

        let Some(raw_len) = pkt_len else {
            return Ok(None);
        };
        fence(Ordering::Acquire);

        // 2. Copy received packet bytes out of RX DMA buffer into caller's slice
        let copy_len = raw_len.min(out.len()).min(DMA_BUF_SIZE);
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.rx_bufs_virt[idx] as *const u8,
                out.as_mut_ptr(),
                copy_len,
            );
            // 3. Replenish RX descriptor back to hardware
            self.replenish_rx_desc(idx);
        }
        fence(Ordering::Release);

        // 4. Advance rx_head & ring vendor RX doorbell
        self.rx_head = ((idx + 1) % DMA_RING_LEN) as u16;
        if let Some(regs) = self.regs {
            if self.desc.admin_transport == AdminTransport::RealtekOcp {
                regs.write8(self.desc.reg_map.rx_doorbell_reg, 0x0C); // RE | TE
            } else if self.desc.admin_transport == AdminTransport::Mlx5Cmdq {
                regs.write32(self.desc.reg_map.rx_doorbell_reg, (idx as u32).to_be());
            } else {
                regs.write32(self.desc.reg_map.rx_doorbell_reg, idx as u32);
            }
        }
        self.rx_packets = self.rx_packets.saturating_add(1);
        Ok(Some(copy_len))
    }
}
