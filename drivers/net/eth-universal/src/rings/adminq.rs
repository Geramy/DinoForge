use super::descs::*;
use super::EthPciDevice;
use crate::profiles::{AdminTransport};
use core::sync::atomic::{Ordering, fence};

impl EthPciDevice {
    /// Writes a real silicon-formatted AdminQ / CMDQ / HWRM / SPQ / OCP descriptor into `adminq_virt`
    /// and copies `payload` into `admin_mbox_virt`, then issues `fence(Ordering::Release)` + rings doorbell.
    pub(crate) fn commit_adminq_dma(
        &mut self,
        opcode: u16,
        seq: u16,
        payload: &[u8],
        is_rdma_db: bool,
    ) {
        let slot_idx = (self.admin_tail as usize) % ADMINQ_RING_LEN;
        let plen = payload.len().min(2048);

        if self.admin_mbox_virt != 0 && plen > 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    payload.as_ptr(),
                    self.admin_mbox_virt as *mut u8,
                    plen,
                );
            }
        }

        if self.adminq_virt != 0 {
            let slot_addr = self.adminq_virt + (slot_idx * ADMINQ_SLOT_BYTES) as u64;
            match self.desc.admin_transport {
                AdminTransport::Mlx5Cmdq => {
                    let mut in_inline = [0u8; 16];
                    in_inline[0..2].copy_from_slice(&opcode.to_be_bytes());
                    in_inline[2..4].copy_from_slice(&seq.to_be_bytes());
                    let inline_copy = plen.min(12);
                    in_inline[4..4 + inline_copy].copy_from_slice(&payload[..inline_copy]);
                    let out_mbox = self.admin_mbox_phys.wrapping_add(2048);
                    let desc = Mlx5CmdSlot64B {
                        cmd_type: 0x07, // PCIe CMDQ transport
                        rsvd0: [0; 3],
                        inlen: ((16 + plen) as u32).to_be(),
                        in_ptr_hi: ((self.admin_mbox_phys >> 32) as u32).to_be(),
                        in_ptr_lo: (self.admin_mbox_phys as u32).to_be(),
                        in_inline,
                        out_inline: [0; 16],
                        out_ptr_hi: ((out_mbox >> 32) as u32).to_be(),
                        out_ptr_lo: (out_mbox as u32).to_be(),
                        outlen: (64u32).to_be(),
                        token: (seq & 0xFF) as u8,
                        sig: 0,
                        rsvd1: 0,
                        status_own: 0x01, // HW ownership bit
                    };
                    unsafe {
                        core::ptr::write_volatile(slot_addr as *mut Mlx5CmdSlot64B, desc);
                    }
                }
                AdminTransport::IntelAdminQ => {
                    let desc = IntelIceAqDesc32B {
                        flags: 0x1400, // ICE_AQ_FLAG_BUF (0x1000) | ICE_AQ_FLAG_RD (0x0400)
                        opcode,
                        datalen: plen as u16,
                        retval: 0,
                        cookie_high: 0x4446_4F53, // "DFOS"
                        cookie_low: seq as u32,
                        param0: if plen >= 4 {
                            u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]])
                        } else {
                            0
                        },
                        param1: plen as u32,
                        addr_high: (self.admin_mbox_phys >> 32) as u32,
                        addr_low: self.admin_mbox_phys as u32,
                    };
                    unsafe {
                        core::ptr::write_volatile(slot_addr as *mut IntelIceAqDesc32B, desc);
                    }
                }
                AdminTransport::BroadcomHwrm => {
                    let desc = BnxtHwrmReq32B {
                        req_type: opcode,
                        cmpl_ring: 0xFFFF,
                        seq_id: seq,
                        target_id: 0xFFFF,
                        resp_addr: self.admin_mbox_phys.wrapping_add(2048),
                        payload_addr: self.admin_mbox_phys,
                        payload_len: plen as u32,
                        flags: 1,
                    };
                    unsafe {
                        core::ptr::write_volatile(slot_addr as *mut BnxtHwrmReq32B, desc);
                    }
                }
                AdminTransport::RealtekOcp
                | AdminTransport::QlogicSpq
                | AdminTransport::AquantiaMbox
                | AdminTransport::ChelsioFwCmd
                | AdminTransport::SolarflareMcdi => {
                    // 32-byte structured vendor mailbox descriptor written directly to AdminQ DMA ring
                    let mut raw = [0u8; 64];
                    raw[0..2].copy_from_slice(&self.desc.admin_transport.tag().to_le_bytes());
                    raw[2..4].copy_from_slice(&opcode.to_le_bytes());
                    raw[4..6].copy_from_slice(&(plen as u16).to_le_bytes());
                    raw[6..8].copy_from_slice(&seq.to_le_bytes());
                    raw[8..16].copy_from_slice(&self.admin_mbox_phys.to_le_bytes());
                    let inline_c = plen.min(48);
                    raw[16..16 + inline_c].copy_from_slice(&payload[..inline_c]);
                    unsafe {
                        core::ptr::copy_nonoverlapping(raw.as_ptr(), slot_addr as *mut u8, 64);
                    }
                }
            }
            self.admin_tail = ((slot_idx + 1) % ADMINQ_RING_LEN) as u16;
            fence(Ordering::Release);
        }

        if let Some(regs) = self.regs {
            match self.desc.admin_transport {
                AdminTransport::Mlx5Cmdq => {
                    let db_reg = if is_rdma_db {
                        self.desc.reg_map.rdma_doorbell_reg
                    } else {
                        self.desc.reg_map.adminq_doorbell_reg
                    };
                    // mlx5 CMD_DBELL uses a bitmask of posted command slot indices (big-endian)
                    regs.write32(db_reg, (1u32 << (slot_idx as u32)).to_be());
                }
                AdminTransport::RealtekOcp => {
                    // Realtek OCP indirect register write: write data word to OCPDR (0xB0), trigger OCPAR (0xB4)
                    let data_word = if plen >= 4 {
                        u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]])
                    } else if plen >= 2 {
                        u16::from_le_bytes([payload[0], payload[1]]) as u32
                    } else {
                        opcode as u32
                    };
                    regs.write32(self.desc.reg_map.adminq_lo_reg, data_word);
                    regs.write32(
                        self.desc.reg_map.adminq_doorbell_reg,
                        0x8000_0000 | ((opcode as u32) << 16) | (seq as u32),
                    );
                }
                _ => {
                    let db_reg = if is_rdma_db {
                        self.desc.reg_map.rdma_doorbell_reg
                    } else {
                        self.desc.reg_map.adminq_doorbell_reg
                    };
                    regs.write32(db_reg, self.admin_tail as u32);
                }
            }
        }
    }

    pub fn link_up(&self) -> bool {
        match self.regs {
            Some(regs) => {
                if self.desc.admin_transport == AdminTransport::RealtekOcp {
                    (regs.read8(self.desc.reg_map.link_status_reg) as u32
                        & self.desc.reg_map.link_up_mask)
                        != 0
                } else {
                    (regs.read32(self.desc.reg_map.link_status_reg)
                        & self.desc.reg_map.link_up_mask)
                        != 0
                }
            }
            None => true,
        }
    }

    pub fn telemetry(&self) -> (u32, u32, u64, u64) {
        (
            self.hw_flow_rules_installed,
            self.rdma_qps_active,
            self.rdma_wrs_posted,
            self.tx_packets,
        )
    }

    pub fn ring_phys_addrs(&self) -> (u64, u64, u64) {
        (self.tx_ring_phys, self.rx_ring_phys, self.adminq_phys)
    }

    pub fn rx_packets(&self) -> u64 {
        self.rx_packets
    }

    /// Remaining hardware TCAM / routing flow-rule slots before spilling over to kernel VPP.
    pub fn remaining_flow_capacity(&self) -> u32 {
        self.desc
            .max_flow_rules
            .saturating_sub(self.hw_flow_rules_installed)
    }

    pub fn inline_crypto_state(&self) -> (bool, bool) {
        (self.inline_ipsec_active, self.inline_tls_active)
    }

    pub fn last_admin_wire_len(&self) -> usize {
        self.last_admin_wire_len
    }

    pub fn admin_tail(&self) -> u16 {
        self.admin_tail
    }

    pub fn tx_tail(&self) -> u16 {
        self.tx_tail
    }

    pub fn rx_head(&self) -> u16 {
        self.rx_head
    }
}
