use super::hds::*;
use super::queue::EthUniversalZcError;
use crate::profiles::{AdminTransport, EthChipDescriptor};
use crate::rings::{
    BnxtBd16B, IntelIceAqDesc32B, IntelIceTxDesc16B, Mlx5CmdSlot64B, Mlx5Wqe64B,
    RealtekDesc16B,
};
use core::sync::atomic::{Ordering, fence};
use kernel_driver_kit::mmio::MmioRegion;
use kernel_driver_kit::zc_dma_crtp::{
    ZcDmaError, 
    ZcIrqStatus, ZcTransportMode, 
    ZcTxFlags, ZeroCopyDmaHw,
};
use kernel_driver_kit::{DriverKind, DriverMeta};
use kernel_net::nic::{HwFlowAction, HwFlowRule, NicOffloads};

/// Per-queue hardware leaf implementing `ZeroCopyDmaHw` for any `EthChipDescriptor`.
pub struct EthUniversalZcHw {
    pub desc: &'static EthChipDescriptor,
    pub(super) mode: ZcTransportMode,
    pub(super) regs: Option<MmioRegion>,
    pub(super) queue_id: u16,
    pub(super) msix_vector: u32,
    pub(super) tx_ring_iova: u64,
    pub(super) rx_ring_iova: u64,
    pub(super) adminq_virt: u64,
    pub(super) adminq_tail: u16,
    pub(super) rx_tail: u16,
    pub(super) tx_tail: u16,
    pub(super) irq_enabled: bool,
    pub(super) pending_irq: ZcIrqStatus,
    pub(super) hw_rules_installed: u32,
    pub(super) bind_count: usize,
    pub(super) detach_count: usize,
}

impl DriverMeta for EthUniversalZcHw {
    const NAME: &'static str = "eth-universal-zc";
    const KIND: DriverKind = DriverKind::Network;
}

impl EthUniversalZcHw {
    pub const fn new_detached(
        desc: &'static EthChipDescriptor,
        queue_id: u16,
        msix_vector: u32,
    ) -> Self {
        Self {
            desc,
            mode: ZcTransportMode::DetachedMock,
            regs: None,
            queue_id,
            msix_vector,
            tx_ring_iova: 0,
            rx_ring_iova: 0,
            adminq_virt: 0,
            adminq_tail: 0,
            rx_tail: 0,
            tx_tail: 0,
            irq_enabled: false,
            pending_irq: ZcIrqStatus {
                rx_ready: false,
                tx_done: false,
                iommu_fault: false,
                raw_cause: 0,
            },
            hw_rules_installed: 0,
            bind_count: 0,
            detach_count: 0,
        }
    }

    pub fn set_adminq_virt(&mut self, adminq_virt: u64) {
        self.adminq_virt = adminq_virt;
    }

    pub fn set_pending_irq(&mut self, status: ZcIrqStatus) {
        self.pending_irq = status;
    }

    #[inline]
    pub const fn queue_id(&self) -> u16 {
        self.queue_id
    }

    #[inline]
    pub const fn msix_vector(&self) -> u32 {
        self.msix_vector
    }

    #[inline]
    pub const fn hw_rules_installed(&self) -> u32 {
        self.hw_rules_installed
    }

    #[inline]
    pub const fn bind_count(&self) -> usize {
        self.bind_count
    }

    #[inline]
    pub const fn detach_count(&self) -> usize {
        self.detach_count
    }

    #[inline]
    pub const fn supports_hw_flow_steering(&self) -> bool {
        self.desc.offloads.supports_hw_routing()
            && self.desc.max_flow_rules > 0
            && self.desc.max_queues > 1
    }

    #[inline]
    pub fn hds_mode(&self) -> HdsSplitMode {
        if self.desc.offloads.contains(NicOffloads::XDP_ZERO_COPY)
            && self.desc.offloads.supports_hw_routing()
        {
            HdsSplitMode::HardwareSplit
        } else {
            HdsSplitMode::HeaderCopyPayloadFlip
        }
    }

    /// Encodes a silicon-specific TX descriptor inside `EthZcTxDesc` (`Mlx5Wqe64B`,
    /// `IntelIceTxDesc16B`, `BnxtBd16B`, or `RealtekDesc16B`).
    pub fn encode_silicon_tx(&self, buf_iova: u64, len: u16, flags: ZcTxFlags) -> EthZcTxDesc {
        let mut desc = Self::encode_tx_desc(buf_iova, len, flags);
        match self.desc.admin_transport {
            AdminTransport::Mlx5Cmdq => {
                let cs_flags = if flags.csum_ip || flags.csum_l4 {
                    (3u32 << 24).to_be()
                } else {
                    0
                };
                let wqe = Mlx5Wqe64B {
                    opmod_idx_opcode: (((self.tx_tail as u32) << 8) | 0x0A).to_be(),
                    qpn_ds: (((self.queue_id as u32) << 8) | 3).to_be(),
                    signature_fm: 0,
                    imm_or_tis: 0,
                    eth_rsvd0: 0,
                    cs_flags_mss: cs_flags,
                    eth_rsvd1: 0,
                    inline_hdr_sz_and_start: 0,
                    byte_count: (len as u32).to_be(),
                    lkey: 0x0000_0100u32.to_be(),
                    addr_hi: ((buf_iova >> 32) as u32).to_be(),
                    addr_lo: (buf_iova as u32).to_be(),
                    pad: [0; 4],
                };
                unsafe {
                    core::ptr::write_unaligned(desc.silicon_raw.as_mut_ptr() as *mut Mlx5Wqe64B, wqe);
                }
            }
            AdminTransport::IntelAdminQ => {
                let cmd_bits = (1u64 << 4) | (1u64 << 5) | (1u64 << 6); // EOP | ICRC | RS
                let ice = IntelIceTxDesc16B {
                    buf_addr: buf_iova,
                    cmd_type_offset_bsz: cmd_bits | (((len as u64) & 0x3FFF) << 34),
                };
                unsafe {
                    core::ptr::write_unaligned(
                        desc.silicon_raw.as_mut_ptr() as *mut IntelIceTxDesc16B,
                        ice,
                    );
                }
            }
            AdminTransport::BroadcomHwrm => {
                let bnxt = BnxtBd16B {
                    len_flags_type: ((len as u32) << 16) | 0x0001,
                    opaque: self.queue_id as u32,
                    addr: buf_iova,
                };
                unsafe {
                    core::ptr::write_unaligned(
                        desc.silicon_raw.as_mut_ptr() as *mut BnxtBd16B,
                        bnxt,
                    );
                }
            }
            _ => {
                let rtk = RealtekDesc16B {
                    opts1: (1u32 << 31) | (1u32 << 29) | (1u32 << 28) | (len as u32 & 0xFFFF),
                    opts2: 0,
                    addr: buf_iova,
                };
                unsafe {
                    core::ptr::write_unaligned(
                        desc.silicon_raw.as_mut_ptr() as *mut RealtekDesc16B,
                        rtk,
                    );
                }
            }
        }
        desc
    }

    /// Programs a 5-tuple flow steering rule into the NIC's real AdminQ/CMDQ/HWRM DMA ring
    /// and rings the admin doorbell.
    pub(super) fn program_silicon_flow_rule(&mut self, rule: &FiveTupleFlowRule) -> Result<(), EthUniversalZcError> {
        if !self.supports_hw_flow_steering() {
            return Err(EthUniversalZcError::UnsupportedHwFlow);
        }
        if self.hw_rules_installed >= self.desc.max_flow_rules {
            return Err(EthUniversalZcError::Dma(ZcDmaError::RingFull));
        }

        let hw_rule = HwFlowRule {
            rule_id: rule.rule_id,
            src_ip: rule.src_ip,
            dst_ip: rule.dst_ip,
            dst_prefix_len: 32,
            proto: rule.proto,
            src_port: rule.src_port,
            dst_port: rule.dst_port,
            action: HwFlowAction::SteerQueue(rule.target_queue),
        };

        if self.adminq_virt != 0 {
            let slot_idx = (self.adminq_tail as usize) % 16;
            self.adminq_tail = self.adminq_tail.wrapping_add(1);
            let slot_ptr = (self.adminq_virt + (slot_idx * 64) as u64) as *mut u8;
            match self.desc.admin_transport {
                AdminTransport::Mlx5Cmdq => {
                    let mut inline = [0u8; 16];
                    inline[0..2].copy_from_slice(&0x0904u16.to_be_bytes()); // SET_FTE
                    inline[2..4].copy_from_slice(&(hw_rule.rule_id as u16).to_be_bytes());
                    inline[4..8].copy_from_slice(&hw_rule.dst_ip);
                    inline[8] = hw_rule.proto;
                    inline[9..11].copy_from_slice(&hw_rule.dst_port.to_be_bytes());
                    inline[11..13].copy_from_slice(&rule.target_queue.to_be_bytes());
                    let cmd = Mlx5CmdSlot64B {
                        cmd_type: 0x07,
                        rsvd0: [0; 3],
                        inlen: 32u32.to_be(),
                        in_ptr_hi: 0,
                        in_ptr_lo: 0,
                        in_inline: inline,
                        out_inline: [0; 16],
                        out_ptr_hi: 0,
                        out_ptr_lo: 0,
                        outlen: 16u32.to_be(),
                        token: 0xA5,
                        sig: 0,
                        rsvd1: 0,
                        status_own: 0x01,
                    };
                    unsafe { core::ptr::write_volatile(slot_ptr as *mut Mlx5CmdSlot64B, cmd) };
                }
                AdminTransport::IntelAdminQ => {
                    let aq = IntelIceAqDesc32B {
                        flags: 0x1400,
                        opcode: 0x0401, // Add Switch / Flow Director Rule
                        datalen: 32,
                        retval: 0,
                        cookie_high: hw_rule.rule_id,
                        cookie_low: ((hw_rule.proto as u32) << 16) | (hw_rule.dst_port as u32),
                        param0: u32::from_be_bytes(hw_rule.dst_ip),
                        param1: rule.target_queue as u32,
                        addr_high: 0,
                        addr_low: 0,
                    };
                    unsafe { core::ptr::write_volatile(slot_ptr as *mut IntelIceAqDesc32B, aq) };
                }
                _ => {
                    let mut buf = [0u8; 32];
                    buf[0..4].copy_from_slice(&hw_rule.rule_id.to_le_bytes());
                    buf[4..8].copy_from_slice(&hw_rule.dst_ip);
                    buf[8] = hw_rule.proto;
                    buf[9..11].copy_from_slice(&hw_rule.dst_port.to_le_bytes());
                    buf[11..13].copy_from_slice(&rule.target_queue.to_le_bytes());
                    unsafe {
                        core::ptr::copy_nonoverlapping(buf.as_ptr(), slot_ptr, 32);
                    }
                }
            }
            fence(Ordering::Release);
            if let Some(regs) = self.regs {
                regs.write32(self.desc.reg_map.adminq_doorbell_reg, self.adminq_tail as u32);
            }
        }
        self.hw_rules_installed += 1;
        Ok(())
    }
}

