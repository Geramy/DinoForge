use crate::rings::EthPciDevice;
use kernel_hal::HalError;
use kernel_net::nic::{
    HwFlowAction, HwFlowRule, NicControlKnob, NicOffloads, RdmaOp, RdmaTransport, RdmaWorkReq,
};
use kernel_net::offload_compiler::NicOffloadSink;

impl EthPciDevice {
    /// Programs any hardware routing, NAT, RSS, inline IPsec/TLS, or RDMA/GPUDirect knob onto
    /// the NIC using its real silicon AdminQ/CMDQ/HWRM/OCP DMA ring + doorbell (and mirrors the
    /// compact wire telemetry into `out`).
    pub fn apply_knob(&mut self, knob: NicControlKnob, out: &mut [u8]) -> Result<usize, HalError> {
        let mut payload = [0u8; 48];
        let (opcode, plen, is_rdma_db) = match knob {
            NicControlKnob::InstallFlowRule(rule) => {
                if !self.desc.offloads.supports_hw_routing() || self.desc.max_flow_rules == 0 {
                    return Err(HalError::Unsupported);
                }
                if self.hw_flow_rules_installed >= self.desc.max_flow_rules {
                    return Err(HalError::Exhausted);
                }
                encode_flow_rule(&rule, &mut payload);
                self.hw_flow_rules_installed += 1;
                (0x10u16, 32usize, false)
            }
            NicControlKnob::DeleteFlowRule { rule_id } => {
                if !self.desc.offloads.supports_hw_routing() {
                    return Err(HalError::Unsupported);
                }
                payload[0..4].copy_from_slice(&rule_id.to_le_bytes());
                self.hw_flow_rules_installed = self.hw_flow_rules_installed.saturating_sub(1);
                (0x11u16, 4usize, false)
            }
            NicControlKnob::ConfigureRss {
                queues,
                toeplitz_key,
            } => {
                if !self.desc.offloads.contains(NicOffloads::RSS) {
                    return Err(HalError::Unsupported);
                }
                let q = queues.clamp(1, self.desc.max_queues);
                payload[0..2].copy_from_slice(&q.to_le_bytes());
                payload[2..42].copy_from_slice(&toeplitz_key);
                self.rss_queues = q;
                (0x12u16, 42usize, false)
            }
            NicControlKnob::EnableInlineIpsec { spi, key } => {
                if !self.desc.offloads.contains(NicOffloads::INLINE_IPSEC) {
                    return Err(HalError::Unsupported);
                }
                payload[0..4].copy_from_slice(&spi.to_le_bytes());
                payload[4..36].copy_from_slice(&key);
                self.inline_ipsec_active = true;
                (0x13u16, 36usize, false)
            }
            NicControlKnob::EnableInlineTls { tx, rx } => {
                if !self.desc.offloads.contains(NicOffloads::INLINE_TLS) {
                    return Err(HalError::Unsupported);
                }
                payload[0] = tx as u8;
                payload[1] = rx as u8;
                self.inline_tls_active = tx || rx;
                (0x14u16, 2usize, false)
            }
            NicControlKnob::CreateRdmaQp {
                qp_num,
                transport,
                gpu_p2p,
            } => {
                let supported = match transport {
                    RdmaTransport::RoceV2 => self.desc.offloads.contains(NicOffloads::RDMA_ROCEV2),
                    RdmaTransport::IWarp => self.desc.offloads.contains(NicOffloads::RDMA_IWARP),
                };
                if !supported || self.desc.max_rdma_qps == 0 {
                    return Err(HalError::Unsupported);
                }
                if gpu_p2p && !self.desc.offloads.contains(NicOffloads::GPUDIRECT_P2P) {
                    return Err(HalError::Unsupported);
                }
                if self.rdma_qps_active >= self.desc.max_rdma_qps {
                    return Err(HalError::Exhausted);
                }
                payload[0..4].copy_from_slice(&qp_num.to_le_bytes());
                payload[4] = match transport {
                    RdmaTransport::RoceV2 => 1,
                    RdmaTransport::IWarp => 2,
                };
                payload[5] = gpu_p2p as u8;
                self.rdma_qps_active += 1;
                (0x20u16, 6usize, false)
            }
            NicControlKnob::PostRdmaWr(wr) => {
                if !self.desc.offloads.supports_rdma() {
                    return Err(HalError::Unsupported);
                }
                if wr.gpu_p2p && !self.desc.offloads.contains(NicOffloads::GPUDIRECT_P2P) {
                    return Err(HalError::Unsupported);
                }
                encode_rdma_wr(&wr, &mut payload);
                self.rdma_wrs_posted = self.rdma_wrs_posted.saturating_add(1);
                (0x21u16, 30usize, true)
            }
            NicControlKnob::SetMtu(mtu) => {
                if !(68..=9216).contains(&mtu) {
                    return Err(HalError::InvalidAlignment);
                }
                payload[0..2].copy_from_slice(&mtu.to_le_bytes());
                self.mtu = mtu;
                (0x01u16, 2usize, false)
            }
        };

        let seq = self.admin_seq;
        self.admin_seq = self.admin_seq.wrapping_add(1);

        let hdr_len = 8usize;
        let total = hdr_len + plen;
        if out.len() < total {
            return Err(HalError::InvalidAlignment);
        }

        // Write real silicon AdminQ/CMDQ/HWRM/OCP DMA descriptor + mailbox + release fence + doorbell!
        self.commit_adminq_dma(opcode, seq, &payload[..plen], is_rdma_db);

        // Compact 8-byte telemetry mirror into caller's `out` slice
        out[0..2].copy_from_slice(&self.desc.admin_transport.tag().to_le_bytes());
        out[2..4].copy_from_slice(&opcode.to_le_bytes());
        out[4..6].copy_from_slice(&(plen as u16).to_le_bytes());
        out[6..8].copy_from_slice(&seq.to_le_bytes());
        out[hdr_len..total].copy_from_slice(&payload[..plen]);
        self.last_admin_wire_len = total;

        Ok(total)
    }
}

impl NicOffloadSink for EthPciDevice {
    fn nic_offloads(&self) -> NicOffloads {
        self.desc.offloads
    }

    fn nic_max_flow_rules(&self) -> u32 {
        self.desc.max_flow_rules
    }

    fn nic_is_available(&self) -> bool {
        self.link_up()
    }

    fn nic_apply_knob(&mut self, knob: NicControlKnob) -> Result<usize, HalError> {
        let mut wire = [0u8; 96];
        self.apply_knob(knob, &mut wire)
    }
}

fn encode_flow_rule(rule: &HwFlowRule, out: &mut [u8; 48]) {
    out[0..4].copy_from_slice(&rule.rule_id.to_le_bytes());
    out[4..8].copy_from_slice(&rule.src_ip);
    out[8..12].copy_from_slice(&rule.dst_ip);
    out[12] = rule.dst_prefix_len;
    out[13] = rule.proto;
    out[14..16].copy_from_slice(&rule.src_port.to_le_bytes());
    out[16..18].copy_from_slice(&rule.dst_port.to_le_bytes());
    match rule.action {
        HwFlowAction::Drop => {
            out[18] = 0;
        }
        HwFlowAction::SteerQueue(q) => {
            out[18] = 1;
            out[19..21].copy_from_slice(&q.to_le_bytes());
        }
        HwFlowAction::RouteNextHop {
            next_hop_mac,
            vlan_id,
            dec_ttl,
        } => {
            out[18] = 2;
            out[19..25].copy_from_slice(&next_hop_mac);
            out[25..27].copy_from_slice(&vlan_id.to_le_bytes());
            out[27] = dec_ttl as u8;
        }
        HwFlowAction::NatTranslate {
            new_ip,
            new_port,
            is_snat,
        } => {
            out[18] = 3;
            out[19..23].copy_from_slice(&new_ip);
            out[23..25].copy_from_slice(&new_port.to_le_bytes());
            out[25] = is_snat as u8;
        }
        HwFlowAction::ForwardPort(port) => {
            out[18] = 4;
            out[19..21].copy_from_slice(&port.to_le_bytes());
        }
    }
}

fn encode_rdma_wr(wr: &RdmaWorkReq, out: &mut [u8; 48]) {
    out[0..4].copy_from_slice(&wr.qp_num.to_le_bytes());
    out[4] = match wr.op {
        RdmaOp::RdmaWrite => 1,
        RdmaOp::RdmaRead => 2,
        RdmaOp::Send => 3,
        RdmaOp::AtomicCas => 4,
    };
    out[5] = wr.gpu_p2p as u8;
    out[6..14].copy_from_slice(&wr.local_iova.to_le_bytes());
    out[14..22].copy_from_slice(&wr.remote_iova.to_le_bytes());
    out[22..26].copy_from_slice(&wr.rkey.to_le_bytes());
    out[26..30].copy_from_slice(&wr.len.to_le_bytes());
}
