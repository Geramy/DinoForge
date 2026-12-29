//! Capability-aware compiler lowering VPP L3 routes, `iptables` rules, and Protocol Studio IR.

use super::ir_extract::extract_hw_prefix_from_ir;
use super::types::{
    CompiledEntry, CompiledOffloadPlan, ExtractedIrFilter, IptablesRule, IptablesTarget,
    IrOffloadClass, NicOffloadSink, OffloadTargetCaps, Placement, RuleOrigin,
};
use crate::nic::{HwFlowAction, HwFlowRule, NicOffloads};
use crate::protocol_studio::Program;
use crate::vpp::VppRouteTable;

/// Stateful compiler lowering VPP L3 routes, `iptables` rules, and Protocol Studio IR programs
/// into a capability-checked `CompiledOffloadPlan`.
pub struct OffloadCompiler {
    caps: OffloadTargetCaps,
    next_rule_id: u32,
    plan: CompiledOffloadPlan,
}

impl OffloadCompiler {
    pub const fn new(caps: OffloadTargetCaps) -> Self {
        Self {
            caps,
            next_rule_id: 1,
            plan: CompiledOffloadPlan::empty(),
        }
    }

    pub fn for_nic<S: NicOffloadSink>(nic: &S) -> Self {
        Self::new(OffloadTargetCaps {
            offloads: nic.nic_offloads(),
            max_flow_rules: nic.nic_max_flow_rules(),
        })
    }

    fn can_place_in_hw(&self, needs_eswitch: bool) -> bool {
        if self.plan.report.total_hw_rules >= self.caps.max_flow_rules {
            return false;
        }
        if needs_eswitch {
            self.caps.offloads.contains(NicOffloads::SR_IOV_ESWITCH)
        } else {
            self.caps.offloads.supports_hw_routing()
        }
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_rule_id;
        self.next_rule_id = self.next_rule_id.wrapping_add(1);
        id
    }

    /// Compiles every L3 route entry from `VppRouteTable` into NIC silicon `RouteNextHop` rules
    /// (with MAC rewrite, TTL decrement, and optional VLAN tag).
    pub fn compile_vpp_routes(
        &mut self,
        routes: &VppRouteTable,
        default_next_hop_mac: [u8; 6],
        vlan_id: u16,
    ) {
        for entry in routes.entries() {
            let prefix_len = entry.mask.leading_ones() as u8;
            let rule_id = self.alloc_id();
            let hw_rule = HwFlowRule {
                rule_id,
                src_ip: [0; 4],
                dst_ip: entry.prefix.to_be_bytes(),
                dst_prefix_len: prefix_len,
                proto: 0,
                src_port: 0,
                dst_port: 0,
                action: HwFlowAction::RouteNextHop {
                    next_hop_mac: default_next_hop_mac,
                    vlan_id,
                    dec_ttl: true,
                },
            };
            let placement = if self.can_place_in_hw(false) {
                Placement::HardwareNic
            } else {
                Placement::SoftwareVppFallback
            };
            self.plan.push(CompiledEntry {
                origin: RuleOrigin::VppL3Route,
                placement,
                hw_rule,
                needs_sw_l7: false,
            });
        }
    }

    /// Compiles standard `iptables` / `nftables` rules (DROP/ACCEPT ACLs, SNAT/DNAT, L3 routes,
    /// queue steering, SR-IOV port forwarding, and hybrid Protocol Studio L7 triggers).
    pub fn compile_iptables_rules(&mut self, rules: &[IptablesRule]) {
        for r in rules {
            let (origin, action, needs_eswitch, needs_sw_l7) = match r.target {
                IptablesTarget::Accept => (
                    RuleOrigin::IptablesAcl,
                    HwFlowAction::SteerQueue(0),
                    false,
                    false,
                ),
                IptablesTarget::Drop => (RuleOrigin::IptablesAcl, HwFlowAction::Drop, false, false),
                IptablesTarget::Snat { ip, port } => (
                    RuleOrigin::IptablesNat,
                    HwFlowAction::NatTranslate {
                        new_ip: ip,
                        new_port: port,
                        is_snat: true,
                    },
                    true,
                    false,
                ),
                IptablesTarget::Dnat { ip, port } => (
                    RuleOrigin::IptablesNat,
                    HwFlowAction::NatTranslate {
                        new_ip: ip,
                        new_port: port,
                        is_snat: false,
                    },
                    true,
                    false,
                ),
                IptablesTarget::Route {
                    next_hop_mac,
                    vlan_id,
                    dec_ttl,
                } => (
                    RuleOrigin::VppL3Route,
                    HwFlowAction::RouteNextHop {
                        next_hop_mac,
                        vlan_id,
                        dec_ttl,
                    },
                    false,
                    false,
                ),
                IptablesTarget::SteerQueue(q) => (
                    RuleOrigin::IptablesAcl,
                    HwFlowAction::SteerQueue(q),
                    false,
                    false,
                ),
                IptablesTarget::ForwardPort(port) => (
                    RuleOrigin::IptablesAcl,
                    HwFlowAction::ForwardPort(port),
                    true,
                    false,
                ),
                IptablesTarget::ProtocolStudioL7 { steer_queue, .. } => (
                    RuleOrigin::ProtocolStudioIr,
                    HwFlowAction::SteerQueue(steer_queue),
                    false,
                    true,
                ),
            };

            let hw_rule = HwFlowRule {
                rule_id: if r.id != 0 { r.id } else { self.alloc_id() },
                src_ip: r.matcher.src_ip,
                dst_ip: r.matcher.dst_ip,
                dst_prefix_len: r.matcher.dst_prefix_len,
                proto: r.matcher.proto,
                src_port: r.matcher.src_port,
                dst_port: r.matcher.dst_port,
                action,
            };
            let placement = if self.can_place_in_hw(needs_eswitch) {
                Placement::HardwareNic
            } else {
                Placement::SoftwareVppFallback
            };
            self.plan.push(CompiledEntry {
                origin,
                placement,
                hw_rule,
                needs_sw_l7,
            });
        }
    }

    /// Compiles a Protocol Studio IR `Program` directly to NIC hardware offload!
    pub fn compile_protocol_studio_program(
        &mut self,
        prog: &Program<'_>,
        on_match_action: HwFlowAction,
        sw_l7_queue: u16,
    ) -> ExtractedIrFilter {
        let extracted = extract_hw_prefix_from_ir(prog);
        let rule_id = self.alloc_id();
        match extracted.class {
            IrOffloadClass::FullHardwareL3L4 => {
                let hw_rule = HwFlowRule {
                    rule_id,
                    src_ip: extracted.matcher.src_ip,
                    dst_ip: extracted.matcher.dst_ip,
                    dst_prefix_len: extracted.matcher.dst_prefix_len,
                    proto: extracted.matcher.proto,
                    src_port: extracted.matcher.src_port,
                    dst_port: extracted.matcher.dst_port,
                    action: on_match_action,
                };
                let needs_eswitch = matches!(
                    on_match_action,
                    HwFlowAction::NatTranslate { .. } | HwFlowAction::ForwardPort(_)
                );
                let placement = if self.can_place_in_hw(needs_eswitch) {
                    Placement::HardwareNic
                } else {
                    Placement::SoftwareVppFallback
                };
                self.plan.push(CompiledEntry {
                    origin: RuleOrigin::ProtocolStudioIr,
                    placement,
                    hw_rule,
                    needs_sw_l7: false,
                });
            }
            IrOffloadClass::HybridHwPreFilterSwL7 => {
                let hw_rule = HwFlowRule {
                    rule_id,
                    src_ip: extracted.matcher.src_ip,
                    dst_ip: extracted.matcher.dst_ip,
                    dst_prefix_len: extracted.matcher.dst_prefix_len,
                    proto: extracted.matcher.proto,
                    src_port: extracted.matcher.src_port,
                    dst_port: extracted.matcher.dst_port,
                    action: HwFlowAction::SteerQueue(sw_l7_queue),
                };
                let placement = if self.can_place_in_hw(false) {
                    Placement::HardwareNic
                } else {
                    Placement::SoftwareVppFallback
                };
                self.plan.push(CompiledEntry {
                    origin: RuleOrigin::ProtocolStudioIr,
                    placement,
                    hw_rule,
                    needs_sw_l7: true,
                });
            }
            IrOffloadClass::SoftwareOnlyL7 => {
                let hw_rule = HwFlowRule {
                    rule_id,
                    src_ip: [0; 4],
                    dst_ip: [0; 4],
                    dst_prefix_len: 0,
                    proto: 0,
                    src_port: 0,
                    dst_port: 0,
                    action: HwFlowAction::SteerQueue(sw_l7_queue),
                };
                self.plan.push(CompiledEntry {
                    origin: RuleOrigin::ProtocolStudioIr,
                    placement: Placement::SoftwareVppFallback,
                    hw_rule,
                    needs_sw_l7: true,
                });
            }
        }
        extracted
    }

    pub fn finish(self) -> CompiledOffloadPlan {
        self.plan
    }
}
