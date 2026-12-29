//! Elastic Hardware <-> VPP Spillover, Failover, Failback & Priority Rebalance Fabric.

use super::types::{CompiledOffloadPlan, MAX_COMPILED_RULES, NicOffloadSink, RuleOrigin};
use crate::nic::{HwFlowAction, HwFlowRule, NicControlKnob, NicOffloads};

/// Current execution locus for a managed flexible networking rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveLocus {
    /// Installed and executing in primary NIC silicon (line rate, 0 host CPU).
    PrimaryHardware,
    /// Installed and executing in secondary/backup NIC silicon (HA failover).
    BackupHardware,
    /// Executing in the VPP software dataplane (TCAM spillover or HW unavailable).
    VppSoftware,
}

/// Reason a rule was placed in (or migrated to) VPP software.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpilloverReason {
    None,
    TcamExhausted,
    NicLacksCapability,
    NicUnavailableFailover,
    RequiresL7Inspection,
}

/// One managed rule inside `FlexibleOffloadFabric`, tagged with priority for TCAM eviction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlexibleRule {
    pub origin: RuleOrigin,
    pub priority: u16, // higher = more important to keep in NIC silicon
    pub hw_rule: HwFlowRule,
    pub needs_eswitch: bool,
    pub needs_sw_l7: bool,
    pub locus: ActiveLocus,
    pub reason: SpilloverReason,
}

/// Live health & capacity snapshot of the flexible HW <-> VPP networking fabric.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FlexibleFabricStats {
    pub primary_hw_rules: u32,
    pub backup_hw_rules: u32,
    pub vpp_sw_rules: u32,
    pub spillovers_tcam: u32,
    pub failovers_to_vpp: u32,
    pub failovers_to_backup: u32,
    pub failbacks_to_hw: u32,
    pub sw_packets_routed: u32,
    pub sw_packets_natted: u32,
    pub sw_packets_dropped: u32,
    pub sw_packets_steered: u32,
}

/// Elastic Networking Manager that balances rules between NIC hardware silicon
/// (Primary + optional Backup SmartNIC) and the VPP software dataplane.
pub struct FlexibleOffloadFabric {
    pub(super) rules: [Option<FlexibleRule>; MAX_COMPILED_RULES],
    pub(super) count: usize,
    pub stats: FlexibleFabricStats,
}

impl FlexibleOffloadFabric {
    pub const fn new() -> Self {
        Self {
            rules: [None; MAX_COMPILED_RULES],
            count: 0,
            stats: FlexibleFabricStats {
                primary_hw_rules: 0,
                backup_hw_rules: 0,
                vpp_sw_rules: 0,
                spillovers_tcam: 0,
                failovers_to_vpp: 0,
                failovers_to_backup: 0,
                failbacks_to_hw: 0,
                sw_packets_routed: 0,
                sw_packets_natted: 0,
                sw_packets_dropped: 0,
                sw_packets_steered: 0,
            },
        }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn rules(&self) -> impl Iterator<Item = &FlexibleRule> {
        self.rules[..self.count].iter().flatten()
    }

    /// Imports an entire `CompiledOffloadPlan` into the elastic fabric with a base priority.
    pub fn import_plan(&mut self, plan: &CompiledOffloadPlan, base_priority: u16) {
        for entry in plan.entries() {
            let needs_eswitch = matches!(
                entry.hw_rule.action,
                HwFlowAction::NatTranslate { .. } | HwFlowAction::ForwardPort(_)
            );
            let prio = match entry.origin {
                RuleOrigin::IptablesAcl => base_priority.saturating_add(30),
                RuleOrigin::IptablesNat => base_priority.saturating_add(20),
                RuleOrigin::VppL3Route => base_priority.saturating_add(10),
                RuleOrigin::ProtocolStudioIr => base_priority.saturating_add(15),
            };
            self.add_rule(
                entry.origin,
                prio,
                entry.hw_rule,
                needs_eswitch,
                entry.needs_sw_l7,
            );
        }
    }

    /// Registers a single rule (starts in VPP software until `rebalance` promotes it to silicon).
    pub fn add_rule(
        &mut self,
        origin: RuleOrigin,
        priority: u16,
        hw_rule: HwFlowRule,
        needs_eswitch: bool,
        needs_sw_l7: bool,
    ) -> bool {
        if self.count >= MAX_COMPILED_RULES {
            return false;
        }
        let reason = if needs_sw_l7 && hw_rule.proto == 0 && hw_rule.dst_prefix_len == 0 {
            SpilloverReason::RequiresL7Inspection
        } else {
            SpilloverReason::None
        };
        self.rules[self.count] = Some(FlexibleRule {
            origin,
            priority,
            hw_rule,
            needs_eswitch,
            needs_sw_l7,
            locus: ActiveLocus::VppSoftware,
            reason,
        });
        self.count += 1;
        true
    }

    /// Rebalances ALL managed rules across `primary` NIC, optional `backup` NIC, and VPP software.
    pub fn rebalance<P: NicOffloadSink, B: NicOffloadSink>(
        &mut self,
        mut primary: Option<&mut P>,
        mut backup: Option<&mut B>,
    ) {
        let mut order = [0usize; MAX_COMPILED_RULES];
        let n = self.count;
        for (i, slot) in order[..n].iter_mut().enumerate() {
            *slot = i;
        }
        for i in 1..n {
            let key_idx = order[i];
            let key_prio = self.rules[key_idx].map_or(0, |r| r.priority);
            let mut j = i;
            while j > 0 {
                let prev_prio = self.rules[order[j - 1]].map_or(0, |r| r.priority);
                if prev_prio >= key_prio {
                    break;
                }
                order[j] = order[j - 1];
                j -= 1;
            }
            order[j] = key_idx;
        }

        let mut primary_used = 0u32;
        let mut backup_used = 0u32;
        let mut vpp_used = 0u32;

        let primary_avail = primary.as_deref().is_some_and(|p| p.nic_is_available());
        let primary_offloads = primary
            .as_deref()
            .map_or(NicOffloads::NONE, |p| p.nic_offloads());
        let primary_cap = primary.as_deref().map_or(0, |p| p.nic_max_flow_rules());

        let backup_avail = backup.as_deref().is_some_and(|b| b.nic_is_available());
        let backup_offloads = backup
            .as_deref()
            .map_or(NicOffloads::NONE, |b| b.nic_offloads());
        let backup_cap = backup.as_deref().map_or(0, |b| b.nic_max_flow_rules());

        for &idx in &order[..n] {
            let Some(mut rule) = self.rules[idx] else {
                continue;
            };
            let prev_locus = rule.locus;

            let pure_l7 = rule.needs_sw_l7
                && rule.hw_rule.proto == 0
                && rule.hw_rule.dst_prefix_len == 0
                && rule.hw_rule.dst_port == 0;

            if pure_l7 {
                rule.locus = ActiveLocus::VppSoftware;
                rule.reason = SpilloverReason::RequiresL7Inspection;
                vpp_used += 1;
                self.rules[idx] = Some(rule);
                continue;
            }

            let primary_can_run = primary_avail
                && if rule.needs_eswitch {
                    primary_offloads.contains(NicOffloads::SR_IOV_ESWITCH)
                } else {
                    primary_offloads.supports_hw_routing()
                };
            let backup_can_run = backup_avail
                && if rule.needs_eswitch {
                    backup_offloads.contains(NicOffloads::SR_IOV_ESWITCH)
                } else {
                    backup_offloads.supports_hw_routing()
                };

            let mut placed = false;
            if primary_can_run && primary_used < primary_cap {
                if let Some(ref mut p_nic) = primary
                    && p_nic
                        .nic_apply_knob(NicControlKnob::InstallFlowRule(rule.hw_rule))
                        .is_ok()
                {
                    if prev_locus != ActiveLocus::PrimaryHardware
                        && prev_locus == ActiveLocus::VppSoftware
                        && rule.reason != SpilloverReason::None
                    {
                        self.stats.failbacks_to_hw += 1;
                    }
                    rule.locus = ActiveLocus::PrimaryHardware;
                    rule.reason = SpilloverReason::None;
                    primary_used += 1;
                    placed = true;
                }
            }

            if !placed && backup_can_run && backup_used < backup_cap {
                if let Some(ref mut b_nic) = backup
                    && b_nic
                        .nic_apply_knob(NicControlKnob::InstallFlowRule(rule.hw_rule))
                        .is_ok()
                {
                    if prev_locus == ActiveLocus::PrimaryHardware {
                        self.stats.failovers_to_backup += 1;
                    }
                    rule.locus = ActiveLocus::BackupHardware;
                    rule.reason = if !primary_avail {
                        SpilloverReason::NicUnavailableFailover
                    } else {
                        SpilloverReason::TcamExhausted
                    };
                    backup_used += 1;
                    placed = true;
                }
            }

            if !placed {
                if prev_locus == ActiveLocus::PrimaryHardware
                    && primary_avail
                    && let Some(ref mut p_nic) = primary
                {
                    let _ = p_nic.nic_apply_knob(NicControlKnob::DeleteFlowRule {
                        rule_id: rule.hw_rule.rule_id,
                    });
                }
                let reason = if !primary_avail {
                    SpilloverReason::NicUnavailableFailover
                } else if !primary_can_run {
                    SpilloverReason::NicLacksCapability
                } else {
                    SpilloverReason::TcamExhausted
                };
                if prev_locus == ActiveLocus::PrimaryHardware
                    || prev_locus == ActiveLocus::BackupHardware
                {
                    self.stats.failovers_to_vpp += 1;
                } else if reason == SpilloverReason::TcamExhausted {
                    self.stats.spillovers_tcam += 1;
                }
                rule.locus = ActiveLocus::VppSoftware;
                rule.reason = reason;
                vpp_used += 1;
            }

            self.rules[idx] = Some(rule);
        }

        self.stats.primary_hw_rules = primary_used;
        self.stats.backup_hw_rules = backup_used;
        self.stats.vpp_sw_rules = vpp_used;
    }
}

impl Default for FlexibleOffloadFabric {
    fn default() -> Self {
        Self::new()
    }
}
